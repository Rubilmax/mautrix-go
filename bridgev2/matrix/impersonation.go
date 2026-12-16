// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//go:build cgo && !nocrypto

package matrix

import (
	"context"
	"errors"
	"fmt"
	"weak"

	"github.com/rs/zerolog"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/appservice"
	"maunium.net/go/mautrix/crypto/signatures"
	"maunium.net/go/mautrix/id"
)

var errExistingDeviceKeys = errors.New("device already has unrelated keys")

// The caller holds the crypto lock so the bot device stays the same through encryption.
func (helper *CryptoHelper) ensureImpersonatable(ctx context.Context, intent *appservice.IntentAPI) error {
	defer helper.impersonationLock.WithLock(intent.UserID)()
	own := helper.mach.OwnIdentity()
	if !intent.IsCustomPuppet {
		return helper.ensureImpersonatableGhost(ctx, intent, own)
	}
	if previous, _ := helper.impersonatablePuppets.Get(intent.UserID); previous.Value() == intent {
		return nil
	}
	deviceID := intent.DeviceID
	if intent.SetAppServiceUserID {
		deviceID = own.DeviceID
	}
	var err error
	if deviceID != "" {
		err = helper.uploadImpersonatableDevice(ctx, intent.Client, own, deviceID)
	}
	if err == nil || errors.Is(err, errExistingDeviceKeys) {
		helper.impersonatablePuppets.Set(intent.UserID, weak.Make(intent))
	}
	return err
}

func (helper *CryptoHelper) ensureImpersonatableGhost(ctx context.Context, intent *appservice.IntentAPI, own *id.Device) error {
	if err := intent.EnsureRegistered(ctx); err != nil {
		return err
	}
	store := helper.bridge.StateStore
	deviceID, signingKey, err := store.GetImpersonatableDevice(ctx, intent.UserID)
	if err != nil {
		return fmt.Errorf("failed to check ghost device in state store: %w", err)
	} else if deviceID == own.DeviceID && signingKey == own.SigningKey {
		return nil
	}
	if err = helper.uploadImpersonatableDevice(ctx, intent.Client, own, own.DeviceID); err != nil {
		return err
	}
	return store.PutImpersonatableDevice(ctx, intent.UserID, own.DeviceID, own.SigningKey)
}

func (helper *CryptoHelper) prepareDoublePuppetImpersonation(ctx context.Context, intent *appservice.IntentAPI) {
	helper.lock.RLock()
	defer helper.lock.RUnlock()
	if helper.mach == nil || intent.UserID == helper.mach.Client.UserID {
		return
	}
	if err := helper.ensureImpersonatable(ctx, intent); err != nil {
		logDoublePuppetImpersonationError(ctx, intent.UserID, err)
	}
}

func logDoublePuppetImpersonationError(ctx context.Context, userID id.UserID, err error) {
	zerolog.Ctx(ctx).Warn().Err(err).Stringer("user_id", userID).
		Msg("Failed to register impersonatable device for double puppet")
}

func (helper *CryptoHelper) uploadImpersonatableDevice(ctx context.Context, client *mautrix.Client, own *id.Device, deviceID id.DeviceID) error {
	userID := client.UserID
	response, err := client.QueryKeys(ctx, &mautrix.ReqQueryKeys{DeviceKeys: mautrix.DeviceKeysRequest{userID: {deviceID}}})
	if err != nil {
		return fmt.Errorf("failed to query existing device keys: %w", err)
	} else if len(response.Failures) > 0 {
		return fmt.Errorf("homeserver failed to return existing device keys")
	}
	if existing, ok := response.DeviceKeys[userID][deviceID]; ok {
		impersonator, err := existing.GetImpersonator()
		if err != nil || existing.UserID != userID || existing.DeviceID != deviceID || len(existing.Algorithms) != 0 ||
			len(existing.Keys) != 0 || impersonator == nil || impersonator.UserID != own.UserID {
			return fmt.Errorf("%w (%s)", errExistingDeviceKeys, deviceID)
		}
		if existing.Algorithms != nil && existing.Keys != nil &&
			impersonator.DeviceID == own.DeviceID && impersonator.Keys.GetEd25519(own.DeviceID) == own.SigningKey &&
			impersonator.Keys.GetCurve25519(own.DeviceID) == own.IdentityKey {
			if valid, _ := signatures.VerifySignatureJSON(existing, own.UserID, own.DeviceID.String(), own.SigningKey); valid {
				// Re-uploading would remove the user's existing cross-signature.
				return nil
			}
		}
		if !client.SetAppServiceUserID {
			// A manual token is bound to the user's device. Replacing its grant would revoke
			// the user's approval of the previous bot device. A new login can use a fresh device.
			return fmt.Errorf("%w (%s)", errExistingDeviceKeys, deviceID)
		}
	}
	keys, err := helper.mach.ImpersonatableDeviceKeys(userID, deviceID)
	if err != nil {
		return fmt.Errorf("failed to generate impersonatable device keys: %w", err)
	}
	if client.SetAppServiceUserID {
		// CreateDeviceMSC4190 sets device masquerading on the client. Keep it local to key upload.
		deviceClient := helper.bridge.AS.NewMautrixClient(userID)
		deviceClient.AccessToken = client.AccessToken
		deviceClient.HomeserverURL = client.HomeserverURL
		deviceClient.Client = client.Client
		displayName := fmt.Sprintf("%s bridge", helper.bridge.Bridge.Network.GetName().DisplayName)
		if err = deviceClient.CreateDeviceMSC4190(ctx, deviceID, displayName); err != nil {
			return fmt.Errorf("failed to create impersonatable device: %w", err)
		}
		client = deviceClient
	}
	if _, err = client.UploadKeys(ctx, &mautrix.ReqUploadKeys{DeviceKeys: keys}); err != nil {
		return fmt.Errorf("failed to upload impersonatable device keys: %w", err)
	}
	return nil
}
