// Copyright (c) 2026 gchahcg
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package crypto

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/crypto/signatures"
	"maunium.net/go/mautrix/id"
)

// impersonatableDevices holds the MSC4350 impersonatable devices seen in /keys/query responses, by user.
//
// They have no keys of their own, so they can't be stored as [id.Device]. They are validated when a message is
// received, because the impersonator's own device may not be known yet when the response arrives. The cache is
// in memory only: it is filled again the next time the user's keys are fetched.
type impersonatableDevices struct {
	lock       sync.RWMutex
	generation uint64
	devices    map[id.UserID]impersonatableDeviceList
}

type impersonatableDeviceList struct {
	query    uint64
	revision uint64
	devices  []impersonatableDevice
}

type impersonatableDevice struct {
	keys         *mautrix.DeviceKeys
	impersonator *mautrix.ImpersonatorDeviceKeys
}

func (d *impersonatableDevices) beginQuery(users []id.UserID) uint64 {
	d.lock.Lock()
	defer d.lock.Unlock()
	if d.devices == nil {
		d.devices = make(map[id.UserID]impersonatableDeviceList)
	}
	d.generation++
	for _, userID := range users {
		list := d.devices[userID]
		list.query = d.generation
		d.devices[userID] = list
	}
	return d.generation
}

func (d *impersonatableDevices) finishQuery(generation uint64, users []id.UserID, devices map[id.UserID][]impersonatableDevice) {
	d.lock.Lock()
	defer d.lock.Unlock()
	for _, userID := range users {
		// An older response cannot restore grants after a newer query began.
		current := d.devices[userID]
		if current.query != generation {
			continue
		}
		if updated, ok := devices[userID]; ok && len(updated) > 0 {
			d.devices[userID] = impersonatableDeviceList{revision: generation, devices: updated}
		} else if ok || len(current.devices) == 0 {
			delete(d.devices, userID)
		} else {
			// An unsuccessful query leaves the last successful list available.
			current.query = 0
			d.devices[userID] = current
		}
	}
}

func (d *impersonatableDevices) invalidate(users []id.UserID) {
	d.lock.Lock()
	defer d.lock.Unlock()
	for _, userID := range users {
		delete(d.devices, userID)
	}
}

func (d *impersonatableDevices) get(userID id.UserID) impersonatableDeviceList {
	d.lock.RLock()
	defer d.lock.RUnlock()
	return d.devices[userID]
}

var (
	errNotImpersonatable           = errors.New("device keys don't contain an impersonator")
	errImpersonatableHasKeys       = errors.New("impersonatable device must have empty algorithms and keys")
	errImpersonatorMismatch        = errors.New("impersonator doesn't match the device that sent the session")
	errImpersonatorKeysMismatch    = errors.New("impersonator keys don't match the impersonator device")
	errInvalidImpersonator         = errors.New("invalid embedded impersonator device keys")
	errImpersonatableBadSignature  = errors.New("impersonatable device isn't signed by the impersonator")
	errImpersonatableNoSelfSigning = errors.New("user has cross-signing keys, but the impersonatable device isn't signed by their self-signing key")
)

func parseImpersonatableDevice(keys *mautrix.DeviceKeys) (impersonatableDevice, error) {
	impersonator, err := keys.GetImpersonator()
	if err != nil {
		return impersonatableDevice{}, fmt.Errorf("%w: %w", errInvalidImpersonator, err)
	} else if impersonator == nil {
		return impersonatableDevice{}, errNotImpersonatable
	} else if keys.Algorithms == nil || keys.Keys == nil || len(keys.Algorithms) != 0 || len(keys.Keys) != 0 {
		return impersonatableDevice{}, errImpersonatableHasKeys
	}
	return impersonatableDevice{keys: keys, impersonator: impersonator}, nil
}

// validate binds the grant to the server's previously validated device and checks its signature.
func (device impersonatableDevice) validate(impersonator *id.Device) error {
	embedded := device.impersonator
	if embedded.UserID != impersonator.UserID || embedded.DeviceID != impersonator.DeviceID {
		return errImpersonatorMismatch
	} else if embedded.Keys.GetEd25519(impersonator.DeviceID) != impersonator.SigningKey ||
		embedded.Keys.GetCurve25519(impersonator.DeviceID) != impersonator.IdentityKey {
		return errImpersonatorKeysMismatch
	}
	if valid, err := signatures.VerifySignatureJSON(device.keys, impersonator.UserID, impersonator.DeviceID.String(), impersonator.SigningKey); err != nil || !valid {
		return errImpersonatableBadSignature
	}
	return nil
}

// resolveImpersonation decides how to treat a message whose megolm session wasn't sent by a device of the
// message's sender, because the sender has an MSC4350 impersonatable device which allows the session's owner
// to send on their behalf.
//
// The message is trusted unless
//   - the impersonator isn't in the room,
//   - the impersonator's device isn't cross-signed, or
//   - the sender has cross-signing keys and hasn't signed the impersonatable device with their self-signing key.
//
// When trusted, the impersonator's device and its cross-signing trust are returned.
func (mach *OlmMachine) resolveImpersonation(ctx context.Context, sender id.UserID, roomID id.RoomID, sess *InboundGroupSession) (trust id.TrustState, device *id.Device, ok bool) {
	if sess.KeySource != id.KeySourceDirect {
		return id.TrustStateUnset, nil, false
	}
	members, ok := mach.StateStore.(interface {
		IsInRoom(context.Context, id.RoomID, id.UserID) bool
	})
	if !ok {
		return id.TrustStateUnset, nil, false
	}
	log := mach.machOrContextLog(ctx)
	candidates := mach.impersonatable.get(sender)
	for _, candidate := range candidates.devices {
		embedded := candidate.impersonator
		if candidate.keys.UserID != sender ||
			(sess.SourceUser != "" && sess.SourceUser != embedded.UserID) ||
			embedded.Keys.GetCurve25519(embedded.DeviceID) != sess.SenderKey ||
			embedded.Keys.GetEd25519(embedded.DeviceID) != sess.SigningKey {
			continue
		}
		impersonatorUser := embedded.UserID
		if !members.IsInRoom(ctx, roomID, impersonatorUser) {
			continue
		}
		impersonator, err := mach.CryptoStore.GetDevice(ctx, impersonatorUser, embedded.DeviceID)
		if err == nil && impersonator == nil && !mach.DisableDecryptKeyFetching && mach.keyFetchAttempted.Add(userSenderKeyTuple{impersonatorUser, sess.SenderKey}) {
			impersonator = mach.LoadDevices(ctx, impersonatorUser)[embedded.DeviceID]
		}
		if err != nil || impersonator == nil || impersonator.Deleted ||
			impersonator.Trust == id.TrustStateBlacklisted || impersonator.Trust == id.TrustStateDeviceKeyMismatch {
			continue
		}
		if err = candidate.validate(impersonator); err != nil {
			log.Debug().Err(err).Stringer("sender", sender).Stringer("device_id", candidate.keys.DeviceID).
				Msg("Ignoring invalid impersonatable device")
			continue
		}
		// Local device verification cannot replace the required cross-signature.
		crossSignedDevice := *impersonator
		crossSignedDevice.Trust = id.TrustStateUnset
		trust, err = mach.ResolveTrustContext(ctx, &crossSignedDevice)
		if err != nil || trust < id.TrustStateCrossSignedUntrusted {
			log.Debug().Err(err).Stringer("sender", sender).Stringer("impersonator", impersonatorUser).
				Msg("Impersonator's device isn't cross-signed")
			continue
		}
		if err = mach.checkSelfSigned(ctx, sender, candidate.keys); err != nil {
			log.Debug().Err(err).Stringer("sender", sender).Msg("Ignoring impersonatable device")
			continue
		}
		if mach.impersonatable.get(sender).revision == candidates.revision {
			return trust, impersonator, true
		}
		break
	}
	return id.TrustStateUnset, nil, false
}

// checkSelfSigned makes sure that, if the sender has cross-signing keys, their self-signing key signed the
// impersonatable device. Senders without cross-signing keys, like most bridge ghosts, only need the
// impersonator's signature.
func (mach *OlmMachine) checkSelfSigned(ctx context.Context, sender id.UserID, deviceKeys *mautrix.DeviceKeys) error {
	keys, err := mach.CryptoStore.GetCrossSigningKeys(ctx, sender)
	if err != nil {
		return fmt.Errorf("failed to get cross-signing keys: %w", err)
	}
	if len(keys) == 0 {
		return nil
	}
	ssk := keys[id.XSUsageSelfSigning].Key
	msk := keys[id.XSUsageMaster].Key
	if ssk == "" || msk == "" {
		return errImpersonatableNoSelfSigning
	}
	if signed, err := mach.CryptoStore.IsKeySignedBy(ctx, sender, ssk, sender, msk); err != nil {
		return fmt.Errorf("failed to check self-signing key signature: %w", err)
	} else if !signed {
		return errImpersonatableNoSelfSigning
	}
	if valid, err := signatures.VerifySignatureJSON(deviceKeys, sender, ssk.String(), ssk); err != nil || !valid {
		return errImpersonatableNoSelfSigning
	}
	return nil
}
