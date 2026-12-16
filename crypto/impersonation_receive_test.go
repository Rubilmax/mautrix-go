// Copyright (c) 2026 gchahcg
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package crypto

import (
	"context"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/crypto/olm"
	"maunium.net/go/mautrix/crypto/signatures"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"
)

const (
	testBotUser   = id.UserID("@bot:example.com")
	testGhostUser = id.UserID("@ghost:example.com")
	testRoom      = id.RoomID("room1")
)

func testImpersonator(keys *mautrix.DeviceKeys) *mautrix.ImpersonatorDeviceKeys {
	return keys.Extra[mautrix.MSC4350ImpersonatorKey].(*mautrix.ImpersonatorDeviceKeys)
}

func validateImpersonatableDevice(keys *mautrix.DeviceKeys, impersonator *id.Device) error {
	grant, err := parseImpersonatableDevice(keys)
	if err != nil {
		return err
	}
	return grant.validate(impersonator)
}

func TestValidateImpersonatableDevice(t *testing.T) {
	bot := newMachine(t, testBotUser)
	botDevice := bot.OwnIdentity()
	valid := func(t *testing.T) *mautrix.DeviceKeys {
		keys, err := bot.ImpersonatableDeviceKeys(testGhostUser, bot.Client.DeviceID)
		require.NoError(t, err)
		return keys
	}

	tests := []struct {
		name    string
		mutate  func(keys *mautrix.DeviceKeys)
		wantErr error
	}{
		{"valid", func(*mautrix.DeviceKeys) {}, nil},
		{"no impersonator", func(k *mautrix.DeviceKeys) { delete(k.Extra, mautrix.MSC4350ImpersonatorKey) }, errNotImpersonatable},
		{"null impersonator", func(k *mautrix.DeviceKeys) { k.Extra[mautrix.MSC4350ImpersonatorKey] = nil }, errInvalidImpersonator},
		{"embedded signatures", func(k *mautrix.DeviceKeys) {
			testImpersonator(k).Extra = map[string]any{"signatures": nil}
		}, errInvalidImpersonator},
		{"missing keys", func(k *mautrix.DeviceKeys) { k.Keys = nil }, errImpersonatableHasKeys},
		{"has algorithms", func(k *mautrix.DeviceKeys) { k.Algorithms = []id.Algorithm{id.AlgorithmMegolmV1} }, errImpersonatableHasKeys},
		{"has keys", func(k *mautrix.DeviceKeys) {
			k.Keys = mautrix.KeyMap{id.NewDeviceKeyID(id.KeyAlgorithmEd25519, k.DeviceID): "key"}
		}, errImpersonatableHasKeys},
		{"other impersonator user", func(k *mautrix.DeviceKeys) { testImpersonator(k).UserID = "@mallory:example.com" }, errImpersonatorMismatch},
		{"other impersonator device", func(k *mautrix.DeviceKeys) { testImpersonator(k).DeviceID = "OTHER" }, errImpersonatorMismatch},
		{"other embedded ed25519 key", func(k *mautrix.DeviceKeys) {
			impersonator := testImpersonator(k)
			impersonator.Keys[id.NewDeviceKeyID(id.KeyAlgorithmEd25519, impersonator.DeviceID)] = "other"
		}, errImpersonatorKeysMismatch},
		{"other embedded curve25519 key", func(k *mautrix.DeviceKeys) {
			impersonator := testImpersonator(k)
			impersonator.Keys[id.NewDeviceKeyID(id.KeyAlgorithmCurve25519, impersonator.DeviceID)] = "other"
		}, errImpersonatorKeysMismatch},
		{"tampered after signing", func(k *mautrix.DeviceKeys) { testImpersonator(k).Algorithms = []id.Algorithm{"other"} }, errImpersonatableBadSignature},
		{"other owner after signing", func(k *mautrix.DeviceKeys) { k.UserID = "@mallory:example.com" }, errImpersonatableBadSignature},
		{"no signature", func(k *mautrix.DeviceKeys) { k.Signatures = nil }, errImpersonatableBadSignature},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keys := valid(t)
			tt.mutate(keys)
			err := validateImpersonatableDevice(keys, botDevice)
			if tt.wantErr == nil {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, tt.wantErr)
			}
		})
	}
}

// The test vector was produced by matrix-rust-sdk, so this checks an implementation written independently of this
// one: a ghost device signed by a Rust bot device must be accepted. It was generated with the ignored test
// `test_print_test_vector` of matrix-sdk-crypto (feature experimental-msc4350) in the MSC4350 branch of
// https://github.com/matrix-org/matrix-rust-sdk (the ghost device and the bot device are in the test vector as printed).
func TestValidateImpersonatableDeviceFromRust(t *testing.T) {
	data, err := os.ReadFile("testdata/msc4350_rust_ghost_device.json")
	require.NoError(t, err)
	var vector struct {
		BotUserID     id.UserID           `json:"bot_user_id"`
		BotDeviceID   id.DeviceID         `json:"bot_device_id"`
		BotDeviceKeys *mautrix.DeviceKeys `json:"bot_device_keys"`
		GhostDevice   *mautrix.DeviceKeys `json:"ghost_device"`
	}
	require.NoError(t, json.Unmarshal(data, &vector))

	// The bot device itself is valid, as validateDevice requires before it is stored.
	botDevice, err := (&OlmMachine{}).validateDevice(vector.BotUserID, vector.BotDeviceID, *vector.BotDeviceKeys, nil)
	require.NoError(t, err)

	require.NoError(t, validateImpersonatableDevice(vector.GhostDevice, botDevice))

	vector.GhostDevice.Extra[mautrix.MSC4350ImpersonatorKey].(map[string]any)["algorithms"] = []id.Algorithm{id.AlgorithmOlmV1}
	assert.ErrorIs(t, validateImpersonatableDevice(vector.GhostDevice, botDevice), errImpersonatableBadSignature)
}

// impersonationFixture has a bridge bot machine that sent a message encrypted with a megolm session that a
// receiving machine has, so the message can be presented as sent by any user.
type impersonationFixture struct {
	bot, receiver *OlmMachine
	botDevice     *id.Device
	state         *mautrix.MemoryStateStore
	inbound       *InboundGroupSession
	content       *event.EncryptedEventContent
}

func newImpersonationFixture(t *testing.T) *impersonationFixture {
	t.Helper()
	ctx := context.Background()
	bot := newMachine(t, testBotUser)
	receiver := newMachine(t, "@receiver:example.com")
	receiver.DisableDecryptKeyFetching = true
	state := mautrix.NewMemoryStateStore().(*mautrix.MemoryStateStore)
	require.NoError(t, state.SetMembership(ctx, testRoom, testBotUser, event.MembershipJoin))
	receiver.StateStore = state
	// The receiver's copy of the bot's device, which isn't verified manually (a machine's own device is).
	botDevice := bot.OwnIdentity()
	botDevice.Trust = id.TrustStateUnset

	require.NoError(t, receiver.CryptoStore.PutDevices(ctx, testBotUser, map[id.DeviceID]*id.Device{botDevice.DeviceID: botDevice}))

	session, err := bot.newOutboundGroupSession(ctx, testRoom)
	require.NoError(t, err)
	session.Shared = true
	require.NoError(t, bot.CryptoStore.AddOutboundGroupSession(ctx, session))
	shareContent := session.ShareContent()
	inbound, err := NewInboundGroupSession(botDevice.IdentityKey, botDevice.SigningKey, testRoom, shareContent.AsRoomKey().SessionKey, 0, 0, nil, false)
	require.NoError(t, err)
	inbound.SourceUser = testBotUser
	require.NoError(t, receiver.CryptoStore.PutGroupSession(ctx, inbound))

	content, err := bot.EncryptMegolmEvent(ctx, testRoom, event.EventMessage, map[string]string{"msgtype": "m.text", "body": "hello from the ghost"})
	require.NoError(t, err)

	return &impersonationFixture{bot: bot, receiver: receiver, botDevice: botDevice, state: state, inbound: inbound, content: content}
}

func (f *impersonationFixture) decrypt(t *testing.T, sender id.UserID) *event.Event {
	t.Helper()
	decrypted, err := f.receiver.DecryptMegolmEvent(context.Background(), &event.Event{
		Type:    event.EventEncrypted,
		ID:      "$event",
		RoomID:  testRoom,
		Sender:  sender,
		Content: event.Content{Parsed: f.content},
	})
	require.NoError(t, err)
	return decrypted
}

// crossSignBot makes the receiver see the bot's device as signed by the bot's self-signing key.
func (f *impersonationFixture) crossSignBot(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	msk, err := olm.NewPKSigning()
	require.NoError(t, err)
	ssk, err := olm.NewPKSigning()
	require.NoError(t, err)
	store := f.receiver.CryptoStore
	require.NoError(t, store.PutCrossSigningKey(ctx, testBotUser, id.XSUsageMaster, msk.PublicKey()))
	require.NoError(t, store.PutCrossSigningKey(ctx, testBotUser, id.XSUsageSelfSigning, ssk.PublicKey()))
	require.NoError(t, store.PutSignature(ctx, testBotUser, ssk.PublicKey(), testBotUser, msk.PublicKey(), "sig"))
	require.NoError(t, store.PutSignature(ctx, testBotUser, f.botDevice.SigningKey, testBotUser, ssk.PublicKey(), "sig"))
}

// setGhostDevice makes the receiver know the given impersonatable device for the ghost.
func (f *impersonationFixture) setGhostDevice(t *testing.T, keys *mautrix.DeviceKeys) {
	t.Helper()
	grant, err := parseImpersonatableDevice(keys)
	require.NoError(t, err)
	users := []id.UserID{testGhostUser}
	generation := f.receiver.impersonatable.beginQuery(users)
	f.receiver.impersonatable.finishQuery(generation, users, map[id.UserID][]impersonatableDevice{testGhostUser: {grant}})
}

func (f *impersonationFixture) ghostKeys(t *testing.T) *mautrix.DeviceKeys {
	t.Helper()
	keys, err := f.bot.ImpersonatableDeviceKeys(testGhostUser, f.bot.Client.DeviceID)
	require.NoError(t, err)
	return keys
}

func TestDecryptImpersonatedMessage(t *testing.T) {
	f := newImpersonationFixture(t)

	// Without an impersonatable device, the message isn't from a known device of the sender.
	assert.Equal(t, id.TrustStateUnknownDevice, f.decrypt(t, testGhostUser).Mautrix.TrustState)

	// With one, but the bot's device isn't cross-signed, it still isn't trusted.
	f.setGhostDevice(t, f.ghostKeys(t))
	assert.Equal(t, id.TrustStateUnknownDevice, f.decrypt(t, testGhostUser).Mautrix.TrustState)

	// Local verification alone still doesn't satisfy the cross-signing requirement.
	f.botDevice.Trust = id.TrustStateVerified
	assert.Equal(t, id.TrustStateUnknownDevice, f.decrypt(t, testGhostUser).Mautrix.TrustState)

	// Once the bot's device is cross-signed, its trust applies to the message.
	f.crossSignBot(t)
	decrypted := f.decrypt(t, testGhostUser)
	assert.Equal(t, id.TrustStateCrossSignedTOFU, decrypted.Mautrix.TrustState)
	require.NotNil(t, decrypted.Mautrix.TrustSource)
	assert.Equal(t, testBotUser, decrypted.Mautrix.TrustSource.UserID)
	assert.Equal(t, f.botDevice.DeviceID, decrypted.Mautrix.TrustSource.DeviceID)
	assert.True(t, decrypted.Mautrix.WasEncrypted)
	f.crossSignBot(t)
	assert.Equal(t, id.TrustStateCrossSignedUntrusted, f.decrypt(t, testGhostUser).Mautrix.TrustState)

	// Another user the bot has no device for is still not trusted.
	assert.Equal(t, id.TrustStateUnknownDevice, f.decrypt(t, "@other:example.com").Mautrix.TrustState)
}

func TestDecryptImpersonatedMessageNeedsImpersonatorInRoom(t *testing.T) {
	f := newImpersonationFixture(t)
	f.crossSignBot(t)
	f.setGhostDevice(t, f.ghostKeys(t))
	assert.Equal(t, id.TrustStateCrossSignedTOFU, f.decrypt(t, testGhostUser).Mautrix.TrustState)

	require.NoError(t, f.state.SetMembership(t.Context(), testRoom, testBotUser, event.MembershipLeave))
	assert.Equal(t, id.TrustStateUnknownDevice, f.decrypt(t, testGhostUser).Mautrix.TrustState)
}

func TestDecryptImpersonatedMessageChecksSessionSource(t *testing.T) {
	f := newImpersonationFixture(t)
	f.crossSignBot(t)
	f.setGhostDevice(t, f.ghostKeys(t))
	f.inbound.SourceUser = "@other:example.com"
	assert.Equal(t, id.TrustStateUnknownDevice, f.decrypt(t, testGhostUser).Mautrix.TrustState)
}

func TestDecryptImpersonatedMessageRejectsInvalidDevices(t *testing.T) {
	f := newImpersonationFixture(t)
	f.crossSignBot(t)

	tampered := f.ghostKeys(t)
	testImpersonator(tampered).Algorithms = []id.Algorithm{"other"}
	f.setGhostDevice(t, tampered)
	assert.Equal(t, id.TrustStateUnknownDevice, f.decrypt(t, testGhostUser).Mautrix.TrustState)

	// A device signed by someone else who claims to be the bot's device.
	other := newMachine(t, testBotUser)
	forged, err := other.ImpersonatableDeviceKeys(testGhostUser, other.Client.DeviceID)
	require.NoError(t, err)
	f.setGhostDevice(t, forged)
	assert.Equal(t, id.TrustStateUnknownDevice, f.decrypt(t, testGhostUser).Mautrix.TrustState)

	f.setGhostDevice(t, f.ghostKeys(t))
	assert.Equal(t, id.TrustStateCrossSignedTOFU, f.decrypt(t, testGhostUser).Mautrix.TrustState)
}

func TestDecryptImpersonatedMessageFromGhostWithCrossSigningKeys(t *testing.T) {
	ctx := context.Background()
	f := newImpersonationFixture(t)
	f.crossSignBot(t)

	ghostMSK, err := olm.NewPKSigning()
	require.NoError(t, err)
	ghostSSK, err := olm.NewPKSigning()
	require.NoError(t, err)
	require.NoError(t, f.receiver.CryptoStore.PutCrossSigningKey(ctx, testGhostUser, id.XSUsageMaster, ghostMSK.PublicKey()))
	keys := f.ghostKeys(t)
	f.setGhostDevice(t, keys)
	assert.Equal(t, id.TrustStateUnknownDevice, f.decrypt(t, testGhostUser).Mautrix.TrustState)

	require.NoError(t, f.receiver.CryptoStore.PutCrossSigningKey(ctx, testGhostUser, id.XSUsageSelfSigning, ghostSSK.PublicKey()))
	require.NoError(t, f.receiver.CryptoStore.PutSignature(ctx, testGhostUser, ghostSSK.PublicKey(), testGhostUser, ghostMSK.PublicKey(), "sig"))

	// The ghost has cross-signing keys, so the bot's signature alone isn't enough.
	assert.Equal(t, id.TrustStateUnknownDevice, f.decrypt(t, testGhostUser).Mautrix.TrustState)

	// Once the ghost's self-signing key has signed the device, it is.
	signature, err := ghostSSK.SignJSON(keys)
	require.NoError(t, err)
	keys.Signatures[testGhostUser] = map[id.KeyID]string{id.NewKeyID(id.KeyAlgorithmEd25519, ghostSSK.PublicKey().String()): signature}
	f.setGhostDevice(t, keys)
	assert.Equal(t, id.TrustStateCrossSignedTOFU, f.decrypt(t, testGhostUser).Mautrix.TrustState)

	// The bot's signature is still checked.
	valid, err := signatures.VerifySignatureJSON(keys, testBotUser, f.botDevice.DeviceID.String(), f.botDevice.SigningKey)
	require.NoError(t, err)
	assert.True(t, valid)
}

// FetchKeys must not try to store an impersonatable device as a regular device, but remember it for later.
func TestFetchKeysKeepsImpersonatableDevices(t *testing.T) {
	ctx := context.Background()
	bot := newMachine(t, testBotUser)
	ghostKeys, err := bot.ImpersonatableDeviceKeys(testGhostUser, bot.Client.DeviceID)
	require.NoError(t, err)

	var revoked atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		devices := make(map[id.DeviceID]any)
		if !revoked.Load() {
			devices[ghostKeys.DeviceID] = ghostKeys
		}
		_ = json.MarshalWrite(w, map[string]any{
			"device_keys": map[id.UserID]map[id.DeviceID]any{
				testGhostUser: devices,
			},
		})
	}))
	defer server.Close()

	receiver := newMachine(t, "@receiver:example.com")
	receiver.Client.HomeserverURL, _ = receiver.Client.HomeserverURL.Parse(server.URL)

	data, err := receiver.FetchKeys(ctx, []id.UserID{testGhostUser}, true)
	require.NoError(t, err)
	assert.Empty(t, data[testGhostUser], "an impersonatable device must not be returned as a regular device")
	stored, err := receiver.CryptoStore.GetDevices(ctx, testGhostUser)
	require.NoError(t, err)
	assert.Empty(t, stored)

	remembered := receiver.impersonatable.get(testGhostUser).devices
	require.Len(t, remembered, 1)
	assert.Equal(t, ghostKeys.DeviceID, remembered[0].keys.DeviceID)
	assert.NotNil(t, remembered[0].impersonator)

	revoked.Store(true)
	_, err = receiver.FetchKeys(ctx, []id.UserID{testGhostUser}, true)
	require.NoError(t, err)
	assert.Empty(t, receiver.impersonatable.get(testGhostUser).devices)
}

func TestMalformedImpersonationPreservesOrdinaryDevices(t *testing.T) {
	bot := newMachine(t, testBotUser)
	const malformedDevice = id.DeviceID("MALFORMED")
	ordinaryKeys := bot.account.ownDeviceKeys(testBotUser, bot.Client.DeviceID)
	// An unknown extension on a normal signed device remains covered by its usual signature.
	ordinaryKeys.Extra = map[string]any{mautrix.MSC4350ImpersonatorKey: "opaque extension"}
	signature, err := bot.account.SignJSON(ordinaryKeys)
	require.NoError(t, err)
	ordinaryKeys.Signatures = signatures.NewSingleSignature(testBotUser, id.KeyAlgorithmEd25519, bot.Client.DeviceID.String(), signature)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		assert.NoError(t, json.MarshalWrite(w, &mautrix.RespQueryKeys{
			DeviceKeys: map[id.UserID]map[id.DeviceID]mautrix.DeviceKeys{testBotUser: {
				ordinaryKeys.DeviceID: *ordinaryKeys,
				malformedDevice: {
					UserID: testBotUser, DeviceID: malformedDevice,
					Extra: map[string]any{mautrix.MSC4350ImpersonatorKey: []any{"invalid"}},
				},
			}},
		}))
	}))
	t.Cleanup(server.Close)
	receiver := newMachine(t, "@receiver:example.com")
	receiver.Client.HomeserverURL, err = receiver.Client.HomeserverURL.Parse(server.URL)
	require.NoError(t, err)
	devices, err := receiver.FetchKeys(t.Context(), []id.UserID{testBotUser}, true)
	require.NoError(t, err)
	require.Len(t, devices[testBotUser], 1)
	assert.Contains(t, devices[testBotUser], ordinaryKeys.DeviceID)
	assert.Empty(t, receiver.impersonatable.get(testBotUser).devices)
}

func TestOlderQueryCannotRestoreRevokedImpersonation(t *testing.T) {
	f := newImpersonationFixture(t)
	f.crossSignBot(t)
	keys := f.ghostKeys(t)
	f.setGhostDevice(t, keys)
	cache := &f.receiver.impersonatable
	users := []id.UserID{testGhostUser}
	older := cache.beginQuery(users)
	newer := cache.beginQuery(users)
	cache.finishQuery(newer, users, map[id.UserID][]impersonatableDevice{testGhostUser: nil})
	grant, err := parseImpersonatableDevice(keys)
	require.NoError(t, err)
	cache.finishQuery(older, users, map[id.UserID][]impersonatableDevice{testGhostUser: {grant}})
	assert.Empty(t, cache.get(testGhostUser).devices)
	assert.Equal(t, id.TrustStateUnknownDevice, f.decrypt(t, testGhostUser).Mautrix.TrustState)
}

func TestImpersonationRefreshFailureAndDeviceListChange(t *testing.T) {
	f := newImpersonationFixture(t)
	f.crossSignBot(t)
	f.setGhostDevice(t, f.ghostKeys(t))
	cache := &f.receiver.impersonatable
	users := []id.UserID{testGhostUser}
	cache.finishQuery(cache.beginQuery(users), users, nil)
	assert.Equal(t, id.TrustStateCrossSignedTOFU, f.decrypt(t, testGhostUser).Mautrix.TrustState)

	f.receiver.HandleDeviceLists(t.Context(), &mautrix.DeviceLists{Left: users}, "")
	assert.Equal(t, id.TrustStateUnknownDevice, f.decrypt(t, testGhostUser).Mautrix.TrustState)
}
