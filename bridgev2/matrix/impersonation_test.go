// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//go:build cgo && !nocrypto

package matrix

import (
	"database/sql"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mau.fi/util/dbutil"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/appservice"
	"maunium.net/go/mautrix/bridgev2"
	"maunium.net/go/mautrix/crypto"
	"maunium.net/go/mautrix/crypto/signatures"
	"maunium.net/go/mautrix/id"
	"maunium.net/go/mautrix/sqlstatestore"
)

type impersonationTestNetwork struct{ bridgev2.NetworkConnector }

func (impersonationTestNetwork) GetName() bridgev2.BridgeName {
	return bridgev2.BridgeName{DisplayName: "Test"}
}

func TestEnsureImpersonatableGhost(t *testing.T) {
	ctx := t.Context()
	const ghost = id.UserID("@ghost:example.org")
	const bot = id.UserID("@bot:example.org")
	const device = id.DeviceID("BRIDGE")
	rawDB, err := sql.Open("sqlite3", ":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { _ = rawDB.Close() })
	db, err := dbutil.NewWithDB(rawDB, "sqlite3")
	require.NoError(t, err)
	store := sqlstatestore.NewSQLStateStore(db, nil, false)
	require.NoError(t, store.Upgrade(ctx))
	// This ghost already exists, as with a bridge upgraded to MSC4350.
	require.NoError(t, store.MarkRegistered(ctx, ghost))

	mach := crypto.NewOlmMachine(&mautrix.Client{UserID: bot, DeviceID: device}, nil, crypto.NewMemoryStore(nil), store)
	require.NoError(t, mach.Load(ctx))
	own := mach.OwnIdentity()
	var created, uploaded atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST /_matrix/client/v3/keys/query", func(w http.ResponseWriter, r *http.Request) {
		assert.NoError(t, json.MarshalWrite(w, &mautrix.RespQueryKeys{}))
	})
	mux.HandleFunc("PUT /_matrix/client/v3/devices/BRIDGE", func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, ghost.String(), r.URL.Query().Get("user_id"))
		created.Add(1)
		_, _ = w.Write([]byte(`{}`))
	})
	mux.HandleFunc("POST /_matrix/client/v3/keys/upload", func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, ghost.String(), r.URL.Query().Get("user_id"))
		assert.Equal(t, device.String(), r.URL.Query().Get("org.matrix.msc3202.device_id"))
		var upload mautrix.ReqUploadKeys
		if !assert.NoError(t, json.UnmarshalRead(r.Body, &upload)) || !assert.NotNil(t, upload.DeviceKeys) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		assert.Equal(t, ghost, upload.DeviceKeys.UserID)
		assert.Equal(t, device, upload.DeviceKeys.DeviceID)
		valid, err := signatures.VerifySignatureJSON(upload.DeviceKeys, bot, device.String(), own.SigningKey)
		assert.NoError(t, err)
		assert.True(t, valid)
		if uploaded.Add(1) == 1 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errcode":"M_UNKNOWN","error":"upload failed"}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	as, err := appservice.CreateFull(appservice.CreateOpts{
		HomeserverDomain: "example.org",
		HomeserverURL:    server.URL,
		Registration:     &appservice.Registration{SenderLocalpart: "bot", AppToken: "app-token"},
		StateStore:       store,
	})
	require.NoError(t, err)
	helper := &CryptoHelper{
		mach: mach,
		bridge: &Connector{
			AS: as, StateStore: store, Bridge: &bridgev2.Bridge{Network: impersonationTestNetwork{}},
		},
	}
	intent := as.Intent(ghost)
	require.ErrorContains(t, helper.ensureImpersonatable(ctx, intent), "failed to upload impersonatable device keys")
	saved, _, err := store.GetImpersonatableDevice(ctx, ghost)
	require.NoError(t, err)
	assert.Empty(t, saved)
	require.NoError(t, helper.ensureImpersonatable(ctx, intent))
	require.NoError(t, helper.ensureImpersonatable(ctx, intent))
	assert.EqualValues(t, 2, created.Load())
	assert.EqualValues(t, 2, uploaded.Load())
	assert.False(t, intent.SetAppServiceDeviceID)
}

func TestImpersonatableUploadPreservesExistingKeys(t *testing.T) {
	ctx := t.Context()
	const user = id.UserID("@puppet:example.org")
	const device = id.DeviceID("PUPPET")
	mach := crypto.NewOlmMachine(&mautrix.Client{UserID: "@bot:example.org", DeviceID: "BRIDGE"}, nil, crypto.NewMemoryStore(nil), nil)
	require.NoError(t, mach.Load(ctx))
	grant, err := mach.ImpersonatableDeviceKeys(user, device)
	require.NoError(t, err)
	grant.Signatures[user] = map[id.KeyID]string{"ed25519:self-signing": "existing-signature"}
	previousBot := crypto.NewOlmMachine(&mautrix.Client{UserID: mach.Client.UserID, DeviceID: "OLD_BRIDGE"}, nil, crypto.NewMemoryStore(nil), nil)
	require.NoError(t, previousBot.Load(ctx))
	previousGrant, err := previousBot.ImpersonatableDeviceKeys(user, device)
	require.NoError(t, err)
	previousGrant.Signatures[user] = map[id.KeyID]string{"ed25519:self-signing": "previous-signature"}
	for _, test := range []struct {
		name    string
		keys    mautrix.DeviceKeys
		wantErr error
	}{
		{"regular device", mautrix.DeviceKeys{UserID: user, DeviceID: device, Algorithms: []id.Algorithm{id.AlgorithmOlmV1}}, errExistingDeviceKeys},
		{"grant for previous bot device", *previousGrant, errExistingDeviceKeys},
		{"same grant", *grant, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("POST /_matrix/client/v3/keys/query", func(w http.ResponseWriter, r *http.Request) {
				assert.NoError(t, json.MarshalWrite(w, &mautrix.RespQueryKeys{
					DeviceKeys: map[id.UserID]map[id.DeviceID]mautrix.DeviceKeys{user: {device: test.keys}},
				}))
			})
			server := httptest.NewServer(mux)
			t.Cleanup(server.Close)
			client, err := mautrix.NewClient(server.URL, user, "puppet-token")
			require.NoError(t, err)
			err = (&CryptoHelper{mach: mach}).uploadImpersonatableDevice(ctx, client, mach.OwnIdentity(), device)
			assert.ErrorIs(t, err, test.wantErr)
		})
	}
}
