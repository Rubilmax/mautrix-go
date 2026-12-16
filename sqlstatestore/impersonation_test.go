// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//go:build cgo

package sqlstatestore

import (
	"database/sql"
	"testing"

	_ "github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/require"
	"go.mau.fi/util/dbutil"

	"maunium.net/go/mautrix/id"
)

func TestImpersonatableDeviceUpgradeKeepsRegistrations(t *testing.T) {
	ctx := t.Context()
	const user = id.UserID("@legacy:example.org")
	raw, err := sql.Open("sqlite3", ":memory:")
	require.NoError(t, err)
	raw.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = raw.Close() })
	db, err := dbutil.NewWithDB(raw, "sqlite3")
	require.NoError(t, err)
	_, err = db.Exec(ctx, "CREATE TABLE mx_version (version INTEGER, compat INTEGER)")
	require.NoError(t, err)
	_, err = db.Exec(ctx, "INSERT INTO mx_version (version, compat) VALUES (12, 3)")
	require.NoError(t, err)
	_, err = db.Exec(ctx, "CREATE TABLE mx_registrations (user_id TEXT PRIMARY KEY)")
	require.NoError(t, err)
	store := NewSQLStateStore(db, nil, false)
	require.NoError(t, store.MarkRegistered(ctx, user))
	require.NoError(t, store.Upgrade(ctx))
	require.NoError(t, store.Upgrade(ctx))
	registered, err := store.IsRegistered(ctx, user)
	require.NoError(t, err)
	require.True(t, registered)
	device, key, err := store.GetImpersonatableDevice(ctx, user)
	require.NoError(t, err)
	require.Empty(t, device)
	require.Empty(t, key)
	require.NoError(t, store.PutImpersonatableDevice(ctx, user, "BOT", "signing-key"))
	// An older binary can still load the database and register users.
	legacy := NewSQLStateStore(db, nil, false)
	legacy.UpgradeTable = legacy.UpgradeTable[:12]
	require.NoError(t, legacy.Upgrade(ctx))
	require.NoError(t, legacy.MarkRegistered(ctx, user))
	require.NoError(t, legacy.MarkRegistered(ctx, "@new:example.org"))
	device, key, err = store.GetImpersonatableDevice(ctx, user)
	require.NoError(t, err)
	require.EqualValues(t, "BOT", device)
	require.EqualValues(t, "signing-key", key)
}
