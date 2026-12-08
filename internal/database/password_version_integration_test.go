// SPDX-FileCopyrightText: The OpenArtifact Authors
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package database

import (
	"testing"
	"time"

	"github.com/openartifact/openartifact/internal/database/models"
)

func TestPasswordVersionFollowsDirectSQLUpdates(t *testing.T) {
	db := newQuotaTestDB(t, 4)
	ctx := t.Context()
	db.authCache.ttl = time.Hour

	hash := "original hash"
	user, err := db.CreateUser(ctx, &models.User{Username: "original.user~ci@example.org", PasswordHash: &hash})
	if err != nil {
		t.Fatal(err)
	}

	// Warm the cache to prove an uncached read takes effect before the TTL.
	if _, err := db.GetUserByID(ctx, user.ID); err != nil {
		t.Fatal(err)
	}

	for _, step := range []struct {
		name, query string
		version     int64
	}{
		{"profile update", "UPDATE auth_users SET full_name = 'Updated' WHERE id = $1", 0},
		{"password change", "UPDATE auth_users SET password_hash = 'new hash' WHERE id = $1", 1},
		{"disable", "UPDATE auth_users SET disabled = true WHERE id = $1", 2},
		{"re-enable", "UPDATE auth_users SET disabled = false WHERE id = $1", 3},
		{"restore hash", "UPDATE auth_users SET password_hash = 'original hash' WHERE id = $1", 4},
	} {
		t.Run(step.name, func(t *testing.T) {
			if _, err := db.db.ExecContext(ctx, step.query, user.ID); err != nil {
				t.Fatal(err)
			}

			got, err := db.GetUserByID(WithFreshAuth(ctx), user.ID)
			if err != nil || got == nil {
				t.Fatalf("get current user: %v", err)
			}

			if got.PasswordVersion != step.version {
				t.Fatalf("password version = %d, want %d", got.PasswordVersion, step.version)
			}
		})
	}
}
