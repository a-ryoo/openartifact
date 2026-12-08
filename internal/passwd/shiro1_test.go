// SPDX-FileCopyrightText: The OpenArtifact Authors
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package passwd

import (
	"strings"
	"testing"
)

const (
	fixturePassword = "fixture-only-Nëxus-🔐"
	fixtureShiro1   = "$shiro1$SHA-512$1024$AAECAwQFBgcICQoLDA0ODw==$" +
		"qKOqjpEoHqQlbF9al8koFj4zU9iDXGMR4iJdol4Dw1YEcuF585DP9roP8iml868/mDMIEdS88gq2TWXlCVR+ug=="
)

func TestHashPasswordAlgorithmFromEnvironment(t *testing.T) {
	tests := []struct {
		name, setting, prefix string
	}{
		{"default", "", "$argon2id$"},
		{"argon2id", "argon2id", "$argon2id$"},
		{"shiro1", "shiro1", "$shiro1$SHA-512$1024$"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("OPENARTIFACT_PASSWORD_HASH_ALGORITHM", tt.setting)
			hash, err := HashPassword(fixturePassword)
			if err != nil {
				t.Fatal(err)
			}

			if !strings.HasPrefix(hash, tt.prefix) {
				t.Fatalf("hash does not start with %q", tt.prefix)
			}

			// A restart with the other setting must not change how an existing hash is read.
			other := "shiro1"
			if tt.setting == "shiro1" {
				other = "argon2id"
			}

			t.Setenv("OPENARTIFACT_PASSWORD_HASH_ALGORITHM", other)
			if ok, err := VerifyPassword(fixturePassword, hash); err != nil || !ok {
				t.Fatalf("VerifyPassword after switching to %s = %v, %v", other, ok, err)
			}
		})
	}
}

func TestVerifyShiro1NexusProfile(t *testing.T) {
	t.Setenv("OPENARTIFACT_PASSWORD_HASH_ALGORITHM", "")
	if ok, err := VerifyPassword(fixturePassword, fixtureShiro1); err != nil || !ok {
		t.Fatalf("VerifyPassword for the Nexus reference profile = %v, %v", ok, err)
	}
}

func TestHashPasswordRejectsUnknownAlgorithm(t *testing.T) {
	t.Setenv("OPENARTIFACT_PASSWORD_HASH_ALGORITHM", "unknown")
	if hash, err := HashPassword(fixturePassword); err == nil || hash != "" {
		t.Fatal("HashPassword must refuse an unknown algorithm")
	}
}

func TestVerifyShiro1PaysArgon2Cost(t *testing.T) {
	t.Setenv("OPENARTIFACT_PASSWORD_HASH_ALGORITHM", "shiro1")
	BurnPasswordVerification("warm the decoy")

	calls := 0
	original := idKey
	t.Cleanup(func() { idKey = original })

	idKey = func(_, _ []byte, _, _ uint32, _ uint8, length uint32) []byte {
		calls++
		return make([]byte, length)
	}

	for _, tt := range []struct {
		name, password string
		want           bool
	}{
		{"correct", fixturePassword, true},
		{"incorrect", "incorrect test password", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls = 0
			if ok, err := VerifyPassword(tt.password, fixtureShiro1); err != nil || ok != tt.want {
				t.Fatalf("VerifyPassword = %v, %v, want %v", ok, err, tt.want)
			}

			if calls != 1 {
				t.Errorf("performed %d Argon2id derivations, want one", calls)
			}
		})
	}
}

func TestVerifyShiro1RejectsMalformedHashes(t *testing.T) {
	tests := map[string]string{
		"wrong digest algorithm": strings.Replace(fixtureShiro1, "SHA-512", "SHA-256", 1),
		"excessive rounds":       strings.Replace(fixtureShiro1, "$1024$", "$999999999$", 1),
		"invalid salt":           strings.Replace(fixtureShiro1, "AAECAwQFBgcICQoLDA0ODw==", "AAECAwQFBgcICQoLDA0ODw**", 1),
		"short digest":           fixtureShiro1[:len(fixtureShiro1)-4],
	}

	for name, hash := range tests {
		t.Run(name, func(t *testing.T) {
			if ok, err := VerifyPassword(fixturePassword, hash); err == nil || ok {
				t.Fatalf("VerifyPassword with malformed Shiro1 hash = %v, %v", ok, err)
			}
		})
	}
}
