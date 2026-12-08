// SPDX-FileCopyrightText: The OpenArtifact Authors
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package passwd

import (
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
)

const (
	hashAlgorithmEnv = "OPENARTIFACT_PASSWORD_HASH_ALGORITHM"
	shiro1Prefix     = "$shiro1$"
	shiro1Profile    = shiro1Prefix + "SHA-512$1024$"
	shiro1Rounds     = 1024
	shiro1SaltLen    = 16
)

var (
	errInvalidHashAlgorithm = errors.New(hashAlgorithmEnv + " must be argon2id or shiro1")
	errInvalidShiro1Hash    = errors.New("invalid Shiro1 SHA-512 hash")
)

// ValidateEnvironment checks the password-hashing setting before the server starts.
func ValidateEnvironment() error {
	_, err := shiro1FromEnv()
	return err
}

func shiro1FromEnv() (bool, error) {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(hashAlgorithmEnv))) {
	case "", "argon2id":
		return false, nil
	case "shiro1":
		return true, nil
	default:
		return false, errInvalidHashAlgorithm
	}
}

// hashShiro1 emits the legacy Nexus profile with a fresh public salt.
func hashShiro1(plain string) (string, error) {
	var salt [shiro1SaltLen]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}

	digest := deriveShiro1(plain, salt[:])
	return shiro1Profile + base64.StdEncoding.EncodeToString(salt[:]) + "$" + base64.StdEncoding.EncodeToString(digest[:]), nil
}

func verifyShiro1(plain, encoded string) (bool, error) {
	fields, ok := strings.CutPrefix(encoded, shiro1Profile)
	if !ok {
		return false, errInvalidShiro1Hash
	}

	saltText, hashText, ok := strings.Cut(fields, "$")
	b64 := base64.StdEncoding.Strict()
	if !ok || len(saltText) != b64.EncodedLen(shiro1SaltLen) || len(hashText) != b64.EncodedLen(sha512.Size) {
		return false, errInvalidShiro1Hash
	}

	salt, err := b64.DecodeString(saltText)
	if err != nil || len(salt) != shiro1SaltLen {
		return false, errInvalidShiro1Hash
	}

	expected, err := b64.DecodeString(hashText)
	if err != nil || len(expected) != sha512.Size {
		return false, errInvalidShiro1Hash
	}

	digest := deriveShiro1(plain, salt)
	return subtle.ConstantTimeCompare(digest[:], expected) == 1, nil
}

func deriveShiro1(plain string, salt []byte) [sha512.Size]byte {
	salted := make([]byte, 0, len(salt)+len(plain))
	salted = append(salted, salt...)
	salted = append(salted, plain...)
	digest := sha512.Sum512(salted)

	for range shiro1Rounds - 1 {
		digest = sha512.Sum512(digest[:])
	}

	return digest
}
