// SPDX-FileCopyrightText: The OpenArtifact Authors
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"github.com/openartifact/openartifact/internal/database/models"
	"github.com/openartifact/openartifact/internal/passwd"
)

// VerifyLocalPassword checks the stored password of a human account. Every
// missing or unusable account pays for a decoy verification.
func VerifyLocalPassword(user *models.User, password string) bool {
	if user == nil || user.Disabled || !user.IsHuman() || user.PasswordHash == nil {
		passwd.BurnPasswordVerification(password)
		return false
	}

	verified, err := passwd.VerifyPassword(password, *user.PasswordHash)

	return err == nil && verified
}
