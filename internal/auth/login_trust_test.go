// SPDX-FileCopyrightText: The OpenArtifact Authors
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"fmt"
	"testing"
)

func TestLoginTrustBoundsItsMemory(t *testing.T) {
	tr := NewLoginTrust()

	for i := range loginTrustMaxKeys + 50 {
		tr.Remember(fmt.Sprintf("login:u|%d", i))
	}

	if n := len(tr.seen); n > loginTrustMaxKeys {
		t.Fatalf("%d keys tracked, cap is %d", n, loginTrustMaxKeys)
	}

	if !tr.Known(fmt.Sprintf("login:u|%d", loginTrustMaxKeys+49)) {
		t.Error("the newest login was not remembered")
	}
}
