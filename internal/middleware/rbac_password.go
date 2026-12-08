// SPDX-FileCopyrightText: The OpenArtifact Authors
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package middleware

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/openartifact/openartifact/internal/auth"
	"github.com/openartifact/openartifact/internal/database"
	"github.com/openartifact/openartifact/internal/database/models"
	"github.com/openartifact/openartifact/internal/passwd"
	"github.com/openartifact/openartifact/pkg/logger"
)

var errInvalidPackagePassword = errors.New("invalid package password credential")

type packagePasswordStore interface {
	GetUserByUsername(ctx context.Context, username string) (*models.User, error)
	GetUserByIDUncached(ctx context.Context, id string) (*models.User, error)
}

// PackagePasswordAuth handles password credentials for package clients.
type PackagePasswordAuth struct {
	db      packagePasswordStore
	trusted *TrustedProxies
	slots   chan struct{}
	byIP    *auth.SlidingWindowLimiter
	byUser  *auth.SlidingWindowLimiter
	byPair  *auth.SlidingWindowLimiter
	unknown *auth.SlidingWindowLimiter
	trust   *auth.LoginTrust
}

// NewPackagePasswordAuth shares the password verifier's hashing limit and
// counts only failures, so parallel clients with valid credentials can wait
// their turn without consuming a guessing budget.
func NewPackagePasswordAuth(db packagePasswordStore, trusted *TrustedProxies, concurrent int) *PackagePasswordAuth {
	if concurrent <= 0 {
		concurrent = passwd.DefaultMaxConcurrent()
	}

	return &PackagePasswordAuth{
		db:      db,
		trusted: trusted,
		slots:   make(chan struct{}, concurrent),
		byIP:    auth.NewSlidingWindowLimiter(30, time.Minute),
		byUser:  auth.NewSlidingWindowLimiter(100, 15*time.Minute),
		byPair:  auth.NewSlidingWindowLimiter(10, 15*time.Minute),
		unknown: auth.NewSlidingWindowLimiter(3, time.Minute),
		trust:   auth.NewLoginTrust(),
	}
}

func allowsPackagePassword(r *http.Request, cfg RBACConfig) bool {
	path := r.URL.Path
	if isQuayAPIPath(path, cfg) {
		return false
	}

	if path == RegistryTokenPath {
		return isRegistryTokenRequest(r)
	}

	return strings.HasPrefix(path, "/repos/") || isRegistryPath(path)
}

func (a *PackagePasswordAuth) verify(r *http.Request, username, password string) (*models.User, error) {
	if len(username) > passwd.MaxPasswordLength || len(password) > passwd.MaxPasswordLength ||
		!utf8.ValidString(username) || strings.ContainsRune(username, 0) {
		return nil, errInvalidPackagePassword
	}

	ip := LimiterKey(ClientIP(r, a.trusted))
	name := auth.LoginLimiterKey("package:", username)
	pair := name + "|" + ip

	if a.blocked(ip, pair) {
		return nil, errInvalidPackagePassword
	}

	ctx := r.Context()

	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Recheck after admission: a burst can only overshoot the failure
	// counts by the number of verifications in flight.
	if a.blocked(ip, pair) || !a.allowDistributedAttempt(name, pair) {
		return nil, errInvalidPackagePassword
	}

	user, err := a.db.GetUserByUsername(ctx, username)
	if err != nil {
		return nil, fmt.Errorf("lookup package password user: %w", err)
	}

	if !auth.VerifyLocalPassword(user, password) || !canUsePackagePassword(user) {
		a.byIP.Record(ip)
		a.byUser.Record(name)
		a.byPair.Record(pair)

		return nil, errInvalidPackagePassword
	}

	a.byPair.Reset(pair)
	a.trust.Remember(pair)

	return user, nil
}

func (a *PackagePasswordAuth) blocked(ip, pair string) bool {
	_, ipBlocked := a.byIP.RetryAfter(ip)
	_, pairBlocked := a.byPair.RetryAfter(pair)

	return ipBlocked || pairBlocked
}

// A busy account still serves clients that recently proved its password
// from their address. Unknown addresses share a small guessing budget.
func (a *PackagePasswordAuth) allowDistributedAttempt(name, pair string) bool {
	_, underAttack := a.byUser.RetryAfter(name)
	if !underAttack || a.trust.Known(pair) {
		return true
	}

	_, allowed := a.unknown.Take(name)

	return allowed
}

func canUsePackagePassword(user *models.User) bool {
	return user != nil && user.IsHuman() && !user.Disabled && !user.MustChangePassword && user.PasswordHash != nil &&
		(user.PasswordExpiresAt == nil || time.Now().Before(*user.PasswordExpiresAt))
}

func (a *PackagePasswordAuth) registryUser(ctx context.Context, claims *auth.RegistryClaims) (*models.User, error) {
	if a == nil || claims.UserID == "" {
		return nil, errInvalidPackagePassword
	}

	user, err := a.db.GetUserByIDUncached(ctx, claims.UserID)
	if err != nil {
		return nil, fmt.Errorf("lookup password registry user: %w", err)
	}

	if !canUsePackagePassword(user) || user.PasswordVersion != claims.PasswordVersion {
		return nil, errInvalidPackagePassword
	}

	return user, nil
}

func packagePasswordPrincipal(
	ctx context.Context,
	db principalForUserStore,
	log *logger.Logger,
	user *models.User,
	kind string,
) *auth.Principal {
	p := principalForUser(database.WithFreshAuth(ctx), db, log, principalUser{id: user.ID, username: user.Username})
	p.Credential = kind
	p.PasswordVersion = &user.PasswordVersion

	return p
}
