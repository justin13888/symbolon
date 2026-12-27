package provider

import (
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/justin13888/symbolon/internal/config"
)

// tokenLifetime is how long ID and access tokens last. Access tokens are also checked against the store on use.
// Some apps renew five minutes early, so it must be longer than that.
const tokenLifetime = 10 * time.Minute

// client is an app as the library wants it: limited to the code flow.
type client struct{ *config.App }

// GetID returns the app's client_id.
func (c client) GetID() string { return c.ID }

// RedirectURIs returns the only addresses a code may be sent to.
func (c client) RedirectURIs() []string { return c.App.RedirectURIs }

// PostLogoutRedirectURIs returns the only addresses to go to after signing out.
func (c client) PostLogoutRedirectURIs() []string { return c.App.PostLogoutRedirectURIs }

// ApplicationType says where the app runs. A server can't have custom schemes, and a device may use any port of its own.
func (c client) ApplicationType() op.ApplicationType {
	if c.Public {
		return op.ApplicationTypeNative
	}
	return op.ApplicationTypeWeb
}

// onlyPort reports whether an address is one of those registered, but for its port. The library knows which addresses are on a
// device, but then compares only their path and query. So an address must pass both.
func onlyPort(registered []string, address string) bool {
	portless := func(address string) string {
		u, err := url.Parse(address)
		if err != nil {
			return address
		}
		u.Host = strings.TrimSuffix(u.Host, ":"+u.Port())
		return u.String()
	}
	return slices.ContainsFunc(registered, func(one string) bool { return portless(one) == portless(address) })
}

// AuthMethod says the app must prove itself with its secret, unless it can't have one. The library then insists on PKCE.
func (c client) AuthMethod() oidc.AuthMethod {
	if c.Public {
		return oidc.AuthMethodNone
	}
	return oidc.AuthMethodBasic
}

// ResponseTypes allows codes only, never tokens in an address.
func (c client) ResponseTypes() []oidc.ResponseType {
	return []oidc.ResponseType{oidc.ResponseTypeCode}
}

// GrantTypes allows trading a code or a refresh token for tokens, and nothing else.
func (c client) GrantTypes() []oidc.GrantType {
	return []oidc.GrantType{oidc.GrantTypeCode, oidc.GrantTypeRefreshToken}
}

// LoginURL returns the page where someone answers the request.
func (c client) LoginURL(id string) string { return "/login?request=" + id }

// AccessTokenType makes access tokens opaque, so that each use asks this server.
func (c client) AccessTokenType() op.AccessTokenType { return op.AccessTokenTypeBearer }

// IDTokenLifetime returns how long an app may accept an ID token.
func (c client) IDTokenLifetime() time.Duration { return tokenLifetime }

// DevMode keeps the library's relaxed checks off.
func (c client) DevMode() bool { return false }

// IsScopeAllowed allows no scopes beyond the standard ones.
func (c client) IsScopeAllowed(string) bool { return false }

// IDTokenUserinfoClaimsAssertion puts the claims in the ID token too, since some apps read only that.
func (c client) IDTokenUserinfoClaimsAssertion() bool { return true }

// ClockSkew adds nothing to a token's times.
func (c client) ClockSkew() time.Duration { return 0 }

// RestrictAdditionalIdTokenScopes keeps every scope, since there are no additional ones.
func (c client) RestrictAdditionalIdTokenScopes() func([]string) []string { return keep }

// RestrictAdditionalAccessTokenScopes keeps every scope, since there are no additional ones.
func (c client) RestrictAdditionalAccessTokenScopes() func([]string) []string { return keep }

// keep returns the scopes as they are.
func keep(scopes []string) []string { return scopes }
