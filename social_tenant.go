package auth

import (
	"slices"

	"github.com/fastygo/auth/config"
	"go.laravel.com/auth/social"
	"go.laravel.com/web"
)

// SupportedCustomProviders returns the providers of s that Laravel Go v0.7.0
// can serve per request. Builtin providers are always kept. A custom provider
// is kept only when registered describes the same endpoints and scopes,
// because the framework takes those values from the provider registered at
// application startup.
func (s *SocialProviders) SupportedCustomProviders(registered *SocialProviders, providers []config.SocialProvider) (*SocialProviders, []config.SocialProvider) {
	out := &SocialProviders{entries: make(map[social.Provider]config.SocialProvider, len(s.entries)), env: s.env, options: s.options, indexes: s.indexes}
	kept := []config.SocialProvider{}
	scopes := func(p config.SocialProvider) []string {
		if len(p.Scopes) == 0 {
			return []string{"openid", "email", "profile"}
		}
		return p.Scopes
	}
	for _, p := range providers {
		id := social.Provider(p.Name)
		a, ok := s.entries[id]
		if !ok {
			continue
		}
		if a.Kind != "builtin" {
			if registered == nil {
				continue
			}
			b, ok := registered.entries[id]
			if !ok || b.Kind != "oidc" || a.AuthorizeURL != b.AuthorizeURL || a.TokenURL != b.TokenURL ||
				a.UserinfoURL != b.UserinfoURL || a.Issuer != b.Issuer || !slices.Equal(scopes(a), scopes(b)) {
				continue
			}
		}
		out.entries[id] = a
		kept = append(kept, p)
	}
	return out, kept
}

// SocialOptions returns the host-controlled validation options used to build
// s, or the zero options when s is nil.
func (s *SocialProviders) SocialOptions() config.Options {
	if s == nil {
		return config.Options{}
	}
	return s.options
}

// EnvironmentLookup returns the environment lookup of s, or nil when s is nil.
func (s *SocialProviders) EnvironmentLookup() func(string) string {
	if s == nil {
		return nil
	}
	return s.env
}

// ForgetSocialLink removes a pending social link for provider from the session.
func ForgetSocialLink(r *web.Request, provider social.Provider) {
	if r.HasSession() {
		r.Session().Forget(socialLinkKeyPrefix + string(provider))
	}
}
