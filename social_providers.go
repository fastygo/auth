package auth

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"slices"

	laravel "go.laravel.com"
	"go.laravel.com/auth/social"
	lgconfig "go.laravel.com/config"
	"go.laravel.com/web"

	"github.com/fastygo/auth/config"
)

// SocialProviders holds the framework values built from auth.config.json. It
// keeps environment variable names and reads their values only at runtime.
type SocialProviders struct {
	entries map[social.Provider]config.SocialProvider
	env     func(string) string
	options config.Options
	indexes map[social.Provider]int
}

// BuildSocialProviders prepares config.Social.Providers. env looks up an
// environment variable; nil means os.Getenv. It makes no network requests and
// does not read credentials.
func BuildSocialProviders(providers []config.SocialProvider, env func(string) string) (*SocialProviders, error) {
	return BuildSocialProvidersWithOptions(providers, env, config.Options{})
}

// BuildSocialProvidersWithOptions prepares providers with host-controlled
// validation options. Use the same options when validating the configuration.
func BuildSocialProvidersWithOptions(providers []config.SocialProvider, env func(string) string, options config.Options) (*SocialProviders, error) {
	if err := config.ValidateSocialOptions(options); err != nil {
		return nil, fmt.Errorf("auth: %w", err)
	}
	if env == nil {
		env = os.Getenv
	}
	s := &SocialProviders{
		entries: make(map[social.Provider]config.SocialProvider, len(providers)),
		env:     env,
		options: options,
		indexes: make(map[social.Provider]int, len(providers)),
	}
	namePattern := regexp.MustCompile("^[a-z][a-z0-9_-]{0,63}$")
	envPattern := regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_]*$")
	for i, p := range providers {
		if !namePattern.MatchString(p.Name) || p.Name == "local" {
			return nil, fmt.Errorf("auth: social.providers[%d]: invalid or reserved provider name %q", i, p.Name)
		}
		if !envPattern.MatchString(p.ClientIDEnv) || !envPattern.MatchString(p.ClientSecretEnv) {
			return nil, fmt.Errorf("auth: social provider %q: client id and secret must be environment variable names", p.Name)
		}
		id := social.Provider(p.Name)
		if _, dup := s.entries[id]; dup {
			return nil, fmt.Errorf("auth: duplicate social provider %q", p.Name)
		}
		builtin := id == social.Google || id == social.GitHub || id == social.Microsoft
		kind := p.Kind
		if kind == "" {
			if builtin {
				kind = "builtin"
			} else {
				kind = "oidc"
			}
		}
		switch kind {
		case "builtin":
			if !builtin {
				return nil, fmt.Errorf("auth: social provider %q is not a builtin provider", p.Name)
			}
			if p.AuthorizeURL != "" || p.TokenURL != "" || p.UserinfoURL != "" || p.Issuer != "" {
				return nil, fmt.Errorf("auth: social provider %q: endpoints are fixed for builtin providers", p.Name)
			}
		case "oidc":
			if builtin {
				return nil, fmt.Errorf("auth: social provider %q is a builtin provider", p.Name)
			}
			if err := config.ValidateSocialEndpointsWithOptions(i, p, options); err != nil {
				return nil, fmt.Errorf("auth: %w", err)
			}
		default:
			return nil, fmt.Errorf("auth: social provider %q: kind must be builtin or oidc", p.Name)
		}
		if err := config.ValidateSocialEnv(i, p, options); err != nil {
			return nil, fmt.Errorf("auth: %w", err)
		}
		p.Kind = kind
		p.Scopes = slices.Clone(p.Scopes)
		s.entries[id] = p
		s.indexes[id] = i
	}
	return s, nil
}

// Options returns the framework options for provider, reading the client id
// and client secret from the named environment variables now. Providers that
// are not configured in auth.config.json return an HTTP 404 error.
func (s *SocialProviders) Options(provider social.Provider) (social.Options, error) {
	p, ok := s.entries[provider]
	if !ok {
		return social.Options{}, &socialError{fmt.Sprintf("unknown sign-in provider %q", provider), http.StatusNotFound}
	}
	client, err := s.client(p)
	if err != nil {
		return social.Options{}, err
	}
	opts := social.Options{Client: client}
	if p.Kind == "builtin" {
		opts.Scopes = slices.Clone(p.Scopes)
	}
	return opts, nil
}

func (s *SocialProviders) client(p config.SocialProvider) (*lgconfig.OAuthClient, error) {
	// Validate again before reading any credential.
	i := s.indexes[social.Provider(p.Name)]
	if err := config.ValidateSocialEnv(i, p, s.options); err != nil {
		return nil, fmt.Errorf("auth: %w", err)
	}
	if p.Kind == "oidc" {
		if err := config.ValidateSocialEndpointsWithOptions(i, p, s.options); err != nil {
			return nil, fmt.Errorf("auth: %w", err)
		}
	}
	id, secret := s.env(p.ClientIDEnv), s.env(p.ClientSecretEnv)
	var missing []error
	if id == "" {
		missing = append(missing, fmt.Errorf("environment variable %s is not set", p.ClientIDEnv))
	}
	if secret == "" {
		missing = append(missing, fmt.Errorf("environment variable %s is not set", p.ClientSecretEnv))
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("auth: social provider %q: %w", p.Name, errors.Join(missing...))
	}
	return &lgconfig.OAuthClient{ClientID: id, ClientSecret: secret, RedirectURI: p.RedirectURL}, nil
}

// Custom returns the oidc providers for laravel.Options.SocialProviders,
// reading their credentials from the environment at the time of the call.
// Builtin providers are not included, so the framework's own Google and
// Microsoft issuer and audience checks remain in place.
func (s *SocialProviders) Custom() (map[social.Provider]social.OAuth2, error) {
	out := make(map[social.Provider]social.OAuth2)
	for _, id := range s.names() {
		p := s.entries[id]
		if p.Kind != "oidc" {
			continue
		}
		client, err := s.client(p)
		if err != nil {
			return nil, err
		}
		scopes := slices.Clone(p.Scopes)
		if len(scopes) == 0 {
			scopes = []string{"openid", "email", "profile"}
		}
		out[id] = social.OAuth2{
			AuthorizeURL: p.AuthorizeURL,
			TokenURL:     p.TokenURL,
			Scopes:       scopes,
			ClientID:     client.ClientID,
			ClientSecret: client.ClientSecret,
			RedirectURI:  client.RedirectURI,
			User:         social.UserInfo(p.UserinfoURL),
		}
	}
	return out, nil
}

// Register adds the oidc providers to a package or application registrar.
func (s *SocialProviders) Register(r *laravel.Registrar) error {
	custom, err := s.Custom()
	if err != nil {
		return err
	}
	for _, id := range s.names() {
		if p, ok := custom[id]; ok {
			r.SocialProvider(id, p)
		}
	}
	return nil
}

// Builtin returns the framework OAuth clients of the builtin providers, for
// laravel config.Social.Google, .GitHub and .Microsoft.
func (s *SocialProviders) Builtin() (map[social.Provider]*lgconfig.OAuthClient, error) {
	out := make(map[social.Provider]*lgconfig.OAuthClient)
	for _, id := range s.names() {
		p := s.entries[id]
		if p.Kind != "builtin" {
			continue
		}
		client, err := s.client(p)
		if err != nil {
			return nil, err
		}
		out[id] = client
	}
	return out, nil
}

// ApplyBuiltin sets the configured builtin providers on the framework's social
// configuration, for example in laravel.Options.Configure.
func (s *SocialProviders) ApplyBuiltin(target *lgconfig.Social) error {
	clients, err := s.Builtin()
	if err != nil {
		return err
	}
	for id, client := range clients {
		switch id {
		case social.Google:
			target.Google = client
		case social.GitHub:
			target.GitHub = client
		case social.Microsoft:
			target.Microsoft = client
		}
	}
	return nil
}

// Redirect starts the framework login for a configured provider. It clears any
// pending link mode for this provider in the session.
func (s *SocialProviders) Redirect(r *web.Request, provider social.Provider) *web.Response {
	options, err := s.Options(provider)
	if err != nil {
		return web.Fail(err)
	}
	if r.HasSession() {
		r.Session().Forget(socialLinkKeyPrefix + string(provider))
	}
	return social.RedirectWith(r, provider, options)
}

func (s *SocialProviders) names() []social.Provider {
	out := make([]social.Provider, 0, len(s.entries))
	for id := range s.entries {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}
