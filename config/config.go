// Package config loads, validates and canonically serializes auth.config.json,
// the shared configuration of the AdminitY auth builder and the future CLI.
// Both shells must produce byte-identical output for the same config, so every
// writer goes through Load, which fills defaults, and Marshal, which writes a
// fixed key order, LF line endings and a final newline.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// Version is the only supported value of the "version" field.
const Version = 1

// Config is auth.config.json with every default filled in.
type Config struct {
	Version              int                  `json:"version"`
	Login                Login                `json:"login"`
	Remember             Remember             `json:"remember"`
	Throttle             Throttle             `json:"throttle"`
	PasswordConfirmation PasswordConfirmation `json:"passwordConfirmation"`
	IdleTimeout          IdleTimeout          `json:"idleTimeout"`
	DevSeed              DevSeed              `json:"devSeed"`
	TwoFactor            TwoFactor            `json:"twoFactor"`
	EmailVerification    EmailVerification    `json:"emailVerification"`
	PasswordReset        PasswordReset        `json:"passwordReset"`
	APITokens            APITokens            `json:"apiTokens"`
	Session              Session              `json:"session"`
	Hash                 Hash                 `json:"hash"`
	Social               Social               `json:"social"`
}

// Social lists Laravel Go auth/social login providers. An empty list disables
// social login.
type Social struct {
	Providers []SocialProvider `json:"providers"`
	// LinkByVerifiedEmail allows linking a social profile to an existing local
	// account with the same email, only if the provider verified that email.
	// Disabled by default.
	LinkByVerifiedEmail bool `json:"linkByVerifiedEmail"`
}

// SocialProvider is one Laravel Go auth/social login provider. Credentials are
// referenced by environment variable NAME only, never stored.
//
// Kind "builtin" is google, github or microsoft: the framework knows their
// endpoints and reads credentials from GOOGLE_*, GITHUB_* or MICROSOFT_*
// unless the application passes them. Scopes are extra scopes requested
// alongside the provider defaults (social.Options.Scopes).
//
// Kind "oidc" is a custom OAuth2/OpenID Connect provider, such as the Authfly
// IdP, registered as social.OAuth2 in laravel.Options.SocialProviders or with
// laravel.Registrar.SocialProvider. Laravel Go v0.7.0 has no discovery, so
// AuthorizeURL, TokenURL and UserinfoURL (social.UserInfo) are explicit.
// Scopes are the scopes asked for on every login (social.OAuth2.Scopes).
type SocialProvider struct {
	Name            string `json:"name"`
	Kind            string `json:"kind"`
	ClientIDEnv     string `json:"clientIdEnv"`
	ClientSecretEnv string `json:"clientSecretEnv"`
	// RedirectURL is the callback URL or path (social.OAuth2.RedirectURI);
	// empty means the framework default /auth/{provider}/callback.
	RedirectURL string   `json:"redirectUrl"`
	Scopes      []string `json:"scopes"`
	// Issuer is optional documentation of the OpenID Connect issuer. The
	// framework does not read it.
	Issuer       string `json:"issuer"`
	AuthorizeURL string `json:"authorizeUrl"`
	TokenURL     string `json:"tokenUrl"`
	UserinfoURL  string `json:"userinfoUrl"`
}

// Login selects the identifier accepted by sign-in. "emailOrName" is the
// behaviour of fastygo/auth Users.FindForLogin (email first, then name);
// "email" matches only the email, the Laravel Go default.
type Login struct {
	Identifier string `json:"identifier"`
}

// Remember configures Laravel Go remember-me (auth.Session.RememberFor).
type Remember struct {
	Enabled      bool `json:"enabled"`
	LifetimeDays int  `json:"lifetimeDays"`
}

// Throttle holds the Laravel Go limits: auth.Attempt default 5 per minute,
// two-factor code checks 5 per minute.
type Throttle struct {
	LoginPerMinute     int `json:"loginPerMinute"`
	TwoFactorPerMinute int `json:"twoFactorPerMinute"`
}

// PasswordConfirmation is the validity window of auth.RequirePassword.
type PasswordConfirmation struct {
	WithinMinutes int `json:"withinMinutes"`
}

// IdleTimeout is the panel idle timeout checked by fastygo/core. 0 disables it.
type IdleTimeout struct {
	Minutes int `json:"minutes"`
}

// DevSeed enables the dev user admin / admin@123. It still requires
// FASTYGO_AUTH_DEV_SEED and is never created when APP_ENV is production.
type DevSeed struct {
	Enabled bool `json:"enabled"`
}

// TwoFactor enables Laravel Go two-factor authentication (users.two_factor).
type TwoFactor struct {
	Enabled bool `json:"enabled"`
}

// EmailVerification enables Laravel Go email verification (users.email_verified_at).
type EmailVerification struct {
	Enabled             bool `json:"enabled"`
	LinkLifetimeMinutes int  `json:"linkLifetimeMinutes"`
}

// PasswordReset enables Laravel Go password reset links.
type PasswordReset struct {
	Enabled             bool `json:"enabled"`
	LinkLifetimeMinutes int  `json:"linkLifetimeMinutes"`
}

// APITokens configures the A2 token guard over api_tokens.
type APITokens struct {
	Enabled           bool     `json:"enabled"`
	DefaultScopes     []string `json:"defaultScopes"`
	DefaultExpiryDays int      `json:"defaultExpiryDays"`
	TenantColumn      bool     `json:"tenantColumn"`
	RevokedColumn     bool     `json:"revokedColumn"`
}

// Session mirrors the Laravel Go session settings.
type Session struct {
	Driver          string `json:"driver"`
	LifetimeMinutes int    `json:"lifetimeMinutes"`
	ExpireOnClose   bool   `json:"expireOnClose"`
}

// Hash selects the password hasher. Laravel Go v0.7.0 hashes with bcrypt.
type Hash struct {
	Driver string `json:"driver"`
	Rounds int    `json:"rounds"`
}

// Scopes are the token scopes accepted by the A2 guard.
var Scopes = []string{"records.read", "records.write", "pii.read", "modules.call"}

// Defaults returns the configuration with every default applied.
func Defaults() Config {
	return Config{
		Version:              Version,
		Login:                Login{Identifier: "emailOrName"},
		Remember:             Remember{Enabled: true, LifetimeDays: 400},
		Throttle:             Throttle{LoginPerMinute: 5, TwoFactorPerMinute: 5},
		PasswordConfirmation: PasswordConfirmation{WithinMinutes: 180},
		IdleTimeout:          IdleTimeout{Minutes: 0},
		DevSeed:              DevSeed{Enabled: false},
		TwoFactor:            TwoFactor{Enabled: false},
		EmailVerification:    EmailVerification{Enabled: false, LinkLifetimeMinutes: 60},
		PasswordReset:        PasswordReset{Enabled: false, LinkLifetimeMinutes: 60},
		APITokens:            APITokens{Enabled: true, DefaultScopes: []string{"records.read"}, DefaultExpiryDays: 0, TenantColumn: false, RevokedColumn: false},
		Session:              Session{Driver: "cookie", LifetimeMinutes: 120, ExpireOnClose: false},
		Hash:                 Hash{Driver: "bcrypt", Rounds: 12},
		Social:               Social{Providers: []SocialProvider{}},
	}
}

// Load parses auth.config.json, rejects unknown keys and invalid values, and
// fills missing keys with defaults.
func Load(data []byte) (Config, error) {
	return LoadWithOptions(data, Options{})
}

// LoadWithOptions loads and validates data with host-controlled options.
func LoadWithOptions(data []byte, options Options) (Config, error) {
	cfg, err := decodeWithOptions(data)
	if err != nil {
		return Config{}, err
	}
	if err := ValidateWithOptions(cfg, options); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func decodeWithOptions(data []byte) (Config, error) {
	var raw map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&raw); err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Config{}, errors.New("config: unexpected data after the JSON object")
	}
	if raw == nil {
		return Config{}, errors.New("config: top level must be an object")
	}
	cfg := Defaults()
	rawSocial, hasSocial := raw["social"]
	delete(raw, "social")
	if err := decodeObject("", raw, map[string]any{
		"version":              &cfg.Version,
		"login":                fields{"identifier": &cfg.Login.Identifier},
		"remember":             fields{"enabled": &cfg.Remember.Enabled, "lifetimeDays": &cfg.Remember.LifetimeDays},
		"throttle":             fields{"loginPerMinute": &cfg.Throttle.LoginPerMinute, "twoFactorPerMinute": &cfg.Throttle.TwoFactorPerMinute},
		"passwordConfirmation": fields{"withinMinutes": &cfg.PasswordConfirmation.WithinMinutes},
		"idleTimeout":          fields{"minutes": &cfg.IdleTimeout.Minutes},
		"devSeed":              fields{"enabled": &cfg.DevSeed.Enabled},
		"twoFactor":            fields{"enabled": &cfg.TwoFactor.Enabled},
		"emailVerification":    fields{"enabled": &cfg.EmailVerification.Enabled, "linkLifetimeMinutes": &cfg.EmailVerification.LinkLifetimeMinutes},
		"passwordReset":        fields{"enabled": &cfg.PasswordReset.Enabled, "linkLifetimeMinutes": &cfg.PasswordReset.LinkLifetimeMinutes},
		"apiTokens": fields{"enabled": &cfg.APITokens.Enabled, "defaultScopes": &cfg.APITokens.DefaultScopes,
			"defaultExpiryDays": &cfg.APITokens.DefaultExpiryDays, "tenantColumn": &cfg.APITokens.TenantColumn, "revokedColumn": &cfg.APITokens.RevokedColumn},
		"session": fields{"driver": &cfg.Session.Driver, "lifetimeMinutes": &cfg.Session.LifetimeMinutes, "expireOnClose": &cfg.Session.ExpireOnClose},
		"hash":    fields{"driver": &cfg.Hash.Driver, "rounds": &cfg.Hash.Rounds},
	}); err != nil {
		return Config{}, err
	}
	if hasSocial {
		if err := decodeSocial(rawSocial, &cfg.Social); err != nil {
			return Config{}, err
		}
	}
	if _, ok := raw["version"]; !ok {
		return Config{}, errors.New("config: version is required")
	}
	return cfg, nil
}

func decodeSocial(raw json.RawMessage, dst *Social) error {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return errors.New("config: social must be an object")
	}
	rest := make(map[string]json.RawMessage, len(obj))
	for k, v := range obj {
		if k != "providers" {
			rest[k] = v
		}
	}
	if err := decodeObject("social", rest, map[string]any{"linkByVerifiedEmail": &dst.LinkByVerifiedEmail}); err != nil {
		return err
	}
	rawList, ok := obj["providers"]
	if !ok {
		return nil
	}
	var list []map[string]json.RawMessage
	if err := json.Unmarshal(rawList, &list); err != nil || bytes.Equal(bytes.TrimSpace(rawList), []byte("null")) {
		return errors.New("config: social.providers must be an array")
	}
	out := []SocialProvider{}
	for i, item := range list {
		if item == nil {
			return fmt.Errorf("config: social.providers[%d] must be an object", i)
		}
		p := SocialProvider{Scopes: []string{}}
		if err := decodeObject(fmt.Sprintf("social.providers[%d]", i), item, map[string]any{
			"name": &p.Name, "kind": &p.Kind, "clientIdEnv": &p.ClientIDEnv, "clientSecretEnv": &p.ClientSecretEnv,
			"redirectUrl": &p.RedirectURL, "scopes": &p.Scopes,
			"issuer": &p.Issuer, "authorizeUrl": &p.AuthorizeURL, "tokenUrl": &p.TokenURL, "userinfoUrl": &p.UserinfoURL,
		}); err != nil {
			return err
		}
		if p.Scopes == nil {
			p.Scopes = []string{}
		}
		out = append(out, p)
	}
	dst.Providers = out
	return nil
}

type fields map[string]any

func decodeObject(path string, raw map[string]json.RawMessage, spec map[string]any) error {
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		name := k
		if path != "" {
			name = path + "." + k
		}
		dst, ok := spec[k]
		if !ok {
			return fmt.Errorf("config: unknown key %q", name)
		}
		if sub, ok := dst.(fields); ok {
			var obj map[string]json.RawMessage
			if err := json.Unmarshal(raw[k], &obj); err != nil || obj == nil {
				return fmt.Errorf("config: %s must be an object", name)
			}
			if err := decodeObject(name, obj, sub); err != nil {
				return err
			}
			continue
		}
		if bytes.Equal(bytes.TrimSpace(raw[k]), []byte("null")) {
			return fmt.Errorf("config: %s must not be null", name)
		}
		d := json.NewDecoder(bytes.NewReader(raw[k]))
		d.DisallowUnknownFields()
		if err := d.Decode(dst); err != nil {
			return fmt.Errorf("config: %s: %w", name, err)
		}
		// JSON numbers such as 1.5 decode into int with an error already; reject 1.0 too.
		if _, isInt := dst.(*int); isInt && bytes.ContainsAny(raw[k], ".eE") {
			return fmt.Errorf("config: %s must be an integer", name)
		}
	}
	return nil
}

var builtinProviders = []string{"google", "github", "microsoft"}

func absoluteHTTP(v string) bool {
	u, err := url.Parse(v)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && !strings.ContainsFunc(v, unicode.IsSpace)
}

var (
	envName      = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	providerName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
)

// Validate checks cfg against the constraints of schema/auth.config.schema.json.
func Validate(c Config) error {
	return ValidateWithOptions(c, Options{})
}

// ValidateWithOptions validates c with host-controlled options. Validation
// failures are returned as *ValidationError.
func ValidateWithOptions(c Config, options Options) error {
	bad := validationError
	if _, err := socialPrefix(options); err != nil {
		return err
	}
	switch {
	case c.Version != Version:
		return bad(CodeInvalidValue, "version must be %d", Version)
	case c.Login.Identifier != "email" && c.Login.Identifier != "emailOrName":
		return bad(CodeInvalidValue, "login.identifier must be email or emailOrName")
	case c.Remember.LifetimeDays < 1 || c.Remember.LifetimeDays > 400:
		return bad(CodeOutOfRange, "remember.lifetimeDays must be between 1 and 400")
	case c.Throttle.LoginPerMinute < 1:
		return bad(CodeOutOfRange, "throttle.loginPerMinute must be at least 1")
	case c.Throttle.TwoFactorPerMinute != 5:
		return bad(CodeInvalidValue, "throttle.twoFactorPerMinute is fixed at 5 in Laravel Go v0.7.0")
	case c.PasswordConfirmation.WithinMinutes < 1:
		return bad(CodeOutOfRange, "passwordConfirmation.withinMinutes must be at least 1")
	case c.IdleTimeout.Minutes < 0:
		return bad(CodeOutOfRange, "idleTimeout.minutes must be at least 0")
	case c.EmailVerification.LinkLifetimeMinutes != 60:
		return bad(CodeInvalidValue, "emailVerification.linkLifetimeMinutes is fixed at 60 in Laravel Go v0.7.0")
	case c.PasswordReset.LinkLifetimeMinutes != 60:
		return bad(CodeInvalidValue, "passwordReset.linkLifetimeMinutes is fixed at 60 in Laravel Go v0.7.0")
	case c.APITokens.DefaultExpiryDays < 0:
		return bad(CodeOutOfRange, "apiTokens.defaultExpiryDays must be at least 0")
	case !slices.Contains([]string{"cookie", "file", "database", "redis", "memory"}, c.Session.Driver):
		return bad(CodeInvalidValue, "session.driver must be cookie, file, database, redis or memory")
	case c.Session.LifetimeMinutes < 1:
		return bad(CodeOutOfRange, "session.lifetimeMinutes must be at least 1")
	case c.Hash.Driver != "bcrypt":
		return bad(CodeInvalidValue, "hash.driver must be bcrypt")
	case c.Hash.Rounds < 4 || c.Hash.Rounds > 31:
		return bad(CodeOutOfRange, "hash.rounds must be between 4 and 31")
	}
	seenProviders := map[string]bool{}
	for i, p := range c.Social.Providers {
		switch {
		case !providerName.MatchString(p.Name):
			return bad(CodeInvalidFormat, "social.providers[%d].name must match %s", i, providerName)
		case seenProviders[p.Name]:
			return bad(CodeDuplicate, "social.providers: duplicate provider %q", p.Name)
		case !envName.MatchString(p.ClientIDEnv):
			return bad(envSyntaxCode(p.ClientIDEnv), "social.providers[%d].clientIdEnv must be an environment variable name", i)
		case !envName.MatchString(p.ClientSecretEnv):
			return bad(envSyntaxCode(p.ClientSecretEnv), "social.providers[%d].clientSecretEnv must be an environment variable name", i)
		case strings.ContainsFunc(p.RedirectURL, unicode.IsSpace):
			return bad(CodeInvalidFormat, "social.providers[%d].redirectUrl must not contain whitespace", i)
		}
		if err := ValidateSocialEnv(i, p, options); err != nil {
			return err
		}
		if p.Kind == "" {
			if slices.Contains(builtinProviders, p.Name) {
				p.Kind = "builtin"
			} else {
				p.Kind = "oidc"
			}
			c.Social.Providers[i].Kind = p.Kind
		}
		switch p.Kind {
		case "builtin":
			if !slices.Contains(builtinProviders, p.Name) {
				return bad(CodeInvalidValue, "social.providers[%d]: builtin provider must be google, github or microsoft", i)
			}
			if p.Issuer != "" || p.AuthorizeURL != "" || p.TokenURL != "" || p.UserinfoURL != "" {
				return bad(CodeNotAllowed, "social.providers[%d]: endpoints are fixed for builtin providers", i)
			}
		case "oidc":
			if slices.Contains(builtinProviders, p.Name) {
				return bad(CodeInvalidValue, "social.providers[%d]: %q is a builtin provider", i, p.Name)
			}
			if err := ValidateSocialEndpointsWithOptions(i, p, options); err != nil {
				return err
			}
			if p.Issuer != "" && !absoluteHTTP(p.Issuer) {
				return bad(CodeInvalidURL, "social.providers[%d].issuer must be an absolute http(s) URL", i)
			}
			if len(p.Scopes) == 0 {
				c.Social.Providers[i].Scopes = []string{"openid", "email", "profile"}
				p.Scopes = c.Social.Providers[i].Scopes
			}
		default:
			return bad(CodeInvalidValue, "social.providers[%d].kind must be builtin or oidc", i)
		}
		seenProviders[p.Name] = true
		seenScopes := map[string]bool{}
		for _, sc := range p.Scopes {
			if sc == "" {
				return bad(CodeRequired, "social.providers[%d].scopes: invalid or duplicate scope %q", i, sc)
			}
			if strings.ContainsFunc(sc, unicode.IsSpace) {
				return bad(CodeInvalidFormat, "social.providers[%d].scopes: invalid or duplicate scope %q", i, sc)
			}
			if seenScopes[sc] {
				return bad(CodeDuplicate, "social.providers[%d].scopes: invalid or duplicate scope %q", i, sc)
			}
			seenScopes[sc] = true
		}
	}
	if len(c.APITokens.DefaultScopes) == 0 {
		return bad(CodeRequired, "apiTokens.defaultScopes must not be empty")
	}
	seen := map[string]bool{}
	for _, s := range c.APITokens.DefaultScopes {
		if !slices.Contains(Scopes, s) {
			return bad(CodeInvalidValue, "apiTokens.defaultScopes: unknown scope %q", s)
		}
		if seen[s] {
			return bad(CodeDuplicate, "apiTokens.defaultScopes: duplicate scope %q", s)
		}
		seen[s] = true
	}
	if seen["pii.read"] && len(c.APITokens.DefaultScopes) > 0 && slices.Contains(c.APITokens.DefaultScopes, "pii.read") {
		return bad(CodeNotAllowed, "apiTokens.defaultScopes: pii.read is only granted explicitly per token, never by default")
	}
	return nil
}

// Marshal returns the canonical JSON of c: two-space indent, struct key order,
// LF line endings and a final newline. It validates c first.
func Marshal(c Config) ([]byte, error) {
	return MarshalWithOptions(c, Options{})
}

// MarshalWithOptions returns canonical JSON after validating c with
// host-controlled options.
func MarshalWithOptions(c Config, options Options) ([]byte, error) {
	if err := ValidateWithOptions(c, options); err != nil {
		return nil, err
	}
	if c.APITokens.DefaultScopes == nil {
		c.APITokens.DefaultScopes = []string{}
	}
	if c.Social.Providers == nil {
		c.Social.Providers = []SocialProvider{}
	}
	for i := range c.Social.Providers {
		if c.Social.Providers[i].Scopes == nil {
			c.Social.Providers[i].Scopes = []string{}
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(c); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
