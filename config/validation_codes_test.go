package config

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"
)

func TestValidationErrorCodes(t *testing.T) {
	custom := func(c *Config) *SocialProvider { return &c.Social.Providers[0] }
	type tc struct {
		name  string
		code  string
		field string
		edit  func(*Config)
	}
	cases := []tc{
		{"version", CodeInvalidValue, "version", func(c *Config) { c.Version = 2 }},
		{"login", CodeInvalidValue, "login.identifier", func(c *Config) { c.Login.Identifier = "x" }},
		{"remember", CodeOutOfRange, "remember.lifetimeDays", func(c *Config) { c.Remember.LifetimeDays = 0 }},
		{"throttle", CodeOutOfRange, "throttle.loginPerMinute", func(c *Config) { c.Throttle.LoginPerMinute = 0 }},
		{"two factor throttle", CodeInvalidValue, "throttle.twoFactorPerMinute", func(c *Config) { c.Throttle.TwoFactorPerMinute = 1 }},
		{"confirmation", CodeOutOfRange, "passwordConfirmation.withinMinutes", func(c *Config) { c.PasswordConfirmation.WithinMinutes = 0 }},
		{"idle", CodeOutOfRange, "idleTimeout.minutes", func(c *Config) { c.IdleTimeout.Minutes = -1 }},
		{"email verification", CodeInvalidValue, "emailVerification.linkLifetimeMinutes", func(c *Config) { c.EmailVerification.LinkLifetimeMinutes = 1 }},
		{"password reset", CodeInvalidValue, "passwordReset.linkLifetimeMinutes", func(c *Config) { c.PasswordReset.LinkLifetimeMinutes = 1 }},
		{"expiry", CodeOutOfRange, "apiTokens.defaultExpiryDays", func(c *Config) { c.APITokens.DefaultExpiryDays = -1 }},
		{"session driver", CodeInvalidValue, "session.driver", func(c *Config) { c.Session.Driver = "x" }},
		{"session lifetime", CodeOutOfRange, "session.lifetimeMinutes", func(c *Config) { c.Session.LifetimeMinutes = 0 }},
		{"hash driver", CodeInvalidValue, "hash.driver", func(c *Config) { c.Hash.Driver = "x" }},
		{"hash rounds", CodeOutOfRange, "hash.rounds", func(c *Config) { c.Hash.Rounds = 2 }},
		{"provider name", CodeInvalidFormat, "social.providers[0].name", func(c *Config) { custom(c).Name = "Bad" }},
		{"duplicate provider", CodeDuplicate, "social.providers", func(c *Config) { c.Social.Providers = append(c.Social.Providers, c.Social.Providers[0]) }},
		{"missing client id", CodeRequired, "social.providers[0].clientIdEnv", func(c *Config) { custom(c).ClientIDEnv = "" }},
		{"invalid client id", CodeInvalidFormat, "social.providers[0].clientIdEnv", func(c *Config) { custom(c).ClientIDEnv = "A B" }},
		{"missing secret", CodeRequired, "social.providers[0].clientSecretEnv", func(c *Config) { custom(c).ClientSecretEnv = "" }},
		{"invalid secret", CodeInvalidFormat, "social.providers[0].clientSecretEnv", func(c *Config) { custom(c).ClientSecretEnv = "A B" }},
		{"client id not allowed", CodeEnvNotAllowed, "social.providers[0].clientIdEnv", func(c *Config) { custom(c).ClientIDEnv = "APP_KEY" }},
		{"secret not allowed", CodeEnvNotAllowed, "social.providers[0].clientSecretEnv", func(c *Config) { custom(c).ClientSecretEnv = "APP_KEY" }},
		{"redirect", CodeInvalidFormat, "social.providers[0].redirectUrl", func(c *Config) { custom(c).RedirectURL = "/a b" }},
		{"builtin name", CodeInvalidValue, "social.providers[0]", func(c *Config) { custom(c).Kind = "builtin" }},
		{"builtin endpoints", CodeNotAllowed, "social.providers[0]", func(c *Config) { custom(c).Name = "google"; custom(c).Kind = "builtin" }},
		{"oidc builtin", CodeInvalidValue, "social.providers[0]", func(c *Config) { custom(c).Name = "google" }},
		{"missing authorize", CodeRequired, "social.providers[0].authorizeUrl", func(c *Config) { custom(c).AuthorizeURL = "" }},
		{"invalid token", CodeInvalidURL, "social.providers[0].tokenUrl", func(c *Config) { custom(c).TokenURL = "not a url" }},
		{"insecure userinfo", CodeInsecureURL, "social.providers[0].userinfoUrl", func(c *Config) { custom(c).UserinfoURL = "http://localhost/userinfo" }},
		{"issuer", CodeInvalidURL, "social.providers[0].issuer", func(c *Config) { custom(c).Issuer = "x" }},
		{"kind", CodeInvalidValue, "social.providers[0].kind", func(c *Config) { custom(c).Kind = "x" }},
		{"empty scope", CodeRequired, "social.providers[0].scopes", func(c *Config) { custom(c).Scopes = []string{""} }},
		{"invalid scope", CodeInvalidFormat, "social.providers[0].scopes", func(c *Config) { custom(c).Scopes = []string{"a b"} }},
		{"duplicate scope", CodeDuplicate, "social.providers[0].scopes", func(c *Config) { custom(c).Scopes = []string{"a", "a"} }},
		{"empty token scopes", CodeRequired, "apiTokens.defaultScopes", func(c *Config) { c.APITokens.DefaultScopes = nil }},
		{"unknown token scope", CodeInvalidValue, "apiTokens.defaultScopes", func(c *Config) { c.APITokens.DefaultScopes = []string{"x"} }},
		{"duplicate token scope", CodeDuplicate, "apiTokens.defaultScopes", func(c *Config) { c.APITokens.DefaultScopes = []string{"records.read", "records.read"} }},
		{"pii token scope", CodeNotAllowed, "apiTokens.defaultScopes", func(c *Config) { c.APITokens.DefaultScopes = []string{"pii.read"} }},
	}
	seen := map[string]bool{}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := Defaults()
			cfg.Social.Providers = []SocialProvider{{
				Name: "custom", Kind: "oidc",
				ClientIDEnv: "FASTYGO_AUTH_SOCIAL_ID", ClientSecretEnv: "FASTYGO_AUTH_SOCIAL_SECRET",
				AuthorizeURL: "https://id.example.com/authorize", TokenURL: "https://id.example.com/token",
				UserinfoURL: "https://id.example.com/userinfo", Scopes: []string{"openid"},
			}}
			c.edit(&cfg)
			err := Validate(cfg)
			var ve *ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("error %v is not a *ValidationError", err)
			}
			if ve.Code != c.code || ve.Field != c.field || ve.Message == "" {
				t.Fatalf("error = %+v, want code %q and field %q", ve, c.code, c.field)
			}
			seen[ve.Code] = true
		})
	}

	// Every exported code constant is unique, snake_case and covered above.
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	values := map[string]string{}
	snake := regexp.MustCompile("^[a-z]+(_[a-z]+)*$")
	for _, file := range files {
		f, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST {
				continue
			}
			for _, spec := range g.Specs {
				v := spec.(*ast.ValueSpec)
				for i, n := range v.Names {
					if len(n.Name) > 4 && n.Name[:4] == "Code" && i < len(v.Values) {
						lit, ok := v.Values[i].(*ast.BasicLit)
						if !ok {
							t.Errorf("%s is not a string literal", n.Name)
							continue
						}
						value, _ := strconv.Unquote(lit.Value)
						if !snake.MatchString(value) {
							t.Errorf("%s = %q is not snake_case", n.Name, value)
						}
						if prev, ok := values[value]; ok {
							t.Errorf("%s and %s have the same value", prev, n.Name)
						}
						values[value] = n.Name
						if !seen[value] {
							t.Errorf("%s is not covered by a test", n.Name)
						}
					}
				}
			}
		}
	}
	if len(values) == 0 {
		t.Fatal("no error code constants found")
	}
}
