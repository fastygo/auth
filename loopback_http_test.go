package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/fastygo/auth/config"
)

func TestAllowLoopbackHTTP(t *testing.T) {
	endpoints := []struct {
		field string
		set   func(*config.SocialProvider, string)
	}{
		{"authorizeUrl", func(p *config.SocialProvider, v string) { p.AuthorizeURL = v }},
		{"tokenUrl", func(p *config.SocialProvider, v string) { p.TokenURL = v }},
		{"userinfoUrl", func(p *config.SocialProvider, v string) { p.UserinfoURL = v }},
	}
	urls := []struct {
		url      string
		loopback bool
		valid    bool
	}{
		{"http://localhost:8080/path", true, false},
		{"http://127.0.0.1:8080/path", true, false},
		{"http://[::1]:8080/path", true, false},
		{"http://id.example.com/path", false, false},
		{"http://localhost.example.com/path", false, false},
		{"http://127.0.0.2/path", false, false},
		{"https://id.example.com/path", true, true},
	}
	for _, ep := range endpoints {
		for _, u := range urls {
			for _, allow := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/allow=%v", ep.field, u.url, allow), func(t *testing.T) {
					p := policyProvider()
					ep.set(&p, u.url)
					cfg := config.Defaults()
					p.Scopes = []string{"openid"}
					cfg.Social.Providers = []config.SocialProvider{p}
					options := config.Options{AllowLoopbackHTTP: allow}
					want := ""
					if !u.valid && !(allow && u.loopback) {
						want = config.CodeInsecureURL
					}
					check := func(where string, err error) {
						t.Helper()
						if want == "" {
							if err != nil {
								t.Errorf("%s: unexpected error %v", where, err)
							}
							return
						}
						var ve *config.ValidationError
						if !errors.As(err, &ve) {
							t.Errorf("%s: error %v, want %s", where, err, want)
							return
						}
						if ve.Code != want || ve.Field != "social.providers[0]."+ep.field {
							t.Errorf("%s: error %+v, want %s on %s", where, ve, want, ep.field)
						}
					}
					reads := 0
					env := func(string) string { reads++; return "value" }
					check("Validate", config.ValidateWithOptions(cfg, options))
					raw, err := json.Marshal(cfg)
					if err != nil {
						t.Fatal(err)
					}
					_, err = config.LoadWithOptions(raw, options)
					check("Load", err)
					_, err = config.MarshalWithOptions(cfg, options)
					check("Marshal", err)
					built, err := BuildSocialProvidersWithOptions([]config.SocialProvider{p}, env, options)
					check("Build", err)
					if want != "" && reads != 0 {
						t.Error("rejected provider read credentials")
					}
					if built != nil {
						_, err := built.Options("custom")
						check("Options", err)
					}
				})
			}
		}
	}
}
