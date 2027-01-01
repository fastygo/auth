package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// LoadLenient loads a previously saved configuration and drops decoded social
// providers that fail validation with a *ValidationError. Valid providers keep
// their original order. When providers share a name, the first valid one is
// kept and later ones are dropped as duplicates.
//
// The returned errors describe dropped providers, in original order; their
// Field refers to the index in the input. Decoding errors, invalid options and
// validation errors outside social providers are fatal and return no
// configuration. A valid configuration returns no dropped errors.
func LoadLenient(data []byte, options Options) (Config, []*ValidationError, error) {
	cfg, err := decodeWithOptions(data)
	if err != nil {
		return Config{}, nil, err
	}

	// Check every setting outside individual social providers first, so an
	// unrelated error is never hidden by recovering a provider.
	base := cfg
	base.Social.Providers = nil
	if err := ValidateWithOptions(base, options); err != nil {
		return Config{}, nil, err
	}

	if cfg.Social.Providers == nil {
		if err := ValidateWithOptions(cfg, options); err != nil {
			return Config{}, nil, err
		}
		return cfg, nil, nil
	}

	kept := make([]SocialProvider, 0, len(cfg.Social.Providers))
	seen := map[string]bool{}
	var dropped []*ValidationError
	for i, p := range cfg.Social.Providers {
		var verr error
		if providerName.MatchString(p.Name) && seen[p.Name] {
			e := &ValidationError{
				Field:   fmt.Sprintf("social.providers[%d].name", i),
				Code:    CodeDuplicate,
				Message: fmt.Sprintf("duplicate provider %q", p.Name),
			}
			dropped = append(dropped, e)
			continue
		}
		p.Scopes = slices.Clone(p.Scopes)
		one := cfg
		one.Social.Providers = []SocialProvider{p}
		verr = ValidateWithOptions(one, options)
		if verr == nil {
			kept = append(kept, one.Social.Providers[0])
			seen[p.Name] = true
			continue
		}
		var ve *ValidationError
		if !errors.As(verr, &ve) || !isFirstProviderField(ve.Field) {
			return Config{}, nil, verr
		}
		e := *ve
		field := fmt.Sprintf("social.providers[%d]", i)
		e.Field = field + strings.TrimPrefix(ve.Field, "social.providers[0]")
		if ve.text != "" {
			e.text = strings.Replace(ve.text, "config: social.providers[0]", "config: "+field, 1)
		}
		dropped = append(dropped, &e)
	}
	cfg.Social.Providers = kept
	if err := ValidateWithOptions(cfg, options); err != nil {
		return Config{}, nil, err
	}
	return cfg, dropped, nil
}

func isFirstProviderField(field string) bool {
	const prefix = "social.providers[0]"
	return field == prefix || strings.HasPrefix(field, prefix+".")
}
