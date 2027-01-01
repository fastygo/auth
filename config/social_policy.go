package config

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode"
)

// DefaultSocialEnvPrefix is the default namespace for environment variables
// that social provider configurations may reference.
const DefaultSocialEnvPrefix = "FASTYGO_AUTH_SOCIAL_"

// Options are host-controlled validation settings. They cannot be set through
// auth.config.json.
type Options struct {
	// SocialEnvPrefix replaces DefaultSocialEnvPrefix when non-empty. It must
	// consist of ASCII letters, digits and underscores and must not start with
	// a digit.
	SocialEnvPrefix string
}

// ValidationError identifies an invalid configuration field.
type ValidationError struct {
	// Field is the path of the invalid field, for example
	// social.providers[2].clientSecretEnv.
	Field string `json:"field"`
	// Message describes the problem with that field.
	Message string `json:"message"`

	text string
}

// Error preserves the "config: ..." message format of configuration errors.
func (e *ValidationError) Error() string {
	if e.text != "" {
		return e.text
	}
	if e.Field == "" {
		return "config: " + e.Message
	}
	return "config: " + e.Field + " " + e.Message
}

func validationError(format string, args ...any) error {
	msg := fmt.Sprintf(format, args...)
	field, rest, _ := strings.Cut(msg, " ")
	field = strings.TrimSuffix(field, ":")
	if field == "version" || strings.ContainsAny(field, ".[") || field == "social" {
		return &ValidationError{Field: field, Message: rest, text: "config: " + msg}
	}
	return errors.New("config: " + msg)
}

func fieldError(i int, field, format string, args ...any) *ValidationError {
	return &ValidationError{Field: fmt.Sprintf("social.providers[%d].%s", i, field), Message: fmt.Sprintf(format, args...)}
}

func socialPrefix(o Options) (string, error) {
	prefix := o.SocialEnvPrefix
	if prefix == "" {
		return DefaultSocialEnvPrefix, nil
	}
	if !envName.MatchString(prefix) {
		return "", errors.New("config: SocialEnvPrefix must be a valid environment variable name prefix")
	}
	return prefix, nil
}

// ValidateSocialOptions checks host-controlled social validation options.
func ValidateSocialOptions(o Options) error {
	_, err := socialPrefix(o)
	return err
}

func checkSocialEnv(i int, field, name, prefix string) error {
	if !envName.MatchString(name) {
		return fieldError(i, field, "must be an environment variable name")
	}
	if !strings.HasPrefix(name, prefix) || len(name) == len(prefix) {
		return fieldError(i, field, "must name an environment variable starting with %s followed by a name", prefix)
	}
	return nil
}

// ValidateSocialEnv checks that both credential references of the provider at
// index i use the host's allowed environment variable prefix.
func ValidateSocialEnv(i int, p SocialProvider, o Options) error {
	prefix, err := socialPrefix(o)
	if err != nil {
		return err
	}
	if err := checkSocialEnv(i, "clientIdEnv", p.ClientIDEnv, prefix); err != nil {
		return err
	}
	return checkSocialEnv(i, "clientSecretEnv", p.ClientSecretEnv, prefix)
}

// ValidateSocialEndpoints checks the endpoints of a custom provider at index i.
// They must use HTTPS, except HTTP URLs on localhost, 127.0.0.1 or ::1.
func ValidateSocialEndpoints(i int, p SocialProvider) error {
	for _, e := range []struct{ key, value string }{
		{"authorizeUrl", p.AuthorizeURL}, {"tokenUrl", p.TokenURL}, {"userinfoUrl", p.UserinfoURL},
	} {
		u, err := url.Parse(e.value)
		if err != nil || u.Host == "" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
			strings.ContainsFunc(e.value, unicode.IsSpace) {
			return fieldError(i, e.key, "%s", endpointMessage)
		}
		switch u.Scheme {
		case "https":
		case "http":
			switch u.Hostname() {
			case "localhost", "127.0.0.1", "::1":
			default:
				return fieldError(i, e.key, "%s", endpointMessage)
			}
		default:
			return fieldError(i, e.key, "%s", endpointMessage)
		}
	}
	return nil
}

const endpointMessage = "must be an absolute https URL; http is allowed only for localhost, 127.0.0.1 and ::1; user information is not allowed"
