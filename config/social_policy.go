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
	// AllowLoopbackHTTP allows plain HTTP custom provider endpoints only on
	// localhost, 127.0.0.1 and ::1. The default is false, which requires HTTPS
	// everywhere. Enable it only for development.
	AllowLoopbackHTTP bool
}

// Validation error codes are a stable contract. Their values are snake_case
// strings.
const (
	// CodeRequired means a required value is empty or missing.
	CodeRequired = "required"
	// CodeInvalidValue means a value is not one of the supported values.
	CodeInvalidValue = "invalid_value"
	// CodeInvalidFormat means a value does not match the required format.
	CodeInvalidFormat = "invalid_format"
	// CodeOutOfRange means a numeric value is outside the allowed range.
	CodeOutOfRange = "out_of_range"
	// CodeDuplicate means a list contains the same entry more than once.
	CodeDuplicate = "duplicate"
	// CodeNotAllowed means a value or setting is not permitted in this context.
	CodeNotAllowed = "not_allowed"
	// CodeEnvNotAllowed means a credential references an environment variable outside the host's allowed prefix.
	CodeEnvNotAllowed = "env_not_allowed"
	// CodeInvalidURL means a URL is malformed or uses an unsupported form.
	CodeInvalidURL = "invalid_url"
	// CodeInsecureURL means an endpoint uses HTTP where HTTPS is required.
	CodeInsecureURL = "insecure_url"
)

// ValidationError identifies an invalid configuration field.
type ValidationError struct {
	// Field is the path of the invalid field, for example
	// social.providers[2].clientSecretEnv.
	Field string `json:"field"`
	// Code is a stable machine-readable error code, such as CodeEnvNotAllowed.
	Code string `json:"code"`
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

func validationError(code, format string, args ...any) error {
	msg := fmt.Sprintf(format, args...)
	field, rest, _ := strings.Cut(msg, " ")
	field = strings.TrimSuffix(field, ":")
	if field == "version" || strings.ContainsAny(field, ".[") || field == "social" {
		return &ValidationError{Field: field, Code: code, Message: rest, text: "config: " + msg}
	}
	return errors.New("config: " + msg)
}

func fieldError(code string, i int, field, format string, args ...any) *ValidationError {
	return &ValidationError{Field: fmt.Sprintf("social.providers[%d].%s", i, field), Code: code, Message: fmt.Sprintf(format, args...)}
}

func envSyntaxCode(name string) string {
	if name == "" {
		return CodeRequired
	}
	return CodeInvalidFormat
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
		return fieldError(envSyntaxCode(name), i, field, "must be an environment variable name")
	}
	if !strings.HasPrefix(name, prefix) || len(name) == len(prefix) {
		return fieldError(CodeEnvNotAllowed, i, field, "must name an environment variable starting with %s followed by a name", prefix)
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
// By default they must use HTTPS, including on loopback hosts.
func ValidateSocialEndpoints(i int, p SocialProvider) error {
	return ValidateSocialEndpointsWithOptions(i, p, Options{})
}

// ValidateSocialEndpointsWithOptions checks the endpoints of a custom provider
// at index i. When o.AllowLoopbackHTTP is true, HTTP is also allowed on
// localhost, 127.0.0.1 and ::1.
func ValidateSocialEndpointsWithOptions(i int, p SocialProvider, o Options) error {
	for _, e := range []struct{ key, value string }{
		{"authorizeUrl", p.AuthorizeURL}, {"tokenUrl", p.TokenURL}, {"userinfoUrl", p.UserinfoURL},
	} {
		if e.value == "" {
			return fieldError(CodeRequired, i, e.key, "%s", endpointMessage)
		}
		u, err := url.Parse(e.value)
		if err != nil || u.Host == "" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
			strings.ContainsFunc(e.value, unicode.IsSpace) {
			return fieldError(CodeInvalidURL, i, e.key, "%s", endpointMessage)
		}
		switch u.Scheme {
		case "https":
		case "http":
			host := u.Hostname()
			if !o.AllowLoopbackHTTP || (host != "localhost" && host != "127.0.0.1" && host != "::1") {
				return fieldError(CodeInsecureURL, i, e.key, "%s", endpointMessage)
			}
		default:
			return fieldError(CodeInvalidURL, i, e.key, "%s", endpointMessage)
		}
	}
	return nil
}

const endpointMessage = "must be an absolute https URL; http is allowed only for localhost, 127.0.0.1 and ::1; user information is not allowed"
