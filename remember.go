package auth

import (
	"crypto/subtle"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"strings"

	"go.laravel.com/crypt"
	"go.laravel.com/web"
)

// rememberCookie is the Laravel Go remember-me cookie (auth/guard.go).
const rememberCookie = "remember_web"

const (
	sealedRememberPrefix  = "fg-remember-v1."
	sealedRememberPurpose = "fastygo/auth remember-me v1"
)

// RememberHash is Laravel Go middleware that makes hashed remember tokens
// work with auth.Session. Laravel Go compares the token in the remember_web
// cookie with User.AuthRememberToken() verbatim, and the provider stores only
// the SHA-256 of that token. RememberHash replaces the token in the incoming
// cookie with its hex SHA-256 before auth.Session reads it, so the comparison
// is hash against hash and a database leak does not reveal a usable cookie
// token.
//
// When the framework reuses a stored hash for an outgoing cookie (another
// remember-me login, a password change, or a two-factor change), RememberHash
// replaces that hash with an encrypted credential bound to the user. Incoming
// credentials of this kind are decrypted with the application key. Other
// devices keep their cookies, and only the original hash remains in the
// database.
//
// Place it in the web middleware group before auth.Session and after
// middleware.EncryptCookies, which decrypts incoming cookies.
type RememberHash struct{}

type rememberPayload struct {
	Purpose string `json:"purpose"`
	ID      string `json:"id"`
	Hash    string `json:"hash"`
}

// Handle implements web.Middleware.
func (RememberHash) Handle(r *web.Request, next web.Next) *web.Response {
	var incomingID, incomingToken, incomingHash string
	cookies := r.Cookies()
	for i, c := range cookies {
		if c.Name != rememberCookie {
			continue
		}
		var payload map[string]any
		if json.Unmarshal([]byte(c.Value), &payload) != nil {
			break
		}
		token, _ := payload["token"].(string)
		if token == "" {
			break
		}
		id, _ := payload["id"].(string)
		hashed := HashRememberToken(token)
		if sealed, ok := strings.CutPrefix(token, sealedRememberPrefix); ok {
			if stored, ok := openRememberCredential(r, id, sealed); ok {
				hashed = stored
			}
		}
		incomingID, incomingToken, incomingHash = id, token, hashed
		payload["token"] = hashed
		encoded, err := json.Marshal(payload)
		if err != nil {
			break
		}
		replaced := append([]*http.Cookie(nil), cookies...)
		cp := *c
		cp.Value = string(encoded)
		replaced[i] = &cp
		r.SetCookies(replaced)
		break
	}

	res := next(r)
	if res == nil {
		return res
	}
	for i, c := range res.Cookies() {
		if c.Name != rememberCookie || c.Value == "" {
			continue
		}
		var payload map[string]any
		if json.Unmarshal([]byte(c.Value), &payload) != nil {
			continue
		}
		token, _ := payload["token"].(string)
		// Fresh framework tokens are 52 uppercase base32 characters. A
		// 64-character lowercase hex token is the stored SHA-256 that the
		// framework reused.
		if !isRememberHash(token) {
			continue
		}
		id, _ := payload["id"].(string)
		var replacement string
		if incomingToken != "" && incomingID != "" &&
			subtle.ConstantTimeCompare([]byte(incomingID), []byte(id)) == 1 &&
			subtle.ConstantTimeCompare([]byte(incomingHash), []byte(token)) == 1 {
			replacement = incomingToken
		} else {
			enc, err := crypt.From(r)
			if err != nil {
				return web.Fail(fmt.Errorf("auth: encrypt remember cookie: %w", err))
			}
			sealed, err := enc.Encrypt(rememberPayload{Purpose: sealedRememberPurpose, ID: id, Hash: token})
			if err != nil {
				return web.Fail(fmt.Errorf("auth: encrypt remember cookie: %w", err))
			}
			replacement = sealedRememberPrefix + sealed
		}
		payload["token"] = replacement
		encoded, err := json.Marshal(payload)
		if err != nil {
			return web.Fail(fmt.Errorf("auth: encode remember cookie: %w", err))
		}
		cp := *c
		cp.Value = string(encoded)
		res.Cookies()[i] = &cp
	}
	return res
}

func openRememberCredential(r *web.Request, id, sealed string) (string, bool) {
	enc, err := crypt.From(r)
	if err != nil {
		return "", false
	}
	p, err := enc.Decrypt[rememberPayload](sealed)
	if err != nil {
		return "", false
	}
	if subtle.ConstantTimeCompare([]byte(p.Purpose), []byte(sealedRememberPurpose)) != 1 ||
		subtle.ConstantTimeCompare([]byte(p.ID), []byte(id)) != 1 ||
		id == "" || !isRememberHash(p.Hash) {
		return "", false
	}
	return p.Hash, true
}

func isRememberHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
