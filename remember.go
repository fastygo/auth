package auth

import (
	"encoding/json/v2"
	"net/http"

	"go.laravel.com/web"
)

// rememberCookie is the Laravel Go remember-me cookie (auth/guard.go).
const rememberCookie = "remember_web"

// RememberHash is Laravel Go middleware that makes hashed remember tokens
// work with auth.Session. Laravel Go compares the token in the remember_web
// cookie with User.AuthRememberToken() verbatim, and the provider stores only
// the SHA-256 of that token. RememberHash replaces the token in the incoming
// cookie with its hex SHA-256 before auth.Session reads it, so the comparison
// is hash against hash and a database leak does not reveal a usable cookie
// token.
//
// Place it in the web middleware group before auth.Session and after
// middleware.EncryptCookies, which decrypts incoming cookies.
//
// Known limit: when a user who already has a remember token signs in with
// "remember me" again, Laravel Go reuses AuthRememberToken(), which is the
// stored hash, and puts that hash in the new cookie. RememberHash hashes it
// again, so that cookie does not restore the session. Remember-me keeps
// working for the browser that received the freshly generated raw token.
type RememberHash struct{}

// Handle implements web.Middleware.
func (RememberHash) Handle(r *web.Request, next web.Next) *web.Response {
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
		payload["token"] = HashRememberToken(token)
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
	return next(r)
}
