package handlers

import (
	"container/list"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	fgauth "github.com/fastygo/auth"
	"github.com/fastygo/auth/config"
	"go.laravel.com/auth/social"
	"go.laravel.com/web"
)

const socialCacheCapacity = 64

type socialCacheEntry struct {
	key       string
	providers *fgauth.SocialProviders
	config    []config.SocialProvider
}

type socialCache struct {
	mu      sync.Mutex
	order   *list.List
	entries map[string]*list.Element
}

func (h *Handlers) socialOptions() config.Options {
	o := h.social.SocialOptions()
	if h.hooks.SocialEnvPrefix != "" {
		o.SocialEnvPrefix = h.hooks.SocialEnvPrefix
	}
	o.AllowLoopbackHTTP = h.hooks.AllowLoopbackHTTP
	return o
}

func canonicalConfigHash(cfg config.Config, options config.Options) (string, error) {
	cfg.Social.Providers = slices.Clone(cfg.Social.Providers)
	for i := range cfg.Social.Providers {
		cfg.Social.Providers[i].Scopes = slices.Clone(cfg.Social.Providers[i].Scopes)
	}
	b, err := config.MarshalWithOptions(cfg, options)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

type requestSocial struct {
	providers *fgauth.SocialProviders
	config    []config.SocialProvider
	hash      string
}

func (h *Handlers) socialFor(ctx context.Context) (requestSocial, error) {
	if !h.dynamicConfig() {
		return requestSocial{providers: h.social, config: h.cfg.Social.Providers}, nil
	}
	cfg := h.requestConfig(ctx)
	options := h.socialOptions()
	key, err := canonicalConfigHash(cfg, options)
	if err != nil {
		return requestSocial{}, err
	}
	c := h.socialCache
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.order == nil {
		c.order = list.New()
		c.entries = make(map[string]*list.Element)
	}
	if e, ok := c.entries[key]; ok {
		c.order.MoveToFront(e)
		v := e.Value.(*socialCacheEntry)
		return requestSocial{providers: v.providers, config: v.config, hash: key}, nil
	}
	env := h.hooks.SocialEnv
	if env == nil {
		env = h.social.EnvironmentLookup()
	}
	built, err := fgauth.BuildSocialProvidersWithOptions(cfg.Social.Providers, env, options)
	if err != nil {
		return requestSocial{}, err
	}
	built, kept := built.SupportedCustomProviders(h.social, cfg.Social.Providers)
	kept = slices.Clone(kept)
	for i := range kept {
		kept[i].Scopes = slices.Clone(kept[i].Scopes)
	}
	v := &socialCacheEntry{key: key, providers: built, config: kept}
	c.entries[key] = c.order.PushFront(v)
	for c.order.Len() > socialCacheCapacity {
		last := c.order.Back()
		delete(c.entries, last.Value.(*socialCacheEntry).key)
		c.order.Remove(last)
	}
	return requestSocial{providers: built, config: v.config, hash: key}, nil
}

func (s requestSocial) has(name string) bool {
	if s.providers == nil {
		return false
	}
	for _, p := range s.config {
		if p.Name == name {
			return true
		}
	}
	return false
}

func (s requestSocial) list() []SocialProviderInfo {
	out := []SocialProviderInfo{}
	if s.providers != nil {
		for _, p := range s.config {
			out = append(out, SocialProviderInfo{Name: p.Name, Label: ProviderLabel(p.Name)})
		}
	}
	return out
}

func (h *Handlers) requireSocial(w http.ResponseWriter, r *http.Request) (requestSocial, bool) {
	s, err := h.socialFor(r.Context())
	if err != nil {
		h.logError("build social providers", err)
		writeErr(w, http.StatusInternalServerError, "internal", "Something went wrong.")
		return requestSocial{}, false
	}
	return s, true
}

type socialBinding struct {
	Binding string `json:"binding"`
	State   string `json:"state,omitempty"`
}

func (h *Handlers) socialBindingFor(r *http.Request, s requestSocial) (string, error) {
	tenant := "host:" + strings.ToLower(r.Host)
	if h.hooks.TenantFor != nil {
		id, err := h.hooks.TenantFor(r)
		if err != nil {
			return "", fmt.Errorf("resolve tenant: %w", err)
		}
		tenant = "tenant:" + id
	}
	sum := sha256.Sum256([]byte(s.hash + ":" + tenant))
	return hex.EncodeToString(sum[:]), nil
}

func socialBindingKey(provider string) string {
	return "fastygo_social_tenant_" + provider
}

func stateHash(state string) string {
	sum := sha256.Sum256([]byte(state))
	return hex.EncodeToString(sum[:])
}

func (h *Handlers) bindSocial(wr *web.Request, provider, binding, location string) {
	if !h.dynamicConfig() {
		return
	}
	bindingValue := socialBinding{Binding: binding}
	if u, err := url.Parse(location); err == nil {
		if state := u.Query().Get("state"); state != "" {
			bindingValue.State = stateHash(state)
		}
	}
	wr.Session().Put(socialBindingKey(provider), bindingValue)
}

// checkSocialBinding verifies the tenant binding of a callback and consumes it
// when consume is true.
func (h *Handlers) checkSocialBinding(r *http.Request, wr *web.Request, provider string, s requestSocial, consume bool) error {
	if !h.dynamicConfig() {
		return nil
	}
	key := socialBindingKey(provider)
	saved, ok := wr.Session().Value[socialBinding](key)
	if !ok || saved.Binding == "" {
		return social.ErrInvalidState
	}
	current, err := h.socialBindingFor(r, s)
	if err != nil {
		h.logError("resolve social tenant", err)
		return &HTTPError{Status: http.StatusInternalServerError, Code: "internal", Message: "Something went wrong."}
	}
	if subtle.ConstantTimeCompare([]byte(saved.Binding), []byte(current)) != 1 {
		wr.Session().Forget(key)
		fgauth.ForgetSocialLink(wr, social.Provider(provider))
		return social.ErrInvalidState
	}
	if saved.State != "" && subtle.ConstantTimeCompare([]byte(saved.State), []byte(stateHash(r.URL.Query().Get("state")))) != 1 {
		return social.ErrInvalidState
	}
	if consume {
		wr.Session().Forget(key)
	}
	return nil
}
