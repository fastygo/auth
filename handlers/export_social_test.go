package handlers

// CachedSocialForTest returns the number of cached configurations and the
// cached provider identifiers, for external tests.
func CachedSocialForTest(h *Handlers) (int, map[string]any) {
	c := h.socialCache
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]any{}
	for k, e := range c.entries {
		v := e.Value.(*socialCacheEntry)
		out[k] = v.providers
	}
	return len(out), out
}
