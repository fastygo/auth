package auth

import (
	"testing"
	"time"

	"go.laravel.com/session"
)

func TestIdleCheckAndTouch(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	if CheckIdle(nil, now, time.Minute) {
		t.Fatal("nil session must return false")
	}

	s := session.New("test-id", nil)
	// First check initializes last-seen and returns true.
	if !CheckIdle(s, now, 5*time.Minute) {
		t.Fatal("fresh session should be active")
	}
	// Within window: active and refreshes.
	if !CheckIdle(s, now.Add(4*time.Minute), 5*time.Minute) {
		t.Fatal("session within window should be active")
	}
	// Past window: expires.
	if CheckIdle(s, now.Add(9*time.Minute), 5*time.Minute) {
		t.Fatal("session past window should expire")
	}

	// Simulate float64 decoded from JSON session storage.
	s.Put(IdleLastSeenKey, float64(now.UnixMilli()))
	if CheckIdle(s, now.Add(6*time.Minute), 5*time.Minute) {
		t.Fatal("float64 timestamp past window should expire")
	}
	if !CheckIdle(s, now.Add(2*time.Minute), 5*time.Minute) {
		t.Fatal("float64 timestamp within window should be active")
	}

	// Disabled timeout always returns true.
	if !CheckIdle(s, now.Add(24*time.Hour), 0) {
		t.Fatal("disabled timeout should always be active")
	}
}
