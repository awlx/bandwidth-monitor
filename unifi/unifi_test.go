package unifi

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

type fakeController struct {
	mu       sync.Mutex
	hits     map[string]int
	authCode int // status for /api/auth/login
	legCode  int // status for /api/login
	retry    string
	srv      *httptest.Server
}

func newFake(authCode, legCode int) *fakeController {
	f := &fakeController{hits: map[string]int{}, authCode: authCode, legCode: legCode}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.hits[r.URL.Path]++
		switch r.URL.Path {
		case "/api/auth/login":
			if f.retry != "" {
				w.Header().Set("Retry-After", f.retry)
			}
			if f.authCode == http.StatusOK {
				w.Header().Set("X-CSRF-Token", "tok")
			}
			w.WriteHeader(f.authCode)
		case "/api/login":
			w.WriteHeader(f.legCode)
		case "/proxy/network/api/s/default/stat/device", "/proxy/network/api/s/default/stat/sta":
			if r.Header.Get("X-CSRF-Token") != "tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Write([]byte(`{"meta":{"rc":"ok"},"data":[]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	return f
}

func (f *fakeController) count(p string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits[p]
}

func newTestClient(f *fakeController) (*Client, *time.Time) {
	c := New(f.srv.URL, "u", "p", "", 15*time.Second)
	now := time.Unix(1_700_000_000, 0)
	c.now = func() time.Time { return now }
	return c, &now
}

func TestRateLimitedUniFiOSLoginDoesNotTryLegacyPath(t *testing.T) {
	for _, code := range []int{http.StatusTooManyRequests, http.StatusForbidden} {
		f := newFake(code, http.StatusUnauthorized)
		c, _ := newTestClient(f)
		if err := c.tryLogin(); err == nil {
			t.Fatalf("status %d: expected login error", code)
		}
		if n := f.count("/api/login"); n != 0 {
			t.Errorf("status %d: legacy path hit %d times, want 0", code, n)
		}
		f.srv.Close()
	}
}

func TestLegacyFallbackWhenUniFiOSPathMissing(t *testing.T) {
	f := newFake(http.StatusNotFound, http.StatusOK)
	defer f.srv.Close()
	c, _ := newTestClient(f)
	if err := c.tryLogin(); err != nil {
		t.Fatalf("login: %v", err)
	}
	if c.unifiOS || !c.detected || !c.loggedIn {
		t.Fatalf("unifiOS=%v detected=%v loggedIn=%v, want legacy detected and logged in", c.unifiOS, c.detected, c.loggedIn)
	}
}

func TestFailedLoginBacksOffAndDoubles(t *testing.T) {
	f := newFake(http.StatusForbidden, http.StatusUnauthorized)
	defer f.srv.Close()
	c, now := newTestClient(f)

	if err := c.tryLogin(); err == nil || err == errLoginBackoff {
		t.Fatalf("first attempt: %v", err)
	}
	// Inside the backoff window no request is sent.
	if err := c.tryLogin(); err != errLoginBackoff {
		t.Fatalf("second attempt: %v, want errLoginBackoff", err)
	}
	if n := f.count("/api/auth/login"); n != 1 {
		t.Fatalf("login requests = %d, want 1", n)
	}
	want := []time.Duration{15 * time.Second, 30 * time.Second, 60 * time.Second, 120 * time.Second}
	for i, d := range want {
		if got := c.nextLogin.Sub(*now); got != d {
			t.Fatalf("failure %d: backoff %s, want %s", i+1, got, d)
		}
		*now = now.Add(d)
		if i+1 < len(want) {
			if err := c.tryLogin(); err == nil || err == errLoginBackoff {
				t.Fatalf("retry %d: %v", i+1, err)
			}
		}
	}
}

func TestBackoffIsCapped(t *testing.T) {
	f := newFake(http.StatusForbidden, http.StatusUnauthorized)
	defer f.srv.Close()
	c, now := newTestClient(f)
	for i := 0; i < 20; i++ {
		c.tryLogin()
		if d := c.nextLogin.Sub(*now); d > maxLoginBackoff {
			t.Fatalf("backoff %s exceeds cap %s", d, maxLoginBackoff)
		}
		*now = c.nextLogin
	}
}

func TestRetryAfterIsHonoured(t *testing.T) {
	f := newFake(http.StatusTooManyRequests, http.StatusUnauthorized)
	defer f.srv.Close()
	f.retry = "300"
	c, now := newTestClient(f)
	c.tryLogin()
	if got := c.nextLogin.Sub(*now); got != 300*time.Second {
		t.Fatalf("backoff %s, want 5m0s", got)
	}

	// 429 without Retry-After waits at least a minute.
	f.retry = ""
	c2, now2 := newTestClient(f)
	c2.tryLogin()
	if got := c2.nextLogin.Sub(*now2); got != time.Minute {
		t.Fatalf("backoff %s, want 1m0s", got)
	}
}

func TestLongRetryAfterIsNotShortened(t *testing.T) {
	f := newFake(http.StatusTooManyRequests, http.StatusUnauthorized)
	defer f.srv.Close()
	f.retry = "3600"
	c, now := newTestClient(f)
	c.tryLogin()
	if got := c.nextLogin.Sub(*now); got != time.Hour {
		t.Fatalf("backoff %s, want 1h0m0s", got)
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	cases := map[string]time.Duration{
		"":                    0,
		"30":                  30 * time.Second,
		"-5":                  0,
		"junk":                0,
		"3600":                time.Hour,
		"99999999999999999":   maxRetryAfterDelay,
		"9223372036854775807": maxRetryAfterDelay,
		now.Add(100 * time.Hour).Format(http.TimeFormat):  maxRetryAfterDelay,
		now.Add(90 * time.Second).Format(http.TimeFormat): 90 * time.Second,
		now.Add(-time.Minute).Format(http.TimeFormat):     0,
	}
	for in, want := range cases {
		if got := parseRetryAfter(in, now); got != want {
			t.Errorf("parseRetryAfter(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestSuccessfulLoginResetsBackoffAndPollUsesCSRF(t *testing.T) {
	f := newFake(http.StatusForbidden, http.StatusUnauthorized)
	defer f.srv.Close()
	c, now := newTestClient(f)
	c.tryLogin()
	c.tryLogin() // skipped by the backoff
	*now = now.Add(time.Minute)

	f.mu.Lock()
	f.authCode = http.StatusOK
	f.mu.Unlock()
	c.poll()
	if !c.loggedIn || c.loginFails != 0 || !c.nextLogin.IsZero() {
		t.Fatalf("loggedIn=%v fails=%d next=%v, want logged in with backoff cleared", c.loggedIn, c.loginFails, c.nextLogin)
	}
	if !c.unifiOS {
		t.Fatal("UniFi OS variant not detected")
	}
	if n := f.count("/proxy/network/api/s/default/stat/device"); n != 1 {
		t.Fatalf("device fetches = %d, want 1 (with CSRF token and proxy prefix)", n)
	}
	if !c.Available() {
		t.Fatal("summary not stored after successful poll")
	}
}
