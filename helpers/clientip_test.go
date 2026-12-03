package helpers

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func requestFrom(remoteAddr string, forwardedFor ...string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/signUp/email", nil)
	r.RemoteAddr = remoteAddr
	for _, value := range forwardedFor {
		r.Header.Add("X-Forwarded-For", value)
	}
	return r
}

func TestClientIP(t *testing.T) {
	trusted := parseTrustedProxies("127.0.0.1, 10.0.0.0/8, ::1")

	cases := []struct {
		name         string
		remoteAddr   string
		forwardedFor []string
		want         string
	}{
		{"direct client, no header", "203.0.113.7:51000", nil, "203.0.113.7"},
		{"untrusted peer can't spoof the header", "203.0.113.7:51000", []string{"1.2.3.4"}, "203.0.113.7"},
		{"trusted proxy, client appended", "127.0.0.1:40000", []string{"198.51.100.9"}, "198.51.100.9"},
		{"client-supplied prefix is ignored", "127.0.0.1:40000", []string{"1.2.3.4, 198.51.100.9"}, "198.51.100.9"},
		{"chain of trusted proxies is skipped", "127.0.0.1:40000", []string{"1.2.3.4, 198.51.100.9, 10.1.2.3"}, "198.51.100.9"},
		{"multiple header lines are joined", "127.0.0.1:40000", []string{"1.2.3.4", "198.51.100.9"}, "198.51.100.9"},
		{"malformed hop stops the walk", "127.0.0.1:40000", []string{"198.51.100.9, garbage"}, "127.0.0.1"},
		{"trusted proxy without header", "127.0.0.1:40000", nil, "127.0.0.1"},
		{"ipv6 peer", "[2001:db8::1]:443", nil, "2001:db8::1"},
		{"ipv4-mapped ipv6 is unmapped", "[::ffff:127.0.0.1]:40000", []string{"198.51.100.9"}, "198.51.100.9"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := clientIP(requestFrom(tc.remoteAddr, tc.forwardedFor...), trusted)
			if got.String() != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}

func TestClientIPWithoutTrustedProxiesIgnoresHeader(t *testing.T) {
	got := clientIP(requestFrom("127.0.0.1:40000", "198.51.100.9"), nil)
	if got.String() != "127.0.0.1" {
		t.Fatalf("got %s, want 127.0.0.1", got)
	}
}

func TestRateLimitKeyGroupsIPv6By64(t *testing.T) {
	a := rateLimitKey(parseAddr("2001:db8:1:2::1"))
	b := rateLimitKey(parseAddr("2001:db8:1:2:ffff::9"))
	c := rateLimitKey(parseAddr("2001:db8:1:3::1"))
	if a != b {
		t.Fatalf("same /64 should share a key: %s vs %s", a, b)
	}
	if a == c {
		t.Fatalf("different /64s should not share a key: %s", a)
	}
}

func TestParseTrustedProxiesSkipsInvalidEntries(t *testing.T) {
	got := parseTrustedProxies("10.0.0.0/8, nope, 192.168.1.1")
	if len(got) != 2 {
		t.Fatalf("got %d prefixes, want 2: %v", len(got), got)
	}
}

// Behind a trusted proxy, two clients must get separate buckets.
func TestClientsBehindProxyGetSeparateKeys(t *testing.T) {
	trusted := parseTrustedProxies("127.0.0.1")
	alice := rateLimitKey(clientIP(requestFrom("127.0.0.1:1", "198.51.100.1"), trusted))
	bob := rateLimitKey(clientIP(requestFrom("127.0.0.1:2", "198.51.100.2"), trusted))
	if alice == bob {
		t.Fatalf("clients behind the proxy share a key: %s", alice)
	}
}

// LimitByIP keys on the client address, not the source port.
func TestLimitByIPLimitsPerClient(t *testing.T) {
	h := LimitByIP(1, time.Minute)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, requestFrom("203.0.113.1:1"))
	if rec.Code != http.StatusOK {
		t.Fatalf("first request: got %d, want 200", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, requestFrom("203.0.113.1:2"))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second request from same client: got %d, want 429", rec.Code)
	}
}
