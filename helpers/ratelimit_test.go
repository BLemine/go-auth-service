package helpers

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newSignInLimiter(seen *string) http.Handler {
	return LimitSignInByUsername(5, time.Minute)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		*seen = string(b)
	}))
}

func post(h http.Handler, body string) int {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/signIn", strings.NewReader(body)))
	return rec.Code
}

func TestSignInLimitPerUsername(t *testing.T) {
	var seen string
	h := newSignInLimiter(&seen)
	for i := 0; i < 5; i++ {
		if code := post(h, `{"username":"alice","password":"x"}`); code != http.StatusOK {
			t.Fatalf("request %d: got %d, want 200", i+1, code)
		}
	}
	if !strings.Contains(seen, `"username":"alice"`) {
		t.Fatalf("handler did not receive the original body, got %q", seen)
	}
	if code := post(h, `{"username":"ALICE ","password":"x"}`); code != http.StatusTooManyRequests {
		t.Fatalf("6th request for same user: got %d, want 429", code)
	}
	if code := post(h, `{"username":"bob","password":"x"}`); code != http.StatusOK {
		t.Fatalf("other user should not be limited, got %d", code)
	}
}

// The handler decodes JSON case-insensitively and the last duplicate key wins, so
// these bodies all target "victim" and must share its bucket.
func TestSignInLimitCannotBeBypassedWithKeyVariants(t *testing.T) {
	var seen string
	h := newSignInLimiter(&seen)
	for i := 0; i < 5; i++ {
		body := `{"username":"rotating-` + string(rune('a'+i)) + `","Username":"victim","password":"x"}`
		if code := post(h, body); code != http.StatusOK {
			t.Fatalf("request %d: got %d, want 200", i+1, code)
		}
	}
	if code := post(h, `{"USERNAME":"victim","password":"x"}`); code != http.StatusTooManyRequests {
		t.Fatalf("6th attempt on victim via key variants: got %d, want 429", code)
	}
}

func TestSignInLimitKeepsLargeBodiesIntact(t *testing.T) {
	var seen string
	h := newSignInLimiter(&seen)
	body := `{"username":"carol","password":"` + strings.Repeat("p", 100<<10) + `"}`
	post(h, body)
	if seen != body {
		t.Fatalf("handler got a %d-byte body, want the full %d bytes", len(seen), len(body))
	}
}
