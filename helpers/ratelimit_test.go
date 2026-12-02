package helpers

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLimitByBodyFieldKeepsBodyAndLimitsPerValue(t *testing.T) {
	var seen string
	handler := LimitByBodyField("username", 5, time.Minute)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		seen = string(b)
	}))

	send := func(user string) int {
		req := httptest.NewRequest(http.MethodPost, "/signIn", strings.NewReader(`{"username":"`+user+`","password":"x"}`))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	for i := 0; i < 5; i++ {
		if code := send("alice"); code != http.StatusOK {
			t.Fatalf("request %d: got %d, want 200", i+1, code)
		}
	}
	if !strings.Contains(seen, `"username":"alice"`) {
		t.Fatalf("handler did not receive the original body, got %q", seen)
	}
	if code := send("ALICE "); code != http.StatusTooManyRequests {
		t.Fatalf("6th request for same user: got %d, want 429", code)
	}
	if code := send("bob"); code != http.StatusOK {
		t.Fatalf("other user should not be limited, got %d", code)
	}
}
