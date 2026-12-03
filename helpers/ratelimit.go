package helpers

import (
	"bytes"
	"encoding/json"
	"go-auth-service/models"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/httprate"
	"github.com/go-chi/render"
)

// Rate limits are keyed on the TCP peer address (RemoteAddr). If the service runs
// behind a reverse proxy, put chi's middleware.RealIP in front of the router, and
// only if that proxy overwrites X-Forwarded-For / X-Real-IP. Otherwise clients can
// spoof their key.

const maxKeyedBodySize = 64 << 10

func tooManyRequests(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusTooManyRequests)
	render.JSON(w, r, models.BaseResponse{Code: 1, Message: "Too many requests, please try again later"})
}

// LimitByIP limits requests per client IP, per route.
func LimitByIP(requests int, window time.Duration) func(http.Handler) http.Handler {
	return httprate.Limit(requests, window,
		httprate.WithKeyFuncs(httprate.KeyByIP, httprate.KeyByEndpoint),
		httprate.WithLimitHandler(tooManyRequests),
	)
}

// LimitSignInByUsername limits sign-in attempts per target account, so a single
// account can't be brute-forced from many IPs.
//
// The username is decoded exactly like the handler decodes it (into
// models.LoginRequest with a json.Decoder), so JSON quirks such as case-insensitive
// or duplicate keys resolve to the same account in both places. A key read any other
// way could be made to differ from the account actually attacked.
func LimitSignInByUsername(requests int, window time.Duration) func(http.Handler) http.Handler {
	keyFunc := func(r *http.Request) (string, error) {
		prefix, err := io.ReadAll(io.LimitReader(r.Body, maxKeyedBodySize))
		if err != nil {
			return "", err
		}
		// Hand the handler the complete body: what we read, then whatever is left.
		r.Body = readCloser{io.MultiReader(bytes.NewReader(prefix), r.Body), r.Body}

		var req models.LoginRequest
		if json.NewDecoder(bytes.NewReader(prefix)).Decode(&req) != nil {
			// Undecodable (or oversized) bodies share one bucket; the handler rejects them.
			return "", nil
		}
		return strings.ToLower(strings.TrimSpace(req.Username)), nil
	}

	return httprate.Limit(requests, window,
		httprate.WithKeyFuncs(keyFunc, httprate.KeyByEndpoint),
		httprate.WithLimitHandler(tooManyRequests),
	)
}

type readCloser struct {
	io.Reader
	io.Closer
}
