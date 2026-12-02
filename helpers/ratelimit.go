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

// LimitByBodyField limits requests per value of a JSON body field (e.g. username),
// per route, so a single account can't be targeted from many IPs.
// The body is restored for the handler.
func LimitByBodyField(field string, requests int, window time.Duration) func(http.Handler) http.Handler {
	keyFunc := func(r *http.Request) (string, error) {
		body, err := io.ReadAll(io.LimitReader(r.Body, maxKeyedBodySize))
		if err != nil {
			return "", err
		}
		r.Body = io.NopCloser(bytes.NewReader(body))

		var payload map[string]any
		if json.Unmarshal(body, &payload) != nil {
			return "", nil // invalid bodies are rejected by the handler
		}
		value, _ := payload[field].(string)
		return strings.ToLower(strings.TrimSpace(value)), nil
	}

	return httprate.Limit(requests, window,
		httprate.WithKeyFuncs(keyFunc, httprate.KeyByEndpoint),
		httprate.WithLimitHandler(tooManyRequests),
	)
}
