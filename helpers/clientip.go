package helpers

import (
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
)

// trustedProxies is read once from TRUSTED_PROXIES: a comma-separated list of IPs or
// CIDRs (e.g. "127.0.0.1,10.0.0.0/8") of the reverse proxies in front of this service.
// When it's empty, X-Forwarded-For is ignored and the TCP peer address is the client.
var trustedProxies = sync.OnceValue(func() []netip.Prefix {
	return parseTrustedProxies(os.Getenv("TRUSTED_PROXIES"))
})

func parseTrustedProxies(value string) []netip.Prefix {
	var prefixes []netip.Prefix
	for _, entry := range strings.Split(value, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if prefix, err := netip.ParsePrefix(entry); err == nil {
			prefixes = append(prefixes, prefix.Masked())
			continue
		}
		if addr, err := netip.ParseAddr(entry); err == nil {
			addr = addr.Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		log.Println("Oops ignoring an invalid TRUSTED_PROXIES entry::: ", entry)
	}
	return prefixes
}

func isTrustedProxy(addr netip.Addr, trusted []netip.Prefix) bool {
	for _, prefix := range trusted {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// clientIP returns the address of the client that made the request.
//
// X-Forwarded-For is only read when the TCP peer is a trusted proxy, and it is walked
// right to left: each trusted proxy appends the address it received the request from,
// so the first untrusted entry from the right is the real client. Entries to its left
// were written by the client and could be anything, so they're never used.
//
// The proxy must append to X-Forwarded-For (nginx:
// proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;).
func clientIP(r *http.Request, trusted []netip.Prefix) netip.Addr {
	peer := parseAddr(r.RemoteAddr)
	if !peer.IsValid() || !isTrustedProxy(peer, trusted) {
		return peer
	}

	forwarded := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(forwarded) - 1; i >= 0; i-- {
		addr := parseAddr(forwarded[i])
		if !addr.IsValid() {
			// A malformed hop means we can't trust anything further left.
			break
		}
		if !isTrustedProxy(addr, trusted) {
			return addr
		}
	}
	return peer
}

// parseAddr accepts "ip", "ip:port" and "[ipv6]:port".
func parseAddr(value string) netip.Addr {
	value = strings.TrimSpace(value)
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	addr, err := netip.ParseAddr(strings.Trim(value, "[]"))
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap().WithZone("")
}

// rateLimitKey keys IPv4 clients by address and IPv6 clients by /64, since a single
// IPv6 client usually controls a whole /64.
func rateLimitKey(addr netip.Addr) string {
	if !addr.IsValid() {
		return ""
	}
	if addr.Is6() {
		prefix, _ := addr.Prefix(64)
		return prefix.String()
	}
	return addr.String()
}

// KeyByClientIP is an httprate key function that uses clientIP.
func KeyByClientIP(r *http.Request) (string, error) {
	return rateLimitKey(clientIP(r, trustedProxies())), nil
}
