package telemetry

import (
	"context"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// clientKey is where a context keeps the client's address.
type clientKey struct{}

// Clients tells the events that a request causes where it came from.
func Clients(trusted []netip.Prefix, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		client := address(trusted, r.RemoteAddr, r.Header.Values("X-Forwarded-For"))
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), clientKey{}, client)))
	})
}

// Client returns the address that Clients found, or none that's valid if it's unknown.
func Client(ctx context.Context) netip.Addr {
	text, _ := ctx.Value(clientKey{}).(string)
	client, _ := netip.ParseAddr(text)
	return client
}

// certificateKey is where a context keeps the fingerprint of the client's certificate.
type certificateKey struct{}

// fingerprint is a SHA-256 in hex.
var fingerprint = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Certificates tells a request's handler which client certificate a trusted proxy names in the header. From anyone else that's made up. Two
// headers mean that the proxy let through what a client sent, so neither counts.
func Certificates(trusted []netip.Prefix, header string, next http.Handler) http.Handler {
	if header == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		from, err := netip.ParseAddrPort(r.RemoteAddr)
		if sent := r.Header.Values(header); err == nil && len(sent) == 1 && among(trusted, from.Addr().Unmap()) {
			if name := strings.ToLower(strings.ReplaceAll(sent[0], ":", "")); fingerprint.MatchString(name) {
				r = r.WithContext(context.WithValue(r.Context(), certificateKey{}, name))
			}
		}
		next.ServeHTTP(w, r)
	})
}

// Certificate returns the fingerprint that Certificates found, or nothing.
func Certificate(ctx context.Context) string {
	name, _ := ctx.Value(certificateKey{}).(string)
	return name
}

// among reports whether an address is in one of the ranges.
func among(ranges []netip.Prefix, one netip.Addr) bool {
	return slices.ContainsFunc(ranges, func(p netip.Prefix) bool { return p.Contains(one) })
}

// address returns the peer's address, or if that's a trusted proxy, the last one in forwarded that isn't. Each proxy
// adds its own peer at the end, so everything before that may be made up.
func address(trusted []netip.Prefix, peer string, forwarded []string) string {
	from, err := netip.ParseAddrPort(peer)
	if err != nil {
		return peer
	}
	client := from.Addr().Unmap()
	hops := strings.Split(strings.Join(forwarded, ","), ",")
	for _, hop := range slices.Backward(hops) {
		if !among(trusted, client) {
			break
		}
		next, err := netip.ParseAddr(strings.TrimSpace(hop))
		if err != nil {
			break
		}
		client = next.Unmap()
	}
	return client.String()
}
