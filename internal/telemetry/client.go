package telemetry

import (
	"context"
	"net/http"
	"net/netip"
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
		if !slices.ContainsFunc(trusted, func(p netip.Prefix) bool { return p.Contains(client) }) {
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
