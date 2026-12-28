package telemetry

import (
	"context"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
)

// originKey is where a context keeps where a request came from.
type originKey struct{}

// origin is that, and what its events have in common.
type origin struct {
	client, agent string

	mu    sync.Mutex
	noted []any
	// first is the entry of the first event, and traced says that there was any.
	first  string
	traced bool
}

// Note adds details to what a request puts in the trail from now on, given as to Record. The last of a name counts.
func Note(ctx context.Context, details ...any) {
	if from, ok := ctx.Value(originKey{}).(*origin); ok {
		from.mu.Lock()
		defer from.mu.Unlock()
		from.noted = append(from.noted, details...)
	}
}

// Traced reports whether the request has put anything in the trail.
func Traced(ctx context.Context) bool {
	from, ok := ctx.Value(originKey{}).(*origin)
	if !ok {
		return false
	}
	from.mu.Lock()
	defer from.mu.Unlock()
	return from.traced
}

// Clients tells the events that a request causes where it came from.
func Clients(trusted []netip.Prefix, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		client := address(trusted, r.RemoteAddr, r.Header.Values("X-Forwarded-For"))
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), originKey{}, &origin{client: client, agent: r.UserAgent()})))
	})
}

// Client returns the address that Clients found, or none that's valid if it's unknown.
func Client(ctx context.Context) netip.Addr {
	from, ok := ctx.Value(originKey{}).(*origin)
	if !ok {
		return netip.Addr{}
	}
	client, _ := netip.ParseAddr(from.client)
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
