package telemetry

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// FuzzAddress sends headers through a proxy that adds who called it. Nothing before that may count, unless it's a proxy too.
func FuzzAddress(f *testing.F) {
	for _, seed := range []string{"", "203.0.113.9", "203.0.113.9, 10.0.0.2", "::ffff:10.0.0.1", "fd00::1,nonsense", "fe80::1%x", ",,", "\r\n"} {
		f.Add(seed)
	}
	proxies := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("fd00::1/128")}
	const caller = "198.51.100.1"
	f.Fuzz(func(t *testing.T, sent string) {
		if got := address(proxies, caller+":1", []string{sent}); got != caller {
			t.Fatalf("someone without a proxy is %q", got)
		}
		for _, forwarded := range [][]string{{sent + ", " + caller}, {sent, caller}, {sent, caller + ", 10.0.0.2"}} {
			if got := address(proxies, "10.0.0.1:1", forwarded); got != caller {
				t.Fatalf("someone behind a proxy is %q", got)
			}
		}
		// If only the header says it, it's an address in it.
		got := address(proxies, "10.0.0.1:1", []string{sent})
		if _, err := netip.ParseAddr(got); err != nil {
			t.Fatalf("%q isn't an address", got)
		}
		if got != "10.0.0.1" && !slices.ContainsFunc(strings.Split(sent, ","), func(hop string) bool {
			said, err := netip.ParseAddr(strings.TrimSpace(hop))
			return err == nil && said.Unmap().String() == got
		}) {
			t.Fatalf("%q is made up", got)
		}
	})
}
