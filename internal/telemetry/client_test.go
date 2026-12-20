package telemetry

import (
	"net/netip"
	"testing"
)

func TestAddress(t *testing.T) {
	proxies := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("fd00::1/128")}
	for name, tt := range map[string]struct {
		trusted   []netip.Prefix
		peer      string
		forwarded []string
		want      string
	}{
		"no proxy":                     {proxies, "192.0.2.1:1", nil, "192.0.2.1"},
		"a stranger's header":          {proxies, "192.0.2.1:1", []string{"198.51.100.1"}, "192.0.2.1"},
		"nobody is trusted":            {nil, "10.0.0.1:1", []string{"198.51.100.1"}, "10.0.0.1"},
		"through a proxy":              {proxies, "10.0.0.1:1", []string{"198.51.100.1"}, "198.51.100.1"},
		"through two":                  {proxies, "[fd00::1]:1", []string{"198.51.100.1, 10.0.0.7"}, "198.51.100.1"},
		"a made-up start":              {proxies, "10.0.0.1:1", []string{"203.0.113.9, 10.0.0.2, 198.51.100.1"}, "198.51.100.1"},
		"a made-up header before":      {proxies, "10.0.0.1:1", []string{"203.0.113.9", "198.51.100.1"}, "198.51.100.1"},
		"nonsense":                     {proxies, "10.0.0.1:1", []string{"198.51.100.1, nonsense"}, "10.0.0.1"},
		"a proxy without the header":   {proxies, "10.0.0.1:1", nil, "10.0.0.1"},
		"a proxy seen as IPv6":         {proxies, "[::ffff:10.0.0.1]:1", []string{"2001:db8::1"}, "2001:db8::1"},
		"an IPv4 client named as IPv6": {proxies, "10.0.0.1:1", []string{"::ffff:198.51.100.1"}, "198.51.100.1"},
	} {
		if got := address(tt.trusted, tt.peer, tt.forwarded); got != tt.want {
			t.Errorf("%s: got %s, want %s", name, got, tt.want)
		}
	}
}
