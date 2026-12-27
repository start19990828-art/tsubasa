// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"net"
	"net/netip"
	"testing"
)

func TestHairpinLocal(t *testing.T) {
	s := &Server{}

	// Loopback is local and stays loopback.
	if got := s.hairpinLocal("127.0.0.1:8080"); got != "127.0.0.1:8080" {
		t.Errorf("loopback v4: got %s, want 127.0.0.1:8080", got)
	}

	// A remote address is left alone.
	if got := s.hairpinLocal("8.8.8.8:53"); got != "8.8.8.8:53" {
		t.Errorf("remote: got %s, want 8.8.8.8:53", got)
	}

	// An address this machine holds is rewritten to its family's loopback,
	// the port kept.
	ifs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatalf("InterfaceAddrs: %v", err)
	}
	found := false
	for _, ifa := range ifs {
		prefix, err := netip.ParsePrefix(ifa.String())
		if err != nil {
			continue
		}
		a := prefix.Addr().Unmap()
		if a.IsLoopback() || a.IsUnspecified() {
			continue
		}
		found = true
		want := "127.0.0.1:9"
		if a.Is6() {
			want = "[::1]:9"
		}
		if got := s.hairpinLocal(netip.AddrPortFrom(a, 9).String()); got != want {
			t.Errorf("local %s: got %s, want %s", a, got, want)
		}
		break
	}
	if !found {
		t.Skip("no non-loopback interface address to test with")
	}
}
