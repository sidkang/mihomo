package outbound

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/internal/infra"
)

func TestDirectDestinationGuard(t *testing.T) {
	if _, err := NewDirectWithOption(DirectOption{
		Name:           "BAD",
		DenyPrivate:    false,
		AllowedPrivate: []string{"10.0.1.0/24"},
	}); err == nil {
		t.Fatalf("expected error when allowed-private is set without deny-private")
	}

	if _, err := NewDirectWithOption(DirectOption{
		Name:           "BAD-CIDR",
		DenyPrivate:    true,
		AllowedPrivate: []string{"not-a-cidr"},
	}); err == nil {
		t.Fatalf("expected error on invalid allowed-private CIDR")
	}

	d, err := NewDirectWithOption(DirectOption{
		Name:           "DIRECT-PUBLIC",
		DenyPrivate:    true,
		AllowedPrivate: []string{"10.0.1.0/24"},
	})
	if err != nil {
		t.Fatalf("NewDirectWithOption failed: %v", err)
	}

	// TCP dial to 127.0.0.1 must be denied before connect(2).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer ln.Close()
	ap := netip.MustParseAddrPort(ln.Addr().String())
	mdTCP := &C.Metadata{
		NetWork: C.TCP,
		DstIP:   ap.Addr(),
		DstPort: ap.Port(),
	}
	c, err := d.DialContext(context.Background(), mdTCP)
	if c != nil {
		_ = c.Close()
	}
	if !errors.Is(err, infra.ErrDestinationDenied) {
		t.Fatalf("expected ErrDestinationDenied on TCP dial to 127.0.0.1, got %v", err)
	}

	// UDP ListenPacketContext to 127.0.0.1 must be denied.
	mdUDP := &C.Metadata{
		NetWork: C.UDP,
		DstIP:   netip.MustParseAddr("127.0.0.1"),
		DstPort: 53,
	}
	pc, err := d.ListenPacketContext(context.Background(), mdUDP)
	if pc != nil {
		_ = pc.Close()
	}
	if !errors.Is(err, infra.ErrDestinationDenied) {
		t.Fatalf("expected ErrDestinationDenied on UDP to 127.0.0.1, got %v", err)
	}
}
