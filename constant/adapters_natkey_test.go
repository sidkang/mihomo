package constant

import (
	"net"
	"net/netip"
	"testing"
)

type stubUDPPacket struct {
	local net.Addr
}

func (p *stubUDPPacket) Data() []byte                                { return nil }
func (p *stubUDPPacket) WriteBack(b []byte, a net.Addr) (int, error) { return len(b), nil }
func (p *stubUDPPacket) Drop()                                       {}
func (p *stubUDPPacket) LocalAddr() net.Addr                         { return p.local }

func TestPacketAdapterNATKeyIsolation(t *testing.T) {
	clientAddr := &net.UDPAddr{IP: net.ParseIP("192.0.2.2"), Port: 4242}
	pkt := &stubUDPPacket{local: clientAddr}

	cases := []struct {
		name string
		mdA  *Metadata
		mdB  *Metadata
	}{
		{
			name: "tunnel_named_listeners",
			mdA: &Metadata{
				NetWork: UDP, Type: TUNNEL,
				InName: "tunnel-relay-a", InIP: netip.MustParseAddr("192.0.2.2"), InPort: 50012,
			},
			mdB: &Metadata{
				NetWork: UDP, Type: TUNNEL,
				InName: "tunnel-relay-b", InIP: netip.MustParseAddr("192.0.2.2"), InPort: 50022,
			},
		},
		{
			name: "tunnel_unnamed_multiport",
			mdA:  &Metadata{NetWork: UDP, Type: TUNNEL, InIP: netip.MustParseAddr("127.0.0.1"), InPort: 50012},
			mdB:  &Metadata{NetWork: UDP, Type: TUNNEL, InIP: netip.MustParseAddr("127.0.0.1"), InPort: 50022},
		},
		{
			name: "socks5_named_listeners",
			mdA: &Metadata{
				NetWork: UDP, Type: SOCKS5,
				InName: "lan-relay-a", InIP: netip.MustParseAddr("192.0.2.2"), InPort: 1301,
			},
			mdB: &Metadata{
				NetWork: UDP, Type: SOCKS5,
				InName: "lan-relay-b", InIP: netip.MustParseAddr("192.0.2.2"), InPort: 1311,
			},
		},
		{
			name: "tun_vs_socks5",
			mdA: &Metadata{
				NetWork: UDP, Type: TUN,
				InName: "DEFAULT-TUN",
			},
			mdB: &Metadata{
				NetWork: UDP, Type: SOCKS5,
				InName: "lan-relay-a", InIP: netip.MustParseAddr("192.0.2.2"), InPort: 1301,
			},
		},
		{
			name: "redir_named_listeners",
			mdA: &Metadata{
				NetWork: UDP, Type: REDIR,
				InName: "redir-a", InIP: netip.MustParseAddr("127.0.0.1"), InPort: 7892,
			},
			mdB: &Metadata{
				NetWork: UDP, Type: REDIR,
				InName: "redir-b", InIP: netip.MustParseAddr("127.0.0.1"), InPort: 7894,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			paA1 := NewPacketAdapter(pkt, tc.mdA)
			paA2 := NewPacketAdapter(pkt, tc.mdA)
			paB := NewPacketAdapter(pkt, tc.mdB)

			if paA1.Key() == paB.Key() {
				t.Fatalf("expected distinct NAT keys for different listeners, both got %q", paA1.Key())
			}
			if paA1.Key() != paA2.Key() {
				t.Fatalf("expected identical NAT keys for same listener, got %q vs %q", paA1.Key(), paA2.Key())
			}
		})
	}

	// TPROXY must preserve Key() == LocalAddr().String() for RangeForLocalConn cleanup.
	mdTProxy := &Metadata{
		NetWork: UDP,
		Type:    TPROXY,
		InName:  "tproxy-in",
		InIP:    netip.MustParseAddr("192.0.2.2"),
		InPort:  7893,
	}
	if got := NewPacketAdapter(pkt, mdTProxy).Key(); got != clientAddr.String() {
		t.Fatalf("TPROXY NAT key must equal LocalAddr %q, got %q", clientAddr.String(), got)
	}

	// Nil metadata or empty inbound identity falls back to LocalAddr().String().
	if got := NewPacketAdapter(pkt, nil).Key(); got != clientAddr.String() {
		t.Fatalf("nil metadata NAT key must equal LocalAddr %q, got %q", clientAddr.String(), got)
	}
	if got := NewPacketAdapter(pkt, &Metadata{NetWork: UDP, Type: TUN}).Key(); got != clientAddr.String() {
		t.Fatalf("empty inbound identity NAT key must equal LocalAddr %q, got %q", clientAddr.String(), got)
	}
}
