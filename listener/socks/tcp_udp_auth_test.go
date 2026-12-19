package socks

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/component/auth"
	C "github.com/metacubex/mihomo/constant"
	authStore "github.com/metacubex/mihomo/listener/auth"
	"github.com/metacubex/mihomo/transport/socks5"
)

type spoofTestConn struct {
	net.Conn
	local  net.Addr
	remote net.Addr
}

func (c spoofTestConn) LocalAddr() net.Addr  { return c.local }
func (c spoofTestConn) RemoteAddr() net.Addr { return c.remote }

type udpDropTunnel struct {
	C.Tunnel
	got chan *C.Metadata
}

func (t *udpDropTunnel) HandleUDPPacket(packet C.UDPPacket, metadata *C.Metadata) {
	t.got <- metadata
	packet.Drop()
}

func TestHandleSocks5UDPAssociateDropsSpoofedSourceIP(t *testing.T) {
	store := authStore.NewAuthStore(auth.NewAuthenticator([]auth.AuthUser{
		{User: "u1", Pass: ""},
	}))
	tun := &udpDropTunnel{got: make(chan *C.Metadata, 4)}

	client, serverRaw := net.Pipe()
	defer client.Close()
	server := spoofTestConn{
		Conn:   serverRaw,
		local:  &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1080},
		remote: &net.TCPAddr{IP: net.ParseIP("203.0.113.99"), Port: 55555},
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		HandleSocks5WithOptions(server, tun, store, HandleOptions{
			AllowAnonymous: true,
			DisableUDP:     false,
			ListenConfig:   inbound.NewListenConfig(),
		}, inbound.WithInName("socks-spoof-test"))
	}()

	// Authenticate as u1 with PLEN==0 and request UDP ASSOCIATE.
	_, _ = client.Write([]byte{5, 1, 2})
	resp := make([]byte, 2)
	if _, err := io.ReadFull(client, resp); err != nil || resp[1] != 2 {
		t.Fatalf("method neg failed: %v %v", resp, err)
	}
	_, _ = client.Write([]byte{1, 2, 'u', '1', 0})
	if _, err := io.ReadFull(client, resp); err != nil || resp[1] != 0 {
		t.Fatalf("auth failed: %v %v", resp, err)
	}
	_, _ = client.Write([]byte{5, socks5.CmdUDPAssociate, 0, socks5.AtypIPv4, 0, 0, 0, 0, 0, 0})
	reply := make([]byte, 10)
	if _, err := io.ReadFull(client, reply); err != nil || reply[1] != 0 {
		t.Fatalf("UDP ASSOCIATE failed: %v %v", reply, err)
	}
	relayPort := int(binary.BigEndian.Uint16(reply[8:10]))
	relayAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: relayPort}

	// Send UDP packet from 127.0.0.1 (does not match TCP peer 203.0.113.99) -> must be dropped.
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer udpConn.Close()
	pkt, _ := socks5.EncodeUDPPacket(socks5.ParseAddr("1.1.1.1:53"), []byte("spoof"))
	_, _ = udpConn.WriteToUDP(pkt, relayAddr)

	select {
	case md := <-tun.got:
		t.Fatalf("expected spoofed source-IP UDP packet to be dropped, got %+v", md)
	case <-time.After(150 * time.Millisecond):
		// Expected: dropped.
	}

	_ = client.Close()
	<-done
}

type invalidAddr struct{}

func (invalidAddr) Network() string { return "pipe" }
func (invalidAddr) String() string  { return "not-an-ip" }

func TestHandleSocks5UDPAssociateRejectsInvalidRemoteAddr(t *testing.T) {
	store := authStore.NewAuthStore(auth.NewAuthenticator([]auth.AuthUser{
		{User: "u1", Pass: ""},
	}))
	tun := &udpDropTunnel{got: make(chan *C.Metadata, 1)}

	client, serverRaw := net.Pipe()
	defer client.Close()
	server := spoofTestConn{
		Conn:   serverRaw,
		local:  &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1080},
		remote: invalidAddr{},
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		HandleSocks5WithOptions(server, tun, store, HandleOptions{
			AllowAnonymous: false,
			DisableUDP:     false,
			ListenConfig:   inbound.NewListenConfig(),
		}, inbound.WithInName("socks-invalid-remote"))
	}()

	_, _ = client.Write([]byte{5, 1, 2})
	resp := make([]byte, 2)
	_, _ = io.ReadFull(client, resp)
	_, _ = client.Write([]byte{1, 2, 'u', '1', 0})
	_, _ = io.ReadFull(client, resp)
	_, _ = client.Write([]byte{5, socks5.CmdUDPAssociate, 0, socks5.AtypIPv4, 0, 0, 0, 0, 0, 0})
	reply := make([]byte, 10)
	if _, err := io.ReadFull(client, reply); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if reply[1] == 0 {
		t.Fatalf("expected UDP ASSOCIATE failure for unparseable RemoteAddr, got REP=0")
	}
	_ = client.Close()
	<-done
}
