package inbound

import (
	"bufio"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	adapterInbound "github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/common/structure"
	"github.com/metacubex/mihomo/component/auth"
	C "github.com/metacubex/mihomo/constant"
	authStore "github.com/metacubex/mihomo/listener/auth"
	"github.com/metacubex/mihomo/transport/socks5"
)

type mixedCaptureTunnel struct {
	C.Tunnel
	mu        sync.Mutex
	udpNotify chan *C.Metadata
	tcpNotify chan *C.Metadata
}

func (t *mixedCaptureTunnel) HandleUDPPacket(packet C.UDPPacket, metadata *C.Metadata) {
	t.udpNotify <- metadata
	packet.Drop()
}

func (t *mixedCaptureTunnel) HandleTCPConn(conn net.Conn, metadata *C.Metadata) {
	t.tcpNotify <- metadata
	_ = conn.Close()
}

func saveAndRestoreGlobalAuth(t *testing.T) {
	t.Helper()
	origAuth := authStore.Default.Authenticator()
	origSkip := adapterInbound.SkipAuthPrefixes()
	origAllowed := adapterInbound.AllowedIPs()
	t.Cleanup(func() {
		authStore.Default.SetAuthenticator(origAuth)
		adapterInbound.SetSkipAuthPrefixes(origSkip)
		adapterInbound.SetAllowedIPs(origAllowed)
	})
}

func socks5UDPAssociateWithPass(t *testing.T, addr string, user, pass string) (ctrl net.Conn, relayAddr *net.UDPAddr) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	if user != "" {
		_, _ = conn.Write([]byte{5, 1, 2})
		resp := make([]byte, 2)
		if _, err := io.ReadFull(conn, resp); err != nil || resp[1] != 2 {
			t.Fatalf("expected method 2, got %v (err=%v)", resp, err)
		}
		frame := []byte{1, byte(len(user))}
		frame = append(frame, []byte(user)...)
		frame = append(frame, byte(len(pass)))
		frame = append(frame, []byte(pass)...)
		_, _ = conn.Write(frame)
		if _, err := io.ReadFull(conn, resp); err != nil || resp[1] != 0 {
			t.Fatalf("expected auth ok, got %v (err=%v)", resp, err)
		}
	} else {
		_, _ = conn.Write([]byte{5, 1, 0})
		resp := make([]byte, 2)
		if _, err := io.ReadFull(conn, resp); err != nil || resp[1] != 0 {
			t.Fatalf("expected method 0, got %v (err=%v)", resp, err)
		}
	}

	// UDP ASSOCIATE 0.0.0.0:0
	_, _ = conn.Write([]byte{5, socks5.CmdUDPAssociate, 0, socks5.AtypIPv4, 0, 0, 0, 0, 0, 0})
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil || hdr[1] != 0 {
		t.Fatalf("UDP ASSOCIATE failed: hdr=%v err=%v", hdr, err)
	}
	var ip net.IP
	switch hdr[3] {
	case socks5.AtypIPv4:
		ip = make(net.IP, 4)
	case socks5.AtypIPv6:
		ip = make(net.IP, 16)
	default:
		t.Fatalf("unexpected ATYP %d", hdr[3])
	}
	if _, err := io.ReadFull(conn, ip); err != nil {
		t.Fatalf("read bnd ip: %v", err)
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBuf); err != nil {
		t.Fatalf("read bnd port: %v", err)
	}
	port := int(binary.BigEndian.Uint16(portBuf))
	_ = conn.SetDeadline(time.Time{})
	return conn, &net.UDPAddr{IP: ip, Port: port}
}

func dialHTTPConnect(t *testing.T, addr, authHeader string) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	req := "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n"
	if authHeader != "" {
		req += fmt.Sprintf("Proxy-Authorization: %s\r\n", authHeader)
	}
	req += "\r\n"
	_, _ = io.WriteString(conn, req)
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("read HTTP response: %v", err)
	}
	return strings.TrimSpace(line)
}

func dialSocks5Connect(t *testing.T, addr, user, pass string, sendUserPass bool) (method byte, authStatus byte, rep byte) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	if sendUserPass {
		_, _ = conn.Write([]byte{5, 1, 2})
	} else {
		_, _ = conn.Write([]byte{5, 1, 0})
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatalf("read method: %v", err)
	}
	method = resp[1]
	if method == 0xff {
		return method, 0xff, 0xff
	}
	if method == 2 {
		frame := []byte{1, byte(len(user))}
		frame = append(frame, []byte(user)...)
		frame = append(frame, byte(len(pass)))
		frame = append(frame, []byte(pass)...)
		_, _ = conn.Write(frame)
		if _, err := io.ReadFull(conn, resp); err != nil {
			t.Fatalf("read auth status: %v", err)
		}
		authStatus = resp[1]
		if authStatus != 0 {
			return method, authStatus, 0xff
		}
	}
	_, _ = conn.Write([]byte{5, socks5.CmdConnect, 0, socks5.AtypIPv4, 1, 1, 1, 1, 0x01, 0xbb})
	reply := make([]byte, 10)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("read connect reply: %v", err)
	}
	return method, authStatus, reply[1]
}

func TestMixedSkipAuthPrefixesAndPasswordlessUsers(t *testing.T) {
	saveAndRestoreGlobalAuth(t)

	authStore.Default.SetAuthenticator(auth.NewAuthenticator([]auth.AuthUser{
		{User: "u1", Pass: ""},
		{User: "u2", Pass: ""},
	}))
	adapterInbound.SetAllowedIPs([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")})
	adapterInbound.SetSkipAuthPrefixes([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")})

	// Verify passwordless per-listener AuthUser YAML still decodes cleanly too.
	dec := structure.NewDecoder(structure.Option{TagName: "inbound", WeaklyTypedInput: true})
	var parsedOpt MixedOption
	if err := dec.Decode(map[string]any{
		"name":  "x",
		"users": []any{map[string]any{"username": "u1"}},
	}, &parsedOpt); err != nil || len(parsedOpt.Users) != 1 || parsedOpt.Users[0].Password != "" {
		t.Fatalf("expected passwordless AuthUser decode, got %+v (err=%v)", parsedOpt.Users, err)
	}

	opt := &MixedOption{
		BaseOption: BaseOption{
			NameStr: "mixed-default",
			Listen:  "127.0.0.1",
			Port:    "0",
		},
		UDP: true,
	}
	m, err := NewMixed(opt)
	if err != nil {
		t.Fatalf("NewMixed: %v", err)
	}
	tun := &mixedCaptureTunnel{
		udpNotify: make(chan *C.Metadata, 16),
		tcpNotify: make(chan *C.Metadata, 16),
	}
	if err := m.Listen(tun); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	tcpAddr := m.Address()
	if len(m.lUDP) != 1 {
		t.Fatalf("expected 1 static UDP listener for default-store mixed, got %d", len(m.lUDP))
	}
	staticUDPAddr, err := net.ResolveUDPAddr("udp4", m.lUDP[0].Address())
	if err != nil {
		t.Fatalf("resolve static udp: %v", err)
	}

	// 1. From skip-auth-prefixes IP (127.0.0.1): anonymous HTTP & SOCKS5 TCP succeed with InUser == "".
	if status := dialHTTPConnect(t, tcpAddr, ""); !strings.Contains(status, "200") {
		t.Fatalf("expected anonymous HTTP 200, got %q", status)
	}
	if md := <-tun.tcpNotify; md.InUser != "" {
		t.Fatalf("expected anonymous HTTP InUser=\"\", got %q", md.InUser)
	}
	if method, _, rep := dialSocks5Connect(t, tcpAddr, "", "", false); method != 0 || rep != 0 {
		t.Fatalf("expected anonymous SOCKS5 ok, got method=%d rep=%d", method, rep)
	}
	if md := <-tun.tcpNotify; md.InUser != "" {
		t.Fatalf("expected anonymous SOCKS5 InUser=\"\", got %q", md.InUser)
	}

	// 2. Passwordless u1@ HTTP & SOCKS5 TCP succeed with InUser == "u1".
	credU1 := "Basic " + base64.StdEncoding.EncodeToString([]byte("u1:"))
	if status := dialHTTPConnect(t, tcpAddr, credU1); !strings.Contains(status, "200") {
		t.Fatalf("expected u1 HTTP 200, got %q", status)
	}
	if md := <-tun.tcpNotify; md.InUser != "u1" {
		t.Fatalf("expected u1 HTTP InUser=\"u1\", got %q", md.InUser)
	}
	if method, st, rep := dialSocks5Connect(t, tcpAddr, "u1", "", true); method != 2 || st != 0 || rep != 0 {
		t.Fatalf("expected u1 SOCKS5 ok, got method=%d status=%d rep=%d", method, st, rep)
	}
	if md := <-tun.tcpNotify; md.InUser != "u1" {
		t.Fatalf("expected u1 SOCKS5 InUser=\"u1\", got %q", md.InUser)
	}

	// 3. Unknown typo@ and wrong password u1:bad@ rejected EVEN from skip-auth-prefixes IP.
	credTypo := "Basic " + base64.StdEncoding.EncodeToString([]byte("typo:"))
	if status := dialHTTPConnect(t, tcpAddr, credTypo); !strings.Contains(status, "403") {
		t.Fatalf("expected 403 for unknown user from skip-auth IP, got %q", status)
	}
	credWrong := "Basic " + base64.StdEncoding.EncodeToString([]byte("u1:bad"))
	if status := dialHTTPConnect(t, tcpAddr, credWrong); !strings.Contains(status, "403") {
		t.Fatalf("expected 403 for wrong password from skip-auth IP, got %q", status)
	}
	if _, st, _ := dialSocks5Connect(t, tcpAddr, "typo", "", true); st != 1 {
		t.Fatalf("expected SOCKS5 auth status 1 for typo, got %d", st)
	}
	if _, st, _ := dialSocks5Connect(t, tcpAddr, "u1", "bad", true); st != 1 {
		t.Fatalf("expected SOCKS5 auth status 1 for wrong password, got %d", st)
	}

	// 4. Concurrent SOCKS5 UDP ASSOCIATE for u1, u2, and anonymous "".
	ctrlU1, relayU1 := socks5UDPAssociateWithPass(t, tcpAddr, "u1", "")
	defer ctrlU1.Close()
	ctrlU2, relayU2 := socks5UDPAssociateWithPass(t, tcpAddr, "u2", "")
	defer ctrlU2.Close()
	ctrlAnon, _ := socks5UDPAssociateWithPass(t, tcpAddr, "", "")
	defer ctrlAnon.Close()

	if relayU1.Port == relayU2.Port {
		t.Fatalf("expected distinct ephemeral UDP ports for u1 and u2, both got %d", relayU1.Port)
	}

	pktPayload, _ := socks5.EncodeUDPPacket(socks5.ParseAddr("1.1.1.1:53"), []byte("hello"))
	udpClient, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer udpClient.Close()

	_, _ = udpClient.WriteToUDP(pktPayload, relayU1)
	_, _ = udpClient.WriteToUDP(pktPayload, relayU2)
	_, _ = udpClient.WriteToUDP(pktPayload, staticUDPAddr)

	seen := map[string]bool{}
	for len(seen) < 3 {
		select {
		case md := <-tun.udpNotify:
			seen[md.InUser] = true
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for UDP packets, seen=%v", seen)
		}
	}
	if !seen["u1"] || !seen["u2"] || !seen[""] {
		t.Fatalf("expected InUser u1, u2, and \"\", got %v", seen)
	}

	// 5. Closing ctrlU1 closes relayU1; Mixed.Close() closes ctrlU2 + relayU2 promptly.
	_ = ctrlU1.Close()
	time.Sleep(50 * time.Millisecond)
	_, _ = udpClient.WriteToUDP(pktPayload, relayU1)
	select {
	case md := <-tun.udpNotify:
		if md.InUser == "u1" {
			t.Fatalf("ephemeral UDP relay for u1 remained open after TCP control close")
		}
	case <-time.After(120 * time.Millisecond):
	}

	if err := m.Close(); err != nil {
		t.Fatalf("Mixed.Close: %v", err)
	}
	_ = ctrlU2.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	tmp := make([]byte, 1)
	if _, err := ctrlU2.Read(tmp); err == nil {
		t.Fatalf("expected ctrlU2 to close when Mixed listener closed")
	}
}

func TestMixedOutsideSkipAuthPrefixes(t *testing.T) {
	saveAndRestoreGlobalAuth(t)

	authStore.Default.SetAuthenticator(auth.NewAuthenticator([]auth.AuthUser{
		{User: "u1", Pass: ""},
	}))
	adapterInbound.SetAllowedIPs([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")})
	// 127.0.0.1 is NOT in skip-auth-prefixes.
	adapterInbound.SetSkipAuthPrefixes([]netip.Prefix{netip.MustParsePrefix("10.99.0.0/16")})

	opt := &MixedOption{
		BaseOption: BaseOption{
			NameStr: "mixed-outside-skip",
			Listen:  "127.0.0.1",
			Port:    "0",
		},
		UDP: true,
	}
	m, err := NewMixed(opt)
	if err != nil {
		t.Fatalf("NewMixed: %v", err)
	}
	tun := &mixedCaptureTunnel{
		udpNotify: make(chan *C.Metadata, 8),
		tcpNotify: make(chan *C.Metadata, 8),
	}
	if err := m.Listen(tun); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	tcpAddr := m.Address()
	staticUDPAddr, err := net.ResolveUDPAddr("udp4", m.lUDP[0].Address())
	if err != nil {
		t.Fatalf("resolve static udp: %v", err)
	}
	pktPayload, _ := socks5.EncodeUDPPacket(socks5.ParseAddr("1.1.1.1:53"), []byte("hello"))
	udpClient, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer udpClient.Close()

	// Anonymous HTTP, SOCKS5 TCP, and static UDP are all rejected outside skip-auth-prefixes.
	if status := dialHTTPConnect(t, tcpAddr, ""); !strings.Contains(status, "407") {
		t.Fatalf("expected HTTP 407 outside skip-auth-prefixes, got %q", status)
	}
	if method, _, _ := dialSocks5Connect(t, tcpAddr, "", "", false); method != 0xff {
		t.Fatalf("expected SOCKS5 method 0xff outside skip-auth-prefixes, got %d", method)
	}
	_, _ = udpClient.WriteToUDP(pktPayload, staticUDPAddr)
	select {
	case md := <-tun.udpNotify:
		t.Fatalf("expected static UDP packet dropped outside skip-auth-prefixes, got %+v", md)
	case <-time.After(120 * time.Millisecond):
	}

	// Authenticated passwordless u1@ succeeds for HTTP, SOCKS5 TCP, and SOCKS5 UDP ASSOCIATE.
	credU1 := "Basic " + base64.StdEncoding.EncodeToString([]byte("u1:"))
	if status := dialHTTPConnect(t, tcpAddr, credU1); !strings.Contains(status, "200") {
		t.Fatalf("expected u1 HTTP 200 outside skip-auth-prefixes, got %q", status)
	}
	if md := <-tun.tcpNotify; md.InUser != "u1" {
		t.Fatalf("expected u1 HTTP InUser outside skip-auth-prefixes, got %q", md.InUser)
	}
	if method, st, rep := dialSocks5Connect(t, tcpAddr, "u1", "", true); method != 2 || st != 0 || rep != 0 {
		t.Fatalf("expected u1 SOCKS5 TCP ok outside skip-auth-prefixes, got method=%d st=%d rep=%d", method, st, rep)
	}
	if md := <-tun.tcpNotify; md.InUser != "u1" {
		t.Fatalf("expected u1 SOCKS5 TCP InUser outside skip-auth-prefixes, got %q", md.InUser)
	}
	ctrl, relay := socks5UDPAssociateWithPass(t, tcpAddr, "u1", "")
	defer ctrl.Close()
	_, _ = udpClient.WriteToUDP(pktPayload, relay)
	select {
	case md := <-tun.udpNotify:
		if md.InUser != "u1" {
			t.Fatalf("expected u1 UDP InUser outside skip-auth-prefixes, got %q", md.InUser)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for authenticated UDP packet outside skip-auth-prefixes")
	}
}

func TestMixedPerListenerUsersDisablesStaticUDP(t *testing.T) {
	opt := &MixedOption{
		BaseOption: BaseOption{
			NameStr: "mixed-strict",
			Listen:  "127.0.0.1",
			Port:    "0",
		},
		UDP: true,
		Users: AuthUsers{
			{Username: "u1", Password: "p1"},
		},
	}
	m, err := NewMixed(opt)
	if err != nil {
		t.Fatalf("NewMixed: %v", err)
	}
	tun := &mixedCaptureTunnel{
		udpNotify: make(chan *C.Metadata, 8),
		tcpNotify: make(chan *C.Metadata, 8),
	}
	if err := m.Listen(tun); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	// Per-listener users must NOT start an unauthenticated static UDP listener.
	if len(m.lUDP) != 0 {
		t.Fatalf("expected 0 static UDP listeners with per-listener users, got %d", len(m.lUDP))
	}

	tcpAddr, err := net.ResolveTCPAddr("tcp4", m.Address())
	if err != nil {
		t.Fatalf("ResolveTCPAddr: %v", err)
	}
	pktPayload, _ := socks5.EncodeUDPPacket(socks5.ParseAddr("1.1.1.1:53"), []byte("unauth"))
	udpClient, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer udpClient.Close()
	_, _ = udpClient.WriteToUDP(pktPayload, &net.UDPAddr{IP: tcpAddr.IP, Port: tcpAddr.Port})
	select {
	case md := <-tun.udpNotify:
		t.Fatalf("unauthenticated UDP packet bypassed strict auth: %+v", md)
	case <-time.After(120 * time.Millisecond):
	}

	// Authenticated UDP ASSOCIATE with u1/p1 works and sets InUser == "u1".
	ctrl, relay := socks5UDPAssociateWithPass(t, m.Address(), "u1", "p1")
	defer ctrl.Close()
	_, _ = udpClient.WriteToUDP(pktPayload, relay)
	select {
	case md := <-tun.udpNotify:
		if md.InUser != "u1" {
			t.Fatalf("expected InUser=u1, got %q", md.InUser)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for authenticated UDP packet")
	}
}
