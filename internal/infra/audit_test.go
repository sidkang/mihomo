package infra

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

func TestExemptAddrsAndExtraction(t *testing.T) {
	exempt := []string{
		"127.0.0.1",
		"::1",
		"10.0.0.1",
		"10.8.0.42",
		"172.16.0.5",
		"192.168.1.10",
		"100.64.0.1",
		"100.127.255.254",
		"fc00::1",
		"fe80::1",
		"::ffff:127.0.0.1",
		"::ffff:10.8.0.1",
	}
	for _, s := range exempt {
		ip := netip.MustParseAddr(s)
		if !IsExemptAddr(ip) {
			t.Fatalf("expected %s to be exempt", s)
		}
	}

	nonExempt := []string{
		"1.1.1.1",
		"8.8.8.8",
		"203.0.113.42",
		"2001:db8::1",
		"::ffff:203.0.113.42",
	}
	for _, s := range nonExempt {
		ip := netip.MustParseAddr(s)
		if IsExemptAddr(ip) {
			t.Fatalf("expected %s NOT to be exempt", s)
		}
	}

	if !IsExemptAddr(netip.Addr{}) {
		t.Fatalf("invalid addr must be exempt")
	}

	extracted := ExtractIP(&net.TCPAddr{IP: net.ParseIP("::ffff:203.0.113.9"), Port: 12345})
	if extracted.String() != "203.0.113.9" {
		t.Fatalf("expected unmapped 203.0.113.9, got %s", extracted.String())
	}
}

func TestRecordAuthFailRateLimitAndCooldown(t *testing.T) {
	var mu sync.Mutex
	var logs []string
	now := time.Date(2026, 12, 19, 3, 0, 0, 0, time.UTC)

	auditMu.Lock()
	origNow := auditNowFn
	origLog := auditLogFn
	auditNowFn = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	auditLogFn = func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		logs = append(logs, fmt.Sprintf(format, args...))
	}
	auditMu.Unlock()
	auditLimiter.reset()
	t.Cleanup(func() {
		auditMu.Lock()
		auditNowFn = origNow
		auditLogFn = origLog
		auditMu.Unlock()
		auditLimiter.reset()
		RegisterCooldownGuard("vless-in", nil)
	})

	guard := NewCooldownGuard(3, 60*time.Second, 900*time.Second)
	RegisterCooldownGuard("vless-in", guard)

	// Loopback is ignored for both logging and cooldown.
	RecordAuthFail("vless-in", "vless", &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 50000}, "bad_uuid")
	if len(logs) != 0 {
		t.Fatalf("expected loopback to be ignored, got %v", logs)
	}

	// Private IP logs (non-loopback) but is NEVER banned by cooldown.
	lanAddr := &net.TCPAddr{IP: net.ParseIP("10.8.0.5"), Port: 50001}
	for i := 0; i < 5; i++ {
		RecordAuthFail("vless-in", "vless", lanAddr, "bad_uuid")
	}
	if guard.IsBanned(netip.MustParseAddr("10.8.0.5"), now) {
		t.Fatalf("exempt private IP must never be banned")
	}

	// Public IP: emits 5 lines, suppresses 6th & 7th, then emits suppressed=2 on next window.
	pubAddr := &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 44444}
	mu.Lock()
	logs = nil
	mu.Unlock()

	for i := 0; i < 7; i++ {
		RecordAuthFail("vless-in", "vless", pubAddr, "bad_uuid")
	}
	if len(logs) != 5 {
		t.Fatalf("expected 5 rate-limited log lines, got %d: %v", len(logs), logs)
	}
	if logs[0] != "[AUTH-FAIL] listener=vless-in proto=vless src=203.0.113.7 reason=bad_uuid" {
		t.Fatalf("unexpected log format: %s", logs[0])
	}
	if !guard.IsBanned(netip.MustParseAddr("203.0.113.7"), now) {
		t.Fatalf("expected public IP to be banned after >=3 failures")
	}

	// Advance past 10s log window.
	mu.Lock()
	now = now.Add(11 * time.Second)
	mu.Unlock()
	RecordAuthFail("vless-in", "vless", pubAddr, "bad_uuid")
	if len(logs) != 6 || !strings.Contains(logs[5], "suppressed=2") {
		t.Fatalf("expected suppressed=2 on next window, got: %v", logs)
	}

	// Fallback logs separately and does not ban a fresh public IP.
	fbAddr := &net.TCPAddr{IP: net.ParseIP("203.0.113.8"), Port: 55555}
	for i := 0; i < 5; i++ {
		RecordFallback("vless-in", "reality", fbAddr)
	}
	if guard.IsBanned(netip.MustParseAddr("203.0.113.8"), now) {
		t.Fatalf("fallback must not trigger auth-fail cooldown")
	}
	if logs[6] != "[FALLBACK] listener=vless-in proto=reality src=203.0.113.8" {
		t.Fatalf("unexpected fallback log format: %s", logs[6])
	}
}

type stubListenConfig struct {
	l net.Listener
}

func (s stubListenConfig) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	return s.l, nil
}
func (s stubListenConfig) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	return nil, nil
}

type fakeConn struct {
	net.Conn
	remote   net.Addr
	closed   atomic.Bool
	closedCh chan struct{}
	once     sync.Once
}

func newFakeConn(ip string, port int) *fakeConn {
	return &fakeConn{
		remote:   &net.TCPAddr{IP: net.ParseIP(ip), Port: port},
		closedCh: make(chan struct{}),
	}
}

func (c *fakeConn) RemoteAddr() net.Addr { return c.remote }
func (c *fakeConn) Close() error {
	c.closed.Store(true)
	c.once.Do(func() { close(c.closedCh) })
	return nil
}

type fakeListener struct {
	conns  []*fakeConn
	errs   []error
	idx    atomic.Int64
	errIdx int
	closed chan struct{}
	once   sync.Once
}

func newFakeListener(conns ...*fakeConn) *fakeListener {
	return &fakeListener{conns: conns, closed: make(chan struct{})}
}

func (l *fakeListener) Accept() (net.Conn, error) {
	if l.errIdx < len(l.errs) {
		err := l.errs[l.errIdx]
		l.errIdx++
		return nil, err
	}
	if i := int(l.idx.Load()); i < len(l.conns) {
		c := l.conns[i]
		l.idx.Add(1)
		return c, nil
	}
	<-l.closed
	return nil, net.ErrClosed
}
func (l *fakeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}
func (l *fakeListener) Addr() net.Addr { return &net.TCPAddr{} }

func TestCooldownListenerDropsBannedAndAllowsOthers(t *testing.T) {
	fl := newFakeListener()

	wrapped := WrapListenConfig(stubListenConfig{l: fl}, "test-ban-listener", false, nil, 2, 60, 900)
	l, err := wrapped.Listen(context.Background(), "tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("Listen error: %v", err)
	}
	guard := LookupCooldownGuard("test-ban-listener")
	if guard == nil {
		t.Fatalf("expected guard registered after Listen")
	}
	now := time.Now()
	guard.RecordFailure(netip.MustParseAddr("203.0.113.99"), now)
	guard.RecordFailure(netip.MustParseAddr("203.0.113.99"), now)

	// Closing listener must unregister guard.
	_ = l.Close()
	if LookupCooldownGuard("test-ban-listener") != nil {
		t.Fatalf("expected guard unregistered after Close")
	}

	banned := newFakeConn("203.0.113.99", 1000)
	allowed := newFakeConn("203.0.113.100", 1001)
	fl2 := newFakeListener(banned, allowed)
	wrapped2 := WrapListenConfig(stubListenConfig{l: fl2}, "test-ban-listener", false, nil, 2, 60, 900)
	wc := wrapped2.(*wrappedListenConfig)
	wc.guard.RecordFailure(netip.MustParseAddr("203.0.113.99"), now)
	wc.guard.RecordFailure(netip.MustParseAddr("203.0.113.99"), now)

	l2, err := wrapped2.Listen(context.Background(), "tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("Listen error: %v", err)
	}
	defer l2.Close()

	conn, err := l2.Accept()
	if err != nil {
		t.Fatalf("Accept error: %v", err)
	}
	if conn != allowed {
		t.Fatalf("expected allowed connection to be returned")
	}
	// Wait with bounded deadline for async worker to finish closing banned conn.
	select {
	case <-banned.closedCh:
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("expected banned connection to be closed within 500ms")
	}
}

func TestAsyncAcceptListenerTransientErrorBackoff(t *testing.T) {
	validConn := newFakeConn("203.0.113.11", 2000)
	fl := newFakeListener(validConn)
	fl.errs = []error{errors.New("transient EMFILE"), errors.New("transient ENFILE")}

	al := newAsyncAcceptListener(fl, "test-transient", false, nil)
	defer al.Close()

	conn, err := al.Accept()
	if err != nil {
		t.Fatalf("expected Accept to recover after transient errors, got %v", err)
	}
	if conn != validConn {
		t.Fatalf("expected validConn after transient errors")
	}
}

func TestAsyncAcceptListenerCloseNoLeak(t *testing.T) {
	const count = 16
	conns := make([]*fakeConn, count)
	for i := 0; i < count; i++ {
		conns[i] = newFakeConn("203.0.113.50", 3000+i)
	}
	fl := newFakeListener(conns...)
	al := newAsyncAcceptListener(fl, "test-close-leak", false, nil)

	// Give pump a brief moment to accept and enqueue/spawn workers, then close concurrently.
	time.Sleep(5 * time.Millisecond)
	_ = al.Close()

	// Every accepted connection must eventually be closed (zero leaked conns in channel).
	acceptedCount := int(fl.idx.Load())
	deadline := time.After(500 * time.Millisecond)
	for i := 0; i < acceptedCount; i++ {
		c := conns[i]
		select {
		case <-c.closedCh:
		case <-deadline:
			t.Fatalf("conn %d was accepted by pump but leaked on Close()", i)
		}
	}
}

type realListenConfig struct{}

func (realListenConfig) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	return (&net.ListenConfig{}).Listen(ctx, network, address)
}
func (realListenConfig) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	return (&net.ListenConfig{}).ListenPacket(ctx, network, address)
}

func TestProxyProtocolTrustedPolicyAndNonBlockingAccept(t *testing.T) {
	if _, err := ParseTrustedPrefixes([]string{"not-a-cidr"}); err == nil {
		t.Fatalf("expected error on invalid CIDR")
	}

	// 1. Untrusted SILENT peer rejected immediately (<< ReadHeaderTimeout): only trust 10.0.0.0/8, connect from 127.0.0.1.
	lcUntrusted := WrapListenConfig(realListenConfig{}, "pp-untrusted", true, []string{"10.0.0.0/8"}, 0, 0, 0)
	wcUntrusted := lcUntrusted.(*wrappedListenConfig)
	wcUntrusted.readHeaderTimeout = 2 * time.Second
	lUntrusted, err := lcUntrusted.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer lUntrusted.Close()

	c1, err := net.Dial("tcp", lUntrusted.Addr().String())
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer c1.Close()
	// Send NOTHING: silent untrusted peer must be closed immediately, not held until 2s timeout.
	startReject := time.Now()
	_ = c1.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 16)
	if _, err := c1.Read(buf); err == nil {
		t.Fatalf("expected silent untrusted peer connection to be closed")
	}
	if elapsed := time.Since(startReject); elapsed > 250*time.Millisecond {
		t.Fatalf("silent untrusted peer took too long to reject (%v)", elapsed)
	}

	// 2. Trusted peer: stalled client does NOT block valid client in Accept().
	lcTrusted := WrapListenConfig(realListenConfig{}, "pp-trusted", true, []string{"127.0.0.1/32"}, 0, 0, 0)
	wc := lcTrusted.(*wrappedListenConfig)
	wc.readHeaderTimeout = 400 * time.Millisecond

	lTrusted, err := lcTrusted.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer lTrusted.Close()

	// Stalled client connects and sends nothing.
	stalled, err := net.Dial("tcp", lTrusted.Addr().String())
	if err != nil {
		t.Fatalf("Dial stalled failed: %v", err)
	}
	defer stalled.Close()

	// Valid client connects right after and sends a valid PROXY v1 header.
	valid, err := net.Dial("tcp", lTrusted.Addr().String())
	if err != nil {
		t.Fatalf("Dial valid failed: %v", err)
	}
	defer valid.Close()
	_, err = valid.Write([]byte("PROXY TCP4 203.0.113.55 127.0.0.1 54321 443\r\n"))
	if err != nil {
		t.Fatalf("Write PROXY header failed: %v", err)
	}

	start := time.Now()
	accepted, err := lTrusted.Accept()
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Accept failed: %v", err)
	}
	defer accepted.Close()

	if elapsed > 250*time.Millisecond {
		t.Fatalf("Accept was blocked by stalled peer (took %v)", elapsed)
	}
	if got := ExtractIP(accepted.RemoteAddr()).String(); got != "203.0.113.55" {
		t.Fatalf("expected spoofed/proxied client IP 203.0.113.55, got %s", got)
	}
}

type stubPacketConn struct {
	C.PacketConn
	writes int
}

func (s *stubPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	s.writes++
	return len(b), nil
}

func TestDestinationGuardCheckDialAndUDP(t *testing.T) {
	// Misconfiguration errors.
	if _, err := NewDestinationGuard(false, []string{"10.0.1.0/24"}); err == nil {
		t.Fatalf("expected error when allowed-private set with deny-private=false")
	}
	if _, err := NewDestinationGuard(true, []string{"bad-cidr"}); err == nil {
		t.Fatalf("expected error on invalid allowed-private CIDR")
	}
	if g, err := NewDestinationGuard(false, nil); err != nil || g != nil {
		t.Fatalf("expected nil guard when disabled, got (%v, %v)", g, err)
	}

	guard, err := NewDestinationGuard(true, []string{"10.0.1.0/24", "10.8.0.0/16"})
	if err != nil {
		t.Fatalf("NewDestinationGuard failed: %v", err)
	}

	allowed := []string{
		"10.0.1.42",
		"10.8.12.34",
		"1.1.1.1",
		"2606:4700:4700::1111",
		"::ffff:10.0.1.5",
	}
	for _, s := range allowed {
		if err := guard.CheckAddr(netip.MustParseAddr(s)); err != nil {
			t.Fatalf("expected %s to be allowed, got %v", s, err)
		}
	}

	blocked := []string{
		"127.0.0.1",
		"::1",
		"::ffff:127.0.0.1",
		"172.18.0.2",
		"100.64.0.1",
		"198.18.0.5",
		"10.0.2.1",
		"192.168.1.1",
		"169.254.169.254",
		"0.0.0.0",
		"224.0.0.1",
		"fc00::1",
		"fe80::1",
		"2001:db8::1",
		"64:ff9b::1.1.1.1",
	}
	for _, s := range blocked {
		if err := guard.CheckAddr(netip.MustParseAddr(s)); !errors.Is(err, ErrDestinationDenied) {
			t.Fatalf("expected %s to be denied with ErrDestinationDenied, got %v", s, err)
		}
	}

	// Real TCP dial to local 127.0.0.1 listener must be blocked by Control before connect(2).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer ln.Close()

	d := &net.Dialer{Control: guard.Control, Timeout: time.Second}
	conn, err := d.Dial("tcp", ln.Addr().String())
	if conn != nil {
		_ = conn.Close()
	}
	if !errors.Is(err, ErrDestinationDenied) {
		t.Fatalf("expected TCP dial to 127.0.0.1 to fail with ErrDestinationDenied, got %v", err)
	}

	// Wrapped UDP PacketConn blocks denied destinations and allows allowlisted/public ones.
	rawPC := &stubPacketConn{}
	pc := guard.WrapPacketConn(rawPC)
	if _, err := pc.WriteTo([]byte("hi"), &net.UDPAddr{IP: net.ParseIP("172.18.0.2"), Port: 53}); !errors.Is(err, ErrDestinationDenied) {
		t.Fatalf("expected UDP WriteTo 172.18.0.2 to fail with ErrDestinationDenied, got %v", err)
	}
	if _, err := pc.WriteTo([]byte("hi"), &net.UDPAddr{IP: net.ParseIP("10.0.1.10"), Port: 53}); err != nil {
		t.Fatalf("expected UDP WriteTo 10.0.1.10 to succeed, got %v", err)
	}
	if rawPC.writes != 1 {
		t.Fatalf("expected exactly 1 underlying UDP write, got %d", rawPC.writes)
	}
}
