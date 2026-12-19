package infra

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	proxyproto "github.com/pires/go-proxyproto"
)

const (
	auditMaxKeys            = 4096
	auditWindow             = 10 * time.Second
	auditMaxPerWindow       = 5
	cooldownMaxIPs          = 4096
	defaultBanWindow        = 60 * time.Second
	defaultBanDuration      = 900 * time.Second
	proxyProtoTimeout       = 5 * time.Second
	maxAuditTokenLength     = 64
	maxConcurrentHandshakes = 64
)

var (
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

	defaultTrustedProxyPrefixes = []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("fc00::/7"),
	}

	// ErrDestinationDenied is returned when a destination IP is blocked by DestinationGuard.
	ErrDestinationDenied = errors.New("destination address denied by private-IP guard")

	blockedSpecialPrefixes = []netip.Prefix{
		// IPv4 non-public / special-use ranges
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),
		// IPv6 non-public / special-use ranges
		netip.MustParsePrefix("::/128"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
		netip.MustParsePrefix("100::/64"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("ff00::/8"),
	}

	auditMu      sync.Mutex
	auditNowFn   = time.Now
	auditLogFn   = log.Warnln
	auditLimiter = newAuditRateLimiter()

	guardMu       sync.RWMutex
	guardRegistry = make(map[string]*CooldownGuard)
)

// ParseTrustedPrefixes parses CIDR strings (or single IP addresses) into netip.Prefixes.
// When cidrs is empty, it returns the default loopback + RFC1918 + ULA trusted set.
func ParseTrustedPrefixes(cidrs []string) ([]netip.Prefix, error) {
	if len(cidrs) == 0 {
		out := make([]netip.Prefix, len(defaultTrustedProxyPrefixes))
		copy(out, defaultTrustedProxyPrefixes)
		return out, nil
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		s := strings.TrimSpace(raw)
		if s == "" {
			return nil, fmt.Errorf("empty proxy-protocol-trusted entry")
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("invalid proxy-protocol-trusted CIDR %q: %w", s, err)
			}
			out = append(out, p)
		} else {
			ip, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("invalid proxy-protocol-trusted IP %q: %w", s, err)
			}
			ip = ip.Unmap()
			out = append(out, netip.PrefixFrom(ip, ip.BitLen()))
		}
	}
	return out, nil
}

func ipInPrefixes(ip netip.Addr, prefixes []netip.Prefix) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return false
	}
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// ExtractIP extracts a normalized (unmapped) netip.Addr from a net.Addr.
func ExtractIP(addr net.Addr) netip.Addr {
	if addr == nil {
		return netip.Addr{}
	}
	switch a := addr.(type) {
	case *net.TCPAddr:
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			return ip.Unmap()
		}
	case *net.UDPAddr:
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			return ip.Unmap()
		}
	}
	raw := addr.String()
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	if ip, err := netip.ParseAddr(raw); err == nil {
		return ip.Unmap()
	}
	return netip.Addr{}
}

// IsExemptAddr reports whether an IP is invalid, loopback, private (RFC1918/ULA),
// link-local, or CGNAT (100.64.0.0/10). Exempt IPs are never banned by cooldown.
func IsExemptAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return true
	}
	return ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		cgnatPrefix.Contains(ip)
}

// SanitizeToken restricts an audit log field to safe ASCII characters [A-Za-z0-9_.-].
func SanitizeToken(s string) string {
	if s == "" {
		return "unknown"
	}
	var b strings.Builder
	limit := len(s)
	if limit > maxAuditTokenLength {
		limit = maxAuditTokenLength
	}
	b.Grow(limit)
	for i := 0; i < limit; i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '_' || c == '.' || c == '-' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

// ListenerNameFromAdditions extracts the inbound listener name from additions.
func ListenerNameFromAdditions(additions ...inbound.Addition) string {
	var md C.Metadata
	inbound.ApplyAdditions(&md, additions...)
	return md.InName
}

type auditKey struct {
	kind     string
	listener string
	ip       netip.Addr
}

type auditEntry struct {
	windowStart time.Time
	count       int
	suppressed  int
}

type auditRateLimiter struct {
	mu      sync.Mutex
	entries map[auditKey]*auditEntry
}

func newAuditRateLimiter() *auditRateLimiter {
	return &auditRateLimiter{
		entries: make(map[auditKey]*auditEntry),
	}
}

func (l *auditRateLimiter) allow(key auditKey, now time.Time) (allowed bool, prevSuppressed int) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if e, ok := l.entries[key]; ok {
		if now.Sub(e.windowStart) >= auditWindow {
			prevSuppressed = e.suppressed
			e.windowStart = now
			e.count = 1
			e.suppressed = 0
			return true, prevSuppressed
		}
		if e.count < auditMaxPerWindow {
			e.count++
			return true, 0
		}
		e.suppressed++
		return false, 0
	}

	if len(l.entries) >= auditMaxKeys {
		l.evictLocked(now)
	}
	l.entries[key] = &auditEntry{
		windowStart: now,
		count:       1,
	}
	return true, 0
}

func (l *auditRateLimiter) evictLocked(now time.Time) {
	for k, e := range l.entries {
		if now.Sub(e.windowStart) >= auditWindow {
			delete(l.entries, k)
		}
	}
	if len(l.entries) < auditMaxKeys {
		return
	}
	var oldestKey auditKey
	var oldestTime time.Time
	first := true
	for k, e := range l.entries {
		if first || e.windowStart.Before(oldestTime) {
			oldestKey = k
			oldestTime = e.windowStart
			first = false
		}
	}
	if !first {
		delete(l.entries, oldestKey)
	}
}

func (l *auditRateLimiter) reset() {
	l.mu.Lock()
	l.entries = make(map[auditKey]*auditEntry)
	l.mu.Unlock()
}

// RecordAuthEvent emits a rate-limited [AUTH-FAIL] warning log and, when countForBan
// is true, feeds the listener's CooldownGuard (for non-exempt public IPs).
func RecordAuthEvent(listenerName, proto string, remote net.Addr, reason string, countForBan bool) {
	ip := ExtractIP(remote)
	if !ip.IsValid() || ip.IsLoopback() {
		return
	}

	now := auditNow()
	if countForBan && !IsExemptAddr(ip) {
		if g := LookupCooldownGuard(listenerName); g != nil {
			g.RecordFailure(ip, now)
		}
	}

	lName := SanitizeToken(listenerName)
	pName := SanitizeToken(proto)
	rName := SanitizeToken(reason)

	allowed, suppressed := auditLimiter.allow(auditKey{
		kind:     "auth",
		listener: lName,
		ip:       ip,
	}, now)
	if !allowed {
		return
	}

	logFn := getAuditLogFn()
	if suppressed > 0 {
		logFn("[AUTH-FAIL] listener=%s proto=%s src=%s reason=%s suppressed=%d", lName, pName, ip.String(), rName, suppressed)
	} else {
		logFn("[AUTH-FAIL] listener=%s proto=%s src=%s reason=%s", lName, pName, ip.String(), rName)
	}
}

// RecordAuthFail records a confirmed credential/authentication failure (counts toward CooldownGuard).
func RecordAuthFail(listenerName, proto string, remote net.Addr, reason string) {
	RecordAuthEvent(listenerName, proto, remote, reason, true)
}

// RecordFallback emits a rate-limited [FALLBACK] warning log without triggering
// the auth-fail CooldownGuard.
func RecordFallback(listenerName, proto string, remote net.Addr) {
	ip := ExtractIP(remote)
	if !ip.IsValid() || ip.IsLoopback() {
		return
	}

	now := auditNow()
	lName := SanitizeToken(listenerName)
	pName := SanitizeToken(proto)

	allowed, suppressed := auditLimiter.allow(auditKey{
		kind:     "fallback",
		listener: lName,
		ip:       ip,
	}, now)
	if !allowed {
		return
	}

	logFn := getAuditLogFn()
	if suppressed > 0 {
		logFn("[FALLBACK] listener=%s proto=%s src=%s suppressed=%d", lName, pName, ip.String(), suppressed)
	} else {
		logFn("[FALLBACK] listener=%s proto=%s src=%s", lName, pName, ip.String())
	}
}

type cooldownEntry struct {
	fails       []time.Time
	bannedUntil time.Time
	lastSeen    time.Time
}

// CooldownGuard tracks repeated auth failures per public IP and temporarily rejects
// connections at Accept() once the threshold is reached.
type CooldownGuard struct {
	failures int
	window   time.Duration
	duration time.Duration

	mu      sync.Mutex
	entries map[netip.Addr]*cooldownEntry
}

// NewCooldownGuard constructs a bounded in-memory CooldownGuard.
func NewCooldownGuard(failures int, window, duration time.Duration) *CooldownGuard {
	if window <= 0 {
		window = defaultBanWindow
	}
	if duration <= 0 {
		duration = defaultBanDuration
	}
	return &CooldownGuard{
		failures: failures,
		window:   window,
		duration: duration,
		entries:  make(map[netip.Addr]*cooldownEntry),
	}
}

// RecordFailure records an authentication failure for ip at time now.
func (g *CooldownGuard) RecordFailure(ip netip.Addr, now time.Time) {
	if g == nil || g.failures <= 0 {
		return
	}
	ip = ip.Unmap()
	if IsExemptAddr(ip) {
		return
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	e, ok := g.entries[ip]
	if !ok {
		if len(g.entries) >= cooldownMaxIPs {
			g.evictLocked(now)
		}
		e = &cooldownEntry{}
		g.entries[ip] = e
	}

	e.lastSeen = now
	cutoff := now.Add(-g.window)
	kept := e.fails[:0]
	for _, ts := range e.fails {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	e.fails = kept

	if len(e.fails) >= g.failures {
		e.bannedUntil = now.Add(g.duration)
		e.fails = e.fails[:0]
	}
}

// IsBanned reports whether ip is currently banned at time now.
func (g *CooldownGuard) IsBanned(ip netip.Addr, now time.Time) bool {
	if g == nil || g.failures <= 0 {
		return false
	}
	ip = ip.Unmap()
	if IsExemptAddr(ip) {
		return false
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	e, ok := g.entries[ip]
	if !ok {
		return false
	}
	return now.Before(e.bannedUntil)
}

func (g *CooldownGuard) evictLocked(now time.Time) {
	cutoff := now.Add(-g.window)
	for ip, e := range g.entries {
		if !now.Before(e.bannedUntil) && e.lastSeen.Before(cutoff) {
			delete(g.entries, ip)
		}
	}
	if len(g.entries) < cooldownMaxIPs {
		return
	}
	var oldestIP netip.Addr
	var oldestTime time.Time
	first := true
	for ip, e := range g.entries {
		if first || e.lastSeen.Before(oldestTime) {
			oldestIP = ip
			oldestTime = e.lastSeen
			first = false
		}
	}
	if !first {
		delete(g.entries, oldestIP)
	}
}

// RegisterCooldownGuard associates (or removes when guard == nil) a CooldownGuard for listenerName.
func RegisterCooldownGuard(listenerName string, guard *CooldownGuard) {
	if listenerName == "" {
		return
	}
	guardMu.Lock()
	if guard == nil {
		delete(guardRegistry, listenerName)
	} else {
		guardRegistry[listenerName] = guard
	}
	guardMu.Unlock()
}

// UnregisterCooldownGuard removes guard from listenerName only if it is still the active guard.
func UnregisterCooldownGuard(listenerName string, guard *CooldownGuard) {
	if listenerName == "" || guard == nil {
		return
	}
	guardMu.Lock()
	if guardRegistry[listenerName] == guard {
		delete(guardRegistry, listenerName)
	}
	guardMu.Unlock()
}

// LookupCooldownGuard returns the CooldownGuard registered for listenerName, or nil.
func LookupCooldownGuard(listenerName string) *CooldownGuard {
	if listenerName == "" {
		return nil
	}
	guardMu.RLock()
	g := guardRegistry[listenerName]
	guardMu.RUnlock()
	return g
}

type wrappedListenConfig struct {
	base                 C.InboundListenConfig
	listenerName         string
	proxyProtocol        bool
	proxyProtocolTrusted []string
	guard                *CooldownGuard
	readHeaderTimeout    time.Duration
}

// WrapListenConfig decorates base with optional PROXY protocol v1/v2 parsing (with
// strict trusted-peer enforcement and non-blocking async handshake) and optional
// in-memory CooldownGuard enforcement at Accept().
func WrapListenConfig(base C.InboundListenConfig, listenerName string, proxyProtocol bool, proxyProtocolTrusted []string, banFailures, banWindowSec, banDurationSec int) C.InboundListenConfig {
	var guard *CooldownGuard
	if banFailures > 0 {
		guard = NewCooldownGuard(
			banFailures,
			time.Duration(banWindowSec)*time.Second,
			time.Duration(banDurationSec)*time.Second,
		)
	}

	if !proxyProtocol && guard == nil {
		return base
	}
	return &wrappedListenConfig{
		base:                 base,
		listenerName:         listenerName,
		proxyProtocol:        proxyProtocol,
		proxyProtocolTrusted: proxyProtocolTrusted,
		guard:                guard,
		readHeaderTimeout:    proxyProtoTimeout,
	}
}

func (w *wrappedListenConfig) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	var trustedPrefixes []netip.Prefix
	if w.proxyProtocol {
		var err error
		trustedPrefixes, err = ParseTrustedPrefixes(w.proxyProtocolTrusted)
		if err != nil {
			return nil, err
		}
	}

	l, err := w.base.Listen(ctx, network, address)
	if err != nil {
		return nil, err
	}

	if w.guard != nil {
		RegisterCooldownGuard(w.listenerName, w.guard)
	}

	if w.proxyProtocol {
		timeout := w.readHeaderTimeout
		if timeout <= 0 {
			timeout = proxyProtoTimeout
		}
		l = &proxyproto.Listener{
			Listener:          l,
			ReadHeaderTimeout: timeout,
			ConnPolicy: func(opts proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) {
				if ipInPrefixes(ExtractIP(opts.Upstream), trustedPrefixes) {
					return proxyproto.REQUIRE, nil
				}
				return proxyproto.REJECT, proxyproto.ErrInvalidUpstream
			},
		}
	}

	return newAsyncAcceptListener(l, w.listenerName, w.proxyProtocol, w.guard), nil
}

func (w *wrappedListenConfig) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	return w.base.ListenPacket(ctx, network, address)
}

type acceptResult struct {
	conn net.Conn
	err  error
}

type asyncAcceptListener struct {
	base          net.Listener
	listenerName  string
	proxyProtocol bool
	guard         *CooldownGuard

	accepted  chan acceptResult
	done      chan struct{}
	sem       chan struct{}
	mu        sync.Mutex
	closed    bool
	closeOnce sync.Once
}

func newAsyncAcceptListener(base net.Listener, listenerName string, proxyProtocol bool, guard *CooldownGuard) *asyncAcceptListener {
	al := &asyncAcceptListener{
		base:          base,
		listenerName:  listenerName,
		proxyProtocol: proxyProtocol,
		guard:         guard,
		accepted:      make(chan acceptResult, maxConcurrentHandshakes),
		done:          make(chan struct{}),
		sem:           make(chan struct{}, maxConcurrentHandshakes),
	}
	go al.pump()
	return al
}

func (al *asyncAcceptListener) isClosed() bool {
	al.mu.Lock()
	closed := al.closed
	al.mu.Unlock()
	return closed
}

func (al *asyncAcceptListener) pump() {
	const (
		minBackoff = 5 * time.Millisecond
		maxBackoff = 500 * time.Millisecond
	)
	backoff := minBackoff

	for {
		conn, err := al.base.Accept()
		if err != nil {
			if al.isClosed() || errors.Is(err, net.ErrClosed) {
				return
			}
			// Untrusted PROXY protocol peers are rejected immediately without backoff.
			if errors.Is(err, proxyproto.ErrInvalidUpstream) {
				continue
			}
			timer := time.NewTimer(backoff)
			select {
			case <-al.done:
				timer.Stop()
				return
			case <-timer.C:
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			continue
		}
		backoff = minBackoff

		// Acquire a bounded handshake worker slot without blocking shutdown.
		select {
		case al.sem <- struct{}{}:
		case <-al.done:
			_ = conn.Close()
			return
		}

		go al.handleAccepted(conn)
	}
}

func (al *asyncAcceptListener) handleAccepted(conn net.Conn) {
	defer func() { <-al.sem }()

	if al.proxyProtocol {
		if pconn, ok := conn.(*proxyproto.Conn); ok {
			// Force PROXY header read with ReadHeaderTimeout; under REQUIRE policy,
			// missing/malformed/timed-out headers return nil.
			if pconn.ProxyHeader() == nil {
				_ = conn.Close()
				return
			}
		}
	}

	if al.guard != nil {
		ip := ExtractIP(conn.RemoteAddr())
		if !IsExemptAddr(ip) && al.guard.IsBanned(ip, auditNow()) {
			_ = conn.Close()
			return
		}
	}

	al.enqueue(conn)
}

func (al *asyncAcceptListener) enqueue(conn net.Conn) {
	al.mu.Lock()
	if al.closed {
		al.mu.Unlock()
		_ = conn.Close()
		return
	}
	select {
	case al.accepted <- acceptResult{conn: conn}:
		al.mu.Unlock()
		return
	default:
	}
	al.mu.Unlock()

	select {
	case al.accepted <- acceptResult{conn: conn}:
		al.mu.Lock()
		if al.closed {
			al.drainLocked()
		}
		al.mu.Unlock()
	case <-al.done:
		_ = conn.Close()
	}
}

func (al *asyncAcceptListener) drainLocked() {
	for {
		select {
		case res := <-al.accepted:
			if res.conn != nil {
				_ = res.conn.Close()
			}
		default:
			return
		}
	}
}

func (al *asyncAcceptListener) Accept() (net.Conn, error) {
	select {
	case res := <-al.accepted:
		if res.conn != nil && al.isClosed() {
			_ = res.conn.Close()
			return nil, net.ErrClosed
		}
		return res.conn, res.err
	case <-al.done:
		return nil, net.ErrClosed
	}
}

func (al *asyncAcceptListener) Close() error {
	var err error
	al.closeOnce.Do(func() {
		al.mu.Lock()
		al.closed = true
		close(al.done)
		al.drainLocked()
		al.mu.Unlock()
		UnregisterCooldownGuard(al.listenerName, al.guard)
		err = al.base.Close()
	})
	return err
}

func (al *asyncAcceptListener) Addr() net.Addr {
	return al.base.Addr()
}

func auditNow() time.Time {
	auditMu.Lock()
	fn := auditNowFn
	auditMu.Unlock()
	return fn()
}

func getAuditLogFn() func(string, ...any) {
	auditMu.Lock()
	fn := auditLogFn
	auditMu.Unlock()
	return fn
}

// DestinationGuard enforces dial-time SSRF protection by blocking non-public
// destination IPs except those explicitly listed in allowed-private CIDRs.
type DestinationGuard struct {
	allowed []netip.Prefix
}

// NewDestinationGuard validates deny-private / allowed-private options and returns
// a DestinationGuard, or nil when denyPrivate is false and allowedPrivate is empty.
func NewDestinationGuard(denyPrivate bool, allowedPrivate []string) (*DestinationGuard, error) {
	if !denyPrivate {
		if len(allowedPrivate) > 0 {
			return nil, errors.New("allowed-private requires deny-private: true")
		}
		return nil, nil
	}
	allowed := make([]netip.Prefix, 0, len(allowedPrivate))
	for _, raw := range allowedPrivate {
		s := strings.TrimSpace(raw)
		if s == "" {
			return nil, errors.New("empty allowed-private entry")
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("invalid allowed-private CIDR %q: %w", s, err)
			}
			allowed = append(allowed, p)
		} else {
			ip, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("invalid allowed-private IP %q: %w", s, err)
			}
			ip = ip.Unmap()
			allowed = append(allowed, netip.PrefixFrom(ip, ip.BitLen()))
		}
	}
	return &DestinationGuard{allowed: allowed}, nil
}

// CheckAddr validates addr against the destination guard policy.
func (g *DestinationGuard) CheckAddr(addr netip.Addr) error {
	if g == nil {
		return nil
	}
	addr = addr.Unmap()
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid address", ErrDestinationDenied)
	}
	if ipInPrefixes(addr, g.allowed) {
		return nil
	}
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || ipInPrefixes(addr, blockedSpecialPrefixes) {
		return fmt.Errorf("%w: %s", ErrDestinationDenied, addr.String())
	}
	return nil
}

// CheckNetAddr extracts an IP from a net.Addr and validates it.
func (g *DestinationGuard) CheckNetAddr(addr net.Addr) error {
	if g == nil {
		return nil
	}
	return g.CheckAddr(ExtractIP(addr))
}

// Control implements net.Dialer.Control for zero-TOCTOU TCP dial-time enforcement.
func (g *DestinationGuard) Control(network, address string, _ syscall.RawConn) error {
	if g == nil {
		return nil
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrDestinationDenied, err)
	}
	return g.CheckAddr(ap.Addr())
}

// WrapPacketConn wraps pc so every WriteTo destination is checked by g.
func (g *DestinationGuard) WrapPacketConn(pc C.PacketConn) C.PacketConn {
	if g == nil {
		return pc
	}
	return &guardedPacketConn{PacketConn: pc, guard: g}
}

type guardedPacketConn struct {
	C.PacketConn
	guard *DestinationGuard
}

func (p *guardedPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if err := p.guard.CheckNetAddr(addr); err != nil {
		return 0, err
	}
	return p.PacketConn.WriteTo(b, addr)
}

func (p *guardedPacketConn) Upstream() any {
	return p.PacketConn
}
