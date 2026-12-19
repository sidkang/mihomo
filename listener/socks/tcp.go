package socks

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/metacubex/mihomo/adapter/inbound"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/auth"
	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/ech"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/internal/infra"
	authStore "github.com/metacubex/mihomo/listener/auth"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/listener/reality"
	"github.com/metacubex/mihomo/ntp"
	"github.com/metacubex/mihomo/transport/socks4"
	"github.com/metacubex/mihomo/transport/socks5"

	"github.com/metacubex/tls"
)

type Listener struct {
	listener  net.Listener
	addr      string
	closed    atomic.Bool
	closeCh   chan struct{}
	closeOnce sync.Once
}

// HandleOptions configures SOCKS5 authentication and UDP ASSOCIATE behavior.
type HandleOptions struct {
	AllowAnonymous bool
	DisableUDP     bool
	ListenConfig   C.InboundListenConfig
	CloseCh        <-chan struct{}
}

// RawAddress implements C.Listener
func (l *Listener) RawAddress() string {
	return l.addr
}

// Address implements C.Listener
func (l *Listener) Address() string {
	return l.listener.Addr().String()
}

// Close implements C.Listener
func (l *Listener) Close() error {
	l.closed.Store(true)
	l.closeOnce.Do(func() {
		if l.closeCh != nil {
			close(l.closeCh)
		}
	})
	return l.listener.Close()
}

func defaultConfig(addr string) LC.AuthServer {
	return LC.AuthServer{Enable: true, Listen: addr, AuthStore: authStore.Default}
}

func New(addr string, tunnel C.Tunnel, additions ...inbound.Addition) (*Listener, error) {
	return NewWithConfig(defaultConfig(addr), inbound.NewListenConfig(), tunnel, additions...)
}

func NewWithConfig(config LC.AuthServer, lc C.InboundListenConfig, tunnel C.Tunnel, additions ...inbound.Addition) (*Listener, error) {
	isDefault := false
	if len(additions) == 0 {
		isDefault = true
		additions = []inbound.Addition{
			inbound.WithInName("DEFAULT-SOCKS"),
			inbound.WithSpecialRules(""),
		}
	}

	l, err := lc.Listen(context.Background(), "tcp", config.Listen)
	if err != nil {
		return nil, err
	}

	tlsConfig := &tls.Config{Time: ntp.Now}
	var realityBuilder *reality.Builder

	if config.Certificate != "" && config.PrivateKey != "" {
		certLoader, err := ca.NewTLSKeyPairLoader(config.Certificate, config.PrivateKey)
		if err != nil {
			return nil, err
		}
		tlsConfig.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return certLoader()
		}

		if config.EchKey != "" {
			err = ech.LoadECHKey(config.EchKey, tlsConfig)
			if err != nil {
				return nil, err
			}
		}
	}
	tlsConfig.ClientAuth = ca.ClientAuthTypeFromString(config.ClientAuthType)
	if len(config.ClientAuthCert) > 0 {
		if tlsConfig.ClientAuth == tls.NoClientCert {
			tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
		}
	}
	if tlsConfig.ClientAuth == tls.VerifyClientCertIfGiven || tlsConfig.ClientAuth == tls.RequireAndVerifyClientCert {
		pool, err := ca.LoadCertificates(config.ClientAuthCert)
		if err != nil {
			return nil, err
		}
		tlsConfig.ClientCAs = pool
	}
	if config.RealityConfig.PrivateKey != "" {
		if tlsConfig.GetCertificate != nil {
			return nil, errors.New("certificate is unavailable in reality")
		}
		if tlsConfig.ClientAuth != tls.NoClientCert {
			return nil, errors.New("client-auth is unavailable in reality")
		}
		config.RealityConfig.ListenerName = infra.ListenerNameFromAdditions(additions...)
		realityBuilder, err = config.RealityConfig.Build(tunnel)
		if err != nil {
			return nil, err
		}
	}

	if realityBuilder != nil {
		l = realityBuilder.NewListener(l)
	} else if tlsConfig.GetCertificate != nil {
		l = tls.NewListener(l, tlsConfig)
	}

	sl := &Listener{
		listener: l,
		addr:     config.Listen,
		closeCh:  make(chan struct{}),
	}
	handleOpts := HandleOptions{
		DisableUDP:   config.DisableUDP,
		ListenConfig: lc,
		CloseCh:      sl.closeCh,
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				if sl.closed.Load() {
					break
				}
				continue
			}
			store := config.AuthStore
			connOpts := handleOpts
			if isDefault || store == authStore.Default { // only apply on default listener
				if !inbound.IsRemoteAddrDisAllowed(c.RemoteAddr()) {
					_ = c.Close()
					continue
				}
				if inbound.SkipAuthRemoteAddr(c.RemoteAddr()) {
					connOpts.AllowAnonymous = true
				}
			}
			go handleSocksWithOptions(c, tunnel, store, connOpts, additions...)
		}
	}()

	return sl, nil
}

func handleSocksWithOptions(conn net.Conn, tunnel C.Tunnel, store auth.AuthStore, opts HandleOptions, additions ...inbound.Addition) {
	bufConn := N.NewBufferedConn(conn)
	head, err := bufConn.Peek(1)
	if err != nil {
		conn.Close()
		return
	}

	switch head[0] {
	case socks4.Version:
		HandleSocks4WithOptions(bufConn, tunnel, store, opts, additions...)
	case socks5.Version:
		HandleSocks5WithOptions(bufConn, tunnel, store, opts, additions...)
	default:
		conn.Close()
	}
}

func HandleSocks4(conn net.Conn, tunnel C.Tunnel, store auth.AuthStore, additions ...inbound.Addition) {
	HandleSocks4WithOptions(conn, tunnel, store, HandleOptions{}, additions...)
}

func HandleSocks4WithOptions(conn net.Conn, tunnel C.Tunnel, store auth.AuthStore, opts HandleOptions, additions ...inbound.Addition) {
	authenticator := store.Authenticator()
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	if opts.CloseCh != nil {
		go func() {
			select {
			case <-opts.CloseCh:
				_ = conn.Close()
			case <-stopWatch:
			}
		}()
	}
	addr, _, user, err := socks4.ServerHandshakeWithOptions(conn, authenticator, opts.AllowAnonymous)
	if err != nil {
		if authenticator != nil && errors.Is(err, socks4.ErrRequestIdentdMismatched) {
			infra.RecordAuthFail(infra.ListenerNameFromAdditions(additions...), "socks4", conn.RemoteAddr(), "bad_auth")
		}
		conn.Close()
		return
	}
	additions = append(additions, inbound.WithInUser(user))
	tunnel.HandleTCPConn(inbound.NewSocket(socks5.ParseAddr(addr), conn, C.SOCKS4, additions...))
}

func HandleSocks5(conn net.Conn, tunnel C.Tunnel, store auth.AuthStore, additions ...inbound.Addition) {
	HandleSocks5WithOptions(conn, tunnel, store, HandleOptions{}, additions...)
}

func HandleSocks5WithOptions(conn net.Conn, tunnel C.Tunnel, store auth.AuthStore, opts HandleOptions, additions ...inbound.Addition) {
	authenticator := store.Authenticator()

	var (
		udpMu   sync.Mutex
		udpPC   net.PacketConn
		udpDone chan struct{}
	)

	stopWatch := make(chan struct{})
	defer close(stopWatch)
	if opts.CloseCh != nil {
		go func() {
			select {
			case <-opts.CloseCh:
				_ = conn.Close()
				udpMu.Lock()
				pc := udpPC
				udpMu.Unlock()
				if pc != nil {
					_ = pc.Close()
				}
			case <-stopWatch:
			}
		}()
	}

	onUDPAssociate := func(user string) (net.Addr, error) {
		if opts.DisableUDP {
			return nil, socks5.ErrCommandNotSupported
		}
		if user == "" {
			return conn.LocalAddr(), nil
		}

		expectedIP := infra.ExtractIP(conn.RemoteAddr())
		if !expectedIP.IsValid() {
			return nil, errors.New("invalid client remote address")
		}

		localIP := "0.0.0.0"
		if ip := infra.ExtractIP(conn.LocalAddr()); ip.IsValid() {
			localIP = ip.String()
		}
		lc := opts.ListenConfig
		if lc == nil {
			lc = inbound.NewListenConfig()
		}
		pc, err := lc.ListenPacket(context.Background(), "udp", net.JoinHostPort(localIP, "0"))
		if err != nil {
			return nil, err
		}

		if opts.CloseCh != nil {
			select {
			case <-opts.CloseCh:
				_ = pc.Close()
				return nil, net.ErrClosed
			default:
			}
		}

		done := make(chan struct{})
		udpMu.Lock()
		udpPC = pc
		udpDone = done
		udpMu.Unlock()

		udpAdditions := append(slices.Clone(additions), inbound.WithInUser(user))
		epc := N.NewEnhancePacketConn(pc)
		go func() {
			defer close(done)
			for {
				data, put, remoteAddr, err := epc.WaitReadFrom()
				if err != nil {
					if put != nil {
						put()
					}
					return
				}
				if infra.ExtractIP(remoteAddr) != expectedIP {
					if put != nil {
						put()
					}
					continue
				}
				handleSocksUDP(pc, tunnel, data, put, remoteAddr, udpAdditions...)
			}
		}()

		return pc.LocalAddr(), nil
	}

	closeUDP := func() {
		udpMu.Lock()
		pc := udpPC
		done := udpDone
		udpPC = nil
		udpDone = nil
		udpMu.Unlock()
		if pc != nil {
			_ = pc.Close()
			if done != nil {
				<-done
			}
		}
	}

	target, command, user, err := socks5.ServerHandshakeWithOptions(conn, authenticator, opts.AllowAnonymous, onUDPAssociate)
	if err != nil {
		closeUDP()
		if authenticator != nil && errors.Is(err, socks5.ErrAuth) {
			infra.RecordAuthFail(infra.ListenerNameFromAdditions(additions...), "socks5", conn.RemoteAddr(), "bad_auth")
		}
		_ = conn.Close()
		return
	}
	if command == socks5.CmdUDPAssociate {
		_, _ = io.Copy(io.Discard, conn)
		_ = conn.Close()
		closeUDP()
		return
	}
	additions = append(additions, inbound.WithInUser(user))
	tunnel.HandleTCPConn(inbound.NewSocket(target, conn, C.SOCKS5, additions...))
}
