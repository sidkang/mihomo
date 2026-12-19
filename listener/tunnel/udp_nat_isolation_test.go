package tunnel_test

import (
	"bytes"
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	listenerTunnel "github.com/metacubex/mihomo/listener/tunnel"
	"github.com/metacubex/mihomo/tunnel"
)

type trackingDirectAdapter struct {
	C.ProxyAdapter
	mu    sync.Mutex
	conns []C.PacketConn
}

func (a *trackingDirectAdapter) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	pc, err := a.ProxyAdapter.ListenPacketContext(ctx, metadata)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.conns = append(a.conns, pc)
	a.mu.Unlock()
	return pc, nil
}

func (a *trackingDirectAdapter) CloseAll() {
	a.mu.Lock()
	conns := append([]C.PacketConn(nil), a.conns...)
	a.conns = nil
	a.mu.Unlock()
	for _, pc := range conns {
		_ = pc.Close()
	}
}

func startUDPEchoServer(t *testing.T, tag string) (*net.UDPConn, string) {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP echo %s: %v", tag, err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 2048)
		for {
			n, raddr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			reply := append([]byte(tag+":"), buf[:n]...)
			_, _ = pc.WriteToUDP(reply, raddr)
		}
	}()
	t.Cleanup(func() {
		_ = pc.Close()
		wg.Wait()
	})
	return pc, pc.LocalAddr().String()
}

func TestSingleClientDualUDPTunnelNATIsolation(t *testing.T) {
	// Save and restore global tunnel state so this test leaves no side effects.
	origStatus := tunnel.Status()
	origProxies := tunnel.Proxies()
	origProviders := tunnel.Providers()

	tracker := &trackingDirectAdapter{ProxyAdapter: outbound.NewDirect()}
	t.Cleanup(func() {
		// Closing tracked outbound PacketConns tears down handleUDPToLocal goroutines
		// and deletes their natTable entries immediately instead of waiting 60s.
		tracker.CloseAll()
		tunnel.UpdateProxies(origProxies, origProviders)
		switch origStatus {
		case tunnel.Suspend:
			tunnel.OnSuspend()
		case tunnel.Inner:
			tunnel.OnInnerLoading()
		case tunnel.Running:
			tunnel.OnRunning()
		}
	})

	tunnel.UpdateProxies(map[string]C.Proxy{"DIRECT": adapter.NewProxy(tracker)}, map[string]P.ProxyProvider{})
	tunnel.OnRunning()

	_, echoAAddr := startUDPEchoServer(t, "ECHO-A")
	_, echoBAddr := startUDPEchoServer(t, "ECHO-B")

	lc := inbound.NewListenConfig()
	tunA, err := listenerTunnel.NewUDP("127.0.0.1:0", echoAAddr, "DIRECT", lc, tunnel.Tunnel, inbound.WithInName("nebula-a"))
	if err != nil {
		t.Fatalf("NewUDP A: %v", err)
	}
	t.Cleanup(func() { _ = tunA.Close() })

	tunB, err := listenerTunnel.NewUDP("127.0.0.1:0", echoBAddr, "DIRECT", lc, tunnel.Tunnel, inbound.WithInName("nebula-b"))
	if err != nil {
		t.Fatalf("NewUDP B: %v", err)
	}
	t.Cleanup(func() { _ = tunB.Close() })

	addrA, err := net.ResolveUDPAddr("udp4", tunA.Address())
	if err != nil {
		t.Fatalf("ResolveUDPAddr A: %v", err)
	}
	addrB, err := net.ResolveUDPAddr("udp4", tunB.Address())
	if err != nil {
		t.Fatalf("ResolveUDPAddr B: %v", err)
	}

	// Single client UDP socket talking concurrently to both tunnel listeners.
	client, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket client: %v", err)
	}
	defer client.Close()

	const rounds = 10
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)

	var sendWG sync.WaitGroup
	// LIFO defer order: cancel() -> sendWG.Wait() -> client.Close().
	defer sendWG.Wait()
	defer cancel()

	sendLoop := func(payload []byte, dst *net.UDPAddr) {
		defer sendWG.Done()
		for i := 0; i < rounds; i++ {
			select {
			case <-ctx.Done():
				return
			default:
			}
			_, _ = client.WriteTo(payload, dst)
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	}

	sendWG.Add(2)
	go sendLoop([]byte("ping-a"), addrA)
	go sendLoop([]byte("ping-b"), addrB)

	gotA, gotB := 0, 0
	buf := make([]byte, 2048)
	for gotA < rounds || gotB < rounds {
		if ctx.Err() != nil {
			t.Fatalf("timed out waiting for UDP replies (gotA=%d, gotB=%d)", gotA, gotB)
		}
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, from, err := client.ReadFrom(buf)
		if err != nil {
			t.Fatalf("ReadFrom failed (gotA=%d, gotB=%d): %v", gotA, gotB, err)
		}
		payload := buf[:n]
		switch from.String() {
		case addrA.String():
			if !bytes.Equal(payload, []byte("ECHO-A:ping-a")) {
				t.Fatalf("cross-talk on tunnel A: from=%s payload=%q", from, payload)
			}
			gotA++
		case addrB.String():
			if !bytes.Equal(payload, []byte("ECHO-B:ping-b")) {
				t.Fatalf("cross-talk on tunnel B: from=%s payload=%q", from, payload)
			}
			gotB++
		default:
			t.Fatalf("unexpected reply source %s (want %s or %s) payload=%q", from, addrA, addrB, payload)
		}
	}
}
