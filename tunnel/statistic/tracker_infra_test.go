package statistic

import (
	"net"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/buf"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/internal/infra"
)

type stubConn struct {
	net.Conn
	chains C.Chain
}

func (c *stubConn) Chains() C.Chain                { return c.chains }
func (c *stubConn) AppendToChains(C.ProxyAdapter)  {}
func (c *stubConn) ProviderChains() C.Chain        { return nil }
func (c *stubConn) AppendToProviderChains(string)  {}
func (c *stubConn) RemoteDestination() string      { return "1.1.1.1:443" }
func (c *stubConn) Close() error                   { return nil }
func (c *stubConn) Read(b []byte) (int, error)     { return 0, nil }
func (c *stubConn) Write(b []byte) (int, error)    { return len(b), nil }
func (c *stubConn) ReadBuffer(*buf.Buffer) error   { return nil }
func (c *stubConn) WriteBuffer(*buf.Buffer) error  { return nil }

func TestTCPTrackerSkipsInternalAndNestedConnections(t *testing.T) {
	m := &Manager{}

	// 1. Nested leg (pushToManager == false) must NOT attach infraHandle.
	nested := NewTCPTracker(&stubConn{chains: C.Chain{"nested-ob"}}, m, &C.Metadata{Type: C.VLESS}, nil, 100, 200, false)
	if nested.infraHandle != nil {
		t.Fatalf("expected nil infraHandle when pushToManager=false")
	}
	_ = nested.Close()

	// 2. Internal connection (Type == C.INNER) must NOT attach infraHandle.
	inner := NewTCPTracker(&stubConn{chains: C.Chain{"inner-ob"}}, m, &C.Metadata{Type: C.INNER}, nil, 100, 200, true)
	if inner.infraHandle != nil {
		t.Fatalf("expected nil infraHandle for C.INNER metadata")
	}
	_ = inner.Close()

	// 3. Normal connection (pushToManager == true, Type != C.INNER) DOES attach infraHandle.
	normal := NewTCPTracker(&stubConn{chains: C.Chain{"normal-ob-test"}}, m, &C.Metadata{Type: C.VLESS}, nil, 10, 20, true)
	if normal.infraHandle == nil {
		t.Fatalf("expected non-nil infraHandle for normal connection")
	}
	_ = normal.Close()

	snap := infra.DefaultTraffic.Snapshot(time.Now())
	if _, exists := snap.Outbounds["nested-ob"]; exists {
		t.Fatalf("nested-ob should not be recorded in infra traffic")
	}
	if _, exists := snap.Outbounds["inner-ob"]; exists {
		t.Fatalf("inner-ob should not be recorded in infra traffic")
	}
	if ob := snap.Outbounds["normal-ob-test"]; ob == nil || ob.UploadBytes != 10 || ob.DownloadBytes != 20 {
		t.Fatalf("expected normal-ob-test recorded with 10/20 bytes, got %+v", ob)
	}
}
