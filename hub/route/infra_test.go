package route

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/adapter/provider"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/internal/infra"
	"github.com/metacubex/mihomo/tunnel"

	"github.com/metacubex/http"
	"github.com/stretchr/testify/require"
)

type testResponseRecorder struct {
	Code   int
	HeaderMap http.Header
	Body   bytes.Buffer
}

func newTestRecorder() *testResponseRecorder {
	return &testResponseRecorder{
		Code:      http.StatusOK,
		HeaderMap: make(http.Header),
	}
}

func (r *testResponseRecorder) Header() http.Header         { return r.HeaderMap }
func (r *testResponseRecorder) WriteHeader(statusCode int)  { r.Code = statusCode }
func (r *testResponseRecorder) Write(b []byte) (int, error) { return r.Body.Write(b) }

type routeTestProxy struct {
	C.Proxy
	name string
}

func (p *routeTestProxy) Name() string { return p.name }

func TestUpdateProxyWeightsEndpoint(t *testing.T) {
	pA := &routeTestProxy{Proxy: adapter.NewProxy(outbound.NewDirect()), name: "relay-a"}
	pB := &routeTestProxy{Proxy: adapter.NewProxy(outbound.NewDirect()), name: "relay-b"}
	reject := adapter.NewProxy(outbound.NewReject())

	pd, err := provider.NewCompatibleProvider("PROXY", []C.Proxy{pA, pB}, nil)
	require.NoError(t, err)

	lbWeighted, err := outboundgroup.NewLoadBalance(
		outboundgroup.GroupCommonOption{Name: "PROXY"},
		outboundgroup.LoadBalanceOption{Strategy: "weighted", Weights: map[string]int{"relay-a": 50, "relay-b": 50}},
		reject,
		[]P.ProxyProvider{pd},
	)
	require.NoError(t, err)

	lbRR, err := outboundgroup.NewLoadBalance(
		outboundgroup.GroupCommonOption{Name: "RR"},
		outboundgroup.LoadBalanceOption{Strategy: "round-robin"},
		reject,
		[]P.ProxyProvider{pd},
	)
	require.NoError(t, err)

	tunnel.UpdateProxies(map[string]C.Proxy{
		"PROXY": adapter.NewProxy(lbWeighted),
		"RR":    adapter.NewProxy(lbRR),
	}, map[string]P.ProxyProvider{"PROXY": pd})

	r := router(false, "", "", Cors{})

	// Valid update -> 204 No Content.
	req, err := http.NewRequest(http.MethodPut, "/proxies/PROXY/weights", bytes.NewBufferString(`{"weights":{"relay-a":75,"relay-b":25}}`))
	require.NoError(t, err)
	rec := newTestRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusNoContent, rec.Code)
	require.Equal(t, map[string]int{"relay-a": 75, "relay-b": 25}, lbWeighted.Weights())

	// Missing weights field -> 400.
	req, _ = http.NewRequest(http.MethodPut, "/proxies/PROXY/weights", bytes.NewBufferString(`{}`))
	rec = newTestRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)

	// Negative weight -> 400.
	req, _ = http.NewRequest(http.MethodPut, "/proxies/PROXY/weights", bytes.NewBufferString(`{"weights":{"relay-a":-1}}`))
	rec = newTestRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)

	// Unknown proxy -> 400.
	req, _ = http.NewRequest(http.MethodPut, "/proxies/PROXY/weights", bytes.NewBufferString(`{"weights":{"ghost":10}}`))
	rec = newTestRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)

	// Non-weighted load-balance -> 400.
	req, _ = http.NewRequest(http.MethodPut, "/proxies/RR/weights", bytes.NewBufferString(`{"weights":{"relay-a":10}}`))
	rec = newTestRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)

	// Nonexistent group -> 404.
	req, _ = http.NewRequest(http.MethodPut, "/proxies/MISSING/weights", bytes.NewBufferString(`{"weights":{"relay-a":10}}`))
	rec = newTestRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusNotFound, rec.Code)
}

func TestGetInfraTrafficEndpoint(t *testing.T) {
	r := router(false, "", "", Cors{})
	req, err := http.NewRequest(http.MethodGet, "/infra/traffic", nil)
	require.NoError(t, err)
	rec := newTestRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	var snap infra.TrafficSnapshot
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &snap))
	require.NotEmpty(t, snap.Timestamp)
	require.NotNil(t, snap.Outbounds)
	require.NotNil(t, snap.InboundUsers)
	require.NotNil(t, snap.Daily)
}
