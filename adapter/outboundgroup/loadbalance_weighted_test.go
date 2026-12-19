package outboundgroup

import (
	"encoding/json"
	"testing"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/provider"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"

	"github.com/stretchr/testify/require"
)

type namedProxy struct {
	C.Proxy
	name  string
	alive bool
}

func (p *namedProxy) Name() string                  { return p.name }
func (p *namedProxy) AliveForTestUrl(string) bool   { return p.alive }
func newNamedProxy(name string, alive bool) C.Proxy {
	return &namedProxy{
		Proxy: adapter.NewProxy(outbound.NewDirect()),
		name:  name,
		alive: alive,
	}
}

func newTestWeightedGroup(t *testing.T, proxies []C.Proxy, weights map[string]int) (*LoadBalance, C.Proxy) {
	t.Helper()
	reject := adapter.NewProxy(outbound.NewReject())
	pd, err := provider.NewCompatibleProvider("PROXY", proxies, nil)
	require.NoError(t, err)

	lb, err := NewLoadBalance(
		GroupCommonOption{Name: "PROXY", URL: testUrl},
		LoadBalanceOption{Strategy: "weighted", Weights: weights},
		reject,
		[]P.ProxyProvider{pd},
	)
	require.NoError(t, err)
	return lb, reject
}

func TestLoadBalanceWeightedRejectsHashKey(t *testing.T) {
	_, err := NewLoadBalance(
		GroupCommonOption{Name: "lb"},
		LoadBalanceOption{Strategy: "weighted", HashKey: "in-user"},
		nil,
		nil,
	)
	require.ErrorIs(t, err, errHashKey)
}

func TestLoadBalanceWeightedSelectionAndFallback(t *testing.T) {
	pA := newNamedProxy("relay-a", true)
	pB := newNamedProxy("relay-b", false) // dead
	pC := newNamedProxy("relay-c", true)

	lb, reject := newTestWeightedGroup(t, []C.Proxy{pA, pB, pC}, map[string]int{
		"relay-a": 80,
		"relay-b": 20,
		"relay-c": 0,
	})
	require.True(t, lb.IsWeighted())
	require.Equal(t, map[string]int{"relay-a": 80, "relay-b": 20, "relay-c": 0}, lb.Weights())

	// Only relay-a is both alive and weight > 0.
	for i := 0; i < 50; i++ {
		require.Equal(t, "relay-a", lb.Unwrap(request("", "example.com"), false).Name())
	}

	// Set weights so only the dead proxy has weight > 0: must pick relay-b, NOT 0-weight relay-c or proxies[0].
	require.NoError(t, lb.SetWeights(map[string]int{"relay-b": 100}))
	for i := 0; i < 50; i++ {
		require.Equal(t, "relay-b", lb.Unwrap(request("", "example.com"), false).Name())
	}

	// Set all weights to 0 (or empty map): must fail closed to emptyFallback (REJECT).
	require.NoError(t, lb.SetWeights(map[string]int{}))
	for i := 0; i < 20; i++ {
		require.Equal(t, reject, lb.Unwrap(request("", "example.com"), false))
	}

	// Validation errors.
	require.Error(t, lb.SetWeights(map[string]int{"relay-a": -1}))
	require.Error(t, lb.SetWeights(map[string]int{"nonexistent": 10}))
}

func TestLoadBalanceWeightedDefaultWeightsAndMarshalJSON(t *testing.T) {
	pA := newNamedProxy("a", true)
	pB := newNamedProxy("b", true)
	lb, _ := newTestWeightedGroup(t, []C.Proxy{pA, pB}, nil)

	// Nil/empty initial weights default to 1 for every member.
	require.Equal(t, map[string]int{"a": 1, "b": 1}, lb.Weights())

	raw, err := lb.MarshalJSON()
	require.NoError(t, err)
	var decoded map[string]any
	require.NoError(t, json.Unmarshal(raw, &decoded))
	require.Equal(t, "weighted", decoded["strategy"])
	weightsAny, ok := decoded["weights"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, float64(1), weightsAny["a"])
	require.Equal(t, float64(1), weightsAny["b"])
}

func TestParseProxyGroupWeightedDefaultsToRejectAndForbidsDirect(t *testing.T) {
	pA := newNamedProxy("relay-a", true)
	pB := newNamedProxy("relay-b", true)
	reject := adapter.NewProxy(outbound.NewReject())
	direct := adapter.NewProxy(outbound.NewDirect())
	compatible := adapter.NewProxy(outbound.NewCompatible())

	proxyMap := map[string]C.Proxy{
		"relay-a":    pA,
		"relay-b":    pB,
		"REJECT":     reject,
		"DIRECT":     direct,
		"COMPATIBLE": compatible,
	}

	// Omitted empty-fallback must default to REJECT, not COMPATIBLE.
	pg, err := ParseProxyGroup(map[string]any{
		"name":     "PROXY",
		"type":     "load-balance",
		"strategy": "weighted",
		"proxies":  []any{"relay-a", "relay-b"},
		"weights":  map[string]any{"relay-a": 0, "relay-b": 0},
	}, proxyMap, map[string]P.ProxyProvider{}, nil, nil)
	require.NoError(t, err)
	lb, ok := pg.(*LoadBalance)
	require.True(t, ok)
	require.Equal(t, "REJECT", lb.EmptyFallback().Name())
	require.Equal(t, reject, lb.Unwrap(request("", "example.com"), false))

	// Explicitly configuring DIRECT or COMPATIBLE as empty-fallback must be rejected.
	for _, forbidden := range []string{"DIRECT", "COMPATIBLE"} {
		_, err := ParseProxyGroup(map[string]any{
			"name":           "PROXY-BAD",
			"type":           "load-balance",
			"strategy":       "weighted",
			"empty-fallback": forbidden,
			"proxies":        []any{"relay-a", "relay-b"},
		}, proxyMap, map[string]P.ProxyProvider{}, nil, nil)
		require.Error(t, err, "expected error for empty-fallback=%s", forbidden)
	}
}
