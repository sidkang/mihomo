package infra

import (
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/metacubex/randv2"
)

const (
	// MaxProxyWeight caps any single member's configured weight.
	MaxProxyWeight = 1_000_000
	// MaxTotalWeight caps the aggregate sum of all configured weights to prevent int overflow.
	MaxTotalWeight = 1_000_000_000
)

type weightState struct {
	configured bool
	weights    map[string]int
}

// WeightTable stores dynamic non-negative integer weights for a load-balance group.
// Reads and updates are lock-free via an immutable snapshot stored in an atomic pointer.
type WeightTable struct {
	state atomic.Pointer[weightState]
}

// NewWeightTable creates a WeightTable from an optional initial weight map.
// If initial is nil or empty, WeightFor returns 1 for every member until Set is called.
// If initial is non-empty, listed members get their configured weight and unlisted members get 0.
func NewWeightTable(initial map[string]int) (*WeightTable, error) {
	wt := &WeightTable{}
	if len(initial) == 0 {
		wt.state.Store(&weightState{configured: false})
		return wt, nil
	}

	copied, err := validateAndCopyWeights(initial, nil)
	if err != nil {
		return nil, err
	}
	wt.state.Store(&weightState{
		configured: true,
		weights:    copied,
	})
	return wt, nil
}

func validateAndCopyWeights(weights map[string]int, validNames map[string]struct{}) (map[string]int, error) {
	copied := make(map[string]int, len(weights))
	var total int64
	for k, v := range weights {
		if v < 0 {
			return nil, fmt.Errorf("negative weight for proxy %q: %d", k, v)
		}
		if v > MaxProxyWeight {
			return nil, fmt.Errorf("weight for proxy %q exceeds maximum %d: %d", k, MaxProxyWeight, v)
		}
		if validNames != nil {
			if _, ok := validNames[k]; !ok {
				return nil, fmt.Errorf("unknown proxy %q", k)
			}
		}
		total += int64(v)
		if total > MaxTotalWeight {
			return nil, fmt.Errorf("total weight exceeds maximum %d", MaxTotalWeight)
		}
		copied[k] = v
	}
	return copied, nil
}

// WeightFor returns the current effective weight for a proxy name.
func (wt *WeightTable) WeightFor(name string) int {
	st := wt.state.Load()
	if st == nil || !st.configured {
		return 1
	}
	return st.weights[name]
}

// ResolveWeights resolves weights for all names from a single atomic snapshot,
// guaranteeing consistent generation across multi-pass selection.
func (wt *WeightTable) ResolveWeights(names []string) []int {
	st := wt.state.Load()
	res := make([]int, len(names))
	if st == nil || !st.configured {
		for i := range res {
			res[i] = 1
		}
		return res
	}
	for i, name := range names {
		res[i] = st.weights[name]
	}
	return res
}

// Snapshot returns the current effective weight for each proxy name in names.
func (wt *WeightTable) Snapshot(names []string) map[string]int {
	st := wt.state.Load()
	res := make(map[string]int, len(names))
	for _, name := range names {
		if st == nil || !st.configured {
			res[name] = 1
		} else {
			res[name] = st.weights[name]
		}
	}
	return res
}

// Set atomically replaces the weight table after validating non-negative weights,
// upper bounds, and membership against validNames (when validNames is non-nil).
func (wt *WeightTable) Set(weights map[string]int, validNames map[string]struct{}) error {
	if weights == nil {
		return errors.New("weights must not be nil")
	}

	copied, err := validateAndCopyWeights(weights, validNames)
	if err != nil {
		return err
	}

	wt.state.Store(&weightState{
		configured: true,
		weights:    copied,
	})
	return nil
}

// PickWeightedIndex selects an index i with probability proportional to weights[i] > 0.
// Returns -1 if no entry has weight > 0.
func PickWeightedIndex(weights []int) int {
	var total int64
	for _, w := range weights {
		if w > 0 {
			total += int64(w)
		}
	}
	if total <= 0 {
		return -1
	}

	r := randv2.Int64N(total)
	for i, w := range weights {
		if w <= 0 {
			continue
		}
		r -= int64(w)
		if r < 0 {
			return i
		}
	}
	return -1
}
