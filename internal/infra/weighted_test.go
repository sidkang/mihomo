package infra

import (
	"fmt"
	"sync"
	"testing"
)

func TestWeightTableDefaultsAndSet(t *testing.T) {
	wt, err := NewWeightTable(nil)
	if err != nil {
		t.Fatalf("NewWeightTable(nil) unexpected error: %v", err)
	}
	if got := wt.WeightFor("a"); got != 1 {
		t.Fatalf("expected default weight 1, got %d", got)
	}
	snap := wt.Snapshot([]string{"a", "b"})
	if snap["a"] != 1 || snap["b"] != 1 {
		t.Fatalf("unexpected default snapshot: %v", snap)
	}

	valid := map[string]struct{}{"a": {}, "b": {}}
	if err := wt.Set(map[string]int{"a": -1}, valid); err == nil {
		t.Fatalf("expected error on negative weight")
	}
	if err := wt.Set(map[string]int{"unknown": 10}, valid); err == nil {
		t.Fatalf("expected error on unknown proxy")
	}
	if err := wt.Set(nil, valid); err == nil {
		t.Fatalf("expected error on nil weights")
	}

	if err := wt.Set(map[string]int{"a": 70}, valid); err != nil {
		t.Fatalf("Set failed: %v", err)
	}
	if got := wt.WeightFor("a"); got != 70 {
		t.Fatalf("expected a=70, got %d", got)
	}
	if got := wt.WeightFor("b"); got != 0 {
		t.Fatalf("expected unlisted b=0, got %d", got)
	}

	// Empty map sets all weights to 0.
	if err := wt.Set(map[string]int{}, valid); err != nil {
		t.Fatalf("Set empty map failed: %v", err)
	}
	snap = wt.Snapshot([]string{"a", "b"})
	if snap["a"] != 0 || snap["b"] != 0 {
		t.Fatalf("expected all 0 after empty Set, got %v", snap)
	}
}

func TestNewWeightTableRejectsNegative(t *testing.T) {
	if _, err := NewWeightTable(map[string]int{"a": -5}); err == nil {
		t.Fatalf("expected error on negative initial weight")
	}
	if _, err := NewWeightTable(map[string]int{"a": MaxProxyWeight + 1}); err == nil {
		t.Fatalf("expected error on weight exceeding MaxProxyWeight")
	}
}

func TestWeightTableOverflowAndSingleSnapshot(t *testing.T) {
	wt, err := NewWeightTable(nil)
	if err != nil {
		t.Fatalf("NewWeightTable failed: %v", err)
	}
	// Individual cap.
	if err := wt.Set(map[string]int{"a": MaxProxyWeight + 1}, nil); err == nil {
		t.Fatalf("expected error exceeding MaxProxyWeight")
	}
	// Total cap: 1001 proxies * 1_000_000 > 1_000_000_000.
	huge := make(map[string]int, 1001)
	for i := 0; i < 1001; i++ {
		huge[string(rune('a'+i%26))+string(rune('0'+i/26))+string(rune('A'+i%13))+string(rune('0'+i%10))] = MaxProxyWeight
	}
	// Ensure > 1000 distinct keys.
	huge = make(map[string]int, 1001)
	for i := 0; i < 1001; i++ {
		huge[fmt.Sprintf("p-%d", i)] = MaxProxyWeight
	}
	if err := wt.Set(huge, nil); err == nil {
		t.Fatalf("expected error when aggregate weight exceeds MaxTotalWeight")
	}

	// Single atomic snapshot consistency: always observes either (100, 0) or (0, 100), never (100, 100) or (0, 0).
	if err := wt.Set(map[string]int{"a": 100, "b": 0}, nil); err != nil {
		t.Fatalf("Set failed: %v", err)
	}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if i%2 == 0 {
				_ = wt.Set(map[string]int{"a": 0, "b": 100}, nil)
			} else {
				_ = wt.Set(map[string]int{"a": 100, "b": 0}, nil)
			}
		}
	}()
	names := []string{"a", "b"}
	for i := 0; i < 2000; i++ {
		w := wt.ResolveWeights(names)
		if w[0]+w[1] != 100 {
			close(stop)
			wg.Wait()
			t.Fatalf("mixed generations observed in ResolveWeights: %v", w)
		}
	}
	close(stop)
	wg.Wait()
}

func TestPickWeightedIndexDistributionAndConcurrency(t *testing.T) {
	if idx := PickWeightedIndex([]int{0, 0, 0}); idx != -1 {
		t.Fatalf("expected -1 for all-zero weights, got %d", idx)
	}
	if idx := PickWeightedIndex(nil); idx != -1 {
		t.Fatalf("expected -1 for nil weights, got %d", idx)
	}

	counts := make([]int, 3)
	weights := []int{80, 0, 20}
	const trials = 10000
	for i := 0; i < trials; i++ {
		idx := PickWeightedIndex(weights)
		if idx < 0 || idx >= len(weights) {
			t.Fatalf("out-of-range index: %d", idx)
		}
		counts[idx]++
	}
	if counts[1] != 0 {
		t.Fatalf("zero-weight entry selected %d times", counts[1])
	}
	ratio := float64(counts[0]) / float64(trials)
	if ratio < 0.75 || ratio > 0.85 {
		t.Fatalf("expected ~0.80 ratio for index 0, got %.4f", ratio)
	}

	// Concurrent reads and updates under -race.
	wt, _ := NewWeightTable(map[string]int{"a": 50, "b": 50})
	valid := map[string]struct{}{"a": {}, "b": {}}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				if id%2 == 0 {
					_ = wt.Set(map[string]int{"a": i % 100, "b": 100 - (i % 100)}, valid)
				} else {
					_ = wt.WeightFor("a")
					_ = wt.Snapshot([]string{"a", "b"})
				}
			}
		}(g)
	}
	wg.Wait()
}
