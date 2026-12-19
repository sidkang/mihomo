package infra

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

func TestTrafficTrackerAccountingAndFirstResponse(t *testing.T) {
	t0 := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	tr := NewTrafficTrackerWithClock(func() time.Time { return t0 })

	// 1. Business TCP connection with upload, first response at +150ms, then close (double-close safe).
	md1 := &C.Metadata{
		SrcIP:  netip.MustParseAddr("192.168.1.10"),
		DstIP:  netip.MustParseAddr("1.1.1.1"),
		Host:   "sub.api.example.com",
		InName: "vless-in",
		InUser: "alice",
	}
	h1 := tr.OnConnStartAt(t0, md1, C.Chain{"relay-a", "PROXY"}, false, 0, 0)
	h1.AddUploadAt(100, t0.Add(10*time.Millisecond))
	h1.AddDownloadAt(500, t0.Add(160*time.Millisecond)) // 150ms first response
	h1.AddDownloadAt(300, t0.Add(200*time.Millisecond))
	h1.Close()
	h1.Close() // idempotent

	// 2. Active TCP connection waiting > 10s with upload > 0 and download == 0.
	h2 := tr.OnConnStartAt(t0, md1, C.Chain{"relay-a"}, false, 50, 0)

	// 3. Probe connection (must NOT pollute business outbounds or daily usage).
	mdProbe := &C.Metadata{
		SrcIP:  netip.MustParseAddr("127.0.0.1"),
		Host:   "www.gstatic.com",
		InName: "probe-in",
		InUser: "probe-relay-a",
	}
	hp := tr.OnConnStartAt(t0, mdProbe, C.Chain{"relay-a"}, false, 10, 20)
	hp.Close()

	// 4. UDP business connection.
	hUDP := tr.OnConnStartAt(t0, md1, C.Chain{"relay-b"}, true, 0, 0)
	hUDP.AddUploadAt(64, t0.Add(time.Second))
	hUDP.AddDownloadAt(128, t0.Add(time.Second))
	hUDP.Close()

	snap := tr.Snapshot(t0.Add(15 * time.Second))
	if snap.StartedAt != t0.Format(time.RFC3339Nano) {
		t.Fatalf("expected started_at=%s, got %s", t0.Format(time.RFC3339Nano), snap.StartedAt)
	}

	ra := snap.Outbounds["relay-a"]
	if ra == nil {
		t.Fatalf("expected relay-a outbound stats")
	}
	if ra.UploadBytes != 150 || ra.DownloadBytes != 800 {
		t.Fatalf("unexpected relay-a bytes: up=%d down=%d", ra.UploadBytes, ra.DownloadBytes)
	}
	if ra.ConnectionsStarted != 2 || ra.ConnectionsEnded != 1 || ra.ActiveConnections != 1 {
		t.Fatalf("unexpected relay-a conn counts: %+v", ra)
	}
	if ra.EndedReceived != 1 || ra.EndedMissing != 0 || ra.EndedNoUpload != 0 {
		t.Fatalf("unexpected relay-a ended breakdown: %+v", ra)
	}
	if ra.WaitingGt3s != 1 || ra.WaitingGt10s != 1 || ra.BidirectionalActive != 0 {
		t.Fatalf("unexpected relay-a active breakdown: %+v", ra)
	}
	if ra.FirstResponse.Count != 1 {
		t.Fatalf("expected 1 first_response observation, got %d", ra.FirstResponse.Count)
	}
	// 150ms falls in <= 0.25 (index 2) and above, NOT in <= 0.05 (0) or <= 0.1 (1).
	if ra.FirstResponse.Buckets[0] != 0 || ra.FirstResponse.Buckets[1] != 0 || ra.FirstResponse.Buckets[2] != 1 {
		t.Fatalf("unexpected histogram buckets: %v", ra.FirstResponse.Buckets)
	}

	// Probe isolated.
	if snap.ProbeOutbounds["relay-a"] == nil || snap.ProbeOutbounds["relay-a"].UploadBytes != 10 {
		t.Fatalf("expected probe_outbounds to record probe bytes separately: %+v", snap.ProbeOutbounds)
	}

	// UDP breakdown.
	rb := snap.Outbounds["relay-b"]
	if rb == nil || rb.UDPUploadBytes != 64 || rb.UDPDownloadBytes != 128 {
		t.Fatalf("unexpected relay-b UDP stats: %+v", rb)
	}

	// Daily accounting: eTLD+1 normalized to example.com, probe excluded.
	day := snap.Daily["2026-12-19"]
	if day == nil {
		t.Fatalf("expected daily bucket for 2026-12-19")
	}
	dev := day.Devices["192.168.1.10"]
	if dev == nil || dev.UploadBytes != 214 || dev.DownloadBytes != 928 || dev.Connections != 3 {
		t.Fatalf("unexpected device usage: %+v", dev)
	}
	if _, hasProbeIP := day.Devices["127.0.0.1"]; hasProbeIP {
		t.Fatalf("probe IP must not appear in daily usage")
	}
	if len(day.Domains) != 2 || day.Domains[0].Domain != "example.com" {
		t.Fatalf("expected eTLD+1 example.com entries, got %+v", day.Domains)
	}

	// Close active h2 -> ended_missing increments.
	h2.Close()
	snap2 := tr.Snapshot(t0.Add(16 * time.Second))
	if snap2.Outbounds["relay-a"].EndedMissing != 1 || snap2.Outbounds["relay-a"].ActiveConnections != 0 {
		t.Fatalf("expected ended_missing=1 after closing h2: %+v", snap2.Outbounds["relay-a"])
	}
}

func TestTrafficTrackerDailyCapAndConcurrency(t *testing.T) {
	tr := NewTrafficTracker()
	t0 := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	// Exceed maxDailyDevices and maxDailyDomainKeys across multiple src IPs and outbounds.
	for i := 0; i < maxDailyDomainKeys+25; i++ {
		md := &C.Metadata{
			SrcIP: netip.MustParseAddr(fmt.Sprintf("10.%d.%d.%d", (i/(254*254))%254, (i/254)%254, (i%254)+1)),
			Host:  fmt.Sprintf("d%d.com", i),
		}
		ob := fmt.Sprintf("ob-%d", i%5)
		h := tr.OnConnStartAt(t0, md, C.Chain{ob}, false, 1, 1)
		h.Close()
	}

	snap := tr.Snapshot(t0)
	day := snap.Daily["2026-12-19"]
	if len(day.Devices) > maxDailyDevices+1 {
		t.Fatalf("daily devices map exceeded hard cap: %d", len(day.Devices))
	}
	if day.Devices["_other"] == nil || day.Devices["_other"].Connections != int64(maxDailyDomainKeys+25-maxDailyDevices) {
		t.Fatalf("expected _other device overflow bucket, got %+v", day.Devices["_other"])
	}
	if len(day.Domains) > maxDailyDomainKeys+1 {
		t.Fatalf("daily domain map exceeded hard cap: %d", len(day.Domains))
	}
	foundOther := false
	for _, d := range day.Domains {
		if d.SrcIP == "_other" && d.Domain == "_other" && d.Outbound == "_other" {
			foundOther = true
			if d.Connections != 25 {
				t.Fatalf("expected 25 overflow connections in single _other bucket, got %d", d.Connections)
			}
		}
	}
	if !foundOther {
		t.Fatalf("expected single _other overflow bucket")
	}

	// Cross-UTC-midnight byte rotation on a single long-lived connection + idle pruning.
	tr2 := NewTrafficTracker()
	beforeMidnight := time.Date(2026, 12, 19, 23, 59, 50, 0, time.UTC)
	afterMidnight := time.Date(2026, 12, 20, 0, 0, 10, 0, time.UTC)
	mdLong := &C.Metadata{
		SrcIP: netip.MustParseAddr("192.168.1.50"),
		Host:  "stream.example.com",
	}
	hLong := tr2.OnConnStartAt(beforeMidnight, mdLong, C.Chain{"relay-a"}, false, 0, 0)
	hLong.AddUploadAt(100, beforeMidnight.Add(5*time.Second))
	hLong.AddDownloadAt(200, afterMidnight)
	hLong.Close()

	snapMid := tr2.Snapshot(afterMidnight)
	if snapMid.Daily["2026-12-19"].Devices["192.168.1.50"].UploadBytes != 100 ||
		snapMid.Daily["2026-12-19"].Devices["192.168.1.50"].DownloadBytes != 0 {
		t.Fatalf("expected pre-midnight bytes on 2026-12-19: %+v", snapMid.Daily["2026-12-19"].Devices["192.168.1.50"])
	}
	if snapMid.Daily["2026-12-20"].Devices["192.168.1.50"].DownloadBytes != 200 {
		t.Fatalf("expected post-midnight bytes on 2026-12-20: %+v", snapMid.Daily["2026-12-20"].Devices["192.168.1.50"])
	}
	// Idle 3 days later: stale days pruned on Snapshot without new connections.
	snapLater := tr2.Snapshot(afterMidnight.AddDate(0, 0, 3))
	if len(snapLater.Daily) != 0 {
		t.Fatalf("expected stale daily buckets to be pruned, got %+v", snapLater.Daily)
	}

	// Regression: Snapshot(midnight - 1s) must NEVER delete a concurrently created (midnight + 1s) bucket.
	tr3 := NewTrafficTracker()
	justBefore := time.Date(2026, 12, 19, 23, 59, 59, 0, time.UTC)
	justAfter := time.Date(2026, 12, 20, 0, 0, 1, 0, time.UTC)
	hNext := tr3.OnConnStartAt(justAfter, mdLong, C.Chain{"relay-a"}, false, 42, 0)
	// Interleaved Snapshot with slightly earlier timestamp (23:59:59Z) must keep 2026-12-20 intact.
	snapBefore := tr3.Snapshot(justBefore)
	if snapBefore.Daily["2026-12-20"] == nil || snapBefore.Daily["2026-12-20"].Devices["192.168.1.50"].UploadBytes != 42 {
		t.Fatalf("Snapshot(midnight-1s) must not prune 2026-12-20 bucket: %+v", snapBefore.Daily)
	}
	hNext.AddDownloadAt(84, justAfter.Add(time.Second))
	hNext.Close()
	snapAfter := tr3.Snapshot(justAfter.Add(2 * time.Second))
	if snapAfter.Daily["2026-12-20"] == nil || snapAfter.Daily["2026-12-20"].Devices["192.168.1.50"].DownloadBytes != 84 {
		t.Fatalf("handle on 2026-12-20 was orphaned: %+v", snapAfter.Daily)
	}

	// Concurrent stress test under -race.
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			md := &C.Metadata{
				SrcIP:  netip.MustParseAddr("10.0.0.2"),
				Host:   "example.com",
				InName: "trojan-in",
				InUser: fmt.Sprintf("u%d", id),
			}
			for i := 0; i < 100; i++ {
				h := tr.OnConnStartAt(t0, md, C.Chain{"relay-a"}, false, 0, 0)
				h.AddUploadAt(10, t0.Add(time.Millisecond))
				h.AddDownloadAt(20, t0.Add(2*time.Millisecond))
				h.Close()
			}
		}(g)
	}
	wg.Wait()
	_ = tr.Snapshot(t0.Add(time.Second))
}
