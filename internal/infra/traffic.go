package infra

import (
	"net/netip"
	"sort"
	"strings"
	"sync"
	stdAtomic "sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/common/xsync"
	C "github.com/metacubex/mihomo/constant"

	"golang.org/x/net/publicsuffix"
)

const (
	maxInboundUserKeys = 4096
	maxDailyDevices    = 1024
	maxDailyDomainKeys = 4096
)

var firstResponseBounds = []float64{0.05, 0.1, 0.25, 0.5, 1, 2, 3, 5, 10, 30, 60}

// DefaultTraffic is the process-wide monotonic traffic accounting registry.
var DefaultTraffic = NewTrafficTracker()

// TrafficTracker records monotonic byte/connection counters across outbounds,
// inbound listener users, and bounded daily (src_ip, domain, outbound) buckets.
type TrafficTracker struct {
	startedAt time.Time
	nextID    atomic.Uint64

	outbounds      xsync.Map[string, *outboundCounters]
	probeOutbounds xsync.Map[string, *outboundCounters]
	activeTCP      xsync.Map[uint64, *ConnHandle]

	inboundUsers      xsync.Map[string, *inboundUserCounters]
	inboundUserCount  atomic.Int64
	inboundUserLocked sync.Mutex

	dailyMu sync.RWMutex
	daily   map[string]*dailyCounters // keyed by UTC "YYYY-MM-DD", retains today + yesterday
}

// NewTrafficTracker constructs a fresh TrafficTracker using time.Now.
func NewTrafficTracker() *TrafficTracker {
	return NewTrafficTrackerWithClock(time.Now)
}

// NewTrafficTrackerWithClock constructs a TrafficTracker with an explicit clock for started_at.
func NewTrafficTrackerWithClock(clock func() time.Time) *TrafficTracker {
	if clock == nil {
		clock = time.Now
	}
	return &TrafficTracker{
		startedAt: clock().UTC(),
		daily:     make(map[string]*dailyCounters, 2),
	}
}

type outboundCounters struct {
	uploadBytes        atomic.Int64
	downloadBytes      atomic.Int64
	udpUploadBytes     atomic.Int64
	udpDownloadBytes   atomic.Int64
	connectionsStarted atomic.Int64
	connectionsEnded   atomic.Int64
	activeConnections  atomic.Int64

	endedReceived atomic.Int64
	endedMissing  atomic.Int64
	endedNoUpload atomic.Int64

	firstRespBuckets [11]atomic.Int64
	firstRespCount   atomic.Int64
	firstRespSumUS   atomic.Int64
}

func (oc *outboundCounters) observeFirstResponse(d time.Duration) {
	if d < 0 {
		d = 0
	}
	secs := d.Seconds()
	for i, bound := range firstResponseBounds {
		if secs <= bound {
			oc.firstRespBuckets[i].Add(1)
		}
	}
	oc.firstRespCount.Add(1)
	oc.firstRespSumUS.Add(d.Microseconds())
}

type inboundUserCounters struct {
	listener         string
	user             string
	uploadBytes      atomic.Int64
	downloadBytes    atomic.Int64
	connectionsTotal atomic.Int64
}

type deviceCounters struct {
	uploadBytes   atomic.Int64
	downloadBytes atomic.Int64
	connections   atomic.Int64
}

type domainKey struct {
	srcIP    string
	domain   string
	outbound string
}

type domainCounters struct {
	key           domainKey
	uploadBytes   atomic.Int64
	downloadBytes atomic.Int64
	connections   atomic.Int64
}

type dailyCounters struct {
	date  string
	epoch int64

	devices     xsync.Map[string, *deviceCounters]
	deviceCount atomic.Int64
	deviceMu    sync.Mutex
	otherDevice *deviceCounters

	domains     xsync.Map[domainKey, *domainCounters]
	domainCount atomic.Int64
	domainMu    sync.Mutex
	otherDomain *domainCounters
}

func newDailyCounters(date string, epoch int64) *dailyCounters {
	return &dailyCounters{
		date:        date,
		epoch:       epoch,
		otherDevice: &deviceCounters{},
		otherDomain: &domainCounters{
			key: domainKey{srcIP: "_other", domain: "_other", outbound: "_other"},
		},
	}
}

type dayTargets struct {
	epoch int64
	dev   *deviceCounters
	dom   *domainCounters
}

// ConnHandle represents a single tracked TCP or UDP connection.
type ConnHandle struct {
	tracker  *TrafficTracker
	id       uint64
	outbound string
	srcIP    string
	domain   string
	isUDP    bool
	isProbe  bool

	oc         *outboundCounters
	iu         *inboundUserCounters
	dayTargets stdAtomic.Pointer[dayTargets]

	ioMu   sync.RWMutex
	closed bool

	uploadBytes       atomic.Int64
	downloadBytes     atomic.Int64
	firstUploadNano   atomic.Int64
	firstDownloadNano atomic.Int64
	firstRespObserved atomic.Bool
	lastActivityNano  atomic.Int64
}

// IsProbeMetadata classifies whether a connection is an internal synthetic probe.
func IsProbeMetadata(metadata *C.Metadata) bool {
	if metadata == nil {
		return false
	}
	return metadata.InName == "probe-in" || strings.HasPrefix(metadata.InUser, "probe-")
}

// NormalizeDomain extracts eTLD+1 (or IP / raw host) for bounded daily accounting.
func NormalizeDomain(metadata *C.Metadata) string {
	if metadata == nil {
		return "unknown"
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(metadata.Host)), ".")
	if host != "" {
		if ip, err := netip.ParseAddr(host); err == nil {
			return ip.Unmap().String()
		}
		if etld, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil && etld != "" {
			return etld
		}
		return host
	}
	if metadata.DstIP.IsValid() {
		return metadata.DstIP.Unmap().String()
	}
	return "unknown"
}

func normalizeSrcIP(metadata *C.Metadata) string {
	if metadata != nil && metadata.SrcIP.IsValid() {
		return metadata.SrcIP.Unmap().String()
	}
	return "unknown"
}

func leafOutbound(chains C.Chain) string {
	if len(chains) > 0 && chains[0] != "" {
		return chains[0]
	}
	return "UNKNOWN"
}

func utcDayEpoch(now time.Time) int64 {
	return now.UTC().Unix() / 86400
}

// OnConnStart registers a new TCP or UDP connection and returns its handle.
func (t *TrafficTracker) OnConnStart(metadata *C.Metadata, chains C.Chain, isUDP bool, initialUp, initialDown int64) *ConnHandle {
	return t.OnConnStartAt(time.Now(), metadata, chains, isUDP, initialUp, initialDown)
}

// OnConnStartAt is like OnConnStart with an explicit timestamp (for deterministic tests).
func (t *TrafficTracker) OnConnStartAt(now time.Time, metadata *C.Metadata, chains C.Chain, isUDP bool, initialUp, initialDown int64) *ConnHandle {
	isProbe := IsProbeMetadata(metadata)
	outbound := leafOutbound(chains)

	var oc *outboundCounters
	if isProbe {
		oc = t.getOrCreateOutbound(&t.probeOutbounds, outbound)
	} else {
		oc = t.getOrCreateOutbound(&t.outbounds, outbound)
	}
	oc.connectionsStarted.Add(1)
	oc.activeConnections.Add(1)

	var iu *inboundUserCounters
	if metadata != nil && (metadata.InName != "" || metadata.InUser != "") {
		iu = t.getOrCreateInboundUser(metadata.InName, metadata.InUser)
		if iu != nil {
			iu.connectionsTotal.Add(1)
		}
	}

	h := &ConnHandle{
		tracker:  t,
		id:       t.nextID.Add(1),
		outbound: outbound,
		isUDP:    isUDP,
		isProbe:  isProbe,
		oc:       oc,
		iu:       iu,
	}

	if !isProbe {
		h.srcIP = normalizeSrcIP(metadata)
		h.domain = NormalizeDomain(metadata)
		dt := h.resolveDailyTargets(now)
		dt.dev.connections.Add(1)
		dt.dom.connections.Add(1)
	}
	h.lastActivityNano.Store(now.UnixNano())

	if !isUDP && !isProbe {
		t.activeTCP.Store(h.id, h)
	}

	if initialUp > 0 {
		h.AddUploadAt(initialUp, now)
	}
	if initialDown > 0 {
		h.AddDownloadAt(initialDown, now)
	}
	return h
}

func (h *ConnHandle) resolveDailyTargets(now time.Time) *dayTargets {
	epoch := utcDayEpoch(now)
	if cur := h.dayTargets.Load(); cur != nil && cur.epoch == epoch {
		return cur
	}
	dc := h.tracker.getOrCreateDaily(now)
	dev := dc.getOrCreateDevice(h.srcIP)
	dom := dc.getOrCreateDomain(domainKey{
		srcIP:    h.srcIP,
		domain:   h.domain,
		outbound: h.outbound,
	})
	dt := &dayTargets{
		epoch: epoch,
		dev:   dev,
		dom:   dom,
	}
	h.dayTargets.Store(dt)
	return dt
}

func (h *ConnHandle) tryObserveFirstResponse() {
	if h.isUDP || h.isProbe {
		return
	}
	up := h.firstUploadNano.Load()
	down := h.firstDownloadNano.Load()
	if up > 0 && down >= up && h.firstRespObserved.CompareAndSwap(false, true) {
		h.oc.observeFirstResponse(time.Duration(down - up))
	}
}

// AddUpload records uploaded bytes on this connection.
func (h *ConnHandle) AddUpload(n int64) {
	if h == nil || n <= 0 {
		return
	}
	h.AddUploadAt(n, time.Now())
}

// AddUploadAt records uploaded bytes at an explicit timestamp.
func (h *ConnHandle) AddUploadAt(n int64, now time.Time) {
	if h == nil || n <= 0 {
		return
	}
	nowNano := now.UnixNano()

	h.ioMu.RLock()
	h.uploadBytes.Add(n)
	h.lastActivityNano.Store(nowNano)
	if !h.isUDP && !h.isProbe {
		h.firstUploadNano.CompareAndSwap(0, nowNano)
		h.tryObserveFirstResponse()
	}
	h.ioMu.RUnlock()

	h.oc.uploadBytes.Add(n)
	if h.isUDP {
		h.oc.udpUploadBytes.Add(n)
	}
	if h.iu != nil {
		h.iu.uploadBytes.Add(n)
	}
	if !h.isProbe {
		dt := h.resolveDailyTargets(now)
		dt.dev.uploadBytes.Add(n)
		dt.dom.uploadBytes.Add(n)
	}
}

// AddDownload records downloaded bytes on this connection.
func (h *ConnHandle) AddDownload(n int64) {
	if h == nil || n <= 0 {
		return
	}
	h.AddDownloadAt(n, time.Now())
}

// AddDownloadAt records downloaded bytes at an explicit timestamp.
func (h *ConnHandle) AddDownloadAt(n int64, now time.Time) {
	if h == nil || n <= 0 {
		return
	}
	nowNano := now.UnixNano()

	h.ioMu.RLock()
	h.downloadBytes.Add(n)
	h.lastActivityNano.Store(nowNano)
	if !h.isUDP && !h.isProbe {
		h.firstDownloadNano.CompareAndSwap(0, nowNano)
		h.tryObserveFirstResponse()
	}
	h.ioMu.RUnlock()

	h.oc.downloadBytes.Add(n)
	if h.isUDP {
		h.oc.udpDownloadBytes.Add(n)
	}
	if h.iu != nil {
		h.iu.downloadBytes.Add(n)
	}
	if !h.isProbe {
		dt := h.resolveDailyTargets(now)
		dt.dev.downloadBytes.Add(n)
		dt.dom.downloadBytes.Add(n)
	}
}

// Close marks the connection as ended (idempotent; safe against double-Close).
func (h *ConnHandle) Close() {
	if h == nil {
		return
	}

	h.ioMu.Lock()
	if h.closed {
		h.ioMu.Unlock()
		return
	}
	h.closed = true
	up := h.uploadBytes.Load()
	down := h.downloadBytes.Load()
	h.ioMu.Unlock()

	h.oc.activeConnections.Add(-1)
	h.oc.connectionsEnded.Add(1)

	if !h.isUDP && !h.isProbe {
		h.tracker.activeTCP.Delete(h.id)
		switch {
		case up <= 0:
			h.oc.endedNoUpload.Add(1)
		case down > 0:
			h.oc.endedReceived.Add(1)
		default:
			h.oc.endedMissing.Add(1)
		}
	}
}

func (t *TrafficTracker) getOrCreateOutbound(m *xsync.Map[string, *outboundCounters], name string) *outboundCounters {
	if oc, ok := m.Load(name); ok {
		return oc
	}
	oc, _ := m.LoadOrStore(name, &outboundCounters{})
	return oc
}

func (t *TrafficTracker) getOrCreateInboundUser(listener, user string) *inboundUserCounters {
	key := listener + "\x00" + user
	if iu, ok := t.inboundUsers.Load(key); ok {
		return iu
	}
	if t.inboundUserCount.Load() >= maxInboundUserKeys {
		return nil
	}
	t.inboundUserLocked.Lock()
	defer t.inboundUserLocked.Unlock()
	if iu, ok := t.inboundUsers.Load(key); ok {
		return iu
	}
	if t.inboundUserCount.Load() >= maxInboundUserKeys {
		return nil
	}
	iu := &inboundUserCounters{listener: listener, user: user}
	t.inboundUsers.Store(key, iu)
	t.inboundUserCount.Add(1)
	return iu
}

func (t *TrafficTracker) getOrCreateDaily(now time.Time) *dailyCounters {
	utc := now.UTC()
	today := utc.Format("2006-01-02")

	t.dailyMu.RLock()
	dc, ok := t.daily[today]
	t.dailyMu.RUnlock()
	if ok {
		return dc
	}

	t.dailyMu.Lock()
	defer t.dailyMu.Unlock()
	if dc, ok := t.daily[today]; ok {
		return dc
	}
	dc = newDailyCounters(today, utcDayEpoch(utc))
	t.daily[today] = dc

	t.pruneDailyLocked(utc)
	return dc
}

func (t *TrafficTracker) pruneDailyLocked(utc time.Time) {
	minEpoch := utcDayEpoch(utc) - 1
	for d, dc := range t.daily {
		if dc.epoch < minEpoch {
			delete(t.daily, d)
		}
	}
}

func (dc *dailyCounters) getOrCreateDevice(srcIP string) *deviceCounters {
	if d, ok := dc.devices.Load(srcIP); ok {
		return d
	}
	if dc.deviceCount.Load() >= maxDailyDevices {
		return dc.otherDevice
	}
	dc.deviceMu.Lock()
	defer dc.deviceMu.Unlock()
	if d, ok := dc.devices.Load(srcIP); ok {
		return d
	}
	if dc.deviceCount.Load() >= maxDailyDevices {
		return dc.otherDevice
	}
	d := &deviceCounters{}
	dc.devices.Store(srcIP, d)
	dc.deviceCount.Add(1)
	return d
}

func (dc *dailyCounters) getOrCreateDomain(key domainKey) *domainCounters {
	if d, ok := dc.domains.Load(key); ok {
		return d
	}
	if dc.domainCount.Load() >= maxDailyDomainKeys {
		return dc.otherDomain
	}

	dc.domainMu.Lock()
	defer dc.domainMu.Unlock()
	if d, ok := dc.domains.Load(key); ok {
		return d
	}
	if dc.domainCount.Load() >= maxDailyDomainKeys {
		return dc.otherDomain
	}
	d := &domainCounters{key: key}
	dc.domains.Store(key, d)
	dc.domainCount.Add(1)
	return d
}

// FirstResponseHistogram holds cumulative Prometheus-compatible histogram buckets.
type FirstResponseHistogram struct {
	Bounds     []float64 `json:"bounds"`
	Buckets    []int64   `json:"buckets"`
	Count      int64     `json:"count"`
	SumSeconds float64   `json:"sum_seconds"`
}

// OutboundTrafficSnapshot is the per-outbound JSON representation.
type OutboundTrafficSnapshot struct {
	UploadBytes         int64                  `json:"upload_bytes"`
	DownloadBytes       int64                  `json:"download_bytes"`
	UDPUploadBytes      int64                  `json:"udp_upload_bytes"`
	UDPDownloadBytes    int64                  `json:"udp_download_bytes"`
	ConnectionsStarted  int64                  `json:"connections_started"`
	ConnectionsEnded    int64                  `json:"connections_ended"`
	ActiveConnections   int64                  `json:"active_connections"`
	EndedReceived       int64                  `json:"ended_received"`
	EndedMissing        int64                  `json:"ended_missing"`
	EndedNoUpload       int64                  `json:"ended_no_upload"`
	WaitingGt3s         int64                  `json:"waiting_gt_3s"`
	WaitingGt10s        int64                  `json:"waiting_gt_10s"`
	BidirectionalActive int64                  `json:"bidirectional_active"`
	Recent10sActive     int64                  `json:"recent_10s_active"`
	FirstResponse       FirstResponseHistogram `json:"first_response"`
}

// InboundUserSnapshot is the per-(listener, user) JSON representation.
type InboundUserSnapshot struct {
	Listener         string `json:"listener"`
	User             string `json:"user"`
	UploadBytes      int64  `json:"upload_bytes"`
	DownloadBytes    int64  `json:"download_bytes"`
	ConnectionsTotal int64  `json:"connections_total"`
}

// DeviceUsageSnapshot is the per-device daily usage JSON representation.
type DeviceUsageSnapshot struct {
	UploadBytes   int64 `json:"upload_bytes"`
	DownloadBytes int64 `json:"download_bytes"`
	Connections   int64 `json:"connections"`
}

// DomainUsageSnapshot is the per-(src_ip, domain, outbound) daily usage JSON representation.
type DomainUsageSnapshot struct {
	SrcIP         string `json:"src_ip"`
	Domain        string `json:"domain"`
	Outbound      string `json:"outbound"`
	UploadBytes   int64  `json:"upload_bytes"`
	DownloadBytes int64  `json:"download_bytes"`
	Connections   int64  `json:"connections"`
}

// DailyUsageSnapshot holds one UTC day's device and domain accounting.
type DailyUsageSnapshot struct {
	Devices map[string]*DeviceUsageSnapshot `json:"devices"`
	Domains []DomainUsageSnapshot           `json:"domains"`
}

// TrafficSnapshot is the full JSON response returned by GET /infra/traffic.
type TrafficSnapshot struct {
	StartedAt      string                              `json:"started_at"`
	Timestamp      string                              `json:"timestamp"`
	Outbounds      map[string]*OutboundTrafficSnapshot `json:"outbounds"`
	ProbeOutbounds map[string]*OutboundTrafficSnapshot `json:"probe_outbounds,omitempty"`
	InboundUsers   []InboundUserSnapshot               `json:"inbound_users"`
	Daily          map[string]*DailyUsageSnapshot      `json:"daily"`
}

type activeAgg struct {
	waitingGt3s         int64
	waitingGt10s        int64
	bidirectionalActive int64
	recent10sActive     int64
}

// Snapshot returns a point-in-time JSON-serializable view of all counters.
func (t *TrafficTracker) Snapshot(now time.Time) *TrafficSnapshot {
	utcNow := now.UTC()
	nowNano := now.UnixNano()
	threeSecNano := (3 * time.Second).Nanoseconds()
	tenSecNano := (10 * time.Second).Nanoseconds()

	activeByOutbound := make(map[string]*activeAgg)
	t.activeTCP.Range(func(_ uint64, h *ConnHandle) bool {
		agg, ok := activeByOutbound[h.outbound]
		if !ok {
			agg = &activeAgg{}
			activeByOutbound[h.outbound] = agg
		}
		up := h.uploadBytes.Load()
		down := h.downloadBytes.Load()
		if up > 0 && down > 0 {
			agg.bidirectionalActive++
		} else if up > 0 && down == 0 {
			if firstUp := h.firstUploadNano.Load(); firstUp > 0 {
				wait := nowNano - firstUp
				if wait > threeSecNano {
					agg.waitingGt3s++
				}
				if wait > tenSecNano {
					agg.waitingGt10s++
				}
			}
		}
		if last := h.lastActivityNano.Load(); last > 0 && nowNano-last <= tenSecNano {
			agg.recent10sActive++
		}
		return true
	})

	outbounds := make(map[string]*OutboundTrafficSnapshot)
	t.outbounds.Range(func(name string, oc *outboundCounters) bool {
		snap := snapshotOutbound(oc)
		if agg, ok := activeByOutbound[name]; ok {
			snap.WaitingGt3s = agg.waitingGt3s
			snap.WaitingGt10s = agg.waitingGt10s
			snap.BidirectionalActive = agg.bidirectionalActive
			snap.Recent10sActive = agg.recent10sActive
		}
		outbounds[name] = snap
		return true
	})

	var probeOutbounds map[string]*OutboundTrafficSnapshot
	t.probeOutbounds.Range(func(name string, oc *outboundCounters) bool {
		if probeOutbounds == nil {
			probeOutbounds = make(map[string]*OutboundTrafficSnapshot)
		}
		probeOutbounds[name] = snapshotOutbound(oc)
		return true
	})

	inboundUsers := make([]InboundUserSnapshot, 0)
	t.inboundUsers.Range(func(_ string, iu *inboundUserCounters) bool {
		inboundUsers = append(inboundUsers, InboundUserSnapshot{
			Listener:         iu.listener,
			User:             iu.user,
			UploadBytes:      iu.uploadBytes.Load(),
			DownloadBytes:    iu.downloadBytes.Load(),
			ConnectionsTotal: iu.connectionsTotal.Load(),
		})
		return true
	})
	sort.Slice(inboundUsers, func(i, j int) bool {
		if inboundUsers[i].Listener != inboundUsers[j].Listener {
			return inboundUsers[i].Listener < inboundUsers[j].Listener
		}
		return inboundUsers[i].User < inboundUsers[j].User
	})

	// Prune strictly stale days (< yesterday) even during idle periods,
	// without deleting a concurrently created next-UTC-day bucket.
	minEpoch := utcDayEpoch(utcNow) - 1
	t.dailyMu.Lock()
	t.pruneDailyLocked(utcNow)
	dailyList := make([]*dailyCounters, 0, len(t.daily))
	for _, dc := range t.daily {
		if dc.epoch >= minEpoch {
			dailyList = append(dailyList, dc)
		}
	}
	t.dailyMu.Unlock()

	daily := make(map[string]*DailyUsageSnapshot, len(dailyList))
	for _, dc := range dailyList {
		devices := make(map[string]*DeviceUsageSnapshot)
		dc.devices.Range(func(srcIP string, d *deviceCounters) bool {
			devices[srcIP] = &DeviceUsageSnapshot{
				UploadBytes:   d.uploadBytes.Load(),
				DownloadBytes: d.downloadBytes.Load(),
				Connections:   d.connections.Load(),
			}
			return true
		})
		if dc.otherDevice.connections.Load() > 0 || dc.otherDevice.uploadBytes.Load() > 0 || dc.otherDevice.downloadBytes.Load() > 0 {
			devices["_other"] = &DeviceUsageSnapshot{
				UploadBytes:   dc.otherDevice.uploadBytes.Load(),
				DownloadBytes: dc.otherDevice.downloadBytes.Load(),
				Connections:   dc.otherDevice.connections.Load(),
			}
		}

		domains := make([]DomainUsageSnapshot, 0)
		dc.domains.Range(func(_ domainKey, d *domainCounters) bool {
			domains = append(domains, DomainUsageSnapshot{
				SrcIP:         d.key.srcIP,
				Domain:        d.key.domain,
				Outbound:      d.key.outbound,
				UploadBytes:   d.uploadBytes.Load(),
				DownloadBytes: d.downloadBytes.Load(),
				Connections:   d.connections.Load(),
			})
			return true
		})
		if dc.otherDomain.connections.Load() > 0 || dc.otherDomain.uploadBytes.Load() > 0 || dc.otherDomain.downloadBytes.Load() > 0 {
			domains = append(domains, DomainUsageSnapshot{
				SrcIP:         dc.otherDomain.key.srcIP,
				Domain:        dc.otherDomain.key.domain,
				Outbound:      dc.otherDomain.key.outbound,
				UploadBytes:   dc.otherDomain.uploadBytes.Load(),
				DownloadBytes: dc.otherDomain.downloadBytes.Load(),
				Connections:   dc.otherDomain.connections.Load(),
			})
		}
		sort.Slice(domains, func(i, j int) bool {
			if domains[i].SrcIP != domains[j].SrcIP {
				return domains[i].SrcIP < domains[j].SrcIP
			}
			if domains[i].Domain != domains[j].Domain {
				return domains[i].Domain < domains[j].Domain
			}
			return domains[i].Outbound < domains[j].Outbound
		})

		daily[dc.date] = &DailyUsageSnapshot{
			Devices: devices,
			Domains: domains,
		}
	}

	return &TrafficSnapshot{
		StartedAt:      t.startedAt.UTC().Format(time.RFC3339Nano),
		Timestamp:      utcNow.Format(time.RFC3339Nano),
		Outbounds:      outbounds,
		ProbeOutbounds: probeOutbounds,
		InboundUsers:   inboundUsers,
		Daily:          daily,
	}
}

func snapshotOutbound(oc *outboundCounters) *OutboundTrafficSnapshot {
	buckets := make([]int64, len(firstResponseBounds))
	for i := range firstResponseBounds {
		buckets[i] = oc.firstRespBuckets[i].Load()
	}
	bounds := make([]float64, len(firstResponseBounds))
	copy(bounds, firstResponseBounds)

	return &OutboundTrafficSnapshot{
		UploadBytes:        oc.uploadBytes.Load(),
		DownloadBytes:      oc.downloadBytes.Load(),
		UDPUploadBytes:     oc.udpUploadBytes.Load(),
		UDPDownloadBytes:   oc.udpDownloadBytes.Load(),
		ConnectionsStarted: oc.connectionsStarted.Load(),
		ConnectionsEnded:   oc.connectionsEnded.Load(),
		ActiveConnections:  oc.activeConnections.Load(),
		EndedReceived:      oc.endedReceived.Load(),
		EndedMissing:       oc.endedMissing.Load(),
		EndedNoUpload:      oc.endedNoUpload.Load(),
		FirstResponse: FirstResponseHistogram{
			Bounds:     bounds,
			Buckets:    buckets,
			Count:      oc.firstRespCount.Load(),
			SumSeconds: float64(oc.firstRespSumUS.Load()) / 1e6,
		},
	}
}
