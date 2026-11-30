package capture

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netpulse/internal/geo"
	"netpulse/internal/metrics"
	"netpulse/internal/model"
	"netpulse/internal/parser"
)

const maxPacketBuffer = 5000

type FilterQuery struct {
	Direction string
	Protocol  string
	Search    string
	Process   string
	PID       int32
	MinSize   int
	Limit     int
}

type flowSample struct {
	ts           int64
	direction    string
	isProxyLocal bool
	sizeEst      bool
	ifaceName    string
	localIP      string
	remoteIP     string
	remotePort   uint16
	domain       string
	pid          int32
	processName  string
	destKey      string
	destSub      string
	regionKey    string
	regionSub    string
	regionCat    string
	protocol     string
	bytes        uint64
}

type Engine struct {
	geoResolver *geo.Resolver
	demoMode    bool
	selfPID     int32
	selfPort    atomic.Uint32

	mu            sync.RWMutex
	packets       []model.PacketEvent
	packetLookup  map[uint64]*model.PacketEvent
	nextID        atomic.Uint64
	totalCaptured atomic.Uint64
	droppedCount  atomic.Uint64
	paused        atomic.Bool

	settings model.AppSettings

	// Watched target rules (e.g. Ferry Server, Intranet, custom IPs/domains)
	targetMu  sync.RWMutex
	targets   []model.WatchTarget
	targetIPs map[string][]string

	// Passive DNS & per-connection SNI/HTTP-CONNECT caches
	dnsMu           sync.RWMutex
	ipToDomain      map[string]string
	ipPortToSNI     map[string]string
	connTupleToHost map[string]string
	rdnsPending     map[string]bool

	// Local machine IPs -> Interface name for direction & egress NIC attribution
	localIPMu      sync.RWMutex
	localIPs       map[string]bool
	localIPToIface map[string]string

	// Sliding window flow samples + unbounded cumulative totals (never plateau)
	flowMu       sync.RWMutex
	flowSamples  []flowSample
	cumOutBytes  uint64
	cumInBytes   uint64
	cumOutPkts   uint64
	cumInPkts    uint64
	procTotals   map[int32]*procNetAccum
	activeConns  int
	connsByPID   map[int32]int

	// Cached proxy config detection
	proxyMu   sync.RWMutex
	proxyInfo model.ProxyConfigInfo

	// Live capture status & backend control
	statusMu        sync.RWMutex
	mode            string
	modeLabel       string
	isAdmin         bool
	activeInterface string
	hint            string
	captureCancel   context.CancelFunc

	// Subscribers for live packet streaming
	subMu       sync.Mutex
	subscribers map[chan model.PacketEvent]struct{}

	// Platform backend
	backend platformCapture
}

type procNetAccum struct {
	outTotal uint64
	inTotal  uint64
	domains  map[string]uint64
}

type platformCapture interface {
	IsAdmin() bool
	ListInterfaces() []model.InterfaceInfo
	DetectProxy() model.ProxyConfigInfo
	ReadNICRates() (outBps, inBps float64, ok bool)
	ReadDNSCache() map[string]string
	StartCapture(
		ctx context.Context,
		preferredMode string,
		iface string,
		selfPort uint16,
		onPacket func(rawIP []byte),
		onConnEvent func(ev model.PacketEvent),
		onModeUpdate func(mode, modeLabel, hint string),
	) (mode string, modeLabel string, activeIface string, hint string)
	LookupOwner(transport, localIP string, localPort uint16, remoteIP string, remotePort uint16) (model.SocketOwner, bool)
	ActiveConnections() []model.SocketOwner
}

func NewEngine(geoResolver *geo.Resolver, demoMode bool) *Engine {
	var initTargets []model.WatchTarget
	if demoMode {
		initTargets = defaultWatchTargets()
	} else {
		initTargets = loadWatchTargets()
	}
	e := &Engine{
		geoResolver:    geoResolver,
		demoMode:       demoMode,
		selfPID:        int32(os.Getpid()),
		packets:        make([]model.PacketEvent, 0, 1024),
		packetLookup:   make(map[uint64]*model.PacketEvent, 1024),
		targets:         initTargets,
		targetIPs:       make(map[string][]string),
		ipToDomain:      make(map[string]string),
		ipPortToSNI:     make(map[string]string),
		connTupleToHost: make(map[string]string),
		rdnsPending:     make(map[string]bool),
		localIPs:       make(map[string]bool),
		localIPToIface: make(map[string]string),
		flowSamples:    make([]flowSample, 0, 2048),
		procTotals:     make(map[int32]*procNetAccum),
		connsByPID:     make(map[int32]int),
		subscribers:    make(map[chan model.PacketEvent]struct{}),
		settings: model.AppSettings{
			EnableOnlineGeo:  geoResolver.IsOnlineEnabled(),
			HideSelfTraffic:  true,
			DefaultDirection: "out",
		},
		backend: newPlatformCapture(),
	}
	e.refreshLocalIPs()
	return e
}

func (e *Engine) SetSelfPort(port uint16) {
	e.selfPort.Store(uint32(port))
}

func (e *Engine) GetProxyInfo() model.ProxyConfigInfo {
	e.proxyMu.RLock()
	defer e.proxyMu.RUnlock()
	return e.proxyInfo
}

func (e *Engine) Start(preferredMode string, iface string) {
	e.statusMu.Lock()
	if e.captureCancel != nil {
		e.captureCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.captureCancel = cancel
	e.statusMu.Unlock()

	if e.demoMode {
		e.statusMu.Lock()
		e.mode = "demo"
		e.modeLabel = "演示模式 (Demo)"
		e.isAdmin = true
		e.activeInterface = "WLAN / Ethernet (Demo)"
		e.hint = "当前为演示模式（展示本机软件 → 本地代理 → Ferry Server 的完整链路）。在 Windows 上运行 exe（不加 --demo）即可监控真实流量。"
		e.statusMu.Unlock()
		e.proxyMu.Lock()
		e.proxyInfo = model.ProxyConfigInfo{
			SystemProxyEnabled: true,
			SystemProxyServer:  "127.0.0.1:7890",
			DetectedProxies: []model.ProxyProcessInfo{
				{
					PID:          7420,
					ProcessName:  "mihomo-proxy.exe",
					ListenPorts:  []uint16{7890},
					ClientApps:   []string{"chrome.exe", "Code.exe", "python.exe", "Feishu.exe"},
					UpstreamList: []string{"10.88.12.20:8443", "10.88.12.20:8080"},
				},
			},
		}
		e.proxyMu.Unlock()
		go e.runDemoTraffic(ctx)
		return
	}

	e.refreshLocalIPs()
	isAdmin := e.backend.IsAdmin()
	selfPort := uint16(e.selfPort.Load())
	onModeUpdate := func(newMode, newLabel, newHint string) {
		e.statusMu.Lock()
		e.mode = newMode
		e.modeLabel = newLabel
		e.hint = newHint
		e.statusMu.Unlock()
	}
	mode, label, activeIface, hint := e.backend.StartCapture(ctx, preferredMode, iface, selfPort, e.handleRawIPPacket, e.ingestConnEvent, onModeUpdate)

	e.statusMu.Lock()
	e.isAdmin = isAdmin
	e.mode = mode
	e.modeLabel = label
	e.activeInterface = activeIface
	e.hint = hint
	e.statusMu.Unlock()

	// Refresh proxy info, OS DNS cache, and target domain IPs immediately
	e.proxyMu.Lock()
	e.proxyInfo = e.backend.DetectProxy()
	e.proxyMu.Unlock()

	go func() {
		e.syncOSDNSCache()
		e.RefreshTargetIPs()
	}()

	// Periodically refresh local IPs, proxy chain, OS DNS cache, target IPs, and active connection counts
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		dnsTick := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		defer dnsTick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-dnsTick.C:
				go func() {
					e.syncOSDNSCache()
					e.RefreshTargetIPs()
				}()
			case <-ticker.C:
				e.refreshLocalIPs()
				conns := e.backend.ActiveConnections()
				byPID := make(map[int32]int)
				for _, c := range conns {
					if c.PID > 0 {
						byPID[c.PID]++
					}
				}
				e.flowMu.Lock()
				e.activeConns = len(conns)
				e.connsByPID = byPID
				e.flowMu.Unlock()

				pInfo := e.backend.DetectProxy()
				e.proxyMu.Lock()
				e.proxyInfo = pInfo
				e.proxyMu.Unlock()
			}
		}
	}()
}

func (e *Engine) syncOSDNSCache() {
	if e.demoMode || e.backend == nil {
		return
	}
	cached := e.backend.ReadDNSCache()
	if len(cached) == 0 {
		return
	}
	e.dnsMu.Lock()
	for ip, dom := range cached {
		if ip != "" && dom != "" {
			e.ipToDomain[ip] = dom
		}
	}
	e.dnsMu.Unlock()
}

func (e *Engine) Stop() {
	e.statusMu.Lock()
	if e.captureCancel != nil {
		e.captureCancel()
		e.captureCancel = nil
	}
	e.statusMu.Unlock()
}

func (e *Engine) SwitchInterface(iface string, preferredMode string) {
	e.Start(preferredMode, iface)
}

func (e *Engine) SetPaused(paused bool) {
	e.paused.Store(paused)
}

func (e *Engine) Clear() {
	e.mu.Lock()
	e.packets = e.packets[:0]
	e.packetLookup = make(map[uint64]*model.PacketEvent, 1024)
	e.mu.Unlock()

	e.flowMu.Lock()
	e.flowSamples = e.flowSamples[:0]
	e.cumOutBytes = 0
	e.cumInBytes = 0
	e.cumOutPkts = 0
	e.cumInPkts = 0
	e.procTotals = make(map[int32]*procNetAccum)
	e.flowMu.Unlock()
}

func (e *Engine) UpdateSettings(s model.AppSettings) {
	e.mu.Lock()
	e.settings = s
	e.mu.Unlock()
	e.geoResolver.SetOnlineEnabled(s.EnableOnlineGeo)
}

func (e *Engine) GetStatus() model.CaptureStatus {
	e.statusMu.RLock()
	mode := e.mode
	label := e.modeLabel
	isAdmin := e.isAdmin
	activeIface := e.activeInterface
	hint := e.hint
	e.statusMu.RUnlock()

	e.mu.RLock()
	bufCount := len(e.packets)
	settings := e.settings
	e.mu.RUnlock()

	var ifaces []model.InterfaceInfo
	if e.demoMode {
		ifaces = []model.InterfaceInfo{
			{Name: "all", IPv4: []string{"192.168.1.108"}, IsUp: true, Active: true},
			{Name: "WLAN", IPv4: []string{"192.168.1.108"}, IsUp: true, Active: true},
			{Name: "Ethernet", IPv4: []string{"10.20.4.55"}, IsUp: true, Active: false},
		}
	} else {
		ifaces = e.backend.ListInterfaces()
		for i := range ifaces {
			if ifaces[i].Name == activeIface || activeIface == "all" && !ifaces[i].IsLoopback && len(ifaces[i].IPv4) > 0 {
				ifaces[i].Active = true
			}
		}
	}

	return model.CaptureStatus{
		Mode:            mode,
		ModeLabel:       label,
		IsAdmin:         isAdmin,
		Paused:          e.paused.Load(),
		ActiveInterface: activeIface,
		Interfaces:      ifaces,
		TotalCaptured:   e.totalCaptured.Load(),
		BufferedCount:   bufCount,
		DroppedCount:    e.droppedCount.Load(),
		SelfPID:         int(e.selfPID),
		Hint:            hint,
		Settings:        settings,
	}
}

func (e *Engine) Subscribe() chan model.PacketEvent {
	ch := make(chan model.PacketEvent, 128)
	e.subMu.Lock()
	e.subscribers[ch] = struct{}{}
	e.subMu.Unlock()
	return ch
}

func (e *Engine) Unsubscribe(ch chan model.PacketEvent) {
	e.subMu.Lock()
	delete(e.subscribers, ch)
	e.subMu.Unlock()
}

func (e *Engine) refreshLocalIPs() {
	ips := make(map[string]bool)
	ipToIf := make(map[string]string)
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
					s := ipNet.IP.String()
					ips[s] = true
					ipToIf[s] = iface.Name
				}
			}
		}
	}
	ips["127.0.0.1"] = true
	ips["::1"] = true

	e.localIPMu.Lock()
	e.localIPs = ips
	e.localIPToIface = ipToIf
	e.localIPMu.Unlock()
}

func (e *Engine) isLocalIP(ip string) bool {
	e.localIPMu.RLock()
	ok := e.localIPs[ip]
	e.localIPMu.RUnlock()
	return ok
}

func (e *Engine) interfaceForLocalIP(ip string) string {
	e.localIPMu.RLock()
	name := e.localIPToIface[ip]
	e.localIPMu.RUnlock()
	return name
}

func (e *Engine) handleRawIPPacket(rawIP []byte) {
	if e.paused.Load() {
		return
	}
	res, ok := parser.ParseIPPacket(rawIP)
	if !ok {
		return
	}
	ev := res.Event
	ev.Timestamp = time.Now().UnixMilli()

	// Record any passive DNS bindings first
	if len(res.DNSBindings) > 0 {
		e.dnsMu.Lock()
		for _, b := range res.DNSBindings {
			e.ipToDomain[b.IP] = b.Domain
		}
		e.dnsMu.Unlock()
	}

	// Determine packet direction
	srcLocal := e.isLocalIP(ev.SrcIP)
	dstLocal := e.isLocalIP(ev.DstIP)

	// Skip pure localhost traffic (including dashboard localhost HTTP/SSE)
	if (ev.SrcIP == "127.0.0.1" && ev.DstIP == "127.0.0.1") || (ev.SrcIP == "::1" && ev.DstIP == "::1") {
		return
	}

	if srcLocal && !dstLocal {
		ev.Direction = "out"
		ev.LocalIP, ev.LocalPort = ev.SrcIP, ev.SrcPort
		ev.RemoteIP, ev.RemotePort = ev.DstIP, ev.DstPort
	} else if dstLocal && !srcLocal {
		ev.Direction = "in"
		ev.LocalIP, ev.LocalPort = ev.DstIP, ev.DstPort
		ev.RemoteIP, ev.RemotePort = ev.SrcIP, ev.SrcPort
	} else {
		// Same host / multicast / unknown — treat as outbound if source is local
		if srcLocal {
			ev.Direction = "out"
			ev.LocalIP, ev.LocalPort = ev.SrcIP, ev.SrcPort
			ev.RemoteIP, ev.RemotePort = ev.DstIP, ev.DstPort
		} else {
			ev.Direction = "in"
			ev.LocalIP, ev.LocalPort = ev.DstIP, ev.DstPort
			ev.RemoteIP, ev.RemotePort = ev.SrcIP, ev.SrcPort
		}
	}

	// Cache SNI / HTTP Host / HTTP CONNECT per exact 4-tuple first (preserves target host even through a shared corporate HTTP proxy!)
	if res.ExtractedHost != "" {
		ev.Domain = res.ExtractedHost
		ev.DomainSource = res.HostSource
		if res.HostSource == "sni" || res.HostSource == "http" {
			tupleKey := fmt.Sprintf("%d|%s:%d", ev.LocalPort, ev.RemoteIP, ev.RemotePort)
			ipPortKey := fmt.Sprintf("%s:%d", ev.RemoteIP, ev.RemotePort)
			isHTTPConnect := ev.Decoded != nil && ev.Decoded.HTTP != nil && ev.Decoded.HTTP.Method == "CONNECT"

			e.dnsMu.Lock()
			if len(e.connTupleToHost) > 8000 {
				e.connTupleToHost = make(map[string]string, 1024)
			}
			e.connTupleToHost[tupleKey] = res.ExtractedHost
			// Do not poison shared proxy IP:Port mapping when HTTP CONNECT tunnels many sites through one proxy IP
			if !isHTTPConnect {
				e.ipPortToSNI[ipPortKey] = res.ExtractedHost
				if _, exists := e.ipToDomain[ev.RemoteIP]; !exists {
					e.ipToDomain[ev.RemoteIP] = res.ExtractedHost
				}
			}
			e.dnsMu.Unlock()
		}
	} else {
		e.resolveDomainForEvent(&ev)
	}

	// Correlate socket -> process owner
	if owner, found := e.backend.LookupOwner(ev.Transport, ev.LocalIP, ev.LocalPort, ev.RemoteIP, ev.RemotePort); found {
		ev.PID = owner.PID
		ev.ProcessName = owner.ProcessName
		ev.ProcessPath = owner.ProcessPath
	} else {
		ev.ProcessName = "System / 未知进程"
	}

	// Optional self-traffic suppression
	e.mu.RLock()
	hideSelf := e.settings.HideSelfTraffic
	e.mu.RUnlock()
	if hideSelf && ev.PID == e.selfPID {
		return
	}

	// Geo / Organization classification & egress NIC name
	ev.Geo = e.geoResolver.Lookup(ev.RemoteIP, ev.Domain)
	if ev.InterfaceName == "" {
		ev.InterfaceName = e.interfaceForLocalIP(ev.LocalIP)
	}

	e.ingestEvent(ev)
}

func (e *Engine) resolveDomainForEvent(ev *model.PacketEvent) {
	tupleKey := fmt.Sprintf("%d|%s:%d", ev.LocalPort, ev.RemoteIP, ev.RemotePort)
	key := fmt.Sprintf("%s:%d", ev.RemoteIP, ev.RemotePort)
	e.dnsMu.RLock()
	if host, ok := e.connTupleToHost[tupleKey]; ok {
		ev.Domain = host
		ev.DomainSource = "sni"
		e.dnsMu.RUnlock()
		return
	}
	if sni, ok := e.ipPortToSNI[key]; ok {
		ev.Domain = sni
		ev.DomainSource = "sni"
		e.dnsMu.RUnlock()
		return
	}
	if dom, ok := e.ipToDomain[ev.RemoteIP]; ok {
		ev.Domain = dom
		ev.DomainSource = "dns"
		e.dnsMu.RUnlock()
		return
	}
	alreadyPending := e.rdnsPending[ev.RemoteIP]
	e.dnsMu.RUnlock()

	// Kick off non-blocking reverse DNS once per public IP
	if !alreadyPending && ev.RemoteIP != "" {
		ip := net.ParseIP(ev.RemoteIP)
		if ip != nil && !ip.IsLoopback() && !ip.IsMulticast() {
			e.dnsMu.Lock()
			if !e.rdnsPending[ev.RemoteIP] && len(e.rdnsPending) < 128 {
				e.rdnsPending[ev.RemoteIP] = true
				targetIP := ev.RemoteIP
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
					defer cancel()
					names, err := net.DefaultResolver.LookupAddr(ctx, targetIP)
					e.dnsMu.Lock()
					defer e.dnsMu.Unlock()
					delete(e.rdnsPending, targetIP)
					if err == nil && len(names) > 0 {
						host := strings.TrimSuffix(names[0], ".")
						if _, exists := e.ipToDomain[targetIP]; !exists {
							e.ipToDomain[targetIP] = host
						}
					}
				}()
			}
			e.dnsMu.Unlock()
		}
	}
}

// ingestConnEvent enriches connection/EStats events with domain resolution, GeoIP, and interface names.
func (e *Engine) ingestConnEvent(ev model.PacketEvent) {
	if e.paused.Load() {
		return
	}
	e.mu.RLock()
	hideSelf := e.settings.HideSelfTraffic
	e.mu.RUnlock()
	if hideSelf && ev.PID == e.selfPID {
		return
	}
	if ev.IsProxyLocal {
		ev.InterfaceName = fmt.Sprintf("本地代理 (127.0.0.1:%d)", ev.RemotePort)
		ev.Geo = model.GeoInfo{Country: "本机代理回环", CountryCode: "LO", Org: "Local Proxy", Category: "Loopback"}
		if ev.Domain == "" {
			ev.Domain = fmt.Sprintf("127.0.0.1:%d", ev.RemotePort)
		}
	} else {
		if ev.Domain == "" {
			e.resolveDomainForEvent(&ev)
		}
		if ev.Geo.Country == "" {
			ev.Geo = e.geoResolver.Lookup(ev.RemoteIP, ev.Domain)
		}
		if ev.InterfaceName == "" {
			ev.InterfaceName = e.interfaceForLocalIP(ev.LocalIP)
		}
	}
	e.ingestEvent(ev)
}

func (e *Engine) ingestEvent(ev model.PacketEvent) {
	if e.paused.Load() {
		return
	}
	ev.ID = e.nextID.Add(1)
	if ev.Timestamp == 0 {
		ev.Timestamp = time.Now().UnixMilli()
	}
	if ev.ProcessName == "" {
		ev.ProcessName = "System / 未知进程"
	}
	e.totalCaptured.Add(1)

	evCopy := ev
	e.mu.Lock()
	if len(e.packets) >= maxPacketBuffer {
		evicted := e.packets[0]
		delete(e.packetLookup, evicted.ID)
		copy(e.packets, e.packets[1:])
		e.packets[len(e.packets)-1] = evCopy
	} else {
		e.packets = append(e.packets, evCopy)
	}
	e.packetLookup[evCopy.ID] = &evCopy
	e.mu.Unlock()

	// Record flow sample
	destKey := ev.Domain
	destSub := ev.RemoteIP
	if destKey == "" {
		destKey = ev.RemoteIP
		destSub = fmt.Sprintf("Port %d", ev.RemotePort)
	}
	regionKey := ev.Geo.Org
	if regionKey == "" || regionKey == "Public Internet" {
		regionKey = ev.Geo.Country
	}
	if regionKey == "" {
		regionKey = "公网"
	}
	regionSub := ev.Geo.Country

	if ev.InterfaceName == "" && ev.LocalIP != "" {
		ev.InterfaceName = e.interfaceForLocalIP(ev.LocalIP)
	}

	e.flowMu.Lock()
	e.flowSamples = append(e.flowSamples, flowSample{
		ts:           ev.Timestamp,
		direction:    ev.Direction,
		isProxyLocal: ev.IsProxyLocal,
		sizeEst:      ev.SizeEstimated,
		ifaceName:    ev.InterfaceName,
		localIP:      ev.LocalIP,
		remoteIP:     ev.RemoteIP,
		remotePort:   ev.RemotePort,
		domain:       ev.Domain,
		pid:          ev.PID,
		processName:  ev.ProcessName,
		destKey:      destKey,
		destSub:      destSub,
		regionKey:    regionKey,
		regionSub:    regionSub,
		regionCat:    ev.Geo.Category,
		protocol:     ev.Protocol,
		bytes:        uint64(ev.Size),
	})
	// Unbounded cumulative totals (external/LAN only — never double-count local 127.0.0.1 proxy hop)
	if !ev.IsProxyLocal {
		if ev.Direction == "out" {
			e.cumOutBytes += uint64(ev.Size)
			e.cumOutPkts++
		} else {
			e.cumInBytes += uint64(ev.Size)
			e.cumInPkts++
		}
	}
	if len(e.flowSamples) > 60000 {
		cutoff := time.Now().Add(-600 * time.Second).UnixMilli()
		idx := 0
		for idx < len(e.flowSamples) && e.flowSamples[idx].ts < cutoff {
			idx++
		}
		if idx > 0 {
			e.flowSamples = append([]flowSample(nil), e.flowSamples[idx:]...)
		} else {
			e.flowSamples = e.flowSamples[len(e.flowSamples)-45000:]
		}
	}

	if ev.PID > 0 {
		acc, ok := e.procTotals[ev.PID]
		if !ok {
			acc = &procNetAccum{domains: make(map[string]uint64)}
			e.procTotals[ev.PID] = acc
		}
		if ev.Direction == "out" {
			acc.outTotal += uint64(ev.Size)
		} else {
			acc.inTotal += uint64(ev.Size)
		}
		if destKey != "" && len(acc.domains) < 64 {
			acc.domains[destKey] += uint64(ev.Size)
		}
	}
	e.flowMu.Unlock()

	// Fan out to live SSE subscribers (non-blocking)
	e.subMu.Lock()
	for ch := range e.subscribers {
		select {
		case ch <- ev:
		default:
			e.droppedCount.Add(1)
		}
	}
	e.subMu.Unlock()
}

func (e *Engine) GetNetworkSummary() metrics.NetworkSummary {
	now := time.Now().UnixMilli()
	rateWindowStart := now - 2000 // 2s smoothed instantaneous rate

	e.flowMu.RLock()
	defer e.flowMu.RUnlock()

	var outBytes, inBytes uint64
	var pktCount int
	pidRateOut := make(map[int32]uint64)
	pidRateIn := make(map[int32]uint64)

	for i := len(e.flowSamples) - 1; i >= 0; i-- {
		s := e.flowSamples[i]
		if s.ts < rateWindowStart {
			break
		}
		if s.isProxyLocal {
			continue
		}
		pktCount++
		if s.direction == "out" {
			outBytes += s.bytes
			if s.pid > 0 {
				pidRateOut[s.pid] += s.bytes
			}
		} else {
			inBytes += s.bytes
			if s.pid > 0 {
				pidRateIn[s.pid] += s.bytes
			}
		}
	}

	outBps := float64(outBytes) / 2.0
	inBps := float64(inBytes) / 2.0

	// In non-admin connection-only mode, read real NIC octets via Windows GetIfTable
	// so the header throughput bar always shows authentic live network speed!
	e.statusMu.RLock()
	curMode := e.mode
	e.statusMu.RUnlock()
	if curMode == "connections_only" && !e.demoMode {
		if nicOut, nicIn, ok := e.backend.ReadNICRates(); ok {
			outBps = nicOut
			inBps = nicIn
		}
	}

	byPID := make(map[int32]metrics.NetworkProcessTraffic)
	for pid, acc := range e.procTotals {
		topDoms := topKeysByValue(acc.domains, 3)
		byPID[pid] = metrics.NetworkProcessTraffic{
			PID:        pid,
			OutBps:     float64(pidRateOut[pid]) / 2.0,
			InBps:      float64(pidRateIn[pid]) / 2.0,
			OutTotal:   acc.outTotal,
			InTotal:    acc.inTotal,
			ConnCount:  e.connsByPID[pid],
			TopDomains: topDoms,
		}
	}
	for pid, cnt := range e.connsByPID {
		if _, ok := byPID[pid]; !ok {
			byPID[pid] = metrics.NetworkProcessTraffic{
				PID:       pid,
				ConnCount: cnt,
			}
		}
	}

	return metrics.NetworkSummary{
		OutBps:        outBps,
		InBps:         inBps,
		PacketsPerSec: float64(pktCount) / 2.0,
		ActiveConns:   e.activeConns,
		ByPID:         byPID,
	}
}

func (e *Engine) QueryPackets(q FilterQuery) []model.PacketEvent {
	if q.Limit <= 0 || q.Limit > 1000 {
		q.Limit = 200
	}
	searchLow := strings.ToLower(strings.TrimSpace(q.Search))
	procLow := strings.ToLower(strings.TrimSpace(q.Process))
	protoUp := strings.ToUpper(strings.TrimSpace(q.Protocol))

	e.mu.RLock()
	defer e.mu.RUnlock()

	res := make([]model.PacketEvent, 0, q.Limit)
	// Return newest first
	for i := len(e.packets) - 1; i >= 0 && len(res) < q.Limit; i-- {
		p := e.packets[i]
		if !matchPacket(&p, q.Direction, protoUp, procLow, q.PID, q.MinSize, searchLow) {
			continue
		}
		res = append(res, p)
	}
	return res
}

func (e *Engine) GetExportPackets(q FilterQuery) []model.PacketEvent {
	q.Limit = maxPacketBuffer
	list := e.QueryPackets(q)
	// Reverse to chronological order for PCAP export
	for i, j := 0, len(list)-1; i < j; i, j = i+1, j-1 {
		list[i], list[j] = list[j], list[i]
	}
	return list
}

func (e *Engine) GetPacketDetail(id uint64) (*model.PacketDetail, bool) {
	e.mu.RLock()
	p, ok := e.packetLookup[id]
	e.mu.RUnlock()
	if !ok || p == nil {
		return nil, false
	}

	detail := &model.PacketDetail{
		PacketEvent:   *p,
		PayloadText:   parser.ExtractPrintableText(p.RawPayload, len(p.RawPayload)),
		PayloadHex:    parser.FormatHexDump(p.RawPayload),
		CapturedBytes: len(p.RawPayload),
		Truncated:     p.PayloadSize > len(p.RawPayload),
	}
	if len(p.RawPayload) > 0 && len(p.RawPayload) <= 4096 {
		detail.PayloadBase64 = base64.StdEncoding.EncodeToString(p.RawPayload)
	}
	return detail, true
}

func matchPacket(p *model.PacketEvent, dir, protoUp, procLow string, pid int32, minSize int, searchLow string) bool {
	if dir == "proxy" {
		if !p.IsProxyLocal {
			return false
		}
	} else if dir != "" && dir != "all" {
		if p.IsProxyLocal || p.Direction != dir {
			return false
		}
	}
	if protoUp != "" && protoUp != "ALL" && strings.ToUpper(p.Protocol) != protoUp && strings.ToUpper(p.Transport) != protoUp {
		return false
	}
	if pid > 0 && p.PID != pid {
		return false
	}
	if procLow != "" && !strings.Contains(strings.ToLower(p.ProcessName), procLow) {
		return false
	}
	if minSize > 0 && p.Size < minSize {
		return false
	}
	if searchLow != "" {
		haystack := strings.ToLower(fmt.Sprintf("%s %d %s %s %s %d %d %s %s %s %s %s",
			p.ProcessName, p.PID, p.Domain, p.SrcIP, p.DstIP, p.SrcPort, p.DstPort,
			p.Protocol, p.Geo.Country, p.Geo.Org, p.Summary, p.PayloadPreview))
		if !strings.Contains(haystack, searchLow) {
			return false
		}
	}
	return true
}

func (e *Engine) GetFlowGraph(direction string, windowSec int) model.FlowGraph {
	if direction == "" {
		direction = "out"
	}
	if windowSec <= 0 {
		windowSec = 60
	}
	cutoff := int64(0)
	if windowSec < 3600 {
		cutoff = time.Now().Add(-time.Duration(windowSec) * time.Second).UnixMilli()
	}

	type nodeAgg struct {
		node   model.FlowNode
		protos map[string]bool
	}
	type linkAgg struct {
		link model.FlowLink
	}

	procs := make(map[string]*nodeAgg)
	dests := make(map[string]*nodeAgg)
	regions := make(map[string]*nodeAgg)
	p2d := make(map[string]*linkAgg)
	d2r := make(map[string]*linkAgg)

	var totalBytes, totalOut, totalIn, totalPackets uint64

	e.flowMu.RLock()
	for i := len(e.flowSamples) - 1; i >= 0; i-- {
		s := e.flowSamples[i]
		if cutoff > 0 && s.ts < cutoff {
			break
		}
		if direction != "all" && s.direction != direction {
			continue
		}

		totalBytes += s.bytes
		totalPackets++
		if s.direction == "out" {
			totalOut += s.bytes
		} else {
			totalIn += s.bytes
		}

		pID := "proc:" + s.processName
		dID := "dest:" + s.destKey
		rID := "reg:" + s.regionKey

		addNode := func(m map[string]*nodeAgg, id, label, sub, cat string, pid int32) {
			n, ok := m[id]
			if !ok {
				n = &nodeAgg{
					node:   model.FlowNode{ID: id, Label: label, SubLabel: sub, Category: cat, PID: pid},
					protos: make(map[string]bool),
				}
				m[id] = n
			}
			n.node.Bytes += s.bytes
			n.node.Packets++
			if s.direction == "out" {
				n.node.OutBytes += s.bytes
			} else {
				n.node.InBytes += s.bytes
			}
			n.protos[s.protocol] = true
		}

		pSub := ""
		if s.pid > 0 {
			pSub = fmt.Sprintf("PID %d", s.pid)
		}
		addNode(procs, pID, s.processName, pSub, "process", s.pid)
		addNode(dests, dID, s.destKey, s.destSub, s.protocol, 0)
		addNode(regions, rID, s.regionKey, s.regionSub, s.regionCat, 0)

		addLink := func(m map[string]*linkAgg, src, dst string) {
			k := src + "->" + dst
			l, ok := m[k]
			if !ok {
				l = &linkAgg{link: model.FlowLink{Source: src, Target: dst, Protocol: s.protocol}}
				m[k] = l
			}
			l.link.Bytes += s.bytes
			l.link.Packets++
			if s.direction == "out" {
				l.link.OutBytes += s.bytes
			} else {
				l.link.InBytes += s.bytes
			}
		}
		addLink(p2d, pID, dID)
		addLink(d2r, dID, rID)
	}
	e.flowMu.RUnlock()

	topNodes := func(m map[string]*nodeAgg, maxN int) ([]model.FlowNode, map[string]bool) {
		list := make([]model.FlowNode, 0, len(m))
		for _, agg := range m {
			for pr := range agg.protos {
				agg.node.Protocols = append(agg.node.Protocols, pr)
			}
			sort.Strings(agg.node.Protocols)
			list = append(list, agg.node)
		}
		sort.Slice(list, func(i, j int) bool { return list[i].Bytes > list[j].Bytes })
		if len(list) > maxN {
			list = list[:maxN]
		}
		keep := make(map[string]bool, len(list))
		for _, n := range list {
			keep[n.ID] = true
		}
		return list, keep
	}

	procNodes, keepP := topNodes(procs, 10)
	destNodes, keepD := topNodes(dests, 14)
	regNodes, keepR := topNodes(regions, 9)

	filterLinks := func(m map[string]*linkAgg, srcSet, dstSet map[string]bool) []model.FlowLink {
		out := make([]model.FlowLink, 0, len(m))
		for _, la := range m {
			if srcSet[la.link.Source] && dstSet[la.link.Target] {
				out = append(out, la.link)
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Bytes > out[j].Bytes })
		return out
	}

	return model.FlowGraph{
		WindowSec:    windowSec,
		Direction:    direction,
		TotalBytes:   totalBytes,
		TotalOut:     totalOut,
		TotalIn:      totalIn,
		TotalPackets: totalPackets,
		Processes:    procNodes,
		Destinations: destNodes,
		Regions:      regNodes,
		ProcToDest:   filterLinks(p2d, keepP, keepD),
		DestToRegion: filterLinks(d2r, keepD, keepR),
	}
}

// readPCAPStream reads a standard libpcap stream (e.g., from tshark or tcpdump stdout)
// and emits raw IPv4/IPv6 packet slices.
func readPCAPStream(r io.Reader, onRawIP func([]byte)) error {
	br := bufio.NewReaderSize(r, 128*1024)
	var ghdr [24]byte
	if _, err := io.ReadFull(br, ghdr[:]); err != nil {
		return err
	}

	var bo binary.ByteOrder
	magic := binary.LittleEndian.Uint32(ghdr[0:4])
	switch magic {
	case 0xa1b2c3d4, 0xa1b23c4d:
		bo = binary.LittleEndian
	case 0xd4c3b2a1, 0x4d3cb2a1:
		bo = binary.BigEndian
	default:
		return fmt.Errorf("invalid pcap magic: 0x%x", magic)
	}
	linkType := bo.Uint32(ghdr[20:24])

	var phdr [16]byte
	pktBuf := make([]byte, 65536)

	for {
		if _, err := io.ReadFull(br, phdr[:]); err != nil {
			return err
		}
		inclLen := bo.Uint32(phdr[8:12])
		if inclLen > uint32(len(pktBuf)) {
			pktBuf = make([]byte, inclLen)
		}
		if _, err := io.ReadFull(br, pktBuf[:inclLen]); err != nil {
			return err
		}
		frame := pktBuf[:inclLen]

		switch linkType {
		case 1: // Ethernet
			if len(frame) < 14 {
				continue
			}
			etherType := binary.BigEndian.Uint16(frame[12:14])
			off := 14
			if etherType == 0x8100 && len(frame) >= 18 {
				etherType = binary.BigEndian.Uint16(frame[16:18])
				off = 18
			}
			if etherType == 0x0800 || etherType == 0x86DD {
				onRawIP(frame[off:])
			}
		case 101, 12: // Raw IP
			onRawIP(frame)
		case 0, 108: // BSD Null / Loopback (macOS utun/lo0)
			if len(frame) > 4 {
				onRawIP(frame[4:])
			}
		case 113: // Linux cooked SLL
			if len(frame) > 16 {
				onRawIP(frame[16:])
			}
		}
	}
}

func topKeysByValue(m map[string]uint64, n int) []string {
	type kv struct {
		k string
		v uint64
	}
	arr := make([]kv, 0, len(m))
	for k, v := range m {
		arr = append(arr, kv{k, v})
	}
	sort.Slice(arr, func(i, j int) bool { return arr[i].v > arr[j].v })
	if len(arr) > n {
		arr = arr[:n]
	}
	out := make([]string, len(arr))
	for i, x := range arr {
		out[i] = x.k
	}
	return out
}

// runDemoTraffic generates authentic binary packets parsed by parser.ParseIPPacket
// so users can explore the full visualization, Hex viewer, and PCAP export immediately.
func (e *Engine) runDemoTraffic(ctx context.Context) {
	type demoFlow struct {
		pid      int32
		proc     string
		path     string
		iface    string
		localIP  string
		dstIP    string
		dstPort  uint16
		domain   string
		kind     string // "tls_ch", "tls_data", "dns", "http", "quic"
		httpPath string
		httpBody string
		minSize  int
		maxSize  int
		outBias  int // 0-100 % outbound
		weight   int
	}

	flows := []demoFlow{
		// Local apps -> local proxy (127.0.0.1:7890)
		{9412, "chrome.exe", `C:\Program Files\Google\Chrome\Application\chrome.exe`, "本地代理 (127.0.0.1:7890)", "127.0.0.1", "127.0.0.1", 7890, "127.0.0.1:7890", "tls_data", "", "", 1200, 4200, 75, 16},
		{11204, "Code.exe", `C:\Users\dev\AppData\Local\Programs\Microsoft VS Code\Code.exe`, "本地代理 (127.0.0.1:7890)", "127.0.0.1", "127.0.0.1", 7890, "127.0.0.1:7890", "tls_data", "", "", 800, 2600, 70, 12},
		{14820, "python.exe", `C:\Users\dev\venv\python.exe`, "本地代理 (127.0.0.1:7890)", "127.0.0.1", "127.0.0.1", 7890, "127.0.0.1:7890", "tls_data", "", "", 950, 3200, 88, 10},

		// Proxy -> Ferry Server (via Ethernet / VPN-TUN)
		{7420, "mihomo-proxy.exe", `C:\Tools\Proxy\mihomo-proxy.exe`, "Ethernet (公司内网)", "10.20.4.55", "10.88.12.20", 8443, "ferry.corp.internal", "tls_data", "", "", 1800, 5200, 86, 22},
		{7420, "mihomo-proxy.exe", `C:\Tools\Proxy\mihomo-proxy.exe`, "Ethernet (公司内网)", "10.20.4.55", "10.88.12.20", 8080, "ferry.corp.internal", "http", "/api/ferry/tunnel/push", `{"stream":"proxy_fwd","chunks":12,"bytes":4096}`, 420, 860, 85, 8},
		{7420, "mihomo-proxy.exe", `C:\Tools\Proxy\mihomo-proxy.exe`, "Ethernet (公司内网)", "10.20.4.55", "140.82.112.6", 443, "api.github.com", "tls_ch", "", "", 540, 1480, 58, 10},

		// Direct LAN / office traffic
		{6180, "WeChat.exe", `C:\Program Files\Tencent\WeChat\WeChat.exe`, "WLAN", "192.168.1.108", "183.232.95.14", 443, "szshort.weixin.qq.com", "tls_data", "", "", 220, 1180, 55, 7},
		{15904, "Feishu.exe", `C:\Users\dev\AppData\Local\Feishu\Feishu.exe`, "WLAN", "192.168.1.108", "110.43.82.19", 443, "internal-api-lark.feishu.cn", "tls_ch", "", "", 380, 1320, 58, 8},
		{2044, "svchost.exe", `C:\Windows\System32\svchost.exe`, "WLAN", "192.168.1.108", "223.5.5.5", 53, "ferry.corp.internal", "dns", "", "", 74, 118, 50, 5},
		{8824, "python.exe", `C:\Users\dev\venv\python.exe`, "WLAN", "192.168.1.108", "47.95.164.112", 9090, "", "tls_data", "", "", 740, 1520, 88, 5},
	}

	var weighted []demoFlow
	for _, f := range flows {
		for i := 0; i < f.weight; i++ {
			weighted = append(weighted, f)
		}
	}

	emitOne := func(f demoFlow, forceOut bool, tsOverride int64) {
		isOut := forceOut || rand.Intn(100) < f.outBias
		ephemeralPort := uint16(50000 + rand.Intn(14000))

		var rawIP []byte
		var payload []byte
		var proto byte = 6
		var flags byte = 0x18 // PSH,ACK

		switch f.kind {
		case "tls_ch":
			payload = buildDemoTLSClientHello(f.domain)
		case "tls_data":
			sz := f.minSize + rand.Intn(f.maxSize-f.minSize+1)
			payload = make([]byte, sz)
			payload[0] = 0x17
			payload[1] = 0x03
			payload[2] = 0x03
			binary.BigEndian.PutUint16(payload[3:5], uint16(sz-5))
			for i := 5; i < sz; i++ {
				payload[i] = byte(rand.Intn(256))
			}
		case "http":
			if isOut {
				req := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: FerryClient/3.2 (Windows NT 10.0)\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
					f.httpPath, f.domain, len(f.httpBody), f.httpBody)
				payload = []byte(req)
			} else {
				resp := "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nServer: ferry-gw/2.4\r\nContent-Length: 27\r\n\r\n{\"ok\":true,\"accepted\":true}"
				payload = []byte(resp)
			}
		case "dns":
			proto = 17
			payload = buildDemoDNS(f.domain, !isOut, f.dstIP)
		case "quic":
			proto = 17
			sz := f.minSize + rand.Intn(f.maxSize-f.minSize+1)
			payload = make([]byte, sz)
			payload[0] = 0xc3
			for i := 1; i < sz; i++ {
				payload[i] = byte(rand.Intn(256))
			}
		}

		srcIP, dstIP := f.localIP, f.dstIP
		srcPort, dstPort := ephemeralPort, f.dstPort
		if !isOut {
			srcIP, dstIP = f.dstIP, f.localIP
			srcPort, dstPort = f.dstPort, ephemeralPort
		}

		if proto == 6 {
			rawIP = makeSyntheticIPv4TCP(srcIP, dstIP, srcPort, dstPort, flags, payload)
		} else {
			rawIP = makeSyntheticIPv4UDP(srcIP, dstIP, srcPort, dstPort, payload)
		}

		res, ok := parser.ParseIPPacket(rawIP)
		if !ok {
			return
		}
		ev := res.Event
		if tsOverride > 0 {
			ev.Timestamp = tsOverride
		} else {
			ev.Timestamp = time.Now().UnixMilli()
		}
		ev.InterfaceName = f.iface
		ev.IsProxyLocal = f.localIP == "127.0.0.1" && f.dstIP == "127.0.0.1"
		if ev.IsProxyLocal {
			ev.Protocol = "PROXY"
		}
		if isOut {
			ev.Direction = "out"
			ev.LocalIP, ev.LocalPort = srcIP, srcPort
			ev.RemoteIP, ev.RemotePort = dstIP, dstPort
		} else {
			ev.Direction = "in"
			ev.LocalIP, ev.LocalPort = dstIP, dstPort
			ev.RemoteIP, ev.RemotePort = srcIP, srcPort
		}
		ev.PID = f.pid
		ev.ProcessName = f.proc
		ev.ProcessPath = f.path
		if ev.Domain == "" && f.domain != "" {
			ev.Domain = f.domain
			ev.DomainSource = "sni"
		}
		ev.Geo = e.geoResolver.Lookup(ev.RemoteIP, ev.Domain)
		e.ingestEvent(ev)
	}

	// Pre-populate active connection counts in demo
	e.flowMu.Lock()
	e.activeConns = 38
	e.connsByPID = map[int32]int{
		14820: 7, 9412: 12, 11204: 6, 6180: 4, 15904: 4, 17220: 2, 8824: 2, 2044: 1,
	}
	e.flowMu.Unlock()

	// Seed 6 regular beacon heartbeats (every 5s) + 55 mixed packets so audit & Ferry cards shine immediately
	now := time.Now().UnixMilli()
	beaconFlow := demoFlow{
		pid: 2044, proc: "bg-telemetry.exe", path: `C:\ProgramData\CorpAgent\bg-telemetry.exe`,
		iface: "WLAN", localIP: "192.168.1.108", dstIP: "20.42.65.92", dstPort: 443,
		domain: "heartbeat.telemetry-agent.net", kind: "tls_ch", minSize: 320, maxSize: 420, outBias: 100,
	}
	for i := 6; i >= 1; i-- {
		emitOne(beaconFlow, true, now-int64(i*5000))
	}
	for i := 0; i < 55; i++ {
		emitOne(weighted[rand.Intn(len(weighted))], false, now-int64((55-i)*300))
	}

	ticker := time.NewTicker(300 * time.Millisecond)
	beaconTicker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	defer beaconTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-beaconTicker.C:
			emitOne(beaconFlow, true, 0)
		case <-ticker.C:
			burst := 1 + rand.Intn(2)
			for i := 0; i < burst; i++ {
				emitOne(weighted[rand.Intn(len(weighted))], false, 0)
			}
		}
	}
}

func makeSyntheticIPv4TCP(srcIP, dstIP string, srcPort, dstPort uint16, flags byte, payload []byte) []byte {
	total := 40 + len(payload)
	buf := make([]byte, total)
	buf[0] = 0x45
	binary.BigEndian.PutUint16(buf[2:4], uint16(total))
	binary.BigEndian.PutUint16(buf[4:6], uint16(rand.Intn(65535)))
	buf[6] = 0x40 // DF
	buf[8] = 64
	buf[9] = 6
	copy(buf[12:16], net.ParseIP(srcIP).To4())
	copy(buf[16:20], net.ParseIP(dstIP).To4())
	binary.BigEndian.PutUint16(buf[20:22], srcPort)
	binary.BigEndian.PutUint16(buf[22:24], dstPort)
	binary.BigEndian.PutUint32(buf[24:28], rand.Uint32())
	binary.BigEndian.PutUint32(buf[28:32], rand.Uint32())
	buf[32] = 0x50
	buf[33] = flags
	binary.BigEndian.PutUint16(buf[34:36], 65535)
	copy(buf[40:], payload)
	return buf
}

func makeSyntheticIPv4UDP(srcIP, dstIP string, srcPort, dstPort uint16, payload []byte) []byte {
	total := 28 + len(payload)
	buf := make([]byte, total)
	buf[0] = 0x45
	binary.BigEndian.PutUint16(buf[2:4], uint16(total))
	buf[8] = 64
	buf[9] = 17
	copy(buf[12:16], net.ParseIP(srcIP).To4())
	copy(buf[16:20], net.ParseIP(dstIP).To4())
	binary.BigEndian.PutUint16(buf[20:22], srcPort)
	binary.BigEndian.PutUint16(buf[22:24], dstPort)
	binary.BigEndian.PutUint16(buf[24:26], uint16(8+len(payload)))
	copy(buf[28:], payload)
	return buf
}

func buildDemoTLSClientHello(sni string) []byte {
	var ext bytes.Buffer
	// SNI extension
	sniB := []byte(sni)
	binary.Write(&ext, binary.BigEndian, uint16(0x0000))
	binary.Write(&ext, binary.BigEndian, uint16(len(sniB)+5))
	binary.Write(&ext, binary.BigEndian, uint16(len(sniB)+3))
	ext.WriteByte(0)
	binary.Write(&ext, binary.BigEndian, uint16(len(sniB)))
	ext.Write(sniB)
	// ALPN extension (h2, http/1.1)
	alpn := []byte{0x00, 0x0c, 0x02, 'h', '2', 0x08, 'h', 't', 't', 'p', '/', '1', '.', '1'}
	binary.Write(&ext, binary.BigEndian, uint16(0x0010))
	binary.Write(&ext, binary.BigEndian, uint16(len(alpn)))
	ext.Write(alpn)
	// supported_versions (TLS 1.3)
	sv := []byte{0x02, 0x03, 0x04}
	binary.Write(&ext, binary.BigEndian, uint16(0x002b))
	binary.Write(&ext, binary.BigEndian, uint16(len(sv)))
	ext.Write(sv)

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})
	rnd := make([]byte, 32)
	for i := range rnd {
		rnd[i] = byte(rand.Intn(256))
	}
	body.Write(rnd)
	body.WriteByte(0)
	binary.Write(&body, binary.BigEndian, uint16(6))
	body.Write([]byte{0x13, 0x01, 0x13, 0x02, 0xc0, 0x2f})
	body.Write([]byte{0x01, 0x00})
	binary.Write(&body, binary.BigEndian, uint16(ext.Len()))
	body.Write(ext.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(1)
	hs.WriteByte(0)
	binary.Write(&hs, binary.BigEndian, uint16(body.Len()))
	hs.Write(body.Bytes())

	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	binary.Write(&rec, binary.BigEndian, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

func buildDemoDNS(domain string, isResp bool, answerIP string) []byte {
	var b bytes.Buffer
	binary.Write(&b, binary.BigEndian, uint16(rand.Intn(65535)))
	if isResp {
		b.Write([]byte{0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00})
	} else {
		b.Write([]byte{0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	}
	for _, lbl := range strings.Split(domain, ".") {
		b.WriteByte(byte(len(lbl)))
		b.WriteString(lbl)
	}
	b.WriteByte(0)
	b.Write([]byte{0x00, 0x01, 0x00, 0x01})
	if isResp {
		ip4 := net.ParseIP(answerIP).To4()
		if ip4 == nil {
			ip4 = net.IPv4(20, 189, 173, 12).To4()
		}
		b.Write([]byte{0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04})
		b.Write(ip4)
	}
	return b.Bytes()
}
