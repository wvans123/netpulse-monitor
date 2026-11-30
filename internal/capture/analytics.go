package capture

import (
	"encoding/json"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"netpulse/internal/model"
)

const defaultTargetsFilename = "netpulse-targets.json"

func defaultWatchTargets() []model.WatchTarget {
	return []model.WatchTarget{
		{
			ID:          "ferry-server",
			Name:        "Ferry Server",
			Description: "摆渡机 / 文件中转服务器（可点击「编辑规则」填入你的真实 Ferry IP、网段或域名）",
			Hosts:       []string{"ferry"},
			Pinned:      true,
		},
		{
			ID:          "corp-intranet",
			Name:        "公司内网 / VPN",
			Description: "发往私有网段 (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10) 的内网流量",
			Hosts:       []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"},
			Pinned:      false,
		},
		{
			ID:          "ai-services",
			Name:        "AI / 代码云服务",
			Description: "GitHub / Copilot / OpenAI / Anthropic / Google AI 等外部研发云接口",
			Hosts:       []string{"github.com", "githubcopilot.com", "openai.com", "anthropic.com", "googleapis.com"},
			Pinned:      false,
		},
	}
}

func targetsConfigPath() string {
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		// Avoid writing inside temporary `go run` build dirs
		if !strings.Contains(dir, "go-build") && !strings.HasPrefix(dir, os.TempDir()) {
			return filepath.Join(dir, defaultTargetsFilename)
		}
	}
	return defaultTargetsFilename
}

func loadWatchTargets() []model.WatchTarget {
	p := targetsConfigPath()
	data, err := os.ReadFile(p)
	if err == nil {
		var list []model.WatchTarget
		if json.Unmarshal(data, &list) == nil && len(list) > 0 {
			return list
		}
	}
	return defaultWatchTargets()
}

func saveWatchTargets(list []model.WatchTarget) {
	p := targetsConfigPath()
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(p, data, 0644)
}

func (e *Engine) GetWatchTargets() []model.WatchTarget {
	e.targetMu.RLock()
	defer e.targetMu.RUnlock()
	out := make([]model.WatchTarget, len(e.targets))
	copy(out, e.targets)
	return out
}

func (e *Engine) UpsertWatchTarget(t model.WatchTarget) []model.WatchTarget {
	t.Name = strings.TrimSpace(t.Name)
	if t.Name == "" {
		t.Name = "自定义目标"
	}
	if t.ID == "" {
		t.ID = fmt.Sprintf("target-%d", time.Now().UnixMilli())
	}
	// Clean & normalize host entries (supports pasting full URLs like https://host.example.com/)
	var hosts []string
	seen := make(map[string]bool)
	for _, h := range t.Hosts {
		h = normalizeHostRule(h)
		if h != "" && !seen[strings.ToLower(h)] {
			seen[strings.ToLower(h)] = true
			hosts = append(hosts, h)
		}
	}
	t.Hosts = hosts

	e.targetMu.Lock()
	replaced := false
	for i := range e.targets {
		if e.targets[i].ID == t.ID {
			e.targets[i] = t
			replaced = true
			break
		}
	}
	if !replaced {
		e.targets = append(e.targets, t)
	}
	snapshot := make([]model.WatchTarget, len(e.targets))
	copy(snapshot, e.targets)
	e.targetMu.Unlock()

	if !e.demoMode {
		saveWatchTargets(snapshot)
		go e.RefreshTargetIPs()
	}
	return snapshot
}

// normalizeHostRule cleans full URLs (e.g. "https://ferry-mac.example.com/path")
// into a pure hostname, IP, or CIDR rule while preserving valid CIDRs.
func normalizeHostRule(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// Strip URL scheme if pasted
	for _, scheme := range []string{"https://", "http://", "socks5://", "socks4://", "wss://", "ws://"} {
		if len(s) > len(scheme) && strings.EqualFold(s[:len(scheme)], scheme) {
			s = s[len(scheme):]
			break
		}
	}
	// If it's a valid CIDR like 10.88.0.0/16, preserve it as-is
	if _, _, err := net.ParseCIDR(s); err == nil {
		return s
	}
	// Strip path / query / fragment after first '/'
	if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
		s = s[:idx]
	}
	// Strip optional userinfo user:pass@
	if at := strings.LastIndexByte(s, '@'); at >= 0 {
		s = s[at+1:]
	}
	// Strip optional :port (unless IPv6 literal)
	if h, _, err := net.SplitHostPort(s); err == nil && h != "" {
		s = h
	}
	s = strings.Trim(s, "[] .")
	return strings.TrimSpace(s)
}

// RefreshTargetIPs resolves domain rules in WatchTargets to IPv4/IPv6 addresses
// (using both system DNS and local passive DNS cache) so raw-IP TCP/EStats connections still match!
func (e *Engine) RefreshTargetIPs() {
	targets := e.GetWatchTargets()
	nextResolved := make(map[string][]string, len(targets))

	// Also snapshot passive/Windows DNS cache (ip -> domain)
	e.dnsMu.RLock()
	ipDomCopy := make(map[string]string, len(e.ipToDomain))
	for ip, dom := range e.ipToDomain {
		ipDomCopy[ip] = dom
	}
	e.dnsMu.RUnlock()

	for _, t := range targets {
		ipSet := make(map[string]bool)
		for _, rawRule := range t.Hosts {
			rule := normalizeHostRule(rawRule)
			if rule == "" || strings.Contains(rule, "/") || net.ParseIP(rule) != nil {
				continue
			}
			rLow := strings.ToLower(rule)
			// 1. Check already-known DNS cache entries matching this rule substring
			for ip, dom := range ipDomCopy {
				if strings.Contains(strings.ToLower(dom), rLow) {
					ipSet[ip] = true
				}
			}
			// 2. If it looks like a full domain name (contains '.'), resolve via OS DNS
			if strings.Contains(rule, ".") && !strings.HasPrefix(rule, ".") {
				if ips, err := net.LookupIP(rule); err == nil {
					for _, ip := range ips {
						ipStr := ip.String()
						ipSet[ipStr] = true
						// Also seed passive DNS map so packet rows display this exact hostname!
						e.dnsMu.Lock()
						if _, exists := e.ipToDomain[ipStr]; !exists {
							e.ipToDomain[ipStr] = rule
						}
						e.dnsMu.Unlock()
					}
				}
			}
		}
		if len(ipSet) > 0 {
			ips := make([]string, 0, len(ipSet))
			for ip := range ipSet {
				ips = append(ips, ip)
			}
			sort.Strings(ips)
			nextResolved[t.ID] = ips
		}
	}

	e.targetMu.Lock()
	e.targetIPs = nextResolved
	e.targetMu.Unlock()
}

func (e *Engine) DeleteWatchTarget(id string) []model.WatchTarget {
	e.targetMu.Lock()
	next := make([]model.WatchTarget, 0, len(e.targets))
	for _, t := range e.targets {
		if t.ID != id {
			next = append(next, t)
		}
	}
	e.targets = next
	snapshot := make([]model.WatchTarget, len(e.targets))
	copy(snapshot, e.targets)
	e.targetMu.Unlock()

	if !e.demoMode {
		saveWatchTargets(snapshot)
	}
	return snapshot
}

// QuickMarkFerryHost appends a host/IP/domain/URL to the pinned Ferry Server watch rule in one click.
func (e *Engine) QuickMarkFerryHost(host string) []model.WatchTarget {
	host = normalizeHostRule(host)
	if host == "" {
		return e.GetWatchTargets()
	}

	e.targetMu.Lock()
	found := false
	for i := range e.targets {
		if e.targets[i].ID == "ferry-server" {
			found = true
			exists := false
			for _, existing := range e.targets[i].Hosts {
				if strings.EqualFold(existing, host) {
					exists = true
					break
				}
			}
			if !exists {
				e.targets[i].Hosts = append(e.targets[i].Hosts, host)
			}
			break
		}
	}
	if !found {
		e.targets = append([]model.WatchTarget{{
			ID:     "ferry-server",
			Name:   "Ferry Server",
			Hosts:  []string{"ferry", host},
			Pinned: true,
		}}, e.targets...)
	}
	snapshot := make([]model.WatchTarget, len(e.targets))
	copy(snapshot, e.targets)
	e.targetMu.Unlock()

	if !e.demoMode {
		saveWatchTargets(snapshot)
		go e.RefreshTargetIPs()
	}
	return snapshot
}

func matchTarget(t model.WatchTarget, resolvedIPs []string, s flowSample) bool {
	// If hosts specified, match against exact IP, CIDR, resolved target IPs, or domain substring
	if len(t.Hosts) > 0 {
		matchedHost := false
		remIP := net.ParseIP(s.remoteIP)
		domLow := strings.ToLower(s.domain)
		destLow := strings.ToLower(s.destKey)

		// Fast path: match resolved IP list from target domains
		if s.remoteIP != "" && len(resolvedIPs) > 0 {
			for _, rip := range resolvedIPs {
				if rip == s.remoteIP {
					matchedHost = true
					break
				}
			}
		}

		for _, rawRule := range t.Hosts {
			if matchedHost {
				break
			}
			r := normalizeHostRule(rawRule)
			if r == "" {
				continue
			}
			if strings.Contains(r, "/") {
				if _, ipNet, err := net.ParseCIDR(r); err == nil && remIP != nil && ipNet.Contains(remIP) {
					matchedHost = true
					break
				}
			} else if ipRule := net.ParseIP(r); ipRule != nil && remIP != nil {
				if ipRule.Equal(remIP) {
					matchedHost = true
					break
				}
			} else {
				rLow := strings.ToLower(r)
				if (domLow != "" && strings.Contains(domLow, rLow)) ||
					strings.Contains(destLow, rLow) ||
					strings.Contains(strings.ToLower(s.remoteIP), rLow) {
					matchedHost = true
					break
				}
			}
		}
		if !matchedHost {
			return false
		}
	}

	if len(t.Ports) > 0 {
		matchedPort := false
		for _, p := range t.Ports {
			if p == s.remotePort {
				matchedPort = true
				break
			}
		}
		if !matchedPort {
			return false
		}
	}

	if len(t.Processes) > 0 {
		matchedProc := false
		pLow := strings.ToLower(s.processName)
		for _, pr := range t.Processes {
			if strings.Contains(pLow, strings.ToLower(strings.TrimSpace(pr))) {
				matchedProc = true
				break
			}
		}
		if !matchedProc {
			return false
		}
	}

	return len(t.Hosts) > 0 || len(t.Ports) > 0 || len(t.Processes) > 0
}

// ComputeEgressStats returns comprehensive outbound interface/port/protocol/destination
// analytics plus Proxy Chain (Local Apps -> Proxy -> Upstream/Ferry) and per-WatchTarget breakdowns.
func (e *Engine) ComputeEgressStats(windowSec int) model.EgressStats {
	if windowSec <= 0 {
		windowSec = 300
	}
	now := time.Now().UnixMilli()
	allTime := windowSec >= 36000
	cutoff := int64(0)
	if !allTime {
		cutoff = now - int64(windowSec)*1000
	}
	rateCutoff := now - 2000

	e.statusMu.RLock()
	curMode := e.mode
	e.statusMu.RUnlock()
	realByteMode := curMode != "connections_only"

	targets := e.GetWatchTargets()
	e.targetMu.RLock()
	resolvedMap := make(map[string][]string, len(e.targetIPs))
	for k, v := range e.targetIPs {
		resolvedMap[k] = append([]string(nil), v...)
	}
	e.targetMu.RUnlock()
	proxyInfo := e.GetProxyInfo()

	// Build fast lookup of detected proxy PIDs so we can group Proxy Chain cleanly
	proxyPIDs := make(map[int32]bool)
	for _, p := range proxyInfo.DetectedProxies {
		proxyPIDs[p.PID] = true
	}

	type aggMap map[string]*model.BreakdownItem
	addAgg := func(m aggMap, key, label, sub string, dir string, bytes uint64) {
		it, ok := m[key]
		if !ok {
			it = &model.BreakdownItem{Key: key, Label: label, SubLabel: sub}
			m[key] = it
		}
		it.Bytes += bytes
		it.Packets++
		if dir == "out" {
			it.OutBytes += bytes
		} else {
			it.InBytes += bytes
		}
	}

	byIface := make(aggMap)
	byPort := make(aggMap)
	byProto := make(aggMap)
	byProc := make(aggMap)
	byDest := make(aggMap)
	byCat := make(aggMap)

	// Proxy chain buckets:
	// 1) localApps: local apps talking to 127.0.0.1 proxy OR direct non-proxy apps
	// 2) proxyHops: local proxy process / exit NIC
	// 3) upstreams: external / Ferry destinations
	chainLocalApps := make(aggMap)
	chainProxyHops := make(aggMap)
	chainUpstreams := make(aggMap)

	type targetAccum struct {
		target        model.WatchTarget
		outBytes      uint64
		inBytes       uint64
		outPackets    uint64
		inPackets     uint64
		rateOut       uint64
		rateIn        uint64
		largeOutPkts  uint64
		protos        aggMap
		ports         aggMap
		procs         aggMap
		hosts         map[string]bool
		lastSeen      int64
		nonStdPort    bool
		hasCleartext  bool
		outTimestamps []int64
	}
	tAccs := make([]*targetAccum, len(targets))
	for i, t := range targets {
		tAccs[i] = &targetAccum{
			target: t,
			protos: make(aggMap),
			ports:  make(aggMap),
			procs:  make(aggMap),
			hosts:  make(map[string]bool),
		}
	}

	var totalOut, totalIn, totalOutPkts, totalInPkts uint64
	var localProxyTotal, localProxyPkts uint64

	e.flowMu.RLock()
	cumOutB, cumInB, cumOutP, cumInP := e.cumOutBytes, e.cumInBytes, e.cumOutPkts, e.cumInPkts
	for i := len(e.flowSamples) - 1; i >= 0; i-- {
		s := e.flowSamples[i]
		if cutoff > 0 && s.ts < cutoff {
			break
		}

		// Local App -> 127.0.0.1:proxyPort hop: show in ProxyChain.LocalApps without double-counting external egress
		if s.isProxyLocal {
			if s.direction == "out" {
				localProxyTotal += s.bytes
				localProxyPkts++
				addAgg(chainLocalApps, s.processName, s.processName, fmt.Sprintf("→ 代理 :%d", s.remotePort), "out", s.bytes)
			}
			continue
		}

		if s.direction == "out" {
			totalOut += s.bytes
			totalOutPkts++

			ifaceKey := s.ifaceName
			if ifaceKey == "" {
				ifaceKey = s.localIP
			}
			if ifaceKey == "" {
				ifaceKey = "默认网卡"
			}
			addAgg(byIface, ifaceKey, ifaceKey, s.localIP, "out", s.bytes)

			portKey, portLabel, portSub := classifyPortLabel(s.remotePort, s.protocol)
			addAgg(byPort, portKey, portLabel, portSub, "out", s.bytes)

			addAgg(byProto, s.protocol, s.protocol, "", "out", s.bytes)
			addAgg(byProc, s.processName, s.processName, fmt.Sprintf("PID %d", s.pid), "out", s.bytes)
			destWithPort := s.destKey
			if s.remotePort > 0 && s.destKey == s.remoteIP {
				destWithPort = fmt.Sprintf("%s:%d", s.remoteIP, s.remotePort)
			}
			addAgg(byDest, s.destKey, s.destKey, s.destSub, "out", s.bytes)
			catLabel := categoryLabelCN(s.regionCat)
			addAgg(byCat, s.regionCat, catLabel, s.regionKey, "out", s.bytes)

			// Proxy chain mapping
			if proxyPIDs[s.pid] {
				addAgg(chainProxyHops, "proxy:"+s.processName, s.processName+" (本机代理)", ifaceKey, "out", s.bytes)
			} else {
				addAgg(chainLocalApps, s.processName, s.processName, "直连 · "+ifaceKey, "out", s.bytes)
				addAgg(chainProxyHops, "nic:"+ifaceKey, ifaceKey+" (直连出口)", s.localIP, "out", s.bytes)
			}
			upSub := s.remoteIP
			if s.remotePort > 0 {
				upSub = fmt.Sprintf("%s:%d", s.remoteIP, s.remotePort)
			}
			addAgg(chainUpstreams, s.destKey, destWithPort, upSub, "out", s.bytes)
		} else {
			totalIn += s.bytes
			totalInPkts++
		}

		// Evaluate against watched targets
		for _, ta := range tAccs {
			if !matchTarget(ta.target, resolvedMap[ta.target.ID], s) {
				continue
			}
			if s.ts > ta.lastSeen {
				ta.lastSeen = s.ts
			}
			if s.destKey != "" {
				ta.hosts[s.destKey] = true
			}
			if s.direction == "out" {
				ta.outBytes += s.bytes
				ta.outPackets++
				if s.bytes >= 1024 {
					ta.largeOutPkts++
				}
				if s.ts >= rateCutoff {
					ta.rateOut += s.bytes
				}
				if !isStandardPort(s.remotePort) && s.remotePort > 0 {
					ta.nonStdPort = true
				}
				if s.protocol == "HTTP" {
					ta.hasCleartext = true
				}
				if len(ta.outTimestamps) < 120 {
					ta.outTimestamps = append(ta.outTimestamps, s.ts)
				}
			} else {
				ta.inBytes += s.bytes
				ta.inPackets++
				if s.ts >= rateCutoff {
					ta.rateIn += s.bytes
				}
			}

			addAgg(ta.protos, s.protocol, s.protocol, "", s.direction, s.bytes)
			pk, pl, ps := classifyPortLabel(s.remotePort, s.protocol)
			addAgg(ta.ports, pk, pl, ps, s.direction, s.bytes)
			addAgg(ta.procs, s.processName, s.processName, fmt.Sprintf("PID %d", s.pid), s.direction, s.bytes)
		}
	}
	e.flowMu.RUnlock()

	// For "累计全部" mode, use unbounded cumulative totals so counts never freeze when ring trims
	if allTime {
		if cumOutB > totalOut {
			totalOut = cumOutB
		}
		if cumInB > totalIn {
			totalIn = cumInB
		}
		if cumOutP > totalOutPkts {
			totalOutPkts = cumOutP
		}
		if cumInP > totalInPkts {
			totalInPkts = cumInP
		}
	}

	finalize := func(m aggMap, denomBytes uint64, denomPkts uint64, limit int) []model.BreakdownItem {
		list := make([]model.BreakdownItem, 0, len(m))
		for _, it := range m {
			if realByteMode && denomBytes > 0 {
				it.SharePct = round1(float64(it.Bytes) / float64(denomBytes) * 100.0)
			} else if denomPkts > 0 {
				it.SharePct = round1(float64(it.Packets) / float64(denomPkts) * 100.0)
			}
			list = append(list, *it)
		}
		sort.Slice(list, func(i, j int) bool {
			if realByteMode && list[i].Bytes != list[j].Bytes {
				return list[i].Bytes > list[j].Bytes
			}
			return list[i].Packets > list[j].Packets
		})
		if limit > 0 && len(list) > limit {
			list = list[:limit]
		}
		return list
	}

	targetStats := make([]model.TargetTrafficStat, 0, len(tAccs))
	for _, ta := range tAccs {
		total := ta.outBytes + ta.inBytes
		totalPkts := ta.outPackets + ta.inPackets
		outShare := 0.0
		if total > 0 {
			outShare = round1(float64(ta.outBytes) / float64(total) * 100.0)
		}
		avgPkt := 0
		largePct := 0.0
		if ta.outPackets > 0 && realByteMode {
			avgPkt = int(ta.outBytes / ta.outPackets)
			largePct = round1(float64(ta.largeOutPkts) / float64(ta.outPackets) * 100.0)
		}
		hosts := make([]string, 0, len(ta.hosts))
		for h := range ta.hosts {
			hosts = append(hosts, h)
		}
		sort.Strings(hosts)
		if len(hosts) > 6 {
			hosts = hosts[:6]
		}

		risk := "low"
		var notes []string
		if ta.outBytes > 64*1024 && outShare >= 82 {
			notes = append(notes, fmt.Sprintf("单向上传占比 %.0f%%（明显上传特征）", outShare))
			risk = "medium"
		}
		if ta.nonStdPort {
			notes = append(notes, "包含非标准端口通信")
			if risk == "low" {
				risk = "medium"
			}
		}
		if ta.hasCleartext {
			notes = append(notes, "存在 HTTP 明文内容")
			risk = "medium"
		}
		if cv, meanSec, bursts := detectBeaconIntervals(ta.outTimestamps); bursts >= 5 && cv < 0.22 {
			notes = append(notes, fmt.Sprintf("存在规律心跳 (每 %.1fs, CV=%.2f)", meanSec, cv))
			risk = "high"
		}
		if len(notes) == 0 && totalPkts > 0 {
			notes = append(notes, "流量形态常规，未见显著异常特征")
		}

		targetStats = append(targetStats, model.TargetTrafficStat{
			Target:         ta.target,
			OutBytes:       ta.outBytes,
			InBytes:        ta.inBytes,
			OutPackets:     ta.outPackets,
			InPackets:      ta.inPackets,
			OutBps:         float64(ta.rateOut) / 2.0,
			InBps:          float64(ta.rateIn) / 2.0,
			AvgPacketSize:  avgPkt,
			LargePacketPct: largePct,
			OutSharePct:    outShare,
			Protocols:      finalize(ta.protos, total, totalPkts, 6),
			Ports:          finalize(ta.ports, total, totalPkts, 6),
			Processes:      finalize(ta.procs, total, totalPkts, 6),
			MatchedHosts:   hosts,
			ResolvedIPs:    resolvedMap[ta.target.ID],
			LastSeen:       ta.lastSeen,
			RiskLevel:      risk,
			RiskNotes:      notes,
		})
	}

	outShareAll := 0.0
	if totalOut+totalIn > 0 {
		outShareAll = round1(float64(totalOut) / float64(totalOut+totalIn) * 100.0)
	}

	chainAppDenomB := totalOut + localProxyTotal
	chainAppDenomP := totalOutPkts + localProxyPkts

	return model.EgressStats{
		WindowSec:       windowSec,
		RealByteMode:    realByteMode,
		TotalOutBytes:   totalOut,
		TotalInBytes:    totalIn,
		TotalOutPackets: totalOutPkts,
		TotalInPackets:  totalInPkts,
		OutSharePct:     outShareAll,
		ByInterface:     finalize(byIface, totalOut, totalOutPkts, 8),
		ByPort:          finalize(byPort, totalOut, totalOutPkts, 10),
		ByProtocol:      finalize(byProto, totalOut, totalOutPkts, 10),
		ByProcess:       finalize(byProc, totalOut, totalOutPkts, 10),
		ByDestination:   finalize(byDest, totalOut, totalOutPkts, 15),
		ByCategory:      finalize(byCat, totalOut, totalOutPkts, 6),
		Targets:         targetStats,
		ProxyChain: model.ProxyChainSummary{
			Proxy:     proxyInfo,
			LocalApps: finalize(chainLocalApps, chainAppDenomB, chainAppDenomP, 8),
			ProxyHops: finalize(chainProxyHops, totalOut, totalOutPkts, 6),
			Upstreams: finalize(chainUpstreams, totalOut, totalOutPkts, 10),
		},
	}
}

// ComputeAnomalyReport performs RITA-inspired defensive traffic auditing to show
// which outbound patterns could stand out to corporate NDR / DLP / IDS monitors.
func (e *Engine) ComputeAnomalyReport(windowSec int) model.AnomalyReport {
	if windowSec <= 0 {
		windowSec = 300
	}
	now := time.Now().UnixMilli()
	cutoff := now - int64(windowSec)*1000

	type flowGroup struct {
		proc       string
		pid        int32
		dest       string
		remoteIP   string
		domain     string
		category   string
		outBytes   uint64
		inBytes    uint64
		outPkts    int
		ports      map[uint16]uint64
		protos     map[string]uint64
		outTimes   []int64
		hasDomain  bool
	}

	groups := make(map[string]*flowGroup)
	procDests := make(map[string]map[string]bool)
	procPID := make(map[string]int32)
	dnsChecked := 0
	seenDNSSignal := make(map[string]bool)
	var signals []model.AnomalySignal
	sigSeq := 0

	addSignal := func(s model.AnomalySignal) {
		sigSeq++
		s.ID = fmt.Sprintf("sig-%d", sigSeq)
		signals = append(signals, s)
	}

	e.flowMu.RLock()
	for i := len(e.flowSamples) - 1; i >= 0; i-- {
		s := e.flowSamples[i]
		if s.ts < cutoff {
			break
		}
		if s.isProxyLocal {
			continue
		}
		key := s.processName + "|" + s.destKey
		g, ok := groups[key]
		if !ok {
			g = &flowGroup{
				proc:     s.processName,
				pid:      s.pid,
				dest:     s.destKey,
				remoteIP: s.remoteIP,
				domain:   s.domain,
				category: s.regionCat,
				ports:    make(map[uint16]uint64),
				protos:   make(map[string]uint64),
			}
			groups[key] = g
		}
		if s.domain != "" {
			g.hasDomain = true
			g.domain = s.domain
		}
		if s.direction == "out" {
			g.outBytes += s.bytes
			g.outPkts++
			g.ports[s.remotePort] += s.bytes
			g.protos[s.protocol] += s.bytes
			if len(g.outTimes) < 150 {
				g.outTimes = append(g.outTimes, s.ts)
			}
			if _, exists := procDests[s.processName]; !exists {
				procDests[s.processName] = make(map[string]bool)
			}
			procDests[s.processName][s.destKey] = true
			procPID[s.processName] = s.pid

			// DNS high-entropy / tunneling label audit
			if s.protocol == "DNS" && s.domain != "" {
				dnsChecked++
				leftLabel := strings.Split(s.domain, ".")[0]
				ent := shannonEntropy(leftLabel)
				if (len(leftLabel) >= 34 || (len(leftLabel) >= 18 && ent >= 3.65)) && !seenDNSSignal[s.domain] {
					seenDNSSignal[s.domain] = true
					addSignal(model.AnomalySignal{
						Rule:        "DNS_ENTROPY",
						RuleLabel:   "高熵 / 超长 DNS 子域名",
						Severity:    "high",
						Target:      s.domain,
						ProcessName: s.processName,
						PID:         s.pid,
						Evidence:    fmt.Sprintf("子域长度 %d 字符，香农熵 %.2f bits/char", len(leftLabel), ent),
						Explanation: "安全监测系统(NDR)常将高随机度/超长子域名判定为潜在 DNS 隧道或数据编码外带。",
						Bytes:       s.bytes,
						Count:       1,
						FilterTerm:  s.domain,
					})
				}
			}
		} else {
			g.inBytes += s.bytes
		}
	}
	e.flowMu.RUnlock()

	for _, g := range groups {
		total := g.outBytes + g.inBytes
		if g.outPkts == 0 {
			continue
		}

		// 1. Periodic Beaconing Detection (RITA-style interval CV check)
		if cv, meanSec, bursts := detectBeaconIntervals(g.outTimes); bursts >= 5 && cv < 0.22 {
			sev := "medium"
			if cv < 0.12 && bursts >= 7 {
				sev = "high"
			}
			addSignal(model.AnomalySignal{
				Rule:        "BEACON",
				RuleLabel:   "周期性规律心跳 (Beaconing)",
				Severity:    sev,
				Target:      g.dest,
				ProcessName: g.proc,
				PID:         g.pid,
				Evidence:    fmt.Sprintf("检测到 %d 次规律外连，平均间隔 %.1fs，离散系数 CV=%.2f", bursts, meanSec, cv),
				Explanation: "固定间隔轮询/心跳与 RITA 等威胁监测系统的 C2 Beacon 特征相似；请确认是否为正常后台同步或定时上报脚本。",
				Bytes:       g.outBytes,
				Count:       bursts,
				FilterTerm:  g.dest,
			})
		}

		// 2. Upload / Download Asymmetry (Data Exfiltration Profile)
		if g.outBytes >= 48*1024 && total > 0 {
			outRatio := float64(g.outBytes) / float64(total)
			if outRatio >= 0.85 {
				sev := "medium"
				if g.outBytes >= 512*1024 && outRatio >= 0.90 {
					sev = "high"
				}
				addSignal(model.AnomalySignal{
					Rule:        "EXFIL_RATIO",
					RuleLabel:   "单向上传比例过高",
					Severity:    sev,
					Target:      g.dest,
					ProcessName: g.proc,
					PID:         g.pid,
					Evidence:    fmt.Sprintf("外发 %s vs 下行 %s（上传占比 %.1f%%）", formatBytesSimple(g.outBytes), formatBytesSimple(g.inBytes), outRatio*100),
					Explanation: "常规浏览以下行为主；持续高占比上行易触发公司 DLP/边界防火墙的大文件外传告警。",
					Bytes:       g.outBytes,
					Count:       g.outPkts,
					FilterTerm:  g.dest,
				})
			}
		}

		// 3. Non-standard Egress Ports
		for port, pBytes := range g.ports {
			if port > 0 && !isStandardPort(port) && pBytes >= 512 {
				addSignal(model.AnomalySignal{
					Rule:        "NON_STD_PORT",
					RuleLabel:   "非标准出口端口",
					Severity:    "medium",
					Target:      fmt.Sprintf("%s:%d", g.dest, port),
					ProcessName: g.proc,
					PID:         g.pid,
					Evidence:    fmt.Sprintf("通过非常规目标端口 :%d 外发 %s", port, formatBytesSimple(pBytes)),
					Explanation: "出口防火墙通常重点审计 80/443/53 以外的端口（如自建代理、中转服务或非标 API 端口）。",
					Bytes:       pBytes,
					Count:       g.outPkts,
					FilterTerm:  g.dest,
				})
				break
			}
		}

		// 4. Plaintext HTTP External / Unencrypted Traffic
		if httpBytes := g.protos["HTTP"]; httpBytes >= 256 {
			sev := "low"
			if g.category != "LAN" && g.category != "Loopback" {
				sev = "medium"
			}
			addSignal(model.AnomalySignal{
				Rule:        "CLEARTEXT",
				RuleLabel:   "HTTP 明文外发",
				Severity:    sev,
				Target:      g.dest,
				ProcessName: g.proc,
				PID:         g.pid,
				Evidence:    fmt.Sprintf("明文 HTTP 外发 %s（请求头与 Body 可被中间节点直接还原）", formatBytesSimple(httpBytes)),
				Explanation: "明文协议经过公司网关或摆渡节点时，URL、Header 与载荷内容会被完整审计留痕。",
				Bytes:       httpBytes,
				Count:       g.outPkts,
				FilterTerm:  g.dest,
			})
		}

		// 5. Direct Raw Public IP without DNS / SNI
		if !g.hasDomain && g.category != "LAN" && g.category != "Loopback" && g.category != "Multicast" && g.outBytes >= 1024 {
			addSignal(model.AnomalySignal{
				Rule:        "DIRECT_IP",
				RuleLabel:   "裸公网 IP 直连 (无域名/SNI)",
				Severity:    "medium",
				Target:      g.remoteIP,
				ProcessName: g.proc,
				PID:         g.pid,
				Evidence:    fmt.Sprintf("直接连接公网 IP %s（无 DNS 解析记录及 TLS SNI），外发 %s", g.remoteIP, formatBytesSimple(g.outBytes)),
				Explanation: "绕过 DNS 直接访问裸公网 IP 是安全设备常见的可疑外联检测规则之一。",
				Bytes:       g.outBytes,
				Count:       g.outPkts,
				FilterTerm:  g.remoteIP,
			})
		}
	}

	// 6. High Destination Fan-out per process
	for proc, destSet := range procDests {
		if len(destSet) >= 14 {
			addSignal(model.AnomalySignal{
				Rule:        "HIGH_FANOUT",
				RuleLabel:   "单进程高频多目标外联",
				Severity:    "low",
				Target:      fmt.Sprintf("%d 个不同目标", len(destSet)),
				ProcessName: proc,
				PID:         procPID[proc],
				Evidence:    fmt.Sprintf("时间窗口内主动连接了 %d 个不同目标域名/IP", len(destSet)),
				Explanation: "短时间内向大量独立主机发起连接可能被识别为扫描、爬虫或 P2P 行为。",
				Count:       len(destSet),
				FilterTerm:  proc,
			})
		}
	}

	// Sort signals: high -> medium -> low, then by bytes desc
	sevRank := map[string]int{"high": 3, "medium": 2, "low": 1}
	sort.Slice(signals, func(i, j int) bool {
		if sevRank[signals[i].Severity] != sevRank[signals[j].Severity] {
			return sevRank[signals[i].Severity] > sevRank[signals[j].Severity]
		}
		return signals[i].Bytes > signals[j].Bytes
	})
	if len(signals) > 30 {
		signals = signals[:30]
	}

	highCnt, medCnt, lowCnt := 0, 0, 0
	score := 0
	for _, s := range signals {
		switch s.Severity {
		case "high":
			highCnt++
			score += 24
		case "medium":
			medCnt++
			score += 11
		default:
			lowCnt++
			score += 4
		}
	}
	if score > 100 {
		score = 100
	}

	riskLevel := "low"
	summary := "当前出口流量特征平稳，与常规办公通信一致，不易引起边界监测关注。"
	if score >= 55 || highCnt >= 2 {
		riskLevel = "high"
		summary = fmt.Sprintf("检测到 %d 项高显眼度特征（如周期心跳 / 大比例单向外传 / 高熵 DNS），容易触发公司 NDR 或 DLP 审计关注，建议核查对应进程。", highCnt)
	} else if score >= 20 || medCnt >= 1 {
		riskLevel = "medium"
		summary = fmt.Sprintf("存在 %d 项值得关注的出口特征（如非标端口、明文传输或上传占比偏高），点击条目可核查具体数据包。", highCnt+medCnt)
	}

	return model.AnomalyReport{
		WindowSec:           windowSec,
		VisibilityRiskScore: score,
		RiskLevel:           riskLevel,
		Summary:             summary,
		CheckedFlows:        len(groups),
		CheckedDNS:          dnsChecked,
		HighCount:           highCnt,
		MediumCount:         medCnt,
		LowCount:            lowCnt,
		Signals:             signals,
	}
}

// detectBeaconIntervals collapses rapid sub-second packet bursts into session events
// and computes the coefficient of variation (CV = stddev / mean) of inter-arrival times.
func detectBeaconIntervals(tsDesc []int64) (cv float64, meanSec float64, bursts int) {
	if len(tsDesc) < 5 {
		return 1.0, 0, 0
	}
	// Copy & sort ascending
	ts := make([]int64, len(tsDesc))
	copy(ts, tsDesc)
	sort.Slice(ts, func(i, j int) bool { return ts[i] < ts[j] })

	// Collapse packets within 800ms into a single logical communication burst
	var events []int64
	for _, t := range ts {
		if len(events) == 0 || t-events[len(events)-1] >= 800 {
			events = append(events, t)
		}
	}
	if len(events) < 5 {
		return 1.0, 0, len(events)
	}

	intervals := make([]float64, 0, len(events)-1)
	sum := 0.0
	for i := 1; i < len(events); i++ {
		sec := float64(events[i]-events[i-1]) / 1000.0
		intervals = append(intervals, sec)
		sum += sec
	}
	mean := sum / float64(len(intervals))
	if mean < 1.5 {
		return 1.0, mean, len(events)
	}
	varSq := 0.0
	for _, v := range intervals {
		d := v - mean
		varSq += d * d
	}
	stddev := math.Sqrt(varSq / float64(len(intervals)))
	return stddev / mean, mean, len(events)
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := make(map[rune]float64)
	n := 0.0
	for _, r := range s {
		freq[r]++
		n++
	}
	h := 0.0
	for _, c := range freq {
		p := c / n
		h -= p * math.Log2(p)
	}
	return h
}

func isStandardPort(p uint16) bool {
	switch p {
	case 53, 80, 123, 443, 8080, 8443, 5353, 1900, 137, 138, 445:
		return true
	default:
		return false
	}
}

func classifyPortLabel(port uint16, proto string) (key, label, sub string) {
	if port == 0 {
		return "icmp", "ICMP / 无端口", proto
	}
	key = fmt.Sprintf("%d", port)
	switch port {
	case 443:
		return key, ":443 (HTTPS / QUIC)", "标准加密口"
	case 80:
		return key, ":80 (HTTP)", "明文 Web 口"
	case 53:
		return key, ":53 (DNS)", "域名解析口"
	case 22:
		return key, ":22 (SSH)", "远程终端口"
	case 8443:
		return key, ":8443 (Alt-HTTPS)", "常用服务口"
	case 8080:
		return key, ":8080 (HTTP-Alt)", "常用代理/内网口"
	case 3389:
		return key, ":3389 (RDP)", "远程桌面"
	case 445:
		return key, ":445 (SMB)", "文件共享"
	case 7890, 7891, 1080, 10808:
		return key, fmt.Sprintf(":%d (本地/代理端口)", port), "代理通道"
	default:
		if port >= 1024 {
			return key, fmt.Sprintf(":%d (%s · 非标端口)", port, proto), "非标准高端口"
		}
		return key, fmt.Sprintf(":%d (%s)", port, proto), "系统端口"
	}
}

func categoryLabelCN(cat string) string {
	switch cat {
	case "LAN":
		return "公司内网 / 局域网"
	case "Cloud":
		return "云服务商 (Cloud)"
	case "CDN":
		return "全球加速 (CDN)"
	case "Internet":
		return "公网直连"
	case "Multicast":
		return "局域网广播/组播"
	case "Loopback":
		return "本机回环"
	default:
		return "其他公网"
	}
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func formatBytesSimple(b uint64) string {
	switch {
	case b >= 1024*1024*1024:
		return fmt.Sprintf("%.2f GB", float64(b)/(1024*1024*1024))
	case b >= 1024*1024:
		return fmt.Sprintf("%.1f MB", float64(b)/(1024*1024))
	case b >= 1024:
		return fmt.Sprintf("%.1f KB", float64(b)/1024)
	default:
		return fmt.Sprintf("%d B", b)
	}
}
