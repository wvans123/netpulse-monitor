package metrics

import (
	"fmt"
	"math"
	"math/rand"
	"os"
	"runtime"
	"sort"
	"sync"
	"time"

	"netpulse/internal/model"
)

// NetworkProcessTraffic provides per-PID network rate/volume data from the capture engine.
type NetworkProcessTraffic struct {
	PID         int32
	OutBps      float64
	InBps       float64
	OutTotal    uint64
	InTotal     uint64
	ConnCount   int
	TopDomains  []string
}

type NetworkSummary struct {
	OutBps        float64
	InBps         float64
	PacketsPerSec float64
	ActiveConns   int
	ByPID         map[int32]NetworkProcessTraffic
}

type NetworkProvider func() NetworkSummary

type Collector struct {
	mu          sync.RWMutex
	demoMode    bool
	hostname    string
	latest      model.SystemSnapshot
	history     []model.MetricPoint
	maxHistory  int
	netProvider NetworkProvider
	stopCh      chan struct{}
	listeners   map[chan model.SystemSnapshot]struct{}
	platform    platformSampler
	demoTick    int
}

type platformSampler interface {
	Init()
	Sample() model.SystemSnapshot
}

func NewCollector(demoMode bool) *Collector {
	host, _ := os.Hostname()
	if host == "" {
		host = "Workstation"
	}
	c := &Collector{
		demoMode:   demoMode,
		hostname:   host,
		maxHistory: 300, // 5 minutes @ 1s
		history:    make([]model.MetricPoint, 0, 300),
		stopCh:     make(chan struct{}),
		listeners:  make(map[chan model.SystemSnapshot]struct{}),
		platform:   newPlatformSampler(),
	}
	if !demoMode && c.platform != nil {
		c.platform.Init()
	}
	return c
}

func (c *Collector) SetNetworkProvider(fn NetworkProvider) {
	c.mu.Lock()
	c.netProvider = fn
	c.mu.Unlock()
}

func (c *Collector) Start() {
	// Take an initial sample immediately so first page load has data
	c.collectOnce()
	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-c.stopCh:
				return
			case <-ticker.C:
				c.collectOnce()
			}
		}
	}()
}

func (c *Collector) Stop() {
	select {
	case <-c.stopCh:
	default:
		close(c.stopCh)
	}
}

func (c *Collector) Subscribe() chan model.SystemSnapshot {
	ch := make(chan model.SystemSnapshot, 4)
	c.mu.Lock()
	c.listeners[ch] = struct{}{}
	c.mu.Unlock()
	return ch
}

func (c *Collector) Unsubscribe(ch chan model.SystemSnapshot) {
	c.mu.Lock()
	delete(c.listeners, ch)
	c.mu.Unlock()
}

func (c *Collector) Latest() model.SystemSnapshot {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.latest
}

func (c *Collector) History() []model.MetricPoint {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]model.MetricPoint, len(c.history))
	copy(out, c.history)
	return out
}

func (c *Collector) collectOnce() {
	var snap model.SystemSnapshot
	if c.demoMode {
		snap = c.sampleDemo()
	} else {
		snap = c.platform.Sample()
	}

	snap.Timestamp = time.Now().UnixMilli()
	if snap.Hostname == "" {
		snap.Hostname = c.hostname
	}
	if snap.OS == "" {
		snap.OS = runtime.GOOS
	}
	if snap.Arch == "" {
		snap.Arch = runtime.GOARCH
	}
	if snap.CPUCores == 0 {
		snap.CPUCores = runtime.NumCPU()
	}

	// Merge live per-process network stats from capture engine
	c.mu.RLock()
	netProv := c.netProvider
	c.mu.RUnlock()

	if netProv != nil {
		ns := netProv()
		snap.NetOutBps = ns.OutBps
		snap.NetInBps = ns.InBps
		snap.PacketsPerSec = ns.PacketsPerSec
		snap.ActiveConns = ns.ActiveConns

		seen := make(map[int32]bool, len(snap.Processes))
		for i := range snap.Processes {
			p := &snap.Processes[i]
			seen[p.PID] = true
			if nt, ok := ns.ByPID[p.PID]; ok {
				p.NetOutBps = nt.OutBps
				p.NetInBps = nt.InBps
				p.NetOutTotal = nt.OutTotal
				p.NetInTotal = nt.InTotal
				p.ConnCount = nt.ConnCount
				p.TopDomains = nt.TopDomains
			}
		}
		// Keep network-active processes even if CPU is low
		for pid, nt := range ns.ByPID {
			if pid > 0 && !seen[pid] && (nt.OutBps > 0 || nt.InBps > 0 || nt.ConnCount > 0) {
				snap.Processes = append(snap.Processes, model.ProcessStat{
					PID:         pid,
					Name:        fmt.Sprintf("PID-%d", pid),
					NetOutBps:   nt.OutBps,
					NetInBps:    nt.InBps,
					NetOutTotal: nt.OutTotal,
					NetInTotal:  nt.InTotal,
					ConnCount:   nt.ConnCount,
					TopDomains:  nt.TopDomains,
				})
			}
		}
	}

	// Sort processes by composite impact (CPU + GPU + Memory + Network) and cap to top 45
	sort.Slice(snap.Processes, func(i, j int) bool {
		si := snap.Processes[i].CPUPercent*1.4 + snap.Processes[i].GPUPercent*1.5 + snap.Processes[i].MemPercent*0.6 + snap.Processes[i].NetOutBps/25000.0
		sj := snap.Processes[j].CPUPercent*1.4 + snap.Processes[j].GPUPercent*1.5 + snap.Processes[j].MemPercent*0.6 + snap.Processes[j].NetOutBps/25000.0
		return si > sj
	})
	if len(snap.Processes) > 45 {
		snap.Processes = snap.Processes[:45]
	}

	snap.Alerts = detectAlerts(&snap)

	pt := model.MetricPoint{
		Timestamp: snap.Timestamp,
		CPU:       round1(snap.CPUUsage),
		GPU:       round1(snap.GPUUsage),
		Mem:       round1(snap.MemPercent),
		CPUTemp:   snap.CPUTempC,
		GPUTemp:   snap.GPUTempC,
		NetOutBps: snap.NetOutBps,
		NetInBps:  snap.NetInBps,
	}

	c.mu.Lock()
	c.latest = snap
	c.history = append(c.history, pt)
	if len(c.history) > c.maxHistory {
		c.history = c.history[len(c.history)-c.maxHistory:]
	}
	subs := make([]chan model.SystemSnapshot, 0, len(c.listeners))
	for ch := range c.listeners {
		subs = append(subs, ch)
	}
	c.mu.Unlock()

	for _, ch := range subs {
		select {
		case ch <- snap:
		default:
		}
	}
}

func detectAlerts(s *model.SystemSnapshot) []model.AlertItem {
	var alerts []model.AlertItem

	// Identify top CPU culprit
	if len(s.Processes) > 0 {
		var topCPU, topGPU, topMem, topNet *model.ProcessStat
		for i := range s.Processes {
			p := &s.Processes[i]
			if topCPU == nil || p.CPUPercent > topCPU.CPUPercent {
				topCPU = p
			}
			if topGPU == nil || p.GPUPercent > topGPU.GPUPercent {
				topGPU = p
			}
			if topMem == nil || p.MemMB > topMem.MemMB {
				topMem = p
			}
			if topNet == nil || p.NetOutBps > topNet.NetOutBps {
				topNet = p
			}
		}

		if s.CPUUsage >= 65 || (topCPU != nil && topCPU.CPUPercent >= 35) {
			sev := "medium"
			if s.CPUUsage >= 85 || (topCPU != nil && topCPU.CPUPercent >= 60) {
				sev = "high"
			}
			alerts = append(alerts, model.AlertItem{
				Severity:    sev,
				Category:    "cpu",
				Title:       fmt.Sprintf("CPU 高占用导致发热/风扇加速 (总计 %.1f%%)", s.CPUUsage),
				Detail:      fmt.Sprintf("头号进程: %s (PID %d) 占用 %.1f%% CPU", topCPU.Name, topCPU.PID, topCPU.CPUPercent),
				PID:         topCPU.PID,
				ProcessName: topCPU.Name,
				MetricValue: topCPU.CPUPercent,
			})
		}

		if s.GPUUsage >= 60 || (topGPU != nil && topGPU.GPUPercent >= 35) {
			sev := "medium"
			if s.GPUUsage >= 85 || (topGPU != nil && topGPU.GPUPercent >= 65) {
				sev = "high"
			}
			detail := fmt.Sprintf("GPU 总负载 %.1f%%", s.GPUUsage)
			var pid int32
			var pname string
			if topGPU != nil && topGPU.GPUPercent > 5 {
				detail = fmt.Sprintf("头号进程: %s (PID %d) 占用 %.1f%% GPU (显存 %.0f MB)", topGPU.Name, topGPU.PID, topGPU.GPUPercent, topGPU.GPUMemMB)
				pid = topGPU.PID
				pname = topGPU.Name
			}
			alerts = append(alerts, model.AlertItem{
				Severity:    sev,
				Category:    "gpu",
				Title:       fmt.Sprintf("GPU 高负载运行 (%.1f%%)", s.GPUUsage),
				Detail:      detail,
				PID:         pid,
				ProcessName: pname,
				MetricValue: s.GPUUsage,
			})
		}

		if s.MemPercent >= 82 && topMem != nil {
			alerts = append(alerts, model.AlertItem{
				Severity:    "medium",
				Category:    "memory",
				Title:       fmt.Sprintf("内存压力偏高 (%.1f%%)", s.MemPercent),
				Detail:      fmt.Sprintf("占用最多: %s (PID %d) 消耗 %.0f MB (%.1f%%)", topMem.Name, topMem.PID, topMem.MemMB, topMem.MemPercent),
				PID:         topMem.PID,
				ProcessName: topMem.Name,
				MetricValue: s.MemPercent,
			})
		}

		if topNet != nil && topNet.NetOutBps >= 250*1024 {
			alerts = append(alerts, model.AlertItem{
				Severity:    "medium",
				Category:    "network",
				Title:       fmt.Sprintf("检测到持续大流量外发 (%.1f KB/s)", topNet.NetOutBps/1024),
				Detail:      fmt.Sprintf("外发进程: %s (PID %d)，可点击立即抓包追踪去向", topNet.Name, topNet.PID),
				PID:         topNet.PID,
				ProcessName: topNet.Name,
				MetricValue: topNet.NetOutBps,
			})
		}
	}

	if s.CPUTempC != nil && *s.CPUTempC >= 78 {
		alerts = append(alerts, model.AlertItem{
			Severity:    "high",
			Category:    "thermal",
			Title:       fmt.Sprintf("CPU 温度偏高 (%.1f°C)", *s.CPUTempC),
			Detail:      "已达到风扇高速运转区间，请检查下方高 CPU 进程",
			MetricValue: *s.CPUTempC,
		})
	}
	if s.GPUTempC != nil && *s.GPUTempC >= 76 {
		alerts = append(alerts, model.AlertItem{
			Severity:    "high",
			Category:    "thermal",
			Title:       fmt.Sprintf("GPU 温度偏高 (%.1f°C)", *s.GPUTempC),
			Detail:      "显卡处于高热状态，请检查 GPU 进程榜单",
			MetricValue: *s.GPUTempC,
		})
	}

	return alerts
}

func (c *Collector) sampleDemo() model.SystemSnapshot {
	c.demoTick++
	t := float64(c.demoTick)

	// Realistic wave simulating an active Windows workstation with occasional fan-inducing spikes
	spike := 0.0
	if int(t)%28 >= 18 {
		spike = 28.0 * math.Sin(float64(int(t)%28-18)/10.0*math.Pi)
	}
	cpu := clamp(32.0+12.0*math.Sin(t*0.22)+spike+rand.Float64()*5.5, 8, 96)
	gpu := clamp(24.0+18.0*math.Sin(t*0.15+1.1)+spike*0.9+rand.Float64()*4.0, 4, 94)
	memTotal := 32768.0
	memUsed := clamp(19800.0+1200.0*math.Sin(t*0.08)+rand.Float64()*220, 12000, 30500)
	memPct := memUsed / memTotal * 100.0

	cpuTemp := round1(54.0 + cpu*0.34 + rand.Float64()*1.5)
	fanRPM := int(1850 + cpu*26 + gpu*14 + rand.Float64()*90)

	procs := []model.ProcessStat{
		{
			PID: 14820, Name: "ferry-client.exe", Path: `C:\Tools\Ferry\ferry-client.exe`,
			CPUPercent: round1(clamp(cpu*0.35, 3, 55)), GPUPercent: round1(clamp(gpu*0.12, 0.5, 18)),
			GPUMemMB: 210, MemMB: 620, MemPercent: round1(620 / memTotal * 100),
		},
		{
			PID: 9412, Name: "chrome.exe", Path: `C:\Program Files\Google\Chrome\Application\chrome.exe`,
			CPUPercent: round1(clamp(cpu*0.21+rand.Float64()*3, 3, 36)), GPUPercent: round1(clamp(gpu*0.18, 1, 25)),
			GPUMemMB: 780, MemMB: 4620, MemPercent: round1(4620 / memTotal * 100),
		},
		{
			PID: 11204, Name: "Code.exe", Path: `C:\Users\dev\AppData\Local\Programs\Microsoft VS Code\Code.exe`,
			CPUPercent: round1(clamp(cpu*0.14+rand.Float64()*2.5, 2, 24)), GPUPercent: round1(clamp(gpu*0.08, 0.5, 14)),
			GPUMemMB: 420, MemMB: 2490, MemPercent: round1(2490 / memTotal * 100),
		},
		{
			PID: 4328, Name: "MsMpEng.exe", Path: `C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe`,
			CPUPercent: round1(clamp(4.5+spike*0.35+rand.Float64()*2, 1, 34)), GPUPercent: 0,
			GPUMemMB: 0, MemMB: 690, MemPercent: round1(690 / memTotal * 100),
		},
		{
			PID: 6180, Name: "WeChat.exe", Path: `C:\Program Files\Tencent\WeChat\WeChat.exe`,
			CPUPercent: round1(2.2 + rand.Float64()*1.8), GPUPercent: round1(1.4 + rand.Float64()*1.2),
			GPUMemMB: 195, MemMB: 980, MemPercent: round1(980 / memTotal * 100),
		},
		{
			PID: 8824, Name: "Docker Desktop.exe", Path: `C:\Program Files\Docker\Docker\Docker Desktop.exe`,
			CPUPercent: round1(3.8 + rand.Float64()*2.4), GPUPercent: 0.4,
			GPUMemMB: 110, MemMB: 2150, MemPercent: round1(2150 / memTotal * 100),
		},
		{
			PID: 15904, Name: "Feishu.exe", Path: `C:\Users\dev\AppData\Local\Feishu\Feishu.exe`,
			CPUPercent: round1(1.9 + rand.Float64()*1.4), GPUPercent: round1(1.1 + rand.Float64()*0.9),
			GPUMemMB: 165, MemMB: 840, MemPercent: round1(840 / memTotal * 100),
		},
		{
			PID: 2044, Name: "svchost.exe", Path: `C:\Windows\System32\svchost.exe`,
			CPUPercent: round1(1.5 + rand.Float64()*1.5), GPUPercent: 0,
			GPUMemMB: 0, MemMB: 310, MemPercent: round1(310 / memTotal * 100),
		},
		{
			PID: 17220, Name: "OneDrive.exe", Path: `C:\Users\dev\AppData\Local\Microsoft\OneDrive\OneDrive.exe`,
			CPUPercent: round1(1.8 + rand.Float64()*2.1), GPUPercent: 0,
			GPUMemMB: 0, MemMB: 280, MemPercent: round1(280 / memTotal * 100),
		},
		{
			PID: 1208, Name: "dwm.exe", Path: `C:\Windows\System32\dwm.exe`,
			CPUPercent: round1(1.6 + rand.Float64()*0.9), GPUPercent: round1(3.2 + rand.Float64()*2.1),
			GPUMemMB: 340, MemMB: 215, MemPercent: round1(215 / memTotal * 100),
		},
	}

	return model.SystemSnapshot{
		Hostname:      "WORK-PC-WIN11 (演示模式)",
		OS:            "windows",
		Arch:          "amd64",
		CPUUsage:      round1(cpu),
		CPUCores:      16,
		CPUName:       "Intel Core i7-13700H",
		CPUTempC:      &cpuTemp,
		GPUUsage:      round1(gpu * 0.55),
		GPUName:       "Intel Iris Xe / Integrated GPU",
		GPUMemUsedMB:  1240,
		GPUMemTotalMB: 4096,
		FanRPM:        &fanRPM,
		FanSource:     "Windows PDH / ACPI",
		MemUsedMB:     round1(memUsed),
		MemTotalMB:    memTotal,
		MemPercent:    round1(memPct),
		Processes:     procs,
	}
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func clamp(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
