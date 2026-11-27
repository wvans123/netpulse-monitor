//go:build windows

package metrics

import (
	"context"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"netpulse/internal/model"
)

var (
	modKernel32 = syscall.NewLazyDLL("kernel32.dll")
	modPsapi    = syscall.NewLazyDLL("psapi.dll")
	modPdh      = syscall.NewLazyDLL("pdh.dll")

	procGetSystemTimes             = modKernel32.NewProc("GetSystemTimes")
	procGlobalMemoryStatusEx       = modKernel32.NewProc("GlobalMemoryStatusEx")
	procQueryFullProcessImageNameW = modKernel32.NewProc("QueryFullProcessImageNameW")
	procK32GetProcessMemoryInfo    = modKernel32.NewProc("K32GetProcessMemoryInfo")
	procPsapiGetProcessMemoryInfo  = modPsapi.NewProc("GetProcessMemoryInfo")

	procPdhOpenQueryW               = modPdh.NewProc("PdhOpenQueryW")
	procPdhAddEnglishCounterW       = modPdh.NewProc("PdhAddEnglishCounterW")
	procPdhCollectQueryData         = modPdh.NewProc("PdhCollectQueryData")
	procPdhGetFormattedCounterArrW  = modPdh.NewProc("PdhGetFormattedCounterArrayW")
)

const (
	processQueryLimitedInformation = 0x1000
	pdhFmtDouble                   = 0x00000200
	pdhMoreData                    = 0x800007D2
	createNoWindow                 = 0x08000000
)

type winFileTime struct {
	LowDateTime  uint32
	HighDateTime uint32
}

func (f winFileTime) uint64() uint64 {
	return (uint64(f.HighDateTime) << 32) | uint64(f.LowDateTime)
}

type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

type processMemoryCountersEx struct {
	CB                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
	PrivateUsage               uintptr
}

type pdhFmtCounterValue struct {
	CStatus uint32
	_       uint32
	Double  float64
}

type pdhFmtCounterValueItemW struct {
	Name  *uint16
	Value pdhFmtCounterValue
}

type procCPUSample struct {
	procTime uint64
	wallTime time.Time
}

type auxSensorData struct {
	CPUName       string
	GPUName       string
	GPUMemTotalMB float64
	GPUMemUsedMB  float64
	GPUUsageNV    *float64
	GPUTempC      *float64
	GPUFanPct     *float64
	GPUPowerW     *float64
	CPUTempC      *float64
	FanRPM        *int
	FanSource     string
}

type windowsSampler struct {
	prevIdle   uint64
	prevKernel uint64
	prevUser   uint64
	hasSysPrev bool

	procPrev  map[int32]procCPUSample
	pathCache map[int32]string

	// PDH handles for universal GPU metrics (NVIDIA / AMD / Intel)
	pdhReady        bool
	pdhQuery        uintptr
	pdhGPUEngine    uintptr
	pdhGPUProcMem   uintptr
	pdhGPUAdaptMem  uintptr

	nvidiaSMIPath string

	auxMu sync.RWMutex
	aux   auxSensorData
}

func newPlatformSampler() platformSampler {
	return &windowsSampler{
		procPrev:  make(map[int32]procCPUSample),
		pathCache: make(map[int32]string),
		aux: auxSensorData{
			CPUName:   "Windows CPU",
			GPUName:   "Windows GPU",
			FanSource: "未检测到风扇传感器",
		},
	}
}

func (w *windowsSampler) Init() {
	w.initPDH()
	w.nvidiaSMIPath = findNvidiaSMI()
	// Prime CPU baseline
	w.sampleSystemCPU()
	// Start async background hardware/thermal poller (nvidia-smi + WMI) so UI loop never blocks
	go w.backgroundHardwarePoller()
}

func (w *windowsSampler) initPDH() {
	var q uintptr
	r, _, _ := procPdhOpenQueryW.Call(0, 0, uintptr(unsafe.Pointer(&q)))
	if r != 0 {
		return
	}
	w.pdhQuery = q

	addCounter := func(path string) uintptr {
		p, err := syscall.UTF16PtrFromString(path)
		if err != nil {
			return 0
		}
		var h uintptr
		rc, _, _ := procPdhAddEnglishCounterW.Call(q, uintptr(unsafe.Pointer(p)), 0, uintptr(unsafe.Pointer(&h)))
		if rc != 0 {
			return 0
		}
		return h
	}

	w.pdhGPUEngine = addCounter(`\GPU Engine(*)\Utilization Percentage`)
	w.pdhGPUProcMem = addCounter(`\GPU Process Memory(*)\Dedicated Usage`)
	w.pdhGPUAdaptMem = addCounter(`\GPU Adapter Memory(*)\Dedicated Usage`)

	if w.pdhGPUEngine != 0 || w.pdhGPUProcMem != 0 || w.pdhGPUAdaptMem != 0 {
		procPdhCollectQueryData.Call(q)
		w.pdhReady = true
	}
}

func (w *windowsSampler) Sample() model.SystemSnapshot {
	cpuPct := w.sampleSystemCPU()
	memUsedMB, memTotalMB, memPct := w.sampleMemory()
	gpuTotalPct, gpuByPID, gpuMemByPID, gpuAdaptUsedMB := w.samplePDHGPU()
	procs := w.sampleProcesses(memTotalMB, gpuByPID, gpuMemByPID)

	w.auxMu.RLock()
	aux := w.aux
	w.auxMu.RUnlock()

	// Prefer PDH universal GPU %; if PDH returned 0 and NVIDIA SMI reports non-zero, blend smoothly
	finalGPU := gpuTotalPct
	if finalGPU <= 0.1 && aux.GPUUsageNV != nil {
		finalGPU = *aux.GPUUsageNV
	}
	finalGPUMemUsed := gpuAdaptUsedMB
	if aux.GPUMemUsedMB > 0 {
		finalGPUMemUsed = aux.GPUMemUsedMB
	}

	return model.SystemSnapshot{
		OS:            "windows",
		Arch:          runtime.GOARCH,
		CPUUsage:      round1(clamp(cpuPct, 0, 100)),
		CPUCores:      runtime.NumCPU(),
		CPUName:       aux.CPUName,
		CPUTempC:      aux.CPUTempC,
		GPUUsage:      round1(clamp(finalGPU, 0, 100)),
		GPUName:       aux.GPUName,
		GPUMemUsedMB:  round1(finalGPUMemUsed),
		GPUMemTotalMB: round1(aux.GPUMemTotalMB),
		GPUTempC:      aux.GPUTempC,
		GPUFanPct:     aux.GPUFanPct,
		GPUPowerW:     aux.GPUPowerW,
		FanRPM:        aux.FanRPM,
		FanSource:     aux.FanSource,
		MemUsedMB:     round1(memUsedMB),
		MemTotalMB:    round1(memTotalMB),
		MemPercent:    round1(memPct),
		Processes:     procs,
	}
}

func (w *windowsSampler) sampleSystemCPU() float64 {
	var idle, kernel, user winFileTime
	r, _, _ := procGetSystemTimes.Call(
		uintptr(unsafe.Pointer(&idle)),
		uintptr(unsafe.Pointer(&kernel)),
		uintptr(unsafe.Pointer(&user)),
	)
	if r == 0 {
		return 0
	}
	curIdle := idle.uint64()
	curKernel := kernel.uint64()
	curUser := user.uint64()

	if !w.hasSysPrev {
		w.prevIdle, w.prevKernel, w.prevUser = curIdle, curKernel, curUser
		w.hasSysPrev = true
		return 0
	}

	dIdle := curIdle - w.prevIdle
	dKernel := curKernel - w.prevKernel
	dUser := curUser - w.prevUser
	w.prevIdle, w.prevKernel, w.prevUser = curIdle, curKernel, curUser

	total := dKernel + dUser
	if total == 0 || dIdle > total {
		return 0
	}
	busy := total - dIdle
	return float64(busy) / float64(total) * 100.0
}

func (w *windowsSampler) sampleMemory() (usedMB, totalMB, pct float64) {
	var ms memoryStatusEx
	ms.Length = uint32(unsafe.Sizeof(ms))
	r, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&ms)))
	if r == 0 || ms.TotalPhys == 0 {
		return 0, 0, 0
	}
	totalMB = float64(ms.TotalPhys) / (1024 * 1024)
	usedMB = float64(ms.TotalPhys-ms.AvailPhys) / (1024 * 1024)
	pct = usedMB / totalMB * 100.0
	return usedMB, totalMB, pct
}

func (w *windowsSampler) samplePDHGPU() (totalGPU float64, byPID map[int32]float64, memByPID map[int32]float64, adaptUsedMB float64) {
	byPID = make(map[int32]float64)
	memByPID = make(map[int32]float64)
	if !w.pdhReady {
		return 0, byPID, memByPID, 0
	}

	rc, _, _ := procPdhCollectQueryData.Call(w.pdhQuery)
	if rc != 0 {
		return 0, byPID, memByPID, 0
	}

	if w.pdhGPUEngine != 0 {
		engineTotals := make(map[string]float64)
		items := readPDHArray(w.pdhGPUEngine)
		for _, it := range items {
			if it.val <= 0 || it.val > 1000 {
				continue
			}
			// Instance format: pid_1234_luid_0x00000000_0x000102A4_phys_0_eng_0_engtype_3D
			if pid, ok := extractPDHPID(it.name); ok {
				byPID[pid] += it.val
			}
			engType := extractPDHEngineType(it.name)
			engineTotals[engType] += it.val
		}
		for _, sum := range engineTotals {
			if sum > totalGPU {
				totalGPU = sum
			}
		}
		if totalGPU > 100 {
			totalGPU = 100
		}
		for pid, v := range byPID {
			if v > 100 {
				byPID[pid] = 100
			}
		}
	}

	if w.pdhGPUProcMem != 0 {
		items := readPDHArray(w.pdhGPUProcMem)
		for _, it := range items {
			if it.val <= 0 {
				continue
			}
			if pid, ok := extractPDHPID(it.name); ok {
				memByPID[pid] += it.val / (1024 * 1024)
			}
		}
	}

	if w.pdhGPUAdaptMem != 0 {
		items := readPDHArray(w.pdhGPUAdaptMem)
		for _, it := range items {
			if it.val > 0 {
				adaptUsedMB += it.val / (1024 * 1024)
			}
		}
	}

	return totalGPU, byPID, memByPID, adaptUsedMB
}

type pdhKV struct {
	name string
	val  float64
}

func readPDHArray(counter uintptr) []pdhKV {
	var bufSize, itemCount uint32
	rc, _, _ := procPdhGetFormattedCounterArrW.Call(
		counter,
		pdhFmtDouble,
		uintptr(unsafe.Pointer(&bufSize)),
		uintptr(unsafe.Pointer(&itemCount)),
		0,
	)
	if rc != pdhMoreData || bufSize == 0 || itemCount == 0 {
		return nil
	}
	buf := make([]byte, bufSize)
	rc, _, _ = procPdhGetFormattedCounterArrW.Call(
		counter,
		pdhFmtDouble,
		uintptr(unsafe.Pointer(&bufSize)),
		uintptr(unsafe.Pointer(&itemCount)),
		uintptr(unsafe.Pointer(&buf[0])),
	)
	if rc != 0 {
		return nil
	}

	out := make([]pdhKV, 0, itemCount)
	items := unsafe.Slice((*pdhFmtCounterValueItemW)(unsafe.Pointer(&buf[0])), itemCount)
	for i := uint32(0); i < itemCount; i++ {
		item := &items[i]
		if item.Value.CStatus != 0 && item.Value.CStatus != 1 {
			continue
		}
		if item.Name == nil {
			continue
		}
		name := utf16PtrToString(item.Name)
		out = append(out, pdhKV{name: name, val: item.Value.Double})
	}
	return out
}

func utf16PtrToString(p *uint16) string {
	if p == nil {
		return ""
	}
	raw := unsafe.Slice(p, 512)
	for i, v := range raw {
		if v == 0 {
			return syscall.UTF16ToString(raw[:i])
		}
	}
	return syscall.UTF16ToString(raw)
}

func extractPDHPID(name string) (int32, bool) {
	idx := strings.Index(name, "pid_")
	if idx < 0 {
		return 0, false
	}
	rest := name[idx+4:]
	end := strings.IndexByte(rest, '_')
	if end <= 0 {
		return 0, false
	}
	n, err := strconv.Atoi(rest[:end])
	if err != nil {
		return 0, false
	}
	return int32(n), true
}

func extractPDHEngineType(name string) string {
	idx := strings.Index(name, "engtype_")
	if idx < 0 {
		return "default"
	}
	return name[idx+8:]
}

func (w *windowsSampler) sampleProcesses(memTotalMB float64, gpuByPID, gpuMemByPID map[int32]float64) []model.ProcessStat {
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer syscall.CloseHandle(snap)

	var entry syscall.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := syscall.Process32First(snap, &entry); err != nil {
		return nil
	}

	now := time.Now()
	numCPU := float64(runtime.NumCPU())
	if numCPU < 1 {
		numCPU = 1
	}

	activePIDs := make(map[int32]bool)
	var procs []model.ProcessStat

	for {
		pid := int32(entry.ProcessID)
		if pid > 0 {
			activePIDs[pid] = true
			name := syscall.UTF16ToString(entry.ExeFile[:])
			cpuPct, memMB, exePath := w.inspectProcess(pid, now, numCPU)
			if exePath == "" && name != "" {
				exePath = name
			}
			memPct := 0.0
			if memTotalMB > 0 {
				memPct = memMB / memTotalMB * 100.0
			}
			procs = append(procs, model.ProcessStat{
				PID:        pid,
				Name:       name,
				Path:       exePath,
				CPUPercent: round1(clamp(cpuPct, 0, 100)),
				GPUPercent: round1(gpuByPID[pid]),
				GPUMemMB:   round1(gpuMemByPID[pid]),
				MemMB:      round1(memMB),
				MemPercent: round1(memPct),
			})
		}
		if err := syscall.Process32Next(snap, &entry); err != nil {
			break
		}
	}

	// Prune exited PIDs from caches
	for pid := range w.procPrev {
		if !activePIDs[pid] {
			delete(w.procPrev, pid)
			delete(w.pathCache, pid)
		}
	}

	return procs
}

func (w *windowsSampler) inspectProcess(pid int32, now time.Time, numCPU float64) (cpuPct float64, memMB float64, exePath string) {
	h, err := syscall.OpenProcess(processQueryLimitedInformation, false, uint32(pid))
	if err != nil {
		return 0, 0, w.pathCache[pid]
	}
	defer syscall.CloseHandle(h)

	// CPU time delta
	var creation, exit, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(h, &creation, &exit, &kernel, &user); err == nil {
		total100ns := (uint64(kernel.HighDateTime)<<32 | uint64(kernel.LowDateTime)) +
			(uint64(user.HighDateTime)<<32 | uint64(user.LowDateTime))
		if prev, ok := w.procPrev[pid]; ok {
			dt := now.Sub(prev.wallTime).Seconds()
			if dt > 0.05 && total100ns >= prev.procTime {
				// 100ns units -> seconds = delta / 1e7
				cpuSec := float64(total100ns-prev.procTime) / 1e7
				cpuPct = (cpuSec / (dt * numCPU)) * 100.0
			}
		}
		w.procPrev[pid] = procCPUSample{procTime: total100ns, wallTime: now}
	}

	// Memory (Working Set)
	var pmc processMemoryCountersEx
	pmc.CB = uint32(unsafe.Sizeof(pmc))
	var ok uintptr
	if procK32GetProcessMemoryInfo.Find() == nil {
		ok, _, _ = procK32GetProcessMemoryInfo.Call(uintptr(h), uintptr(unsafe.Pointer(&pmc)), uintptr(pmc.CB))
	} else if procPsapiGetProcessMemoryInfo.Find() == nil {
		ok, _, _ = procPsapiGetProcessMemoryInfo.Call(uintptr(h), uintptr(unsafe.Pointer(&pmc)), uintptr(pmc.CB))
	}
	if ok != 0 {
		memMB = float64(pmc.WorkingSetSize) / (1024 * 1024)
	}

	// Executable path (cached per PID)
	if cached, exists := w.pathCache[pid]; exists {
		exePath = cached
	} else {
		var buf [512]uint16
		size := uint32(len(buf))
		r, _, _ := procQueryFullProcessImageNameW.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
		if r != 0 && size > 0 {
			exePath = syscall.UTF16ToString(buf[:size])
			w.pathCache[pid] = exePath
		}
	}

	return cpuPct, memMB, exePath
}

func (w *windowsSampler) backgroundHardwarePoller() {
	// Fetch static CPU/GPU names once via PowerShell WMI
	w.fetchStaticHardwareInfo()

	// Immediately sample dynamic sensors, then every 3s
	w.pollNvidiaSMI()
	w.pollWMIThermalAndFan()

	nvTicker := time.NewTicker(2 * time.Second)
	wmiTicker := time.NewTicker(4 * time.Second)
	defer nvTicker.Stop()
	defer wmiTicker.Stop()

	for {
		select {
		case <-nvTicker.C:
			w.pollNvidiaSMI()
		case <-wmiTicker.C:
			w.pollWMIThermalAndFan()
		}
	}
}

func (w *windowsSampler) fetchStaticHardwareInfo() {
	script := `
$cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty Name)
$gpus = @(Get-CimInstance Win32_VideoController | Select-Object Name, AdapterRAM)
[PSCustomObject]@{ cpu = $cpu; gpus = $gpus } | ConvertTo-Json -Compress
`
	out, err := runHiddenPowerShell(script, 5*time.Second)
	if err != nil || len(out) == 0 {
		return
	}
	var parsed struct {
		CPU  string `json:"cpu"`
		GPUs []struct {
			Name       string  `json:"Name"`
			AdapterRAM float64 `json:"AdapterRAM"`
		} `json:"gpus"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		return
	}

	w.auxMu.Lock()
	defer w.auxMu.Unlock()
	if strings.TrimSpace(parsed.CPU) != "" {
		w.aux.CPUName = strings.TrimSpace(parsed.CPU)
	}
	// Pick discrete GPU over Microsoft Basic Display Adapter if multiple exist
	for _, g := range parsed.GPUs {
		n := strings.TrimSpace(g.Name)
		if n == "" || strings.Contains(strings.ToLower(n), "basic display") {
			continue
		}
		if w.aux.GPUName == "Windows GPU" || strings.Contains(strings.ToLower(n), "nvidia") || strings.Contains(strings.ToLower(n), "radeon") || strings.Contains(strings.ToLower(n), "arc") {
			w.aux.GPUName = n
			if g.AdapterRAM > 0 && w.aux.GPUMemTotalMB == 0 {
				w.aux.GPUMemTotalMB = g.AdapterRAM / (1024 * 1024)
			}
		}
	}
}

func (w *windowsSampler) pollNvidiaSMI() {
	if w.nvidiaSMIPath == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, w.nvidiaSMIPath,
		"--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu,fan.speed,power.draw",
		"--format=csv,noheader,nounits",
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	out, err := cmd.Output()
	if err != nil {
		return
	}
	line := strings.TrimSpace(strings.Split(string(out), "\n")[0])
	parts := strings.Split(line, ",")
	if len(parts) < 7 {
		return
	}

	w.auxMu.Lock()
	defer w.auxMu.Unlock()
	if name := strings.TrimSpace(parts[0]); name != "" {
		w.aux.GPUName = name
	}
	if v, err := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64); err == nil {
		w.aux.GPUUsageNV = &v
	}
	if v, err := strconv.ParseFloat(strings.TrimSpace(parts[2]), 64); err == nil {
		w.aux.GPUMemUsedMB = v
	}
	if v, err := strconv.ParseFloat(strings.TrimSpace(parts[3]), 64); err == nil {
		w.aux.GPUMemTotalMB = v
	}
	if v, err := strconv.ParseFloat(strings.TrimSpace(parts[4]), 64); err == nil {
		w.aux.GPUTempC = &v
	}
	if v, err := strconv.ParseFloat(strings.TrimSpace(parts[5]), 64); err == nil {
		w.aux.GPUFanPct = &v
		if w.aux.FanRPM == nil {
			w.aux.FanSource = "NVIDIA SMI"
		}
	}
	if v, err := strconv.ParseFloat(strings.TrimSpace(parts[6]), 64); err == nil {
		w.aux.GPUPowerW = &v
	}
}

func (w *windowsSampler) pollWMIThermalAndFan() {
	script := `
$res = [ordered]@{ cpuTemp = $null; fanRpm = $null; source = '' }
foreach ($ns in @('root/LibreHardwareMonitor', 'root/OpenHardwareMonitor')) {
  try {
    $sensors = Get-CimInstance -Namespace $ns -ClassName Sensor -ErrorAction Stop
    if ($sensors) {
      $ct = $sensors | Where-Object { $_.SensorType -eq 'Temperature' -and ($_.Name -match 'CPU Package|Core Max|Core Average|Tctl|Tdie') } | Select-Object -First 1
      if ($ct -and $ct.Value -gt 0) { $res.cpuTemp = [double]$ct.Value; $res.source = ($ns -split '/')[1] }
      $fan = $sensors | Where-Object { $_.SensorType -eq 'Fan' -and $_.Value -gt 0 } | Sort-Object Value -Descending | Select-Object -First 1
      if ($fan) { $res.fanRpm = [int]$fan.Value; if (-not $res.source) { $res.source = ($ns -split '/')[1] } }
      if ($res.cpuTemp -ne $null -or $res.fanRpm -ne $null) { break }
    }
  } catch {}
}
if ($res.cpuTemp -eq $null) {
  try {
    $tz = Get-CimInstance -Namespace root/WMI -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction Stop | Select-Object -First 1
    if ($tz -and $tz.CurrentTemperature -gt 2732) {
      $res.cpuTemp = [math]::Round(($tz.CurrentTemperature / 10.0) - 273.15, 1)
      if (-not $res.source) { $res.source = 'ACPI Thermal' }
    }
  } catch {}
}
if ($res.cpuTemp -eq $null) {
  try {
    $tz2 = Get-CimInstance Win32_PerfFormattedData_Counters_ThermalZoneInformation -ErrorAction Stop | Where-Object { $_.Temperature -gt 273 } | Select-Object -First 1
    if ($tz2) {
      $res.cpuTemp = [math]::Round(($tz2.Temperature - 273.15), 1)
      if (-not $res.source) { $res.source = 'Windows ThermalZone' }
    }
  } catch {}
}
if ($res.fanRpm -eq $null) {
  try {
    $f = Get-CimInstance Win32_Fan -ErrorAction Stop | Where-Object { $_.DesiredSpeed -gt 0 } | Select-Object -First 1
    if ($f) { $res.fanRpm = [int]$f.DesiredSpeed; if (-not $res.source) { $res.source = 'Win32_Fan' } }
  } catch {}
}
$res | ConvertTo-Json -Compress
`
	out, err := runHiddenPowerShell(script, 4*time.Second)
	if err != nil || len(out) == 0 {
		return
	}
	var parsed struct {
		CPUTemp *float64 `json:"cpuTemp"`
		FanRPM  *int     `json:"fanRpm"`
		Source  string   `json:"source"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		return
	}

	w.auxMu.Lock()
	defer w.auxMu.Unlock()
	if parsed.CPUTemp != nil && *parsed.CPUTemp > 10 && *parsed.CPUTemp < 125 {
		v := round1(*parsed.CPUTemp)
		w.aux.CPUTempC = &v
	}
	if parsed.FanRPM != nil && *parsed.FanRPM > 0 {
		v := *parsed.FanRPM
		w.aux.FanRPM = &v
	}
	if parsed.Source != "" {
		w.aux.FanSource = parsed.Source
	} else if w.aux.GPUFanPct != nil {
		w.aux.FanSource = "NVIDIA SMI"
	} else {
		w.aux.FanSource = "需 LibreHardwareMonitor 暴露主板风扇"
	}
}

func findNvidiaSMI() string {
	if p, err := exec.LookPath("nvidia-smi"); err == nil {
		return p
	}
	candidates := []string{
		`C:\Windows\System32\nvidia-smi.exe`,
		`C:\Program Files\NVIDIA Corporation\NVSMI\nvidia-smi.exe`,
	}
	for _, c := range candidates {
		if p, err := exec.LookPath(c); err == nil {
			return p
		}
		if filepath.IsAbs(c) {
			cmd := exec.Command(c, "-L")
			cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
			if err := cmd.Run(); err == nil {
				return c
			}
		}
	}
	return ""
}

func runHiddenPowerShell(script string, timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe",
		"-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
		"-Command", script,
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	return cmd.Output()
}
