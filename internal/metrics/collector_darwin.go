//go:build darwin

package metrics

import (
	"bytes"
	"context"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"netpulse/internal/model"
)

type darwinSampler struct {
	cpuName    string
	gpuName    string
	memTotalMB float64
}

func newPlatformSampler() platformSampler {
	return &darwinSampler{
		cpuName: "Apple Silicon / macOS CPU",
		gpuName: "Apple GPU",
	}
}

func (d *darwinSampler) Init() {
	if out, err := runCmdTimeout(2*time.Second, "sysctl", "-n", "machdep.cpu.brand_string"); err == nil && strings.TrimSpace(out) != "" {
		d.cpuName = strings.TrimSpace(out)
	}
	if out, err := runCmdTimeout(2*time.Second, "sysctl", "-n", "hw.memsize"); err == nil {
		if v, err := strconv.ParseFloat(strings.TrimSpace(out), 64); err == nil && v > 0 {
			d.memTotalMB = v / (1024 * 1024)
		}
	}
}

func (d *darwinSampler) Sample() model.SystemSnapshot {
	procs, totalCPU := sampleDarwinProcs(d.memTotalMB)
	memUsedMB, memPct := sampleDarwinMemory(d.memTotalMB)
	gpuPct, gpuMemMB := sampleDarwinGPU()

	return model.SystemSnapshot{
		OS:            "darwin",
		Arch:          runtime.GOARCH,
		CPUUsage:      round1(clamp(totalCPU, 0, 100)),
		CPUCores:      runtime.NumCPU(),
		CPUName:       d.cpuName,
		GPUUsage:      round1(clamp(gpuPct, 0, 100)),
		GPUName:       d.gpuName,
		GPUMemUsedMB:  round1(gpuMemMB),
		GPUMemTotalMB: round1(d.memTotalMB),
		FanSource:     "macOS (需管理员权限读取风扇/温度)",
		MemUsedMB:     round1(memUsedMB),
		MemTotalMB:    round1(d.memTotalMB),
		MemPercent:    round1(memPct),
		Processes:     procs,
	}
}

func sampleDarwinProcs(memTotalMB float64) ([]model.ProcessStat, float64) {
	out, err := runCmdTimeout(2*time.Second, "ps", "-axo", "pid=,%cpu=,rss=,comm=")
	if err != nil {
		return nil, 0
	}
	cores := float64(runtime.NumCPU())
	if cores < 1 {
		cores = 1
	}

	var procs []model.ProcessStat
	var cpuSum float64

	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil || pid <= 0 {
			continue
		}
		cpuRaw, _ := strconv.ParseFloat(fields[1], 64)
		rssKB, _ := strconv.ParseFloat(fields[2], 64)
		fullPath := strings.Join(fields[3:], " ")
		name := fullPath
		if idx := strings.LastIndexByte(fullPath, '/'); idx >= 0 && idx+1 < len(fullPath) {
			name = fullPath[idx+1:]
		}

		cpuNorm := cpuRaw / cores
		cpuSum += cpuNorm
		memMB := rssKB / 1024.0
		memPct := 0.0
		if memTotalMB > 0 {
			memPct = memMB / memTotalMB * 100.0
		}

		procs = append(procs, model.ProcessStat{
			PID:        int32(pid),
			Name:       name,
			Path:       fullPath,
			CPUPercent: round1(cpuNorm),
			MemMB:      round1(memMB),
			MemPercent: round1(memPct),
		})
	}
	return procs, cpuSum
}

func sampleDarwinMemory(memTotalMB float64) (usedMB, pct float64) {
	out, err := runCmdTimeout(2*time.Second, "vm_stat")
	if err != nil || memTotalMB <= 0 {
		return 0, 0
	}
	pageSize := 16384.0
	if idx := strings.Index(out, "page size of "); idx >= 0 {
		rest := out[idx+len("page size of "):]
		if end := strings.Index(rest, " bytes"); end > 0 {
			if v, err := strconv.ParseFloat(strings.TrimSpace(rest[:end]), 64); err == nil && v > 0 {
				pageSize = v
			}
		}
	}

	pages := func(prefix string) float64 {
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(line, prefix) {
				parts := strings.Split(line, ":")
				if len(parts) == 2 {
					s := strings.TrimRight(strings.TrimSpace(parts[1]), ".")
					if v, err := strconv.ParseFloat(s, 64); err == nil {
						return v
					}
				}
			}
		}
		return 0
	}

	active := pages("Pages active")
	wired := pages("Pages wired down")
	compressed := pages("Pages occupied by compressor")
	usedMB = (active + wired + compressed) * pageSize / (1024 * 1024)
	if usedMB > memTotalMB {
		usedMB = memTotalMB
	}
	pct = usedMB / memTotalMB * 100.0
	return usedMB, pct
}

var (
	reGPUUtil = regexp.MustCompile(`"Device Utilization %"=(\d+)`)
	reGPUMem  = regexp.MustCompile(`"In use system memory"=(\d+)`)
)

func sampleDarwinGPU() (utilPct float64, memMB float64) {
	out, err := runCmdTimeout(2*time.Second, "ioreg", "-r", "-d", "1", "-w", "0", "-c", "IOAccelerator")
	if err != nil || out == "" {
		return 0, 0
	}
	if m := reGPUUtil.FindStringSubmatch(out); len(m) == 2 {
		if v, err := strconv.ParseFloat(m[1], 64); err == nil {
			utilPct = v
		}
	}
	if m := reGPUMem.FindStringSubmatch(out); len(m) == 2 {
		if v, err := strconv.ParseFloat(m[1], 64); err == nil {
			memMB = v / (1024 * 1024)
		}
	}
	return utilPct, memMB
}

func runCmdTimeout(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	err := cmd.Run()
	return out.String(), err
}
