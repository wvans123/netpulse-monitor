//go:build !windows && !darwin

package metrics

import (
	"runtime"

	"netpulse/internal/model"
)

type stubSampler struct{}

func newPlatformSampler() platformSampler { return &stubSampler{} }
func (s *stubSampler) Init()              {}
func (s *stubSampler) Sample() model.SystemSnapshot {
	return model.SystemSnapshot{
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
		CPUCores:  runtime.NumCPU(),
		CPUName:   "Generic CPU",
		GPUName:   "Generic GPU",
		FanSource: "Unavailable",
	}
}
