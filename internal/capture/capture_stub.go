//go:build !windows && !darwin

package capture

import (
	"context"

	"netpulse/internal/model"
)

type stubCapture struct{}

func newPlatformCapture() platformCapture     { return &stubCapture{} }
func (s *stubCapture) IsAdmin() bool          { return false }
func (s *stubCapture) ListInterfaces() []model.InterfaceInfo { return nil }
func (s *stubCapture) LookupOwner(string, string, uint16, string, uint16) (model.SocketOwner, bool) {
	return model.SocketOwner{}, false
}
func (s *stubCapture) ActiveConnections() []model.SocketOwner { return nil }
func (s *stubCapture) StartCapture(context.Context, string, string, func([]byte), func(model.PacketEvent)) (string, string, string, string) {
	return "connections_only", "Unsupported OS Fallback", "", "Use --demo mode or run on Windows / macOS"
}
