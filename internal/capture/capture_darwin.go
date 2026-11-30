//go:build darwin

package capture

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"netpulse/internal/geo"
	"netpulse/internal/model"
)

type darwinCapture struct {
	mu          sync.RWMutex
	byLocalPort map[string]model.SocketOwner
	activeConns []model.SocketOwner
}

func newPlatformCapture() platformCapture {
	return &darwinCapture{
		byLocalPort: make(map[string]model.SocketOwner),
	}
}

func (d *darwinCapture) IsAdmin() bool {
	if os.Geteuid() == 0 {
		return true
	}
	f, err := os.Open("/dev/bpf0")
	if err == nil {
		f.Close()
		return true
	}
	return false
}

func (d *darwinCapture) ListInterfaces() []model.InterfaceInfo {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []model.InterfaceInfo
	for _, ifc := range ifaces {
		if (ifc.Flags&net.FlagUp) == 0 || (ifc.Flags&net.FlagLoopback) != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		var v4s []string
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok {
				if ip4 := ipNet.IP.To4(); ip4 != nil && !ip4.IsLinkLocalUnicast() {
					v4s = append(v4s, ip4.String())
				}
			}
		}
		if len(v4s) == 0 {
			continue
		}
		out = append(out, model.InterfaceInfo{
			Name: ifc.Name,
			IPv4: v4s,
			MAC:  ifc.HardwareAddr.String(),
			IsUp: true,
		})
	}
	return out
}

func (d *darwinCapture) LookupOwner(transport, localIP string, localPort uint16, remoteIP string, remotePort uint16) (model.SocketOwner, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if o, ok := d.byLocalPort[fmt.Sprintf("%s|%d", transport, localPort)]; ok {
		return o, true
	}
	return model.SocketOwner{}, false
}

func (d *darwinCapture) ActiveConnections() []model.SocketOwner {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]model.SocketOwner, len(d.activeConns))
	copy(out, d.activeConns)
	return out
}

func (d *darwinCapture) DetectProxy() model.ProxyConfigInfo {
	info := model.ProxyConfigInfo{}
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			info.EnvProxy = fmt.Sprintf("%s=%s", k, v)
			break
		}
	}
	return info
}

func (d *darwinCapture) ReadNICRates() (float64, float64, bool) {
	return 0, 0, false
}

func (d *darwinCapture) ReadDNSCache() map[string]string {
	return nil
}

func (d *darwinCapture) StartCapture(
	ctx context.Context,
	preferredMode string,
	iface string,
	selfPort uint16,
	onPacket func(rawIP []byte),
	onConnEvent func(ev model.PacketEvent),
	onModeUpdate func(mode, modeLabel, hint string),
) (string, string, string, string) {
	go d.pollLsof(ctx)

	if iface == "" || iface == "all" {
		ifaces := d.ListInterfaces()
		if len(ifaces) > 0 {
			iface = ifaces[0].Name
		} else {
			iface = "en0"
		}
	}

	if d.IsAdmin() {
		if tshark, err := exec.LookPath("tshark"); err == nil && (preferredMode == "tshark" || preferredMode == "") {
			cmd := exec.CommandContext(ctx, tshark, "-i", iface, "-l", "-F", "pcap", "-w", "-")
			if stdout, err := cmd.StdoutPipe(); err == nil && cmd.Start() == nil {
				go func() {
					_ = readPCAPStream(stdout, onPacket)
					_ = cmd.Wait()
				}()
				return "tshark", "macOS tshark 实时抓包", iface, ""
			}
		}
		if tcpdump, err := exec.LookPath("tcpdump"); err == nil {
			cmd := exec.CommandContext(ctx, tcpdump, "-U", "-n", "-i", iface, "-w", "-")
			if stdout, err := cmd.StdoutPipe(); err == nil && cmd.Start() == nil {
				go func() {
					_ = readPCAPStream(stdout, onPacket)
					_ = cmd.Wait()
				}()
				return "raw_socket", "macOS tcpdump 实时抓包", iface, ""
			}
		}
	}

	// Fallback: lsof connection watcher
	go d.runConnFallback(ctx, onConnEvent)
	return "connections_only", "轻量连接监控 (macOS lsof)", iface, "当前无 BPF 抓包权限，已降级为连接级监控（可运行 sudo 或使用 --demo 体验完整抓包视图）"
}

func (d *darwinCapture) pollLsof(ctx context.Context) {
	runOnce := func() {
		c, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		cmd := exec.CommandContext(c, "lsof", "-nP", "-iTCP", "-iUDP")
		var out bytes.Buffer
		cmd.Stdout = &out
		if err := cmd.Run(); err != nil {
			return
		}
		byPort := make(map[string]model.SocketOwner)
		var active []model.SocketOwner

		for _, line := range strings.Split(out.String(), "\n")[1:] {
			fields := strings.Fields(line)
			if len(fields) < 9 {
				continue
			}
			pname := fields[0]
			pid, _ := strconv.Atoi(fields[1])
			proto := fields[7] // TCP / UDP
			nameCol := fields[8]
			state := ""
			if len(fields) >= 10 {
				state = strings.Trim(fields[9], "()")
			}

			localPart, remotePart, hasArrow := strings.Cut(nameCol, "->")
			lIP, lPort := splitHostPortLoose(localPart)
			rIP, rPort := "", uint16(0)
			if hasArrow {
				rIP, rPort = splitHostPortLoose(remotePart)
			}
			owner := model.SocketOwner{
				PID:         int32(pid),
				ProcessName: pname,
				LocalIP:     lIP,
				LocalPort:   lPort,
				RemoteIP:    rIP,
				RemotePort:  rPort,
				Protocol:    proto,
				State:       state,
			}
			if lPort > 0 {
				byPort[fmt.Sprintf("%s|%d", proto, lPort)] = owner
			}
			if hasArrow && rIP != "" {
				active = append(active, owner)
			}
		}

		d.mu.Lock()
		d.byLocalPort = byPort
		d.activeConns = active
		d.mu.Unlock()
	}

	runOnce()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runOnce()
		}
	}
}

func (d *darwinCapture) runConnFallback(ctx context.Context, onConnEvent func(model.PacketEvent)) {
	seen := make(map[string]time.Time)
	geoRes := geo.NewResolver(false)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			now := time.Now()
			for _, c := range d.ActiveConnections() {
				if c.RemoteIP == "" || c.RemoteIP == "127.0.0.1" || c.RemoteIP == "::1" {
					continue
				}
				k := fmt.Sprintf("%d|%s:%d->%s:%d", c.PID, c.LocalIP, c.LocalPort, c.RemoteIP, c.RemotePort)
				if t, ok := seen[k]; ok && now.Sub(t) < 12*time.Second {
					continue
				}
				seen[k] = now
				proto := c.Protocol
				if c.RemotePort == 443 {
					proto = "TLS"
				} else if c.RemotePort == 80 {
					proto = "HTTP"
				}
				onConnEvent(model.PacketEvent{
					Timestamp:   now.UnixMilli(),
					Direction:   "out",
					Protocol:    proto,
					Transport:   c.Protocol,
					SrcIP:       c.LocalIP,
					SrcPort:     c.LocalPort,
					DstIP:       c.RemoteIP,
					DstPort:     c.RemotePort,
					LocalIP:     c.LocalIP,
					LocalPort:   c.LocalPort,
					RemoteIP:    c.RemoteIP,
					RemotePort:  c.RemotePort,
					Geo:         geoRes.Lookup(c.RemoteIP, ""),
					Size:          0,
					SizeEstimated: true,
					PID:           c.PID,
					ProcessName:   c.ProcessName,
					Summary:       fmt.Sprintf("活跃连接 [%s]（无 BPF 权限，无法读取单包字节）", c.State),
				})
			}
		}
	}
}

func splitHostPortLoose(s string) (string, uint16) {
	idx := strings.LastIndexByte(s, ':')
	if idx < 0 {
		return s, 0
	}
	host := strings.Trim(s[:idx], "[]")
	p, _ := strconv.Atoi(s[idx+1:])
	return host, uint16(p)
}
