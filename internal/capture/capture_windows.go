//go:build windows

package capture

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"netpulse/internal/geo"
	"netpulse/internal/model"
)

var (
	modShell32       = syscall.NewLazyDLL("shell32.dll")
	procIsUserAnAdmin = modShell32.NewProc("IsUserAnAdmin")
)

const (
	sioRcvAll      = 0x98000001
	rcvallOn       = 1
	soRcvTimeo     = 0x1006
	wsaETimedOut   = 10060
	createNoWindow = 0x08000000
)

type windowsCapture struct {
	mapper *windowsProcMapper
}

func newPlatformCapture() platformCapture {
	return &windowsCapture{
		mapper: newWindowsProcMapper(),
	}
}

func (w *windowsCapture) IsAdmin() bool {
	if procIsUserAnAdmin.Find() != nil {
		return false
	}
	r, _, _ := procIsUserAnAdmin.Call()
	return r != 0
}

func (w *windowsCapture) ListInterfaces() []model.InterfaceInfo {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []model.InterfaceInfo
	out = append(out, model.InterfaceInfo{
		Name: "all",
		IPv4: []string{"全部活跃网卡 (自动)"},
		IsUp: true,
	})
	for _, ifc := range ifaces {
		isUp := (ifc.Flags & net.FlagUp) != 0
		isLoop := (ifc.Flags & net.FlagLoopback) != 0
		if !isUp || isLoop {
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
			Name:       ifc.Name,
			IPv4:       v4s,
			MAC:        ifc.HardwareAddr.String(),
			IsUp:       isUp,
			IsLoopback: isLoop,
		})
	}
	return out
}

func (w *windowsCapture) LookupOwner(transport, localIP string, localPort uint16, remoteIP string, remotePort uint16) (model.SocketOwner, bool) {
	return w.mapper.Lookup(transport, localIP, localPort, remoteIP, remotePort)
}

func (w *windowsCapture) ActiveConnections() []model.SocketOwner {
	return w.mapper.ActiveConnections()
}

func (w *windowsCapture) StartCapture(
	ctx context.Context,
	preferredMode string,
	iface string,
	onPacket func(rawIP []byte),
	onConnEvent func(ev model.PacketEvent),
) (mode string, modeLabel string, activeIface string, hint string) {
	stopCh := make(chan struct{})
	go func() {
		<-ctx.Done()
		close(stopCh)
	}()
	w.mapper.StartPeriodic(stopCh)

	if iface == "" {
		iface = "all"
	}

	// Optional explicit tshark/Npcap mode
	if preferredMode == "tshark" {
		if tsharkPath := findWindowsTshark(); tsharkPath != "" {
			if startWindowsTshark(ctx, tsharkPath, iface, onPacket) {
				return "tshark", "Npcap / tshark 全量抓包", iface, ""
			}
		}
	}

	// Primary zero-dependency mode on Windows: built-in SIO_RCVALL raw IPv4 socket (requires Administrator)
	if w.IsAdmin() {
		targets := w.resolveBindIPs(iface)
		bound := 0
		var boundLabels []string
		for _, t := range targets {
			fd, err := openWinRawSocket(t.ip)
			if err != nil {
				continue
			}
			bound++
			boundLabels = append(boundLabels, fmt.Sprintf("%s (%s)", t.ifaceName, t.ip.String()))
			go readWinRawSocketLoop(ctx, fd, onPacket)
		}
		if bound > 0 {
			label := iface
			if iface == "all" {
				label = fmt.Sprintf("全部活跃网卡 (%d 个)", bound)
			}
			return "raw_socket", "Windows 原生底层抓包 (SIO_RCVALL)", label, "已自动监听: " + strings.Join(boundLabels, " / ") + "。若某些公司防火墙拦截原始套接字，也可安装 Wireshark/Npcap 后使用 --capture tshark。"
		}

		// If SIO_RCVALL failed even as Admin, try tshark automatically
		if tsharkPath := findWindowsTshark(); tsharkPath != "" {
			if startWindowsTshark(ctx, tsharkPath, iface, onPacket) {
				return "tshark", "Npcap / tshark 全量抓包", iface, "已自动切换至 Npcap/tshark 抓包引擎"
			}
		}
	}

	// Graceful non-admin fallback: active connection monitor via iphlpapi.dll
	go w.runConnectionFallback(ctx, onConnEvent)
	return "connections_only", "轻量连接监控 (免管理员)", "Windows TCP/UDP Table",
		"当前为普通权限模式（已实时监控 CPU/GPU/内存 与 进程网络连接流向）。如需查看出口数据包大小与具体包体内容，请双击 start-windows-admin.bat（或以管理员身份运行 exe）！"
}

type bindTarget struct {
	ifaceName string
	ip        net.IP
}

func (w *windowsCapture) resolveBindIPs(iface string) []bindTarget {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var targets []bindTarget
	for _, ifc := range ifaces {
		if (ifc.Flags&net.FlagUp) == 0 || (ifc.Flags&net.FlagLoopback) != 0 {
			continue
		}
		if iface != "" && iface != "all" && !strings.EqualFold(ifc.Name, iface) {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok {
				if ip4 := ipNet.IP.To4(); ip4 != nil && !ip4.IsLinkLocalUnicast() && !ip4.IsLoopback() {
					targets = append(targets, bindTarget{ifaceName: ifc.Name, ip: ip4})
				}
			}
		}
	}
	return targets
}

func openWinRawSocket(ip4 net.IP) (syscall.Handle, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_IP)
	if err != nil {
		return syscall.InvalidHandle, err
	}

	sa := &syscall.SockaddrInet4{Port: 0}
	copy(sa.Addr[:], ip4.To4())
	if err := syscall.Bind(fd, sa); err != nil {
		syscall.Closesocket(fd)
		return syscall.InvalidHandle, err
	}

	// Enlarge kernel socket receive buffer (4 MB) to reduce drops under load
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4*1024*1024)
	// Set 1s receive timeout so goroutine exits cleanly when context cancels
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, soRcvTimeo, 1000)

	inVal := uint32(rcvallOn)
	var bytesReturned uint32
	if err := syscall.WSAIoctl(
		fd,
		sioRcvAll,
		(*byte)(unsafe.Pointer(&inVal)),
		uint32(unsafe.Sizeof(inVal)),
		nil,
		0,
		&bytesReturned,
		nil,
		0,
	); err != nil {
		syscall.Closesocket(fd)
		return syscall.InvalidHandle, err
	}

	return fd, nil
}

func readWinRawSocketLoop(ctx context.Context, fd syscall.Handle, onPacket func([]byte)) {
	defer syscall.Closesocket(fd)
	buf := make([]byte, 65536)

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if errno, ok := err.(syscall.Errno); ok && errno == wsaETimedOut {
				continue
			}
			select {
			case <-ctx.Done():
				return
			default:
				time.Sleep(50 * time.Millisecond)
				continue
			}
		}
		if n >= 20 {
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			onPacket(pkt)
		}
	}
}

func findWindowsTshark() string {
	if p, err := exec.LookPath("tshark"); err == nil {
		return p
	}
	candidates := []string{
		`C:\Program Files\Wireshark\tshark.exe`,
		`C:\Program Files (x86)\Wireshark\tshark.exe`,
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

func startWindowsTshark(ctx context.Context, tsharkPath, iface string, onPacket func([]byte)) bool {
	args := []string{"-l", "-F", "pcap", "-w", "-"}
	if iface != "" && iface != "all" {
		args = append([]string{"-i", iface}, args...)
	}
	cmd := exec.CommandContext(ctx, tsharkPath, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return false
	}
	if err := cmd.Start(); err != nil {
		return false
	}
	go func() {
		_ = readPCAPStream(stdout, onPacket)
		_ = cmd.Wait()
	}()
	return true
}

func (w *windowsCapture) runConnectionFallback(ctx context.Context, onConnEvent func(model.PacketEvent)) {
	seen := make(map[string]time.Time)
	geoRes := geo.NewResolver(false)

	ticker := time.NewTicker(1500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			conns := w.mapper.ActiveConnections()
			now := time.Now()
			for _, c := range conns {
				if c.RemoteIP == "" || c.RemoteIP == "0.0.0.0" || c.RemoteIP == "127.0.0.1" || c.RemoteIP == "::1" || c.RemoteIP == "::" {
					continue
				}
				key := fmt.Sprintf("%d|%s:%d->%s:%d", c.PID, c.LocalIP, c.LocalPort, c.RemoteIP, c.RemotePort)
				if last, ok := seen[key]; ok && now.Sub(last) < 12*time.Second {
					continue
				}
				seen[key] = now

				proto := c.Protocol
				if c.RemotePort == 443 {
					proto = "TLS"
				} else if c.RemotePort == 80 {
					proto = "HTTP"
				} else if c.RemotePort == 53 {
					proto = "DNS"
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
					Size:        64,
					PID:         c.PID,
					ProcessName: c.ProcessName,
					ProcessPath: c.ProcessPath,
					TCPFlags:    c.State,
					Summary:     fmt.Sprintf("活跃连接 [%s] (管理员模式可解析包大小与载荷)", c.State),
				})
			}
			// Prune seen map
			for k, t := range seen {
				if now.Sub(t) > 60*time.Second {
					delete(seen, k)
				}
			}
		}
	}
}
