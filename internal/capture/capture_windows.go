//go:build windows

package capture

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"netpulse/internal/model"
)

var (
	modShell32        = syscall.NewLazyDLL("shell32.dll")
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

	nicMu       sync.Mutex
	prevNICOut  uint64
	prevNICIn   uint64
	prevNICTime time.Time
	lastOutBps  float64
	lastInBps   float64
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

func (w *windowsCapture) DetectProxy() model.ProxyConfigInfo {
	return detectWindowsSystemProxy(w.mapper)
}

func (w *windowsCapture) ReadDNSCache() map[string]string {
	return readWindowsDNSCache()
}

func (w *windowsCapture) ReadNICRates() (outBps, inBps float64, ok bool) {
	outOct, inOct, ok := readWindowsNICOctets()
	if !ok {
		return 0, 0, false
	}
	now := time.Now()
	w.nicMu.Lock()
	defer w.nicMu.Unlock()
	if w.prevNICTime.IsZero() {
		w.prevNICOut, w.prevNICIn, w.prevNICTime = outOct, inOct, now
		return 0, 0, true
	}
	dt := now.Sub(w.prevNICTime).Seconds()
	if dt >= 0.4 {
		var dOut, dIn uint64
		if outOct >= w.prevNICOut {
			dOut = outOct - w.prevNICOut
		}
		if inOct >= w.prevNICIn {
			dIn = inOct - w.prevNICIn
		}
		w.lastOutBps = float64(dOut) / dt
		w.lastInBps = float64(dIn) / dt
		w.prevNICOut, w.prevNICIn, w.prevNICTime = outOct, inOct, now
	}
	return w.lastOutBps, w.lastInBps, true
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
	selfPort uint16,
	onPacket func(rawIP []byte),
	onConnEvent func(ev model.PacketEvent),
	onModeUpdate func(mode, modeLabel, hint string),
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
				// Also run loopback-only EStats observer so local app -> 127.0.0.1 proxy links are visible!
				go w.runTCPEStatsLoop(ctx, selfPort, true, onConnEvent)
				return "tshark", "Npcap / tshark 完整抓包", iface, ""
			}
		}
	}

	// Administrator mode on Windows:
	// 1. Try built-in SIO_RCVALL raw IPv4 capture (gives full packet sizes + TLS SNI + HTTP/DNS payload)
	// 2. Simultaneously run loopback-only TCP EStats so local App -> 127.0.0.1 Proxy traffic is ALWAYS tracked with real bytes!
	// 3. Watchdog: if corporate Windows Firewall silently blocks SIO_RCVALL (0 raw packets after 4s),
	//    automatically switch to full Windows TCP EStats (100% real exact byte counts per connection, bypasses firewall!)
	if w.IsAdmin() {
		targets := w.resolveBindIPs(iface)
		var rawCount atomic.Uint64
		wrappedOnPacket := func(b []byte) {
			rawCount.Add(1)
			onPacket(b)
		}

		bound := 0
		var boundLabels []string
		for _, t := range targets {
			fd, err := openWinRawSocket(t.ip)
			if err != nil {
				continue
			}
			bound++
			boundLabels = append(boundLabels, fmt.Sprintf("%s (%s)", t.ifaceName, t.ip.String()))
			go readWinRawSocketLoop(ctx, fd, wrappedOnPacket)
		}

		if bound > 0 {
			// Watchdog + loopback proxy EStats tracker
			estatsAll := &atomic.Bool{}
			go w.runTCPEStatsDynamic(ctx, selfPort, estatsAll, onConnEvent)

			go func() {
				select {
				case <-ctx.Done():
					return
				case <-time.After(4 * time.Second):
					if rawCount.Load() == 0 {
						// Corporate Windows Firewall / EDR likely blocked raw socket capture;
						// seamlessly switch to Windows TCP EStats for real per-connection byte accounting!
						estatsAll.Store(true)
						if onModeUpdate != nil {
							onModeUpdate(
								"tcp_estats",
								"精确流量统计 (TCP EStats)",
								"检测到系统防火墙拦截了底层原始抓包(SIO_RCVALL)，已自动切换为 Windows 内核 TCP EStats 精确字节统计（含代理链路与 Ferry 真实上传/下载字节数；如需查看明文包体，可安装 Wireshark/Npcap 并加 --capture tshark 启动）。",
							)
						}
					}
				}
			}()

			label := iface
			if iface == "all" {
				label = fmt.Sprintf("全部活跃网卡 (%d 个)", bound)
			}
			return "raw_socket", "完整底层抓包 (SIO_RCVALL)", label,
				"已监听 " + strings.Join(boundLabels, " / ") + " 及本地代理链路。"
		}

		// If SIO_RCVALL bind failed directly, try tshark, then TCP EStats!
		if tsharkPath := findWindowsTshark(); tsharkPath != "" {
			if startWindowsTshark(ctx, tsharkPath, iface, onPacket) {
				go w.runTCPEStatsLoop(ctx, selfPort, true, onConnEvent)
				return "tshark", "Npcap / tshark 完整抓包", iface, ""
			}
		}

		// Pure TCP EStats fallback (still gives 100% REAL byte counts on every TCP connection!)
		go w.runTCPEStatsLoop(ctx, selfPort, false, onConnEvent)
		return "tcp_estats", "精确流量统计 (TCP EStats)", "Windows TCP Stack",
			"已使用 Windows 内核 TCP EStats 统计每条连接的真实外发/接收字节数（含本地代理与 Ferry 链路）。"
	}

	// Non-admin fallback: NEVER fabricate 64B fake sizes! Show real active connections + real NIC rate via GetIfTable.
	go w.runNonAdminConnectionWatcher(ctx, selfPort, onConnEvent)
	return "connections_only", "仅连接监控 (未提权)", "Windows TCP Table",
		"当前未以管理员身份运行，无法读取单连接真实字节数与包体内容（仅展示活跃连接、代理链路与网卡总速率）。请退出后双击 start-windows-admin.bat 并允许管理员提权！"
}

// runTCPEStatsDynamic starts tracking loopback-only proxy traffic (so raw_socket doesn't double-count physical NIC traffic),
// and promotes to ALL TCP connections if raw_socket is blocked by firewall.
func (w *windowsCapture) runTCPEStatsDynamic(ctx context.Context, selfPort uint16, allMode *atomic.Bool, onConnEvent func(model.PacketEvent)) {
	w.estatsWorker(ctx, selfPort, func() bool { return !allMode.Load() }, onConnEvent)
}

func (w *windowsCapture) runTCPEStatsLoop(ctx context.Context, selfPort uint16, loopbackOnly bool, onConnEvent func(model.PacketEvent)) {
	w.estatsWorker(ctx, selfPort, func() bool { return loopbackOnly }, onConnEvent)
}

func (w *windowsCapture) estatsWorker(ctx context.Context, selfPort uint16, isLoopbackOnly func() bool, onConnEvent func(model.PacketEvent)) {
	enabled := make(map[mibTCPRow]bool)
	prevStats := make(map[mibTCPRow]estatsSnapshot)
	selfPID := uint32(os.Getpid())

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			rows := queryTCPv4Table()
			if len(rows) == 0 {
				continue
			}
			loopOnly := isLoopbackOnly()
			nowMs := time.Now().UnixMilli()
			seenRows := make(map[mibTCPRow]bool, len(rows))

			for _, r := range rows {
				if r.State != 5 && r.State != 3 && r.State != 4 { // ESTABLISHED, SYN_SENT, SYN_RCVD
					continue
				}
				if r.OwningPID == 0 || r.OwningPID == selfPID {
					continue
				}
				localIP := ipv4FromUint32(r.LocalAddr)
				remoteIP := ipv4FromUint32(r.RemoteAddr)
				localPort := ntohs32(r.LocalPort)
				remotePort := ntohs32(r.RemotePort)

				if remoteIP == "0.0.0.0" {
					continue
				}
				// Skip traffic talking to NetPulse's own Web UI port
				if (remoteIP == "127.0.0.1" && (remotePort == selfPort || localPort == selfPort)) {
					continue
				}

				isLoopback := localIP == "127.0.0.1" && remoteIP == "127.0.0.1"
				if loopOnly && !isLoopback {
					continue
				}
				// For loopback proxy pairs (client -> server and server -> client), only track the client-initiated side
				// (where remotePort is the listening proxy port, typically < localPort or listening in mapper)
				if isLoopback && localPort < remotePort && isLikelyServerPort(localPort) {
					continue
				}

				key := mibTCPRow{
					State:      r.State,
					LocalAddr:  r.LocalAddr,
					LocalPort:  r.LocalPort,
					RemoteAddr: r.RemoteAddr,
					RemotePort: r.RemotePort,
				}
				seenRows[key] = true

				cur, ok := enableAndReadTCPEStats(r, enabled)
				if !ok {
					continue
				}

				prev, hadPrev := prevStats[key]
				prevStats[key] = cur
				if !hadPrev {
					// First observation: baseline without emitting stale historical counter burst,
					// unless it's a brand-new small active transfer (< 256 KB)
					if cur.bytesOut == 0 && cur.bytesIn == 0 {
						continue
					}
					if cur.bytesOut > 256*1024 || cur.bytesIn > 256*1024 {
						continue
					}
				}

				var dOut, dIn uint64
				if cur.bytesOut >= prev.bytesOut {
					dOut = cur.bytesOut - prev.bytesOut
				}
				if cur.bytesIn >= prev.bytesIn {
					dIn = cur.bytesIn - prev.bytesIn
				}
				if dOut == 0 && dIn == 0 {
					continue
				}

				pname, ppath := w.mapper.ProcessMeta(r.OwningPID)
				proto := guessProtoByPort(remotePort)
				if isLoopback {
					proto = "PROXY"
				}

				if dOut > 0 {
					onConnEvent(model.PacketEvent{
						Timestamp:    nowMs,
						Direction:    "out",
						Protocol:     proto,
						Transport:    "TCP",
						SrcIP:        localIP,
						SrcPort:      localPort,
						DstIP:        remoteIP,
						DstPort:      remotePort,
						LocalIP:      localIP,
						LocalPort:    localPort,
						RemoteIP:     remoteIP,
						RemotePort:   remotePort,
						Size:         int(dOut),
						PayloadSize:  int(dOut),
						IsProxyLocal: isLoopback,
						PID:          int32(r.OwningPID),
						ProcessName:  pname,
						ProcessPath:  ppath,
						TCPFlags:     "DATA",
						Summary:      fmt.Sprintf("TCP 实测外发 %s (内核 EStats 实时统计)", formatBytesSimple(dOut)),
					})
				}
				if dIn > 0 {
					onConnEvent(model.PacketEvent{
						Timestamp:    nowMs,
						Direction:    "in",
						Protocol:     proto,
						Transport:    "TCP",
						SrcIP:        remoteIP,
						SrcPort:      remotePort,
						DstIP:        localIP,
						DstPort:      localPort,
						LocalIP:      localIP,
						LocalPort:    localPort,
						RemoteIP:     remoteIP,
						RemotePort:   remotePort,
						Size:         int(dIn),
						PayloadSize:  int(dIn),
						IsProxyLocal: isLoopback,
						PID:          int32(r.OwningPID),
						ProcessName:  pname,
						ProcessPath:  ppath,
						TCPFlags:     "DATA",
						Summary:      fmt.Sprintf("TCP 实测接收 %s (内核 EStats 实时统计)", formatBytesSimple(dIn)),
					})
				}
			}

			// Prune closed connections
			for k := range prevStats {
				if !seenRows[k] {
					delete(prevStats, k)
					delete(enabled, k)
				}
			}
		}
	}
}

func (w *windowsCapture) runNonAdminConnectionWatcher(ctx context.Context, selfPort uint16, onConnEvent func(model.PacketEvent)) {
	seen := make(map[string]time.Time)
	selfPID := int32(os.Getpid())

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
				if c.PID == selfPID || c.RemoteIP == "" || c.RemoteIP == "0.0.0.0" || c.RemoteIP == "::" {
					continue
				}
				if (c.RemoteIP == "127.0.0.1" || c.RemoteIP == "::1") && (c.RemotePort == selfPort || c.LocalPort == selfPort) {
					continue
				}
				isLoop := c.LocalIP == "127.0.0.1" && c.RemoteIP == "127.0.0.1"
				if isLoop && c.LocalPort < c.RemotePort && isLikelyServerPort(c.LocalPort) {
					continue
				}

				key := fmt.Sprintf("%d|%s:%d->%s:%d", c.PID, c.LocalIP, c.LocalPort, c.RemoteIP, c.RemotePort)
				if last, ok := seen[key]; ok && now.Sub(last) < 10*time.Second {
					continue
				}
				seen[key] = now

				proto := guessProtoByPort(c.RemotePort)
				if isLoop {
					proto = "PROXY"
				}

				onConnEvent(model.PacketEvent{
					Timestamp:     now.UnixMilli(),
					Direction:     "out",
					Protocol:      proto,
					Transport:     c.Protocol,
					SrcIP:         c.LocalIP,
					SrcPort:       c.LocalPort,
					DstIP:         c.RemoteIP,
					DstPort:       c.RemotePort,
					LocalIP:       c.LocalIP,
					LocalPort:     c.LocalPort,
					RemoteIP:      c.RemoteIP,
					RemotePort:    c.RemotePort,
					Size:          0,
					SizeEstimated: true,
					IsProxyLocal:  isLoop,
					PID:           c.PID,
					ProcessName:   c.ProcessName,
					ProcessPath:   c.ProcessPath,
					TCPFlags:      c.State,
					Summary:       fmt.Sprintf("活跃连接 [%s]（免管理员模式无法读取字节大小，请用管理员模式启动）", c.State),
				})
			}
			for k, t := range seen {
				if now.Sub(t) > 60*time.Second {
					delete(seen, k)
				}
			}
		}
	}
}

func isLikelyServerPort(p uint16) bool {
	if p < 1024 {
		return true
	}
	switch p {
	case 1080, 1081, 1088, 3128, 7890, 7891, 7892, 7893, 8000, 8080, 8118, 8443, 8888, 9000, 9090, 10808, 10809, 20170, 20171:
		return true
	}
	return false
}

func guessProtoByPort(p uint16) string {
	switch p {
	case 443, 8443:
		return "TLS"
	case 80, 8080:
		return "HTTP"
	case 53:
		return "DNS"
	case 22:
		return "SSH"
	case 3389:
		return "RDP"
	case 7890, 7891, 1080, 10808, 10809, 3128:
		return "PROXY"
	default:
		return "TCP"
	}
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

	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4*1024*1024)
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
