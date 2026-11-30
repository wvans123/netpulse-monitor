//go:build windows

package capture

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"netpulse/internal/model"
)

var (
	procSetPerTcpConnectionEStats = modIphlpapi.NewProc("SetPerTcpConnectionEStats")
	procGetPerTcpConnectionEStats = modIphlpapi.NewProc("GetPerTcpConnectionEStats")
	procGetIfTable                = modIphlpapi.NewProc("GetIfTable")
)

const tcpConnectionEstatsData = 1

type mibTCPRow struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
}

type tcpEstatsDataRWv0 struct {
	EnableCollection uint8
}

type tcpEstatsDataRODv0 struct {
	DataBytesOut      uint64
	DataSegsOut       uint64
	DataBytesIn       uint64
	DataSegsIn        uint64
	SegsOut           uint64
	SegsIn            uint64
	SoftErrors        uint32
	SoftErrorReason   uint32
	SndUna            uint32
	SndNxt            uint32
	SndMax            uint32
	ThruBytesAcked    uint64
	RcvNxt            uint32
	ThruBytesReceived uint64
}

type estatsSnapshot struct {
	bytesOut uint64
	bytesIn  uint64
	segsOut  uint64
	segsIn   uint64
}

// enableAndReadTCPEStats enables TcpConnectionEstatsData on an IPv4 TCP connection
// (requires Administrator, works even when Windows Firewall blocks SIO_RCVALL raw sockets!)
// and returns the cumulative DataBytesOut / DataBytesIn / DataSegsOut / DataSegsIn.
func enableAndReadTCPEStats(r mibTCPRowOwnerPID, enabledCache map[mibTCPRow]bool) (estatsSnapshot, bool) {
	if procGetPerTcpConnectionEStats.Find() != nil || procSetPerTcpConnectionEStats.Find() != nil {
		return estatsSnapshot{}, false
	}
	row := mibTCPRow{
		State:      r.State,
		LocalAddr:  r.LocalAddr,
		LocalPort:  r.LocalPort,
		RemoteAddr: r.RemoteAddr,
		RemotePort: r.RemotePort,
	}

	if !enabledCache[row] {
		rw := tcpEstatsDataRWv0{EnableCollection: 1}
		rc, _, _ := procSetPerTcpConnectionEStats.Call(
			uintptr(unsafe.Pointer(&row)),
			tcpConnectionEstatsData,
			uintptr(unsafe.Pointer(&rw)),
			0,
			uintptr(unsafe.Sizeof(rw)),
			0,
		)
		if rc != 0 {
			return estatsSnapshot{}, false
		}
		enabledCache[row] = true
	}

	var rod tcpEstatsDataRODv0
	rc, _, _ := procGetPerTcpConnectionEStats.Call(
		uintptr(unsafe.Pointer(&row)),
		tcpConnectionEstatsData,
		0, 0, 0,
		0, 0, 0,
		uintptr(unsafe.Pointer(&rod)),
		0,
		uintptr(unsafe.Sizeof(rod)),
	)
	if rc != 0 {
		return estatsSnapshot{}, false
	}

	return estatsSnapshot{
		bytesOut: rod.DataBytesOut,
		bytesIn:  rod.DataBytesIn,
		segsOut:  rod.DataSegsOut,
		segsIn:   rod.DataSegsIn,
	}, true
}

// MIB_IFROW (860 bytes on Windows x86/x64 — fixed size, all fields <= 4 bytes)
type mibIfRow struct {
	Name            [256]uint16
	Index           uint32
	Type            uint32
	Mtu             uint32
	Speed           uint32
	PhysAddrLen     uint32
	PhysAddr        [8]byte
	AdminStatus     uint32
	OperStatus      uint32
	LastChange      uint32
	InOctets        uint32
	InUcastPkts     uint32
	InNUcastPkts    uint32
	InDiscards      uint32
	InErrors        uint32
	InUnknownProtos uint32
	OutOctets       uint32
	OutUcastPkts    uint32
	OutNUcastPkts   uint32
	OutDiscards     uint32
	OutErrors       uint32
	OutQLen         uint32
	DescrLen        uint32
	Descr           [256]byte
}

// readWindowsNICOctets reads real interface-level OutOctets/InOctets without Admin privileges.
func readWindowsNICOctets() (outBytes uint64, inBytes uint64, ok bool) {
	if procGetIfTable.Find() != nil {
		return 0, 0, false
	}
	var size uint32
	r, _, _ := procGetIfTable.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if r != errInsufficientBuffer || size < 4 {
		return 0, 0, false
	}
	buf := make([]byte, size)
	r, _, _ = procGetIfTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
	if r != 0 {
		return 0, 0, false
	}
	count := binary.LittleEndian.Uint32(buf[0:4])
	rowSize := unsafe.Sizeof(mibIfRow{})
	if count == 0 || uint32(len(buf)) < 4+count*uint32(rowSize) {
		return 0, 0, false
	}
	rows := unsafe.Slice((*mibIfRow)(unsafe.Pointer(&buf[4])), count)
	for i := range rows {
		// Skip loopback (MIB_IF_TYPE_LOOPBACK = 24)
		if rows[i].Type == 24 {
			continue
		}
		outBytes += uint64(rows[i].OutOctets)
		inBytes += uint64(rows[i].InOctets)
	}
	return outBytes, inBytes, true
}

// detectWindowsSystemProxy inspects Windows Internet Settings registry + env vars
// and correlates active local proxy listeners (e.g. Clash/v2ray/company proxy on 127.0.0.1).
func detectWindowsSystemProxy(mapper *windowsProcMapper) model.ProxyConfigInfo {
	info := model.ProxyConfigInfo{}

	// 1. Read HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings
	keyPath, err := syscall.UTF16PtrFromString(`Software\Microsoft\Windows\CurrentVersion\Internet Settings`)
	if err == nil {
		var hKey syscall.Handle
		if syscall.RegOpenKeyEx(syscall.HKEY_CURRENT_USER, keyPath, 0, syscall.KEY_READ, &hKey) == nil {
			defer syscall.RegCloseKey(hKey)
			if v, ok := regQueryDWORD(hKey, "ProxyEnable"); ok && v != 0 {
				info.SystemProxyEnabled = true
			}
			if s, ok := regQueryString(hKey, "ProxyServer"); ok && s != "" {
				info.SystemProxyServer = s
			}
			if s, ok := regQueryString(hKey, "AutoConfigURL"); ok && s != "" {
				info.PACUrl = s
			}
		}
	}

	// 2. Check environment proxy vars
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			info.EnvProxy = fmt.Sprintf("%s=%s", k, v)
			break
		}
	}

	// 3. Detect local proxy processes dynamically from TCP listening & loopback connections
	info.DetectedProxies = detectLocalProxyProcesses(mapper)
	return info
}

func regQueryDWORD(hKey syscall.Handle, name string) (uint32, bool) {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, false
	}
	var typ uint32
	var val uint32
	sz := uint32(4)
	if syscall.RegQueryValueEx(hKey, namePtr, nil, &typ, (*byte)(unsafe.Pointer(&val)), &sz) != nil {
		return 0, false
	}
	return val, true
}

func regQueryString(hKey syscall.Handle, name string) (string, bool) {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return "", false
	}
	var typ uint32
	var sz uint32
	if syscall.RegQueryValueEx(hKey, namePtr, nil, &typ, nil, &sz) != nil || sz == 0 || sz > 4096 {
		return "", false
	}
	buf := make([]uint16, sz/2+1)
	if syscall.RegQueryValueEx(hKey, namePtr, nil, &typ, (*byte)(unsafe.Pointer(&buf[0])), &sz) != nil {
		return "", false
	}
	return strings.TrimSpace(syscall.UTF16ToString(buf)), true
}

func detectLocalProxyProcesses(mapper *windowsProcMapper) []model.ProxyProcessInfo {
	if mapper == nil {
		return nil
	}
	listeners, active := mapper.SnapshotListenersAndActive()
	selfPID := int32(os.Getpid())

	// Map listenPort -> listener owner
	portOwner := make(map[uint16]model.SocketOwner)
	for _, l := range listeners {
		if l.PID <= 0 || l.PID == selfPID || l.LocalPort == 0 {
			continue
		}
		if l.LocalIP == "127.0.0.1" || l.LocalIP == "0.0.0.0" || l.LocalIP == "::1" || l.LocalIP == "::" {
			portOwner[l.LocalPort] = l
		}
	}

	// Find listening processes that receive loopback connections from OTHER local processes
	type candidate struct {
		pid      int32
		name     string
		ports    map[uint16]bool
		clients  map[string]bool
		upstream map[string]bool
	}
	cands := make(map[int32]*candidate)
	byPIDUpstream := make(map[int32]map[string]bool)

	for _, c := range active {
		if c.PID <= 0 || c.PID == selfPID {
			continue
		}
		if c.RemoteIP == "127.0.0.1" || c.RemoteIP == "::1" {
			if srv, ok := portOwner[c.RemotePort]; ok && srv.PID != c.PID {
				ca, exists := cands[srv.PID]
				if !exists {
					ca = &candidate{
						pid:      srv.PID,
						name:     srv.ProcessName,
						ports:    make(map[uint16]bool),
						clients:  make(map[string]bool),
						upstream: make(map[string]bool),
					}
					cands[srv.PID] = ca
				}
				ca.ports[c.RemotePort] = true
				ca.clients[c.ProcessName] = true
			}
		} else if c.RemoteIP != "" && c.RemoteIP != "0.0.0.0" && c.RemoteIP != "::" {
			if _, ok := byPIDUpstream[c.PID]; !ok {
				byPIDUpstream[c.PID] = make(map[string]bool)
			}
			byPIDUpstream[c.PID][fmt.Sprintf("%s:%d", c.RemoteIP, c.RemotePort)] = true
		}
	}

	// Also recognize well-known proxy process names even if client connections are idle momentarily
	knownProxyHints := []string{"clash", "mihomo", "v2ray", "xray", "sing-box", "ss-local", "shadowsocks", "trojan", "proxifier", "privoxy", "tinyproxy", "cntlm", "ferry", "brook", "gost", "hysteria", "v2rayn", "nekoray", "flclash"}
	for _, l := range listeners {
		if l.PID <= 0 || l.PID == selfPID {
			continue
		}
		low := strings.ToLower(l.ProcessName)
		matchedName := false
		for _, h := range knownProxyHints {
			if strings.Contains(low, h) {
				matchedName = true
				break
			}
		}
		if matchedName {
			ca, exists := cands[l.PID]
			if !exists {
				ca = &candidate{
					pid:      l.PID,
					name:     l.ProcessName,
					ports:    make(map[uint16]bool),
					clients:  make(map[string]bool),
					upstream: make(map[string]bool),
				}
				cands[l.PID] = ca
			}
			ca.ports[l.LocalPort] = true
		}
	}

	var out []model.ProxyProcessInfo
	for pid, ca := range cands {
		ups := byPIDUpstream[pid]
		// Must either have outbound upstream connections OR match a known proxy process name
		if len(ups) == 0 && len(ca.clients) < 2 {
			continue
		}
		var ports []uint16
		for p := range ca.ports {
			ports = append(ports, p)
		}
		sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })

		var clients []string
		for cl := range ca.clients {
			clients = append(clients, cl)
		}
		sort.Strings(clients)
		if len(clients) > 8 {
			clients = clients[:8]
		}

		var upList []string
		for u := range ups {
			upList = append(upList, u)
		}
		sort.Strings(upList)
		if len(upList) > 8 {
			upList = upList[:8]
		}

		out = append(out, model.ProxyProcessInfo{
			PID:          pid,
			ProcessName:  ca.name,
			ListenPorts:  ports,
			ClientApps:   clients,
			UpstreamList: upList,
		})
	}
	sort.Slice(out, func(i, j int) bool { return len(out[i].ClientApps)+len(out[i].UpstreamList) > len(out[j].ClientApps)+len(out[j].UpstreamList) })
	return out
}

// readWindowsDNSCache reads Windows' built-in DNS Resolver Cache (Get-DnsClientCache)
// without Admin privileges or external network queries so already-open connections resolve to real domains!
func readWindowsDNSCache() map[string]string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	script := `Get-DnsClientCache -ErrorAction SilentlyContinue | Where-Object { $_.Data -and $_.Entry -and ($_.Type -eq 1 -or $_.Type -eq 28) } | Select-Object Entry, Data | ConvertTo-Json -Compress`
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	out, err := cmd.Output()
	if err != nil || len(out) == 0 {
		return nil
	}

	type dnsEntry struct {
		Entry string `json:"Entry"`
		Data  string `json:"Data"`
	}
	var list []dnsEntry
	if err := json.Unmarshal(out, &list); err != nil {
		// PowerShell ConvertTo-Json outputs a single object instead of array if only 1 record exists
		var single dnsEntry
		if json.Unmarshal(out, &single) == nil && single.Data != "" {
			list = []dnsEntry{single}
		}
	}
	res := make(map[string]string, len(list))
	for _, it := range list {
		ip := strings.TrimSpace(it.Data)
		dom := strings.TrimRight(strings.TrimSpace(it.Entry), ".")
		if net.ParseIP(ip) != nil && dom != "" {
			res[ip] = dom
		}
	}
	return res
}
