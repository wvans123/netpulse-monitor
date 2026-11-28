//go:build windows

package capture

import (
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"netpulse/internal/model"
)

var (
	modIphlpapi = syscall.NewLazyDLL("iphlpapi.dll")
	modKernel32 = syscall.NewLazyDLL("kernel32.dll")

	procGetExtendedTcpTable        = modIphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable        = modIphlpapi.NewProc("GetExtendedUdpTable")
	procQueryFullProcessImageNameW = modKernel32.NewProc("QueryFullProcessImageNameW")
)

const (
	afInet                = 2
	afInet6               = 23
	tcpTableOwnerPIDAll   = 5
	udpTableOwnerPID      = 1
	errInsufficientBuffer = 122
	procQueryLimitedInfo  = 0x1000
)

type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

type mibUDPRowOwnerPID struct {
	LocalAddr uint32
	LocalPort uint32
	OwningPID uint32
}

type mibTCP6RowOwnerPID struct {
	LocalAddr     [16]byte
	LocalScopeID  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeID uint32
	RemotePort    uint32
	State         uint32
	OwningPID     uint32
}

type mibUDP6RowOwnerPID struct {
	LocalAddr    [16]byte
	LocalScopeID uint32
	LocalPort    uint32
	OwningPID    uint32
}

type cachedOwner struct {
	owner model.SocketOwner
	seen  time.Time
}

type procMeta struct {
	name string
	path string
}

type windowsProcMapper struct {
	mu          sync.RWMutex
	byTuple     map[string]cachedOwner
	byLocalPort map[string]cachedOwner
	activeConns []model.SocketOwner
	listeners   []model.SocketOwner

	procMu      sync.RWMutex
	procMap     map[int32]procMeta
	lastProcRef time.Time
	lastSockRef time.Time
}

func newWindowsProcMapper() *windowsProcMapper {
	m := &windowsProcMapper{
		byTuple:     make(map[string]cachedOwner, 256),
		byLocalPort: make(map[string]cachedOwner, 256),
		procMap:     make(map[int32]procMeta, 128),
	}
	m.refreshProcesses()
	m.RefreshSockets()
	return m
}

func (m *windowsProcMapper) StartPeriodic(stop <-chan struct{}) {
	go func() {
		sockTick := time.NewTicker(300 * time.Millisecond)
		procTick := time.NewTicker(2 * time.Second)
		defer sockTick.Stop()
		defer procTick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-sockTick.C:
				m.RefreshSockets()
			case <-procTick.C:
				m.refreshProcesses()
			}
		}
	}()
}

func (m *windowsProcMapper) Lookup(transport, localIP string, localPort uint16, remoteIP string, remotePort uint16) (model.SocketOwner, bool) {
	tupleKey := fmt.Sprintf("%s|%s:%d|%s:%d", transport, localIP, localPort, remoteIP, remotePort)
	portKey := fmt.Sprintf("%s|%d", transport, localPort)

	m.mu.RLock()
	if c, ok := m.byTuple[tupleKey]; ok {
		m.mu.RUnlock()
		return c.owner, true
	}
	if c, ok := m.byLocalPort[portKey]; ok {
		m.mu.RUnlock()
		return c.owner, true
	}
	lastRef := m.lastSockRef
	m.mu.RUnlock()

	// On-demand immediate refresh if last refresh was > 80ms ago (catches brand-new short-lived sockets!)
	if time.Since(lastRef) > 80*time.Millisecond {
		m.RefreshSockets()
		m.mu.RLock()
		if c, ok := m.byTuple[tupleKey]; ok {
			m.mu.RUnlock()
			return c.owner, true
		}
		if c, ok := m.byLocalPort[portKey]; ok {
			m.mu.RUnlock()
			return c.owner, true
		}
		m.mu.RUnlock()
	}

	return model.SocketOwner{}, false
}

func (m *windowsProcMapper) ActiveConnections() []model.SocketOwner {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]model.SocketOwner, len(m.activeConns))
	copy(out, m.activeConns)
	return out
}

func (m *windowsProcMapper) SnapshotListenersAndActive() (listeners []model.SocketOwner, active []model.SocketOwner) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	listeners = make([]model.SocketOwner, len(m.listeners))
	copy(listeners, m.listeners)
	active = make([]model.SocketOwner, len(m.activeConns))
	copy(active, m.activeConns)
	return listeners, active
}

func (m *windowsProcMapper) ProcessMeta(pid uint32) (string, string) {
	if pid == 0 {
		return "System Idle", ""
	}
	if pid == 4 {
		return "System (Kernel)", `C:\Windows\System32\ntoskrnl.exe`
	}
	m.procMu.RLock()
	meta, ok := m.procMap[int32(pid)]
	m.procMu.RUnlock()
	if ok && meta.name != "" {
		return meta.name, meta.path
	}
	return fmt.Sprintf("PID-%d", pid), ""
}

func (m *windowsProcMapper) RefreshSockets() {
	now := time.Now()
	var conns []model.SocketOwner
	var listens []model.SocketOwner

	tcp4 := queryTCPv4Table()
	udp4 := queryUDPv4Table()
	tcp6 := queryTCPv6Table()
	udp6 := queryUDPv6Table()

	enrich := m.ProcessMeta

	m.mu.Lock()
	defer m.mu.Unlock()

	for _, r := range tcp4 {
		name, path := enrich(r.OwningPID)
		owner := model.SocketOwner{
			PID:         int32(r.OwningPID),
			ProcessName: name,
			ProcessPath: path,
			LocalIP:     ipv4FromUint32(r.LocalAddr),
			LocalPort:   ntohs32(r.LocalPort),
			RemoteIP:    ipv4FromUint32(r.RemoteAddr),
			RemotePort:  ntohs32(r.RemotePort),
			Protocol:    "TCP",
			State:       tcpStateName(r.State),
		}
		tk := fmt.Sprintf("TCP|%s:%d|%s:%d", owner.LocalIP, owner.LocalPort, owner.RemoteIP, owner.RemotePort)
		pk := fmt.Sprintf("TCP|%d", owner.LocalPort)
		m.byTuple[tk] = cachedOwner{owner: owner, seen: now}
		m.byLocalPort[pk] = cachedOwner{owner: owner, seen: now}
		if r.State == 2 { // LISTEN
			listens = append(listens, owner)
		} else if r.State == 5 || r.State == 3 || r.State == 4 { // ESTABLISHED, SYN_SENT, SYN_RCVD
			conns = append(conns, owner)
		}
	}

	for _, r := range udp4 {
		name, path := enrich(r.OwningPID)
		owner := model.SocketOwner{
			PID:         int32(r.OwningPID),
			ProcessName: name,
			ProcessPath: path,
			LocalIP:     ipv4FromUint32(r.LocalAddr),
			LocalPort:   ntohs32(r.LocalPort),
			Protocol:    "UDP",
			State:       "UDP",
		}
		pk := fmt.Sprintf("UDP|%d", owner.LocalPort)
		m.byLocalPort[pk] = cachedOwner{owner: owner, seen: now}
	}

	for _, r := range tcp6 {
		name, path := enrich(r.OwningPID)
		owner := model.SocketOwner{
			PID:         int32(r.OwningPID),
			ProcessName: name,
			ProcessPath: path,
			LocalIP:     net.IP(r.LocalAddr[:]).String(),
			LocalPort:   ntohs32(r.LocalPort),
			RemoteIP:    net.IP(r.RemoteAddr[:]).String(),
			RemotePort:  ntohs32(r.RemotePort),
			Protocol:    "TCP",
			State:       tcpStateName(r.State),
		}
		tk := fmt.Sprintf("TCP|%s:%d|%s:%d", owner.LocalIP, owner.LocalPort, owner.RemoteIP, owner.RemotePort)
		pk := fmt.Sprintf("TCP|%d", owner.LocalPort)
		m.byTuple[tk] = cachedOwner{owner: owner, seen: now}
		m.byLocalPort[pk] = cachedOwner{owner: owner, seen: now}
		if r.State == 2 {
			listens = append(listens, owner)
		} else if r.State == 5 || r.State == 3 || r.State == 4 {
			conns = append(conns, owner)
		}
	}

	for _, r := range udp6 {
		name, path := enrich(r.OwningPID)
		owner := model.SocketOwner{
			PID:         int32(r.OwningPID),
			ProcessName: name,
			ProcessPath: path,
			LocalIP:     net.IP(r.LocalAddr[:]).String(),
			LocalPort:   ntohs32(r.LocalPort),
			Protocol:    "UDP",
			State:       "UDP",
		}
		pk := fmt.Sprintf("UDP|%d", owner.LocalPort)
		m.byLocalPort[pk] = cachedOwner{owner: owner, seen: now}
	}

	// Expire entries older than 20s so recently closed sockets still resolve packets in flight
	cutoff := now.Add(-20 * time.Second)
	for k, v := range m.byTuple {
		if v.seen.Before(cutoff) {
			delete(m.byTuple, k)
		}
	}
	for k, v := range m.byLocalPort {
		if v.seen.Before(cutoff) {
			delete(m.byLocalPort, k)
		}
	}
	m.activeConns = conns
	m.listeners = listens
	m.lastSockRef = now
}

func (m *windowsProcMapper) refreshProcesses() {
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return
	}
	defer syscall.CloseHandle(snap)

	var entry syscall.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := syscall.Process32First(snap, &entry); err != nil {
		return
	}

	next := make(map[int32]procMeta, 128)
	m.procMu.RLock()
	old := m.procMap
	m.procMu.RUnlock()

	for {
		pid := int32(entry.ProcessID)
		if pid > 0 {
			name := syscall.UTF16ToString(entry.ExeFile[:])
			path := ""
			if prev, ok := old[pid]; ok && prev.name == name && prev.path != "" {
				path = prev.path
			} else {
				path = queryProcessPath(uint32(pid))
			}
			next[pid] = procMeta{name: name, path: path}
		}
		if err := syscall.Process32Next(snap, &entry); err != nil {
			break
		}
	}

	m.procMu.Lock()
	m.procMap = next
	m.lastProcRef = time.Now()
	m.procMu.Unlock()
}

func queryProcessPath(pid uint32) string {
	h, err := syscall.OpenProcess(procQueryLimitedInfo, false, pid)
	if err != nil {
		return ""
	}
	defer syscall.CloseHandle(h)

	var buf [512]uint16
	size := uint32(len(buf))
	r, _, _ := procQueryFullProcessImageNameW.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r != 0 && size > 0 {
		return syscall.UTF16ToString(buf[:size])
	}
	return ""
}

func queryTCPv4Table() []mibTCPRowOwnerPID {
	var size uint32
	r, _, _ := procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet, tcpTableOwnerPIDAll, 0)
	if r != errInsufficientBuffer || size < 4 {
		return nil
	}
	buf := make([]byte, size)
	r, _, _ = procGetExtendedTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, afInet, tcpTableOwnerPIDAll, 0)
	if r != 0 {
		return nil
	}
	count := binary.LittleEndian.Uint32(buf[0:4])
	rowSize := unsafe.Sizeof(mibTCPRowOwnerPID{})
	if count == 0 || uint32(len(buf)) < 4+count*uint32(rowSize) {
		return nil
	}
	rows := unsafe.Slice((*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[4])), count)
	out := make([]mibTCPRowOwnerPID, count)
	copy(out, rows)
	return out
}

func queryUDPv4Table() []mibUDPRowOwnerPID {
	var size uint32
	r, _, _ := procGetExtendedUdpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet, udpTableOwnerPID, 0)
	if r != errInsufficientBuffer || size < 4 {
		return nil
	}
	buf := make([]byte, size)
	r, _, _ = procGetExtendedUdpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, afInet, udpTableOwnerPID, 0)
	if r != 0 {
		return nil
	}
	count := binary.LittleEndian.Uint32(buf[0:4])
	rowSize := unsafe.Sizeof(mibUDPRowOwnerPID{})
	if count == 0 || uint32(len(buf)) < 4+count*uint32(rowSize) {
		return nil
	}
	rows := unsafe.Slice((*mibUDPRowOwnerPID)(unsafe.Pointer(&buf[4])), count)
	out := make([]mibUDPRowOwnerPID, count)
	copy(out, rows)
	return out
}

func queryTCPv6Table() []mibTCP6RowOwnerPID {
	var size uint32
	r, _, _ := procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet6, tcpTableOwnerPIDAll, 0)
	if r != errInsufficientBuffer || size < 4 {
		return nil
	}
	buf := make([]byte, size)
	r, _, _ = procGetExtendedTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, afInet6, tcpTableOwnerPIDAll, 0)
	if r != 0 {
		return nil
	}
	count := binary.LittleEndian.Uint32(buf[0:4])
	rowSize := unsafe.Sizeof(mibTCP6RowOwnerPID{})
	if count == 0 || uint32(len(buf)) < 4+count*uint32(rowSize) {
		return nil
	}
	rows := unsafe.Slice((*mibTCP6RowOwnerPID)(unsafe.Pointer(&buf[4])), count)
	out := make([]mibTCP6RowOwnerPID, count)
	copy(out, rows)
	return out
}

func queryUDPv6Table() []mibUDP6RowOwnerPID {
	var size uint32
	r, _, _ := procGetExtendedUdpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet6, udpTableOwnerPID, 0)
	if r != errInsufficientBuffer || size < 4 {
		return nil
	}
	buf := make([]byte, size)
	r, _, _ = procGetExtendedUdpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, afInet6, udpTableOwnerPID, 0)
	if r != 0 {
		return nil
	}
	count := binary.LittleEndian.Uint32(buf[0:4])
	rowSize := unsafe.Sizeof(mibUDP6RowOwnerPID{})
	if count == 0 || uint32(len(buf)) < 4+count*uint32(rowSize) {
		return nil
	}
	rows := unsafe.Slice((*mibUDP6RowOwnerPID)(unsafe.Pointer(&buf[4])), count)
	out := make([]mibUDP6RowOwnerPID, count)
	copy(out, rows)
	return out
}

func ipv4FromUint32(addr uint32) string {
	return net.IPv4(byte(addr), byte(addr>>8), byte(addr>>16), byte(addr>>24)).String()
}

func ntohs32(p uint32) uint16 {
	return uint16((p&0xff)<<8 | (p>>8)&0xff)
}

func tcpStateName(st uint32) string {
	switch st {
	case 1:
		return "CLOSED"
	case 2:
		return "LISTEN"
	case 3:
		return "SYN_SENT"
	case 4:
		return "SYN_RCVD"
	case 5:
		return "ESTABLISHED"
	case 6:
		return "FIN_WAIT1"
	case 7:
		return "FIN_WAIT2"
	case 8:
		return "CLOSE_WAIT"
	case 9:
		return "CLOSING"
	case 10:
		return "LAST_ACK"
	case 11:
		return "TIME_WAIT"
	default:
		return "OTHER"
	}
}
