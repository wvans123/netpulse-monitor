package model

type GeoInfo struct {
	Country     string `json:"country"`
	CountryCode string `json:"countryCode"`
	City        string `json:"city,omitempty"`
	Org         string `json:"org"`
	Category    string `json:"category"` // LAN, Loopback, Multicast, Cloud, CDN, Internet
}

type DecodedIP struct {
	Version   int    `json:"version"`
	TTL       uint8  `json:"ttl"`
	Protocol  uint8  `json:"protocol"`
	HeaderLen int    `json:"headerLen"`
	TotalLen  int    `json:"totalLen"`
	ID        uint16 `json:"id,omitempty"`
	Flags     string `json:"flags,omitempty"`
}

type DecodedTransport struct {
	Protocol string `json:"protocol"`
	SrcPort  uint16 `json:"srcPort"`
	DstPort  uint16 `json:"dstPort"`
	Seq      uint32 `json:"seq,omitempty"`
	Ack      uint32 `json:"ack,omitempty"`
	Window   uint16 `json:"window,omitempty"`
	Flags    string `json:"flags,omitempty"`
	ICMPType uint8  `json:"icmpType,omitempty"`
	ICMPCode uint8  `json:"icmpCode,omitempty"`
}

type DecodedTLS struct {
	RecordType   string   `json:"recordType"`
	Version      string   `json:"version"`
	SNI          string   `json:"sni,omitempty"`
	ALPN         []string `json:"alpn,omitempty"`
	CipherSuites int      `json:"cipherSuites,omitempty"`
}

type DecodedDNS struct {
	IsResponse bool     `json:"isResponse"`
	TxID       uint16   `json:"txId"`
	Questions  []string `json:"questions,omitempty"`
	Answers    []string `json:"answers,omitempty"`
	RCode      string   `json:"rcode,omitempty"`
}

type DecodedHTTP struct {
	IsResponse  bool              `json:"isResponse"`
	Method      string            `json:"method,omitempty"`
	Path        string            `json:"path,omitempty"`
	Status      string            `json:"status,omitempty"`
	Version     string            `json:"version,omitempty"`
	Host        string            `json:"host,omitempty"`
	ContentType string            `json:"contentType,omitempty"`
	UserAgent   string            `json:"userAgent,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	BodyPreview string            `json:"bodyPreview,omitempty"`
}

type DecodedLayers struct {
	IP        *DecodedIP        `json:"ip,omitempty"`
	Transport *DecodedTransport `json:"transport,omitempty"`
	TLS       *DecodedTLS       `json:"tls,omitempty"`
	DNS       *DecodedDNS       `json:"dns,omitempty"`
	HTTP      *DecodedHTTP      `json:"http,omitempty"`
}

type PacketEvent struct {
	ID             uint64         `json:"id"`
	Timestamp      int64          `json:"timestamp"`
	Direction      string         `json:"direction"` // "out" | "in"
	InterfaceName  string         `json:"interfaceName,omitempty"`
	Protocol       string         `json:"protocol"`  // TLS, DNS, HTTP, QUIC, TCP, UDP, ICMP
	Transport      string         `json:"transport"` // TCP, UDP, ICMP
	SrcIP          string         `json:"srcIp"`
	SrcPort        uint16         `json:"srcPort"`
	DstIP          string         `json:"dstIp"`
	DstPort        uint16         `json:"dstPort"`
	LocalIP        string         `json:"localIp"`
	LocalPort      uint16         `json:"localPort"`
	RemoteIP       string         `json:"remoteIp"`
	RemotePort     uint16         `json:"remotePort"`
	Domain         string         `json:"domain,omitempty"`
	DomainSource   string         `json:"domainSource,omitempty"`
	Geo            GeoInfo        `json:"geo"`
	Size           int            `json:"size"`
	SizeEstimated  bool           `json:"sizeEstimated,omitempty"` // true only when non-admin connection fallback has no byte count
	IsProxyLocal   bool           `json:"isProxyLocal,omitempty"`  // true for local app -> 127.0.0.1:proxyPort hop
	PayloadSize    int            `json:"payloadSize"`
	PID            int32          `json:"pid"`
	ProcessName    string         `json:"processName"`
	ProcessPath    string         `json:"processPath,omitempty"`
	TCPFlags       string         `json:"tcpFlags,omitempty"`
	Summary        string         `json:"summary"`
	PayloadPreview string         `json:"payloadPreview,omitempty"`
	Decoded        *DecodedLayers `json:"decoded,omitempty"`

	// Internal binary buffers (omitted from list/stream JSON, returned via detail/export endpoints)
	RawPayload []byte `json:"-"`
	RawPacket  []byte `json:"-"`
}

type PacketDetail struct {
	PacketEvent
	PayloadText   string   `json:"payloadText"`
	PayloadHex    []string `json:"payloadHex"`
	PayloadBase64 string   `json:"payloadBase64,omitempty"`
	Truncated     bool     `json:"truncated"`
	CapturedBytes int      `json:"capturedBytes"`
}

type ProcessStat struct {
	PID         int32    `json:"pid"`
	Name        string   `json:"name"`
	Path        string   `json:"path,omitempty"`
	CPUPercent  float64  `json:"cpuPercent"`
	GPUPercent  float64  `json:"gpuPercent"`
	GPUMemMB    float64  `json:"gpuMemMb"`
	MemMB       float64  `json:"memMb"`
	MemPercent  float64  `json:"memPercent"`
	NetOutBps   float64  `json:"netOutBps"`
	NetInBps    float64  `json:"netInBps"`
	NetOutTotal uint64   `json:"netOutTotal"`
	NetInTotal  uint64   `json:"netInTotal"`
	ConnCount   int      `json:"connCount"`
	TopDomains  []string `json:"topDomains,omitempty"`
}

type AlertItem struct {
	Severity    string  `json:"severity"` // "high" | "medium" | "info"
	Category    string  `json:"category"` // "cpu" | "gpu" | "memory" | "thermal" | "network"
	Title       string  `json:"title"`
	Detail      string  `json:"detail"`
	PID         int32   `json:"pid,omitempty"`
	ProcessName string  `json:"processName,omitempty"`
	MetricValue float64 `json:"metricValue,omitempty"`
}

type SystemSnapshot struct {
	Timestamp     int64         `json:"timestamp"`
	Hostname      string        `json:"hostname"`
	OS            string        `json:"os"`
	Arch          string        `json:"arch"`
	CPUUsage      float64       `json:"cpuUsage"`
	CPUCores      int           `json:"cpuCores"`
	CPUName       string        `json:"cpuName"`
	CPUTempC      *float64      `json:"cpuTempC"`
	GPUUsage      float64       `json:"gpuUsage"`
	GPUName       string        `json:"gpuName"`
	GPUMemUsedMB  float64       `json:"gpuMemUsedMb"`
	GPUMemTotalMB float64       `json:"gpuMemTotalMb"`
	GPUTempC      *float64      `json:"gpuTempC"`
	GPUFanPct     *float64      `json:"gpuFanPct"`
	GPUPowerW     *float64      `json:"gpuPowerW"`
	FanRPM        *int          `json:"fanRpm"`
	FanSource     string        `json:"fanSource"`
	MemUsedMB     float64       `json:"memUsedMb"`
	MemTotalMB    float64       `json:"memTotalMb"`
	MemPercent    float64       `json:"memPercent"`
	NetOutBps     float64       `json:"netOutBps"`
	NetInBps      float64       `json:"netInBps"`
	PacketsPerSec float64       `json:"packetsPerSec"`
	ActiveConns   int           `json:"activeConns"`
	Processes     []ProcessStat `json:"processes"`
	Alerts        []AlertItem   `json:"alerts"`
}

type MetricPoint struct {
	Timestamp int64    `json:"t"`
	CPU       float64  `json:"cpu"`
	GPU       float64  `json:"gpu"`
	Mem       float64  `json:"mem"`
	CPUTemp   *float64 `json:"cpuTemp,omitempty"`
	GPUTemp   *float64 `json:"gpuTemp,omitempty"`
	NetOutBps float64  `json:"outBps"`
	NetInBps  float64  `json:"inBps"`
}

type FlowNode struct {
	ID        string   `json:"id"`
	Label     string   `json:"label"`
	SubLabel  string   `json:"subLabel,omitempty"`
	Category  string   `json:"category,omitempty"`
	Bytes     uint64   `json:"bytes"`
	OutBytes  uint64   `json:"outBytes"`
	InBytes   uint64   `json:"inBytes"`
	Packets   uint64   `json:"packets"`
	Protocols []string `json:"protocols,omitempty"`
	PID       int32    `json:"pid,omitempty"`
}

type FlowLink struct {
	Source   string `json:"source"`
	Target   string `json:"target"`
	Bytes    uint64 `json:"bytes"`
	OutBytes uint64 `json:"outBytes"`
	InBytes  uint64 `json:"inBytes"`
	Packets  uint64 `json:"packets"`
	Protocol string `json:"protocol,omitempty"`
}

type FlowGraph struct {
	WindowSec    int        `json:"windowSec"`
	Direction    string     `json:"direction"`
	TotalBytes   uint64     `json:"totalBytes"`
	TotalOut     uint64     `json:"totalOut"`
	TotalIn      uint64     `json:"totalIn"`
	TotalPackets uint64     `json:"totalPackets"`
	Processes    []FlowNode `json:"processes"`
	Destinations []FlowNode `json:"destinations"`
	Regions      []FlowNode `json:"regions"`
	ProcToDest   []FlowLink `json:"procToDest"`
	DestToRegion []FlowLink `json:"destToRegion"`
}

type InterfaceInfo struct {
	Name       string   `json:"name"`
	IPv4       []string `json:"ipv4"`
	MAC        string   `json:"mac,omitempty"`
	IsUp       bool     `json:"isUp"`
	IsLoopback bool     `json:"isLoopback"`
	Active     bool     `json:"active"`
}

type AppSettings struct {
	EnableOnlineGeo  bool   `json:"enableOnlineGeo"`
	HideSelfTraffic  bool   `json:"hideSelfTraffic"`
	DefaultDirection string `json:"defaultDirection"` // "out" | "in" | "all"
}

type CaptureStatus struct {
	Mode            string          `json:"mode"` // "raw_socket" | "tshark" | "connections_only" | "demo"
	ModeLabel       string          `json:"modeLabel"`
	IsAdmin         bool            `json:"isAdmin"`
	Paused          bool            `json:"paused"`
	ActiveInterface string          `json:"activeInterface"`
	Interfaces      []InterfaceInfo `json:"interfaces"`
	TotalCaptured   uint64          `json:"totalCaptured"`
	BufferedCount   int             `json:"bufferedCount"`
	DroppedCount    uint64          `json:"droppedCount"`
	SelfPID         int             `json:"selfPid"`
	Hint            string          `json:"hint,omitempty"`
	Settings        AppSettings     `json:"settings"`
}

type SocketOwner struct {
	PID         int32
	ProcessName string
	ProcessPath string
	LocalIP     string
	LocalPort   uint16
	RemoteIP    string
	RemotePort  uint16
	Protocol    string // "TCP" | "UDP"
	State       string
}

type ProxyConfigInfo struct {
	SystemProxyEnabled bool     `json:"systemProxyEnabled"`
	SystemProxyServer  string   `json:"systemProxyServer,omitempty"`
	PACUrl             string   `json:"pacUrl,omitempty"`
	EnvProxy           string   `json:"envProxy,omitempty"`
	DetectedProxies    []ProxyProcessInfo `json:"detectedProxies,omitempty"`
}

type ProxyProcessInfo struct {
	PID          int32    `json:"pid"`
	ProcessName  string   `json:"processName"`
	ListenPorts  []uint16 `json:"listenPorts"`
	ClientApps   []string `json:"clientApps,omitempty"`
	UpstreamList []string `json:"upstreamList,omitempty"`
	OutBytes     uint64   `json:"outBytes"`
	InBytes      uint64   `json:"inBytes"`
}

type ProxyChainSummary struct {
	Proxy       ProxyConfigInfo `json:"proxy"`
	LocalApps   []BreakdownItem `json:"localApps"`   // Apps talking to local proxy (127.0.0.1) or direct
	ProxyHops   []BreakdownItem `json:"proxyHops"`   // Proxy processes / exit interfaces
	Upstreams   []BreakdownItem `json:"upstreams"`   // Upstream destinations (Ferry Server, remote IPs/domains)
}

// ==================== EGRESS ANALYTICS & WATCHED TARGETS ====================

type WatchTarget struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Hosts       []string `json:"hosts"`               // IP, CIDR (10.88.0.0/16), or domain substring (e.g. "ferry")
	Ports       []uint16 `json:"ports,omitempty"`     // Optional port match
	Processes   []string `json:"processes,omitempty"` // Optional process substring
	Pinned      bool     `json:"pinned,omitempty"`
}

type BreakdownItem struct {
	Key      string  `json:"key"`
	Label    string  `json:"label"`
	SubLabel string  `json:"subLabel,omitempty"`
	Bytes    uint64  `json:"bytes"`
	OutBytes uint64  `json:"outBytes"`
	InBytes  uint64  `json:"inBytes"`
	Packets  uint64  `json:"packets"`
	SharePct float64 `json:"sharePct"`
}

type TargetTrafficStat struct {
	Target         WatchTarget     `json:"target"`
	OutBytes       uint64          `json:"outBytes"`
	InBytes        uint64          `json:"inBytes"`
	OutPackets     uint64          `json:"outPackets"`
	InPackets      uint64          `json:"inPackets"`
	OutBps         float64         `json:"outBps"`
	InBps          float64         `json:"inBps"`
	AvgPacketSize  int             `json:"avgPacketSize"`
	LargePacketPct float64         `json:"largePacketPct"`
	OutSharePct    float64         `json:"outSharePct"` // Out / (Out + In) * 100
	Protocols      []BreakdownItem `json:"protocols"`
	Ports          []BreakdownItem `json:"ports"`
	Processes      []BreakdownItem `json:"processes"`
	MatchedHosts   []string        `json:"matchedHosts"`
	ResolvedIPs    []string        `json:"resolvedIps,omitempty"`
	LastSeen       int64           `json:"lastSeen"`
	RiskLevel      string          `json:"riskLevel"` // "low" | "medium" | "high"
	RiskNotes      []string        `json:"riskNotes,omitempty"`
}

type EgressStats struct {
	WindowSec       int                 `json:"windowSec"`
	RealByteMode    bool                `json:"realByteMode"` // false only in non-admin connection-only fallback
	TotalOutBytes   uint64              `json:"totalOutBytes"`
	TotalInBytes    uint64              `json:"totalInBytes"`
	TotalOutPackets uint64              `json:"totalOutPackets"`
	TotalInPackets  uint64              `json:"totalInPackets"`
	OutSharePct     float64             `json:"outSharePct"`
	ByInterface     []BreakdownItem     `json:"byInterface"`
	ByPort          []BreakdownItem     `json:"byPort"`
	ByProtocol      []BreakdownItem     `json:"byProtocol"`
	ByProcess       []BreakdownItem     `json:"byProcess"`
	ByDestination   []BreakdownItem     `json:"byDestination"`
	ByCategory      []BreakdownItem     `json:"byCategory"`
	Targets         []TargetTrafficStat `json:"targets"`
	ProxyChain      ProxyChainSummary   `json:"proxyChain"`
}

// ==================== RITA-STYLE TRAFFIC ANOMALY AUDIT ====================

type AnomalySignal struct {
	ID          string `json:"id"`
	Rule        string `json:"rule"`      // BEACON, EXFIL_RATIO, NON_STD_PORT, DIRECT_IP, CLEARTEXT, DNS_ENTROPY, HIGH_FANOUT
	RuleLabel   string `json:"ruleLabel"` // Human-readable Chinese label
	Severity    string `json:"severity"`  // "high" | "medium" | "low"
	Target      string `json:"target"`
	ProcessName string `json:"processName"`
	PID         int32  `json:"pid,omitempty"`
	Evidence    string `json:"evidence"`
	Explanation string `json:"explanation"`
	Bytes       uint64 `json:"bytes"`
	Count       int    `json:"count"`
	FilterTerm  string `json:"filterTerm"`
}

type AnomalyReport struct {
	WindowSec           int             `json:"windowSec"`
	VisibilityRiskScore int             `json:"visibilityRiskScore"` // 0 (routine) -> 100 (highly conspicuous to NDR/IDS)
	RiskLevel           string          `json:"riskLevel"`           // "low" | "medium" | "high"
	Summary             string          `json:"summary"`
	CheckedFlows        int             `json:"checkedFlows"`
	CheckedDNS          int             `json:"checkedDns"`
	HighCount           int             `json:"highCount"`
	MediumCount         int             `json:"mediumCount"`
	LowCount            int             `json:"lowCount"`
	Signals             []AnomalySignal `json:"signals"`
}
