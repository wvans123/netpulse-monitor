package geo

import (
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netpulse/internal/model"
)

type cidrEntry struct {
	network *net.IPNet
	info    model.GeoInfo
}

var builtInCIDRs []cidrEntry

func init() {
	raw := []struct {
		cidr string
		info model.GeoInfo
	}{
		// Local / Special
		{"127.0.0.0/8", model.GeoInfo{Country: "本机回环", CountryCode: "LO", Org: "Loopback", Category: "Loopback"}},
		{"::1/128", model.GeoInfo{Country: "本机回环", CountryCode: "LO", Org: "Loopback", Category: "Loopback"}},
		{"10.0.0.0/8", model.GeoInfo{Country: "内网 / 局域网", CountryCode: "LAN", Org: "Private RFC1918", Category: "LAN"}},
		{"172.16.0.0/12", model.GeoInfo{Country: "内网 / 局域网", CountryCode: "LAN", Org: "Private RFC1918", Category: "LAN"}},
		{"192.168.0.0/16", model.GeoInfo{Country: "内网 / 局域网", CountryCode: "LAN", Org: "Private RFC1918", Category: "LAN"}},
		{"100.64.0.0/10", model.GeoInfo{Country: "内网 / VPN", CountryCode: "VPN", Org: "CGNAT / Tailscale / VPN", Category: "LAN"}},
		{"169.254.0.0/16", model.GeoInfo{Country: "链路本地", CountryCode: "LAN", Org: "Link-Local", Category: "LAN"}},
		{"fe80::/10", model.GeoInfo{Country: "链路本地", CountryCode: "LAN", Org: "Link-Local IPv6", Category: "LAN"}},
		{"fc00::/7", model.GeoInfo{Country: "内网 / 局域网", CountryCode: "LAN", Org: "Unique Local IPv6", Category: "LAN"}},
		{"224.0.0.0/4", model.GeoInfo{Country: "组播 / 发现", CountryCode: "MC", Org: "Multicast (mDNS/SSDP)", Category: "Multicast"}},
		{"255.255.255.255/32", model.GeoInfo{Country: "局域网广播", CountryCode: "LAN", Org: "Broadcast", Category: "Multicast"}},

		// Cloudflare
		{"1.1.1.0/24", model.GeoInfo{Country: "全球 CDN", CountryCode: "US", Org: "Cloudflare DNS", Category: "CDN"}},
		{"1.0.0.0/24", model.GeoInfo{Country: "全球 CDN", CountryCode: "US", Org: "Cloudflare DNS", Category: "CDN"}},
		{"104.16.0.0/12", model.GeoInfo{Country: "美国 / 全球 CDN", CountryCode: "US", Org: "Cloudflare", Category: "CDN"}},
		{"172.64.0.0/13", model.GeoInfo{Country: "美国 / 全球 CDN", CountryCode: "US", Org: "Cloudflare", Category: "CDN"}},
		{"162.158.0.0/15", model.GeoInfo{Country: "美国 / 全球 CDN", CountryCode: "US", Org: "Cloudflare", Category: "CDN"}},
		{"188.114.96.0/20", model.GeoInfo{Country: "全球 CDN", CountryCode: "US", Org: "Cloudflare", Category: "CDN"}},

		// Google
		{"8.8.8.0/24", model.GeoInfo{Country: "美国", CountryCode: "US", Org: "Google Public DNS", Category: "Cloud"}},
		{"8.8.4.0/24", model.GeoInfo{Country: "美国", CountryCode: "US", Org: "Google Public DNS", Category: "Cloud"}},
		{"142.250.0.0/15", model.GeoInfo{Country: "美国", CountryCode: "US", Org: "Google LLC", Category: "Cloud"}},
		{"172.217.0.0/16", model.GeoInfo{Country: "美国", CountryCode: "US", Org: "Google LLC", Category: "Cloud"}},
		{"216.58.192.0/19", model.GeoInfo{Country: "美国", CountryCode: "US", Org: "Google LLC", Category: "Cloud"}},
		{"34.64.0.0/10", model.GeoInfo{Country: "美国 / GCP", CountryCode: "US", Org: "Google Cloud", Category: "Cloud"}},
		{"35.184.0.0/13", model.GeoInfo{Country: "美国 / GCP", CountryCode: "US", Org: "Google Cloud", Category: "Cloud"}},

		// Microsoft / Azure / GitHub
		{"20.0.0.0/11", model.GeoInfo{Country: "美国 / Azure", CountryCode: "US", Org: "Microsoft Azure", Category: "Cloud"}},
		{"20.33.0.0/16", model.GeoInfo{Country: "美国 / Azure", CountryCode: "US", Org: "Microsoft Azure", Category: "Cloud"}},
		{"20.36.0.0/14", model.GeoInfo{Country: "美国 / Azure", CountryCode: "US", Org: "Microsoft Azure", Category: "Cloud"}},
		{"20.40.0.0/13", model.GeoInfo{Country: "美国 / Azure", CountryCode: "US", Org: "Microsoft Azure", Category: "Cloud"}},
		{"20.48.0.0/12", model.GeoInfo{Country: "美国 / Azure", CountryCode: "US", Org: "Microsoft Azure", Category: "Cloud"}},
		{"20.64.0.0/10", model.GeoInfo{Country: "美国 / Azure", CountryCode: "US", Org: "Microsoft Azure", Category: "Cloud"}},
		{"13.64.0.0/11", model.GeoInfo{Country: "美国 / Azure", CountryCode: "US", Org: "Microsoft Azure", Category: "Cloud"}},
		{"40.64.0.0/10", model.GeoInfo{Country: "美国 / Azure", CountryCode: "US", Org: "Microsoft Azure", Category: "Cloud"}},
		{"52.96.0.0/12", model.GeoInfo{Country: "美国", CountryCode: "US", Org: "Microsoft 365", Category: "Cloud"}},
		{"140.82.112.0/20", model.GeoInfo{Country: "美国", CountryCode: "US", Org: "GitHub Inc.", Category: "Cloud"}},
		{"185.199.108.0/22", model.GeoInfo{Country: "美国 / CDN", CountryCode: "US", Org: "GitHub Pages / Fastly", Category: "CDN"}},

		// AWS
		{"3.0.0.0/9", model.GeoInfo{Country: "美国 / AWS", CountryCode: "US", Org: "Amazon AWS", Category: "Cloud"}},
		{"18.128.0.0/9", model.GeoInfo{Country: "美国 / AWS", CountryCode: "US", Org: "Amazon AWS", Category: "Cloud"}},
		{"52.0.0.0/11", model.GeoInfo{Country: "美国 / AWS", CountryCode: "US", Org: "Amazon AWS", Category: "Cloud"}},
		{"54.64.0.0/11", model.GeoInfo{Country: "美国 / AWS", CountryCode: "US", Org: "Amazon AWS", Category: "Cloud"}},
		{"54.144.0.0/12", model.GeoInfo{Country: "美国 / AWS", CountryCode: "US", Org: "Amazon AWS", Category: "Cloud"}},
		{"54.160.0.0/11", model.GeoInfo{Country: "美国 / AWS", CountryCode: "US", Org: "Amazon AWS", Category: "Cloud"}},
		{"54.192.0.0/12", model.GeoInfo{Country: "全球 CDN", CountryCode: "US", Org: "Amazon CloudFront", Category: "CDN"}},
		{"13.224.0.0/14", model.GeoInfo{Country: "全球 CDN", CountryCode: "US", Org: "Amazon CloudFront", Category: "CDN"}},

		// Apple
		{"17.0.0.0/8", model.GeoInfo{Country: "美国", CountryCode: "US", Org: "Apple Inc.", Category: "Cloud"}},

		// Fastly / Akamai
		{"151.101.0.0/16", model.GeoInfo{Country: "全球 CDN", CountryCode: "US", Org: "Fastly CDN", Category: "CDN"}},
		{"23.32.0.0/11", model.GeoInfo{Country: "全球 CDN", CountryCode: "US", Org: "Akamai CDN", Category: "CDN"}},
		{"104.64.0.0/10", model.GeoInfo{Country: "全球 CDN", CountryCode: "US", Org: "Akamai CDN", Category: "CDN"}},

		// China Cloud & DNS
		{"223.5.5.0/24", model.GeoInfo{Country: "中国", CountryCode: "CN", Org: "阿里云 DNS", Category: "Cloud"}},
		{"223.6.6.0/24", model.GeoInfo{Country: "中国", CountryCode: "CN", Org: "阿里云 DNS", Category: "Cloud"}},
		{"119.29.29.0/24", model.GeoInfo{Country: "中国", CountryCode: "CN", Org: "腾讯云 DNSPod", Category: "Cloud"}},
		{"114.114.114.0/24", model.GeoInfo{Country: "中国", CountryCode: "CN", Org: "114 DNS", Category: "Internet"}},
		{"47.92.0.0/13", model.GeoInfo{Country: "中国", CountryCode: "CN", Org: "阿里云 Alibaba Cloud", Category: "Cloud"}},
		{"47.100.0.0/14", model.GeoInfo{Country: "中国", CountryCode: "CN", Org: "阿里云 Alibaba Cloud", Category: "Cloud"}},
		{"101.32.0.0/14", model.GeoInfo{Country: "中国 / 香港", CountryCode: "CN", Org: "腾讯云 Tencent Cloud", Category: "Cloud"}},
		{"119.28.0.0/15", model.GeoInfo{Country: "中国", CountryCode: "CN", Org: "腾讯云 Tencent Cloud", Category: "Cloud"}},
		{"129.226.0.0/16", model.GeoInfo{Country: "新加坡 / 腾讯云", CountryCode: "SG", Org: "腾讯云 Tencent Cloud", Category: "Cloud"}},
		{"111.13.0.0/16", model.GeoInfo{Country: "中国", CountryCode: "CN", Org: "中国移动 / 百度", Category: "Internet"}},
		{"110.242.68.0/22", model.GeoInfo{Country: "中国", CountryCode: "CN", Org: "百度 Baidu", Category: "Cloud"}},
		{"180.101.0.0/16", model.GeoInfo{Country: "中国", CountryCode: "CN", Org: "中国电信", Category: "Internet"}},
		{"183.232.0.0/16", model.GeoInfo{Country: "中国", CountryCode: "CN", Org: "腾讯 Tencent", Category: "Cloud"}},
		{"116.128.0.0/14", model.GeoInfo{Country: "中国", CountryCode: "CN", Org: "华为云 Huawei Cloud", Category: "Cloud"}},
		{"110.43.0.0/16", model.GeoInfo{Country: "中国", CountryCode: "CN", Org: "字节跳动 ByteDance", Category: "Cloud"}},
	}

	for _, r := range raw {
		_, ipNet, err := net.ParseCIDR(r.cidr)
		if err == nil {
			builtInCIDRs = append(builtInCIDRs, cidrEntry{network: ipNet, info: r.info})
		}
	}
}

type Resolver struct {
	mu            sync.RWMutex
	cache         map[string]model.GeoInfo
	pending       map[string]bool
	queue         chan string
	onlineEnabled atomic.Bool
	client        *http.Client
}

func NewResolver(enableOnline bool) *Resolver {
	r := &Resolver{
		cache:   make(map[string]model.GeoInfo),
		pending: make(map[string]bool),
		queue:   make(chan string, 256),
		client:  &http.Client{Timeout: 3 * time.Second},
	}
	r.onlineEnabled.Store(enableOnline)
	go r.worker()
	return r
}

func (r *Resolver) SetOnlineEnabled(enabled bool) {
	r.onlineEnabled.Store(enabled)
}

func (r *Resolver) IsOnlineEnabled() bool {
	return r.onlineEnabled.Load()
}

func (r *Resolver) Lookup(ipStr string, domainHint string) model.GeoInfo {
	if ipStr == "" {
		return model.GeoInfo{Country: "未知", CountryCode: "--", Org: "Unknown", Category: "Internet"}
	}

	r.mu.RLock()
	cached, ok := r.cache[ipStr]
	r.mu.RUnlock()
	if ok {
		return cached
	}

	ip := net.ParseIP(ipStr)
	if ip == nil {
		return model.GeoInfo{Country: "未知", CountryCode: "--", Org: ipStr, Category: "Internet"}
	}

	// 1. Check built-in CIDR table first
	for _, entry := range builtInCIDRs {
		if entry.network.Contains(ip) {
			info := entry.info
			// If it's private/local/multicast, cache immediately and don't query online
			if info.Category == "LAN" || info.Category == "Loopback" || info.Category == "Multicast" {
				r.mu.Lock()
				r.cache[ipStr] = info
				r.mu.Unlock()
				return info
			}
			// For cloud/CDN ranges, return immediately; optionally enrich city/country online if enabled
			if r.onlineEnabled.Load() {
				r.enqueue(ipStr)
			}
			return info
		}
	}

	// 2. Domain heuristic fallback while offline or before online result arrives
	if domainHint != "" {
		if info, matched := classifyDomain(domainHint); matched {
			if r.onlineEnabled.Load() {
				r.enqueue(ipStr)
			}
			return info
		}
	}

	// 3. Enqueue async online lookup if enabled
	if r.onlineEnabled.Load() {
		r.enqueue(ipStr)
	}

	return model.GeoInfo{
		Country:     "公网 IP",
		CountryCode: "NET",
		Org:         "Public Internet",
		Category:    "Internet",
	}
}

func (r *Resolver) enqueue(ipStr string) {
	r.mu.Lock()
	if r.pending[ipStr] {
		r.mu.Unlock()
		return
	}
	r.pending[ipStr] = true
	r.mu.Unlock()

	select {
	case r.queue <- ipStr:
	default:
		r.mu.Lock()
		delete(r.pending, ipStr)
		r.mu.Unlock()
	}
}

func (r *Resolver) worker() {
	// Rate limit gently (~1 req / 1.5s) to stay well within free ip-api.com quota
	ticker := time.NewTicker(1500 * time.Millisecond)
	defer ticker.Stop()

	for ipStr := range r.queue {
		if !r.onlineEnabled.Load() {
			r.mu.Lock()
			delete(r.pending, ipStr)
			r.mu.Unlock()
			continue
		}
		<-ticker.C
		info, ok := r.fetchOnline(ipStr)
		r.mu.Lock()
		if ok {
			r.cache[ipStr] = info
		}
		delete(r.pending, ipStr)
		r.mu.Unlock()
	}
}

func (r *Resolver) fetchOnline(ipStr string) (model.GeoInfo, bool) {
	url := "http://ip-api.com/json/" + ipStr + "?lang=zh-CN&fields=status,country,countryCode,city,isp,org"
	resp, err := r.client.Get(url)
	if err != nil {
		return model.GeoInfo{}, false
	}
	defer resp.Body.Close()

	var data struct {
		Status      string `json:"status"`
		Country     string `json:"country"`
		CountryCode string `json:"countryCode"`
		City        string `json:"city"`
		ISP         string `json:"isp"`
		Org         string `json:"org"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil || data.Status != "success" {
		return model.GeoInfo{}, false
	}

	org := data.Org
	if org == "" {
		org = data.ISP
	}
	if org == "" {
		org = "Public ISP"
	}

	country := data.Country
	if data.City != "" && data.City != data.Country {
		country = data.Country + " · " + data.City
	}

	cat := "Internet"
	lowOrg := strings.ToLower(org)
	if strings.Contains(lowOrg, "cloudflare") || strings.Contains(lowOrg, "akamai") || strings.Contains(lowOrg, "fastly") || strings.Contains(lowOrg, "cdn") {
		cat = "CDN"
	} else if strings.Contains(lowOrg, "amazon") || strings.Contains(lowOrg, "microsoft") || strings.Contains(lowOrg, "google") || strings.Contains(lowOrg, "alibaba") || strings.Contains(lowOrg, "tencent") || strings.Contains(lowOrg, "huawei") {
		cat = "Cloud"
	}

	return model.GeoInfo{
		Country:     country,
		CountryCode: data.CountryCode,
		City:        data.City,
		Org:         org,
		Category:    cat,
	}, true
}

func classifyDomain(domain string) (model.GeoInfo, bool) {
	d := strings.ToLower(domain)
	switch {
	case strings.HasSuffix(d, ".microsoft.com") || strings.HasSuffix(d, ".windows.com") || strings.HasSuffix(d, ".msn.com") || strings.HasSuffix(d, ".office.com") || strings.HasSuffix(d, ".azure.com") || strings.HasSuffix(d, ".live.com") || strings.HasSuffix(d, ".bing.com"):
		return model.GeoInfo{Country: "美国 / Microsoft", CountryCode: "US", Org: "Microsoft Corp.", Category: "Cloud"}, true
	case strings.HasSuffix(d, ".github.com") || strings.HasSuffix(d, ".githubusercontent.com") || strings.HasSuffix(d, ".vscode.dev"):
		return model.GeoInfo{Country: "美国", CountryCode: "US", Org: "GitHub / Microsoft", Category: "Cloud"}, true
	case strings.HasSuffix(d, ".google.com") || strings.HasSuffix(d, ".googleapis.com") || strings.HasSuffix(d, ".gstatic.com") || strings.HasSuffix(d, ".youtube.com") || strings.HasSuffix(d, ".gvt1.com"):
		return model.GeoInfo{Country: "美国", CountryCode: "US", Org: "Google LLC", Category: "Cloud"}, true
	case strings.HasSuffix(d, ".apple.com") || strings.HasSuffix(d, ".icloud.com"):
		return model.GeoInfo{Country: "美国", CountryCode: "US", Org: "Apple Inc.", Category: "Cloud"}, true
	case strings.HasSuffix(d, ".qq.com") || strings.HasSuffix(d, ".weixin.qq.com") || strings.HasSuffix(d, ".wechat.com") || strings.HasSuffix(d, ".tencent.com"):
		return model.GeoInfo{Country: "中国", CountryCode: "CN", Org: "腾讯 Tencent", Category: "Cloud"}, true
	case strings.HasSuffix(d, ".alibaba.com") || strings.HasSuffix(d, ".aliyun.com") || strings.HasSuffix(d, ".aliyuncs.com") || strings.HasSuffix(d, ".taobao.com") || strings.HasSuffix(d, ".dingtalk.com"):
		return model.GeoInfo{Country: "中国", CountryCode: "CN", Org: "阿里巴巴 / 钉钉", Category: "Cloud"}, true
	case strings.HasSuffix(d, ".feishu.cn") || strings.HasSuffix(d, ".bytedance.com") || strings.HasSuffix(d, ".douyin.com") || strings.HasSuffix(d, ".toutiao.com"):
		return model.GeoInfo{Country: "中国", CountryCode: "CN", Org: "字节跳动 / 飞书", Category: "Cloud"}, true
	case strings.HasSuffix(d, ".baidu.com") || strings.HasSuffix(d, ".bdstatic.com"):
		return model.GeoInfo{Country: "中国", CountryCode: "CN", Org: "百度 Baidu", Category: "Cloud"}, true
	case strings.HasSuffix(d, ".openai.com") || strings.HasSuffix(d, ".chatgpt.com") || strings.HasSuffix(d, ".anthropic.com"):
		return model.GeoInfo{Country: "美国", CountryCode: "US", Org: "AI Cloud Service", Category: "Cloud"}, true
	case strings.HasSuffix(d, ".cloudflare.com") || strings.HasSuffix(d, ".cloudflare-dns.com"):
		return model.GeoInfo{Country: "全球 CDN", CountryCode: "US", Org: "Cloudflare", Category: "CDN"}, true
	case strings.HasSuffix(d, ".amazonaws.com"):
		return model.GeoInfo{Country: "美国 / AWS", CountryCode: "US", Org: "Amazon AWS", Category: "Cloud"}, true
	case strings.HasSuffix(d, ".local") || strings.HasSuffix(d, ".lan") || strings.HasSuffix(d, ".internal"):
		return model.GeoInfo{Country: "内网 / 局域网", CountryCode: "LAN", Org: "Local Domain", Category: "LAN"}, true
	}
	return model.GeoInfo{}, false
}
