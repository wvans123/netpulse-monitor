package capture

import (
	"testing"
	"time"

	"netpulse/internal/geo"
	"netpulse/internal/model"
)

func TestBeaconAndAnomalyAudit(t *testing.T) {
	eng := NewEngine(geo.NewResolver(false), true)
	now := time.Now().UnixMilli()

	// 1. Inject regular 5-second beacon to Ferry Server on non-standard port 9443
	for i := 0; i < 8; i++ {
		eng.flowSamples = append(eng.flowSamples, flowSample{
			ts:          now - int64((8-i)*5000),
			direction:   "out",
			ifaceName:   "Ethernet",
			localIP:     "10.20.4.55",
			remoteIP:    "10.88.12.20",
			remotePort:  9443,
			domain:      "ferry.corp.internal",
			pid:         4200,
			processName: "ferry-sync.exe",
			destKey:     "ferry.corp.internal",
			destSub:     "10.88.12.20",
			regionKey:   "Private RFC1918",
			regionSub:   "内网 / 局域网",
			regionCat:   "LAN",
			protocol:    "TLS",
			bytes:       18000,
		})
	}

	// 2. Inject high-entropy DNS query
	eng.flowSamples = append(eng.flowSamples, flowSample{
		ts:          now - 1000,
		direction:   "out",
		ifaceName:   "WLAN",
		localIP:     "192.168.1.10",
		remoteIP:    "223.5.5.5",
		remotePort:  53,
		domain:      "a9f3k2m8x7q1z4b6w9p2c5v8n3j7h1r4t6y2.tunnel.example.com",
		pid:         9900,
		processName: "weird.exe",
		destKey:     "a9f3k2m8x7q1z4b6w9p2c5v8n3j7h1r4t6y2.tunnel.example.com",
		regionCat:   "Cloud",
		protocol:    "DNS",
		bytes:       140,
	})

	egress := eng.ComputeEgressStats(300)
	if len(egress.ByInterface) < 2 {
		t.Fatalf("expected >=2 outbound interfaces, got %+v", egress.ByInterface)
	}
	if len(egress.Targets) == 0 || egress.Targets[0].Target.ID != "ferry-server" {
		t.Fatalf("expected ferry-server default target, got %+v", egress.Targets)
	}
	if egress.Targets[0].OutBytes != 8*18000 {
		t.Fatalf("expected ferry-server outBytes=%d, got %d", 8*18000, egress.Targets[0].OutBytes)
	}

	rep := eng.ComputeAnomalyReport(300)
	foundBeacon, foundNonStd, foundDNS, foundExfil := false, false, false, false
	for _, s := range rep.Signals {
		switch s.Rule {
		case "BEACON":
			foundBeacon = true
		case "NON_STD_PORT":
			foundNonStd = true
		case "DNS_ENTROPY":
			foundDNS = true
		case "EXFIL_RATIO":
			foundExfil = true
		}
	}
	if !foundBeacon || !foundNonStd || !foundDNS || !foundExfil {
		t.Fatalf("missing expected audit signals: beacon=%v nonStd=%v dns=%v exfil=%v (signals=%+v)",
			foundBeacon, foundNonStd, foundDNS, foundExfil, rep.Signals)
	}
}

func TestWatchTargetCIDRAndUpsert(t *testing.T) {
	eng := NewEngine(geo.NewResolver(false), true)
	eng.UpsertWatchTarget(model.WatchTarget{
		ID:    "ferry-server",
		Name:  "Ferry Server",
		Hosts: []string{"10.88.12.0/24", "https://ferry.example.com/"},
		Ports: []uint16{8443},
	})
	got := eng.GetWatchTargets()[0]
	if len(got.Hosts) < 2 || got.Hosts[1] != "ferry.example.com" {
		t.Fatalf("expected normalized host 'ferry.example.com', got %+v", got.Hosts)
	}
	matched := matchTarget(got, []string{"203.0.113.55"}, flowSample{
		remoteIP:   "10.88.12.99",
		remotePort: 8443,
	})
	if !matched {
		t.Fatal("expected CIDR+Port rule to match")
	}
	if !matchTarget(got, []string{"203.0.113.55"}, flowSample{remoteIP: "203.0.113.55", remotePort: 8443}) {
		t.Fatal("expected resolved target IP to match")
	}
	if matchTarget(got, nil, flowSample{remoteIP: "10.88.12.99", remotePort: 443}) {
		t.Fatal("expected mismatched port to not match")
	}
}
