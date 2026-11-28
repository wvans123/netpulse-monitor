package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"netpulse/internal/capture"
	"netpulse/internal/geo"
	"netpulse/internal/metrics"
	"netpulse/internal/model"
)

func TestDemoEndpointsEndToEnd(t *testing.T) {
	geoRes := geo.NewResolver(false)
	eng := capture.NewEngine(geoRes, true)
	col := metrics.NewCollector(true)
	col.SetNetworkProvider(eng.GetNetworkSummary)

	eng.Start("", "all")
	defer eng.Stop()
	col.Start()
	defer col.Stop()

	time.Sleep(150 * time.Millisecond)

	webFS := fstest.MapFS{
		"index.html": {Data: []byte("<html><body>NetPulse</body></html>")},
	}
	srv := New(col, eng, webFS, nil)
	h := srv.Handler()

	doGet := func(target string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. /api/status
	rec := doGet("/api/status")
	if rec.Code != 200 {
		t.Fatalf("/api/status status=%d", rec.Code)
	}
	var stBody struct {
		Capture model.CaptureStatus  `json:"capture"`
		System  model.SystemSnapshot `json:"system"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &stBody); err != nil {
		t.Fatalf("decode status failed: %v", err)
	}
	if stBody.Capture.Mode != "demo" || stBody.System.CPUUsage <= 0 {
		t.Fatalf("unexpected status payload: mode=%s cpu=%.1f", stBody.Capture.Mode, stBody.System.CPUUsage)
	}

	// 2. /api/packets
	rec = doGet("/api/packets?direction=out&limit=20")
	if rec.Code != 200 {
		t.Fatalf("/api/packets status=%d", rec.Code)
	}
	var pkts []model.PacketEvent
	if err := json.Unmarshal(rec.Body.Bytes(), &pkts); err != nil {
		t.Fatalf("decode packets failed: %v", err)
	}
	if len(pkts) == 0 {
		t.Fatal("expected demo outbound packets, got 0")
	}

	// 3. /api/packets/{id}
	rec = doGet("/api/packets/" + jsonNumber(pkts[0].ID))
	if rec.Code != 200 {
		t.Fatalf("/api/packets/{id} status=%d", rec.Code)
	}
	var detail model.PacketDetail
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
		t.Fatalf("decode detail failed: %v", err)
	}
	if detail.ID != pkts[0].ID || len(detail.PayloadHex) == 0 {
		t.Fatalf("unexpected detail: id=%d hexLines=%d", detail.ID, len(detail.PayloadHex))
	}

	// 4. /api/flow
	rec = doGet("/api/flow?direction=out&window=60")
	if rec.Code != 200 {
		t.Fatalf("/api/flow status=%d", rec.Code)
	}
	var fg model.FlowGraph
	if err := json.Unmarshal(rec.Body.Bytes(), &fg); err != nil {
		t.Fatalf("decode flow failed: %v", err)
	}
	if len(fg.Processes) == 0 || len(fg.Destinations) == 0 || len(fg.ProcToDest) == 0 {
		t.Fatalf("expected non-empty flow graph: %+v", fg)
	}

	// 5. /api/export/pcap
	rec = doGet("/api/export/pcap?direction=out")
	if rec.Code != 200 {
		t.Fatalf("/api/export/pcap status=%d", rec.Code)
	}
	buf := rec.Body.Bytes()
	if len(buf) < 40 || buf[0] != 0xd4 || buf[1] != 0xc3 || buf[2] != 0xb2 || buf[3] != 0xa1 {
		t.Fatalf("invalid pcap header bytes: %x", buf[:min(len(buf), 24)])
	}

	// 6. /api/egress & /api/anomalies & /api/targets
	rec = doGet("/api/egress?window=300")
	if rec.Code != 200 {
		t.Fatalf("/api/egress status=%d", rec.Code)
	}
	var eg model.EgressStats
	if err := json.Unmarshal(rec.Body.Bytes(), &eg); err != nil {
		t.Fatalf("decode egress failed: %v", err)
	}
	if len(eg.ByInterface) == 0 || len(eg.ByPort) == 0 || len(eg.Targets) == 0 {
		t.Fatalf("expected non-empty egress stats: ifaces=%d ports=%d targets=%d", len(eg.ByInterface), len(eg.ByPort), len(eg.Targets))
	}

	rec = doGet("/api/anomalies?window=300")
	if rec.Code != 200 {
		t.Fatalf("/api/anomalies status=%d", rec.Code)
	}
	var rep model.AnomalyReport
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatalf("decode anomalies failed: %v", err)
	}
	if rep.CheckedFlows == 0 || len(rep.Signals) == 0 {
		t.Fatalf("expected demo anomaly audit signals: checked=%d signals=%d", rep.CheckedFlows, len(rep.Signals))
	}

	// 7. /api/targets/quick-ferry & /api/shutdown
	reqQF := httptest.NewRequest(http.MethodPost, "/api/targets/quick-ferry", strings.NewReader(`{"host":"10.99.88.77:8443"}`))
	recQF := httptest.NewRecorder()
	h.ServeHTTP(recQF, reqQF)
	if recQF.Code != 200 || !strings.Contains(recQF.Body.String(), "10.99.88.77") {
		t.Fatalf("quick-ferry failed: code=%d body=%s", recQF.Code, recQF.Body.String())
	}

	// 8. Pause / Resume / Shutdown POST
	for _, path := range []string{"/api/capture/pause", "/api/capture/resume", "/api/shutdown"} {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		r := httptest.NewRecorder()
		h.ServeHTTP(r, req)
		if r.Code != 200 {
			t.Fatalf("POST %s failed: %d", path, r.Code)
		}
	}
}

func jsonNumber(v uint64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
