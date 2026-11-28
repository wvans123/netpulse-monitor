package server

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"time"

	"netpulse/internal/capture"
	"netpulse/internal/metrics"
	"netpulse/internal/model"
	"netpulse/internal/parser"
)

type Server struct {
	collector  *metrics.Collector
	engine     *capture.Engine
	webFS      fs.FS
	mux        *http.ServeMux
	shutdownFn func()
}

func New(collector *metrics.Collector, engine *capture.Engine, webFS fs.FS, shutdownFn func()) *Server {
	s := &Server{
		collector:  collector,
		engine:     engine,
		webFS:      webFS,
		mux:        http.NewServeMux(),
		shutdownFn: shutdownFn,
	}
	s.routes()
	return s
}

func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) routes() {
	s.mux.HandleFunc("/api/status", s.handleStatus)
	s.mux.HandleFunc("/api/metrics/history", s.handleMetricsHistory)
	s.mux.HandleFunc("/api/flow", s.handleFlow)
	s.mux.HandleFunc("/api/egress", s.handleEgress)
	s.mux.HandleFunc("/api/anomalies", s.handleAnomalies)
	s.mux.HandleFunc("/api/targets", s.handleTargets)
	s.mux.HandleFunc("/api/targets/quick-ferry", s.handleQuickFerry)
	s.mux.HandleFunc("/api/targets/", s.handleTargetByID)
	s.mux.HandleFunc("/api/shutdown", s.handleShutdown)
	s.mux.HandleFunc("/api/packets", s.handlePackets)
	s.mux.HandleFunc("/api/packets/", s.handlePacketDetail)
	s.mux.HandleFunc("/api/stream", s.handleSSE)
	s.mux.HandleFunc("/api/capture/pause", s.handlePause)
	s.mux.HandleFunc("/api/capture/resume", s.handleResume)
	s.mux.HandleFunc("/api/capture/clear", s.handleClear)
	s.mux.HandleFunc("/api/capture/interface", s.handleSwitchInterface)
	s.mux.HandleFunc("/api/settings", s.handleSettings)
	s.mux.HandleFunc("/api/export/pcap", s.handleExportPCAP)
	s.mux.HandleFunc("/api/export/json", s.handleExportJSON)

	// Static embedded Web UI
	fileServer := http.FileServer(http.FS(s.webFS))
	s.mux.Handle("/", fileServer)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{
		"capture": s.engine.GetStatus(),
		"system":  s.collector.Latest(),
	})
}

func (s *Server) handleMetricsHistory(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.collector.History())
}

func (s *Server) handleFlow(w http.ResponseWriter, r *http.Request) {
	dir := r.URL.Query().Get("direction")
	if dir == "" {
		dir = "out"
	}
	winSec, _ := strconv.Atoi(r.URL.Query().Get("window"))
	if winSec <= 0 {
		winSec = 60
	}
	writeJSON(w, s.engine.GetFlowGraph(dir, winSec))
}

func (s *Server) handleEgress(w http.ResponseWriter, r *http.Request) {
	winSec, _ := strconv.Atoi(r.URL.Query().Get("window"))
	if winSec <= 0 {
		winSec = 300
	}
	writeJSON(w, s.engine.ComputeEgressStats(winSec))
}

func (s *Server) handleAnomalies(w http.ResponseWriter, r *http.Request) {
	winSec, _ := strconv.Atoi(r.URL.Query().Get("window"))
	if winSec <= 0 {
		winSec = 300
	}
	writeJSON(w, s.engine.ComputeAnomalyReport(winSec))
}

func (s *Server) handleTargets(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, s.engine.GetWatchTargets())
	case http.MethodPost:
		var t model.WatchTarget
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			http.Error(w, "invalid target json", http.StatusBadRequest)
			return
		}
		writeJSON(w, s.engine.UpsertWatchTarget(t))
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleTargetByID(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/targets/")
	if id == "" {
		http.Error(w, "missing target id", http.StatusBadRequest)
		return
	}
	if r.Method == http.MethodDelete {
		writeJSON(w, s.engine.DeleteWatchTarget(id))
		return
	}
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

func (s *Server) handleQuickFerry(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Host string `json:"host"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	writeJSON(w, s.engine.QuickMarkFerryHost(req.Host))
}

func (s *Server) handleShutdown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "message": "shutting down"})
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}
	if s.shutdownFn != nil {
		go func() {
			time.Sleep(180 * time.Millisecond)
			s.shutdownFn()
		}()
	}
}

func (s *Server) handlePackets(w http.ResponseWriter, r *http.Request) {
	q := parseFilterQuery(r)
	writeJSON(w, s.engine.QueryPackets(q))
}

func (s *Server) handlePacketDetail(w http.ResponseWriter, r *http.Request) {
	idStr := strings.TrimPrefix(r.URL.Path, "/api/packets/")
	id, err := strconv.ParseUint(idStr, 10, 64)
	if err != nil {
		http.Error(w, "invalid packet id", http.StatusBadRequest)
		return
	}
	detail, ok := s.engine.GetPacketDetail(id)
	if !ok {
		http.Error(w, "packet not found (may have been evicted from ring buffer)", http.StatusNotFound)
		return
	}
	writeJSON(w, detail)
}

func (s *Server) handlePause(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.engine.SetPaused(true)
	writeJSON(w, s.engine.GetStatus())
}

func (s *Server) handleResume(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.engine.SetPaused(false)
	writeJSON(w, s.engine.GetStatus())
}

func (s *Server) handleClear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.engine.Clear()
	writeJSON(w, s.engine.GetStatus())
}

func (s *Server) handleSwitchInterface(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Interface string `json:"interface"`
		Mode      string `json:"mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	s.engine.SwitchInterface(req.Interface, req.Mode)
	writeJSON(w, s.engine.GetStatus())
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req model.AppSettings
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	s.engine.UpdateSettings(req)
	writeJSON(w, s.engine.GetStatus())
}

func (s *Server) handleExportPCAP(w http.ResponseWriter, r *http.Request) {
	q := parseFilterQuery(r)
	pkts := s.engine.GetExportPackets(q)
	filename := fmt.Sprintf("netpulse-%s.pcap", time.Now().Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	_ = parser.WritePCAP(w, pkts)
}

func (s *Server) handleExportJSON(w http.ResponseWriter, r *http.Request) {
	q := parseFilterQuery(r)
	pkts := s.engine.GetExportPackets(q)
	filename := fmt.Sprintf("netpulse-%s.json", time.Now().Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(pkts)
}

func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	metricsCh := s.collector.Subscribe()
	defer s.collector.Unsubscribe(metricsCh)

	pktCh := s.engine.Subscribe()
	defer s.engine.Unsubscribe(pktCh)

	sendEvent := func(name string, payload any) bool {
		b, err := json.Marshal(payload)
		if err != nil {
			return true
		}
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", name, b); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}

	// Initial push immediately on connect
	if !sendEvent("status", s.engine.GetStatus()) {
		return
	}
	if !sendEvent("metrics", s.collector.Latest()) {
		return
	}

	batchTicker := time.NewTicker(220 * time.Millisecond)
	statusTicker := time.NewTicker(4 * time.Second)
	defer batchTicker.Stop()
	defer statusTicker.Stop()

	var pktBatch []model.PacketEvent

	for {
		select {
		case <-r.Context().Done():
			return
		case snap := <-metricsCh:
			if !sendEvent("metrics", snap) {
				return
			}
		case pkt := <-pktCh:
			if len(pktBatch) < 80 {
				pktBatch = append(pktBatch, pkt)
			}
		case <-batchTicker.C:
			if len(pktBatch) > 0 {
				if !sendEvent("packets", pktBatch) {
					return
				}
				pktBatch = pktBatch[:0]
			}
		case <-statusTicker.C:
			if !sendEvent("status", s.engine.GetStatus()) {
				return
			}
		}
	}
}

func parseFilterQuery(r *http.Request) capture.FilterQuery {
	q := r.URL.Query()
	pid, _ := strconv.Atoi(q.Get("pid"))
	minSize, _ := strconv.Atoi(q.Get("minSize"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	return capture.FilterQuery{
		Direction: q.Get("direction"),
		Protocol:  q.Get("protocol"),
		Search:    q.Get("search"),
		Process:   q.Get("process"),
		PID:       int32(pid),
		MinSize:   minSize,
		Limit:     limit,
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}
