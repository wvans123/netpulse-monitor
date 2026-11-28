package main

import (
	"embed"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"netpulse/internal/capture"
	"netpulse/internal/geo"
	"netpulse/internal/metrics"
	"netpulse/internal/server"
)

//go:embed all:web
var embeddedWeb embed.FS

func main() {
	host := flag.String("host", "127.0.0.1", "HTTP listen host")
	port := flag.Int("port", 8765, "HTTP listen port")
	demo := flag.Bool("demo", false, "Run with realistic simulated Windows telemetry & packets (for preview/testing)")
	noBrowser := flag.Bool("no-browser", false, "Do not automatically open the web browser")
	captureMode := flag.String("capture", "", "Preferred capture engine: '' (auto), 'raw', or 'tshark'")
	iface := flag.String("iface", "all", "Network interface name or 'all'")
	onlineGeo := flag.Bool("online-geo", false, "Enable online IP geolocation lookups via ip-api.com (offline CIDR/cloud DB always active)")
	flag.Parse()

	webSub, err := fs.Sub(embeddedWeb, "web")
	if err != nil {
		log.Fatalf("failed to mount embedded web assets: %v", err)
	}

	geoRes := geo.NewResolver(*onlineGeo)
	eng := capture.NewEngine(geoRes, *demo)
	col := metrics.NewCollector(*demo)
	col.SetNetworkProvider(eng.GetNetworkSummary)

	addr := fmt.Sprintf("%s:%d", *host, *port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		// Automatically try next few ports if default 8765 is occupied
		for p := *port + 1; p <= *port+15; p++ {
			addr = fmt.Sprintf("%s:%d", *host, p)
			ln, err = net.Listen("tcp", addr)
			if err == nil {
				*port = p
				break
			}
		}
		if err != nil {
			log.Fatalf("无法监听本地端口 %s: %v", addr, err)
		}
	}

	eng.SetSelfPort(uint16(*port))
	eng.Start(*captureMode, *iface)
	col.Start()

	var httpServer *http.Server
	doShutdown := func() {
		fmt.Println("\n正在安全退出 NetPulse...")
		eng.Stop()
		col.Stop()
		if httpServer != nil {
			_ = httpServer.Close()
		}
	}

	srv := server.New(col, eng, webSub, doShutdown)
	httpServer = &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	url := fmt.Sprintf("http://%s", addr)
	status := eng.GetStatus()

	fmt.Println("============================================================")
	fmt.Println("  NetPulse · 本机流量流向 & 硬件负载实时可视化监控台")
	fmt.Println("============================================================")
	fmt.Printf("  访问地址:  %s\n", url)
	fmt.Printf("  运行环境:  %s / %s (管理员权限: %v)\n", runtime.GOOS, runtime.GOARCH, status.IsAdmin)
	fmt.Printf("  抓包引擎:  %s\n", status.ModeLabel)
	fmt.Printf("  监听网卡:  %s\n", status.ActiveInterface)
	if status.Hint != "" {
		fmt.Printf("  提示信息:  %s\n", status.Hint)
	}
	fmt.Println("  可在网页右上角点击「退出」或在此按 Ctrl+C 停止服务")
	fmt.Println("============================================================")

	if !*noBrowser {
		go func() {
			time.Sleep(450 * time.Millisecond)
			openBrowser(url)
		}()
	}

	// Graceful shutdown on Ctrl+C
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		doShutdown()
	}()

	if err := httpServer.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Fatalf("HTTP server error: %v", err)
	}
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}
