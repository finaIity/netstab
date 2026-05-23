// Package core is the netstab network engine.
// It exposes all diagnostic primitives as plain Go functions so they can be
// called both from the CLI entry-point and from the Tauri JSON-RPC sidecar.
package core

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ── constants ────────────────────────────────────────────────────────────────

const (
	PingTarget   = "1.1.1.1"
	PingCount    = 10
	PingDeadline = 3 * time.Second
	PingInterval = 50 * time.Millisecond
	BufferSize   = 1500
	CfBase       = "https://speed.cloudflare.com"
	HTTPTimeout  = 30 * time.Second

	// systemPATH prevents CWE-426 (Untrusted Search Path / PATH hijacking).
	systemPATH = "/usr/sbin:/usr/bin:/sbin:/bin"
)

func lookupTool(name string) string {
	orig := os.Getenv("PATH")
	os.Setenv("PATH", systemPATH) //nolint:errcheck
	resolved, err := exec.LookPath(name)
	os.Setenv("PATH", orig) //nolint:errcheck
	if err != nil || !strings.HasPrefix(resolved, "/") {
		return name
	}
	return resolved
}

// ── result types ─────────────────────────────────────────────────────────────

type StatusResult struct {
	Online    bool   `json:"online"`
	LocalIP   string `json:"local_ip"`
	Iface     string `json:"iface"`
	IfaceType string `json:"iface_type"` // "wifi" | "ethernet" | "unknown"
	PublicIP  string `json:"public_ip"`
}

type StrengthResult struct {
	SignalDBm  int    `json:"signal_dbm"`
	SignalOK   bool   `json:"signal_ok"`
	LinkMbps   int    `json:"link_mbps"`
	SignalDesc string `json:"signal_desc"`
}

type SpeedConfig struct {
	DlSamples int
	UlSamples int
	DlBytes   int
	UlBytes   int
}

var (
	SpeedDefault  = SpeedConfig{DlSamples: 5, UlSamples: 5, DlBytes: 10_000_000, UlBytes: 10_000_000}
	SpeedThorough = SpeedConfig{DlSamples: 8, UlSamples: 6, DlBytes: 25_000_000, UlBytes: 25_000_000}
)

type SpeedResult struct {
	DownloadMbps float64 `json:"download_mbps"`
	UploadMbps   float64 `json:"upload_mbps"`
}

type StabilityResult struct {
	Sent       int     `json:"sent"`
	Received   int     `json:"received"`
	PacketLoss float64 `json:"packet_loss"`
	MinMs      float64 `json:"min_ms"`
	AvgMs      float64 `json:"avg_ms"`
	MaxMs      float64 `json:"max_ms"`
	JitterMs   float64 `json:"jitter_ms"`
	// RTTs is the raw per-ping round-trip times in ms, used for live charting.
	RTTs []float64 `json:"rtts"`
}

// ── 1. Connection status ──────────────────────────────────────────────────────

func CheckStatus() StatusResult {
	r := StatusResult{}

	conn, err := net.Dial("udp", "1.1.1.1:80")
	if err != nil {
		return r
	}
	defer conn.Close()

	localAddr := conn.LocalAddr().(*net.UDPAddr)
	r.LocalIP = localAddr.IP.String()
	r.Online = true

	ifaces, err := net.Interfaces()
	if err != nil {
		return r
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip != nil && ip.Equal(localAddr.IP) {
				r.Iface = iface.Name
				r.IfaceType = ifaceType(iface.Name)
			}
		}
	}

	r.PublicIP = fetchPublicIP()
	return r
}

func ifaceType(name string) string {
	name = strings.ToLower(name)
	switch {
	case strings.HasPrefix(name, "wl") || strings.HasPrefix(name, "wlan") || strings.HasPrefix(name, "wifi"):
		return "wifi"
	case strings.HasPrefix(name, "eth") || strings.HasPrefix(name, "en") ||
		strings.HasPrefix(name, "eno") || strings.HasPrefix(name, "enp") || strings.HasPrefix(name, "ens"):
		return "ethernet"
	default:
		return "unknown"
	}
}

func fetchPublicIP() string {
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("https://1.1.1.1/cdn-cgi/trace")
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(line, "ip=") {
			return strings.TrimPrefix(line, "ip=")
		}
	}
	return ""
}

// ── 2. Connection strength ────────────────────────────────────────────────────

func CheckStrength(iface, ifaceType string) StrengthResult {
	r := StrengthResult{}
	if isWSL() {
		dbm, signalOK, signalDesc, linkMbps := strengthWindows()
		r.SignalDBm = dbm
		r.SignalOK = signalOK
		r.SignalDesc = signalDesc
		r.LinkMbps = linkMbps
		return r
	}
	if iface == "" {
		return r
	}
	switch ifaceType {
	case "wifi":
		r.SignalDBm, r.SignalOK, r.SignalDesc = wifiSignal(iface)
	case "ethernet":
		r.LinkMbps = ethernetSpeed(iface)
	}
	return r
}

func wifiSignal(iface string) (int, bool, string) {
	if isWSL() {
		dbm, ok, desc, _ := strengthWindows()
		return dbm, ok, desc
	}
	out, err := exec.Command(lookupTool("iw"), "dev", iface, "link").Output()
	if err != nil {
		return 0, false, "unavailable"
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "signal:") {
			continue
		}
		val := strings.TrimSpace(strings.TrimPrefix(line, "signal:"))
		val = strings.TrimSuffix(val, " dBm")
		dbm, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			continue
		}
		return dbm, true, signalQuality(dbm)
	}
	return 0, false, "unavailable"
}

func isWSL() bool {
	out, err := exec.Command("uname", "-r").Output()
	if err != nil {
		return false
	}
	return strings.Contains(strings.ToLower(string(out)), "microsoft")
}

func strengthWindows() (int, bool, string, int) {
	// Try WiFi first
	out, err := exec.Command("powershell.exe", "-Command",
		"netsh wlan show interfaces | Select-String 'Signal'").Output()
	if err == nil && len(out) > 0 {
		for _, line := range strings.Split(string(out), "\n") {
			line = strings.TrimSpace(line)
			if !strings.Contains(line, ":") {
				continue
			}
			parts := strings.SplitN(line, ":", 2)
			val := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(parts[1]), "%"))
			pct, err := strconv.Atoi(val)
			if err == nil {
				dbm := -90 + (pct * 60 / 100)
				return dbm, true, signalQuality(dbm), 0
			}
		}
	}

	// Fall back to ethernet — find first non-virtual Up adapter
	out, err = exec.Command("powershell.exe", "-Command",
		`Get-NetAdapter | Where-Object {$_.Status -eq 'Up' -and $_.Name -notmatch 'VMware|vEthernet|Loopback'} | Select-Object -First 1 -ExpandProperty LinkSpeed`).Output()
	if err == nil && len(out) > 0 {
		val := strings.TrimSpace(string(out))
		// Format is "1 Gbps" or "100 Mbps"
		parts := strings.Fields(val)
		if len(parts) >= 2 {
			speed, err := strconv.Atoi(parts[0])
			if err == nil {
				if strings.Contains(parts[1], "Gbps") {
					return 0, false, "", speed * 1000
				}
				return 0, false, "", speed
			}
		}
	}
	return 0, false, "unavailable", 0
}

func signalQuality(dbm int) string {
	switch {
	case dbm >= -50:
		return "Excellent"
	case dbm >= -60:
		return "Good"
	case dbm >= -70:
		return "Fair"
	case dbm >= -80:
		return "Poor"
	default:
		return "Very Poor"
	}
}

func ethernetSpeed(iface string) int {
	out, err := exec.Command(lookupTool("ethtool"), iface).Output()
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Speed:") {
			val := strings.TrimSpace(strings.TrimPrefix(line, "Speed:"))
			val = strings.TrimSuffix(val, "Mb/s")
			mbps, err := strconv.Atoi(strings.TrimSpace(val))
			if err != nil {
				return 0
			}
			return mbps
		}
	}
	return 0
}

// ── 3. Speed test ─────────────────────────────────────────────────────────────

type speedMeasurement struct {
	bytes    int64
	duration time.Duration
}

func (m speedMeasurement) mbps() float64 {
	if m.duration == 0 {
		return 0
	}
	return float64(m.bytes) * 8 / m.duration.Seconds() / 1e6
}

func RunSpeedTest(cfg SpeedConfig, progress func(stage string)) SpeedResult {
	if progress != nil {
		progress("download")
	}
	dlMbps := measureDownload(cfg)
	if progress != nil {
		progress("upload")
	}
	ulMbps := measureUpload(cfg)
	return SpeedResult{DownloadMbps: dlMbps, UploadMbps: ulMbps}
}

func measureDownload(cfg SpeedConfig) float64 {
	client := &http.Client{Timeout: HTTPTimeout}
	var samples []float64
	for i := 0; i < cfg.DlSamples; i++ {
		url := fmt.Sprintf("%s/__down?bytes=%d", CfBase, cfg.DlBytes)
		start := time.Now()
		resp, err := client.Get(url)
		if err != nil {
			continue
		}
		n, err := io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if err != nil || n == 0 {
			continue
		}
		samples = append(samples, speedMeasurement{bytes: n, duration: time.Since(start)}.mbps())
	}
	return medianFloat(trimLowest(samples))
}

func measureUpload(cfg SpeedConfig) float64 {
	client := &http.Client{Timeout: HTTPTimeout}
	var samples []float64
	for i := 0; i < cfg.UlSamples; i++ {
		payload := make([]byte, cfg.UlBytes)
		start := time.Now()
		resp, err := client.Post(fmt.Sprintf("%s/__up", CfBase), "application/octet-stream", bytes.NewReader(payload))
		if err != nil {
			continue
		}
		io.Copy(io.Discard, resp.Body) //nolint:errcheck
		resp.Body.Close()
		samples = append(samples, speedMeasurement{bytes: int64(cfg.UlBytes), duration: time.Since(start)}.mbps())
	}
	return medianFloat(trimLowest(samples))
}

func trimLowest(vals []float64) []float64 {
	if len(vals) < 2 {
		return vals
	}
	minIdx := 0
	for i, v := range vals {
		if v < vals[minIdx] {
			minIdx = i
		}
	}
	out := make([]float64, 0, len(vals)-1)
	for i, v := range vals {
		if i != minIdx {
			out = append(out, v)
		}
	}
	return out
}

func medianFloat(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	sorted := make([]float64, len(vals))
	copy(sorted, vals)
	sort.Float64s(sorted)
	mid := len(sorted) / 2
	if len(sorted)%2 == 0 {
		return (sorted[mid-1] + sorted[mid]) / 2
	}
	return sorted[mid]
}

// ── 4. Stability ──────────────────────────────────────────────────────────────
func CheckStability() StabilityResult {
	r := StabilityResult{Sent: PingCount}

	out, err := exec.Command(lookupTool("ping"), "-c", strconv.Itoa(PingCount), "-i", "0.2", PingTarget).Output()
	if err != nil {
		return r
	}

	var rtts []float64
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.Contains(line, "time=") {
			continue
		}
		parts := strings.Split(line, "time=")
		if len(parts) < 2 {
			continue
		}
		val := strings.Fields(parts[1])[0]
		ms, err := strconv.ParseFloat(val, 64)
		if err != nil {
			continue
		}
		rtts = append(rtts, ms)
	}

	r.RTTs = rtts
	r.Received = len(rtts)
	r.PacketLoss = float64(r.Sent-r.Received) / float64(r.Sent) * 100

	if len(rtts) == 0 {
		return r
	}

	var sum float64
	r.MinMs = rtts[0]
	r.MaxMs = rtts[0]
	for _, rtt := range rtts {
		sum += rtt
		if rtt < r.MinMs {
			r.MinMs = rtt
		}
		if rtt > r.MaxMs {
			r.MaxMs = rtt
		}
	}
	r.AvgMs = sum / float64(len(rtts))

	if len(rtts) > 1 {
		var jSum float64
		for i := 1; i < len(rtts); i++ {
			jSum += math.Abs(rtts[i] - rtts[i-1])
		}
		r.JitterMs = jSum / float64(len(rtts)-1)
	}

	return r
}
