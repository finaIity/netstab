package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
)

// ── formatting ────────────────────────────────────────────────────────────────

const (
	colorReset  = "\033[0m"
	colorBold   = "\033[1m"
	colorGreen  = "\033[32m"
	colorYellow = "\033[33m"
	colorRed    = "\033[31m"
	colorCyan   = "\033[36m"
	colorGray   = "\033[90m"
)

func header(title string) {
	fmt.Printf("\n%s%s── %s %s──%s\n", colorBold, colorCyan, title, colorGray, colorReset)
}

func field(label, value string) {
	fmt.Printf("  %-22s %s\n", label, value)
}

func formatSpeed(mbps float64) string {
	if mbps <= 0 {
		return colorRed + "unavailable" + colorReset
	}
	if mbps >= 1000 {
		return fmt.Sprintf("%s%.2f Gbps%s", colorGreen, mbps/1000, colorReset)
	}
	col := colorGreen
	if mbps < 10 {
		col = colorRed
	} else if mbps < 50 {
		col = colorYellow
	}
	return fmt.Sprintf("%s%.1f Mbps%s", col, mbps, colorReset)
}

func formatLatency(ms float64) string {
	col := colorGreen
	if ms > 100 {
		col = colorRed
	} else if ms > 40 {
		col = colorYellow
	}
	return fmt.Sprintf("%s%.2f ms%s", col, ms, colorReset)
}

func formatJitter(ms float64) string {
	col := colorGreen
	if ms > 20 {
		col = colorRed
	} else if ms > 8 {
		col = colorYellow
	}
	return fmt.Sprintf("%s%.2f ms%s", col, ms, colorReset)
}

func formatLoss(pct float64) string {
	col := colorGreen
	if pct > 5 {
		col = colorRed
	} else if pct > 1 {
		col = colorYellow
	}
	return fmt.Sprintf("%s%.1f%%%s", col, pct, colorReset)
}

// ── JSON output types ─────────────────────────────────────────────────────────

type jsonReport struct {
	Status    jsonStatus    `json:"status"`
	Strength  jsonStrength  `json:"strength"`
	Speed     jsonSpeed     `json:"speed"`
	Stability jsonStability `json:"stability"`
}

type jsonStatus struct {
	Online    bool   `json:"online"`
	LocalIP   string `json:"local_ip,omitempty"`
	Interface string `json:"interface,omitempty"`
	Type      string `json:"type,omitempty"`
	PublicIP  string `json:"public_ip,omitempty"`
}

type jsonStrength struct {
	SignalDBm  int    `json:"signal_dbm,omitempty"`
	SignalOK   bool   `json:"signal_ok"`
	SignalDesc string `json:"signal_desc,omitempty"`
	LinkMbps   int    `json:"link_mbps,omitempty"`
}

type jsonSpeed struct {
	DownloadMbps float64 `json:"download_mbps"`
	UploadMbps   float64 `json:"upload_mbps"`
}

type jsonStability struct {
	Sent       int     `json:"sent"`
	Received   int     `json:"received"`
	PacketLoss float64 `json:"packet_loss_pct"`
	MinMs      float64 `json:"min_ms"`
	AvgMs      float64 `json:"avg_ms"`
	MaxMs      float64 `json:"max_ms"`
	JitterMs   float64 `json:"jitter_ms"`
}

// exitCode maps results to a scriptable exit code:
//
//	0 – all clear
//	1 – offline
//	2 – packet loss > 10%
//	3 – download speed < 1 Mbps (after a successful run)
func exitCode(status statusResult, stability stabilityResult, speed speedResult) int {
	if !status.online {
		return 1
	}
	if stability.packetLoss > 10 {
		return 2
	}
	if speed.downloadMbps > 0 && speed.downloadMbps < 1 {
		return 3
	}
	return 0
}

// ── main ──────────────────────────────────────────────────────────────────────

func main() {
	thorough := flag.Bool("thorough", false, "run a longer, more accurate speed test (~20s instead of ~10s)")
	jsonOut := flag.Bool("json", false, "output results as JSON")
	useIPv6 := flag.Bool("6", false, "use IPv6 for status discovery and stability ping")
	flag.Parse()

	cfg := speedDefault
	if *thorough {
		cfg = speedThorough
	}

	// ── 1. Status ──
	status := checkStatus(*useIPv6)

	// ── 2. Strength ──
	strength := checkStrength(status.iface, status.ifaceType)

	// ── 3. Speed ──
	var speed speedResult
	if status.online {
		speed = runSpeedTest(cfg)
	}

	// ── 4. Stability ──
	var stability stabilityResult
	if status.online {
		stability = checkStability(*useIPv6)
	} else {
		stability.sent = pingCount
	}

	// ── output ──
	if *jsonOut {
		printJSON(status, strength, speed, stability)
	} else {
		printTerm(status, strength, speed, stability, *useIPv6)
	}

	os.Exit(exitCode(status, stability, speed))
}

// ── terminal output ───────────────────────────────────────────────────────────

func printTerm(status statusResult, strength strengthResult, speed speedResult, stability stabilityResult, useIPv6 bool) {
	fmt.Printf("%s%snetstab — network analyzer%s\n", colorBold, colorCyan, colorReset)
	fmt.Printf("%s%s\n", colorGray, strings.Repeat("─", 40)+colorReset)

	// 1. Status
	header("1. Connection Status")
	if !status.online {
		field("Status:", colorRed+"OFFLINE"+colorReset)
		fmt.Println()
		return
	}
	field("Status:", colorGreen+"Online"+colorReset)
	if status.iface != "" {
		field("Interface:", fmt.Sprintf("%s (%s)", status.iface, status.ifaceType))
	}
	if status.localIP != nil {
		field("Local IP:", status.localIP.String())
	}
	if status.publicIP != "" {
		field("Public IP:", status.publicIP)
	}

	// 2. Strength
	header("2. Connection Strength")
	switch status.ifaceType {
	case "wifi":
		if strength.signalOK {
			col := colorGreen
			if strength.signalDBm < -70 {
				col = colorRed
			} else if strength.signalDBm < -60 {
				col = colorYellow
			}
			field("Signal:", fmt.Sprintf("%s%d dBm%s (%s)", col, strength.signalDBm, colorReset, strength.signalDesc))
		} else {
			field("Signal:", colorGray+"unavailable (try running as root)"+colorReset)
		}
	case "ethernet":
		if strength.linkMbps > 0 {
			field("Link speed:", formatSpeed(float64(strength.linkMbps)))
		} else {
			field("Link speed:", colorGray+"unavailable (ethtool not found or no permission)"+colorReset)
		}
	default:
		field("Strength:", colorGray+"unavailable"+colorReset)
	}

	// 3. Speed
	header("3. Speed Test")
	fmt.Printf("  %sUsing speed.cloudflare.com%s\n", colorGray, colorReset)
	field("Download:", formatSpeed(speed.downloadMbps))
	field("Upload:", formatSpeed(speed.uploadMbps))

	// 4. Stability
	header("4. Stability")
	target := pingTarget
	if useIPv6 {
		target = pingTargetV6
	}
	fmt.Printf("  %sPinging %s × %d%s\n", colorGray, target, pingCount, colorReset)
	field("Packets sent/recv:", fmt.Sprintf("%d / %d", stability.sent, stability.received))
	field("Packet loss:", formatLoss(stability.packetLoss))
	if stability.received > 0 {
		field("Latency (min):", formatLatency(stability.minMs))
		field("Latency (avg):", formatLatency(stability.avgMs))
		field("Latency (max):", formatLatency(stability.maxMs))
		field("Jitter:", formatJitter(stability.jitterMs))
	}

	fmt.Printf("\n%s%s\n\n", colorGray, strings.Repeat("─", 40)+colorReset)
}

// ── JSON output ───────────────────────────────────────────────────────────────

func printJSON(status statusResult, strength strengthResult, speed speedResult, stability stabilityResult) {
	r := jsonReport{
		Status: jsonStatus{
			Online:   status.online,
			Type:     status.ifaceType,
			PublicIP: status.publicIP,
		},
		Strength: jsonStrength{
			SignalOK:   strength.signalOK,
			SignalDBm:  strength.signalDBm,
			SignalDesc: strength.signalDesc,
			LinkMbps:   strength.linkMbps,
		},
		Speed: jsonSpeed{
			DownloadMbps: speed.downloadMbps,
			UploadMbps:   speed.uploadMbps,
		},
		Stability: jsonStability{
			Sent:       stability.sent,
			Received:   stability.received,
			PacketLoss: stability.packetLoss,
			MinMs:      stability.minMs,
			AvgMs:      stability.avgMs,
			MaxMs:      stability.maxMs,
			JitterMs:   stability.jitterMs,
		},
	}
	if status.localIP != nil {
		r.Status.LocalIP = status.localIP.String()
	}
	if status.iface != "" {
		r.Status.Interface = status.iface
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.Encode(r) //nolint:errcheck
}
