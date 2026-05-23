// cli is the original netstab terminal experience, preserved and updated
// to call the shared core package instead of inlining all the logic.
package main

import (
	"flag"
	"fmt"
	"netstab/core"
	"os"
	"strings"
)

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

func main() {
	thorough := flag.Bool("thorough", false, "run a longer speed test (~20s)")
	trace    := flag.Bool("trace", false, "run a traceroute to 1.1.1.1")
	scan     := flag.String("scan", "", "host to port-scan (e.g. --scan 192.168.1.1)")
	flag.Parse()

	cfg := core.SpeedDefault
	if *thorough {
		cfg = core.SpeedThorough
	}

	fmt.Printf("%s%snetstab — network analyzer%s\n", colorBold, colorCyan, colorReset)
	fmt.Printf("%s%s\n", colorGray, strings.Repeat("─", 40)+colorReset)

	header("1. Connection Status")
	status := core.CheckStatus()
	if !status.Online {
		field("Status:", colorRed+"OFFLINE"+colorReset)
		fmt.Println()
		os.Exit(1)
	}
	field("Status:", colorGreen+"Online"+colorReset)
	if status.Iface != "" {
		field("Interface:", fmt.Sprintf("%s (%s)", status.Iface, status.IfaceType))
	}
	if status.LocalIP != "" {
		field("Local IP:", status.LocalIP)
	}
	if status.PublicIP != "" {
		field("Public IP:", status.PublicIP)
	}

	header("2. Connection Strength")
	strength := core.CheckStrength(status.Iface, status.IfaceType)
	switch status.IfaceType {
	case "wifi":
		if strength.SignalOK {
			col := colorGreen
			if strength.SignalDBm < -70 {
				col = colorRed
			} else if strength.SignalDBm < -60 {
				col = colorYellow
			}
			field("Signal:", fmt.Sprintf("%s%d dBm%s (%s)", col, strength.SignalDBm, colorReset, strength.SignalDesc))
		} else {
			field("Signal:", colorGray+"unavailable (try running as root)"+colorReset)
		}
	case "ethernet":
		if strength.LinkMbps > 0 {
			field("Link speed:", formatSpeed(float64(strength.LinkMbps)))
		} else {
			field("Link speed:", colorGray+"unavailable"+colorReset)
		}
	default:
		field("Strength:", colorGray+"unavailable"+colorReset)
	}

	header("3. Speed Test")
	fmt.Printf("  %sUsing speed.cloudflare.com%s\n", colorGray, colorReset)
	speed := core.RunSpeedTest(cfg, func(stage string) {
		fmt.Printf("  Measuring %s", stage)
	})
	fmt.Println()
	field("Download:", formatSpeed(speed.DownloadMbps))
	field("Upload:", formatSpeed(speed.UploadMbps))

	header("4. Stability")
	fmt.Printf("  %sPinging %s × %d%s\n", colorGray, core.PingTarget, core.PingCount, colorReset)
	stability := core.CheckStability()
	field("Packets sent/recv:", fmt.Sprintf("%d / %d", stability.Sent, stability.Received))
	field("Packet loss:", formatLoss(stability.PacketLoss))
	if stability.Received > 0 {
		field("Latency (min):", formatLatency(stability.MinMs))
		field("Latency (avg):", formatLatency(stability.AvgMs))
		field("Latency (max):", formatLatency(stability.MaxMs))
		field("Jitter:", formatJitter(stability.JitterMs))
	}

	if *trace {
		header("5. Traceroute → 1.1.1.1")
		hops, err := core.Traceroute("1.1.1.1", 30)
		if err != nil {
			fmt.Printf("  %serror: %v%s\n", colorRed, err, colorReset)
		} else {
			for _, h := range hops {
				if h.Timeout {
					fmt.Printf("  %2d  %s*%s\n", h.TTL, colorGray, colorReset)
				} else {
					fmt.Printf("  %2d  %-20s  %s\n", h.TTL, h.Address, formatLatency(h.RTTms))
				}
			}
		}
	}

	if *scan != "" {
		header(fmt.Sprintf("6. Port Scan → %s", *scan))
		res, err := core.ScanPorts(*scan, nil, 150, 0)
		if err != nil {
			fmt.Printf("  %serror: %v%s\n", colorRed, err, colorReset)
		} else if len(res.OpenPorts) == 0 {
			fmt.Printf("  %sNo open ports found on common list%s\n", colorGray, colorReset)
		} else {
			for _, p := range res.OpenPorts {
				fmt.Printf("  %s%d%s/tcp  open  %s\n", colorGreen, p.Port, colorReset, p.Service)
			}
			fmt.Printf("  %sScanned %d ports in %.0f ms%s\n", colorGray, res.Scanned, res.DurationMs, colorReset)
		}
	}

	fmt.Printf("\n%s%s\n\n", colorGray, strings.Repeat("─", 40)+colorReset)
}
