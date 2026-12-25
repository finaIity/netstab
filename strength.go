package main

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// ── 2. Connection strength ────────────────────────────────────────────────────

const systemPATH = "/usr/sbin:/usr/bin:/sbin:/bin"

func checkStrength(iface, ifaceType string) strengthResult {
	r := strengthResult{}
	if iface == "" {
		return r
	}
	switch ifaceType {
	case "wifi":
		r.signalDBm, r.signalOK, r.signalDesc = wifiSignal(iface)
	case "ethernet":
		r.linkMbps = ethernetSpeed(iface)
	}
	return r
}

// lookupTool resolves the absolute path of an external binary using only the
// fixed systemPATH, then verifies the result is an absolute path. It returns
// the name unchanged (falling back to Go's standard PATH search) if the binary
// is not found in systemPATH, so the caller can still surface a meaningful
// "command not found" error.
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

// wifiSignal reads signal strength via `iw dev <iface> link`.
func wifiSignal(iface string) (int, bool, string) {
	out, err := exec.Command(lookupTool("iw"), "dev", iface, "link").Output()
	if err != nil {
		return 0, false, "unavailable"
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "signal:") {
			continue
		}
		val := strings.TrimPrefix(line, "signal:")
		val = strings.TrimSpace(val)
		val = strings.TrimSuffix(val, " dBm")
		dbm, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			continue
		}
		return dbm, true, signalQuality(dbm)
	}
	return 0, false, "unavailable"
}

// signalQuality converts a dBm value to a human-readable label.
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

// ethernetSpeed reads the negotiated link speed via ethtool.
func ethernetSpeed(iface string) int {
	out, err := exec.Command(lookupTool("ethtool"), iface).Output()
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Speed:") {
			val := strings.TrimPrefix(line, "Speed:")
			val = strings.TrimSpace(val)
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
