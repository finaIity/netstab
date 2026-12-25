package main

import (
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// ── 1. Connection status ──────────────────────────────────────────────────────

func checkStatus(useIPv6 bool) statusResult {
	r := statusResult{}

	target := "1.1.1.1:80"
	if useIPv6 {
		target = "[2606:4700:4700::1111]:80"
	}

	conn, err := net.Dial("udp", target)
	if err != nil {
		return r
	}
	defer conn.Close()

	localAddr := conn.LocalAddr().(*net.UDPAddr)
	r.localIP = localAddr.IP
	r.online = true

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
				r.iface = iface.Name
				r.ifaceType = ifaceType(iface.Name)
			}
		}
	}

	r.publicIP = fetchPublicIP()
	return r
}

// ifaceType classifies an interface name heuristically.
func ifaceType(name string) string {
	name = strings.ToLower(name)
	switch {
	case strings.HasPrefix(name, "wl") || strings.HasPrefix(name, "wlan") || strings.HasPrefix(name, "wifi"):
		return "wifi"
	case strings.HasPrefix(name, "eth") || strings.HasPrefix(name, "en") || strings.HasPrefix(name, "eno") || strings.HasPrefix(name, "enp") || strings.HasPrefix(name, "ens"):
		return "ethernet"
	default:
		return "unknown"
	}
}

// fetchPublicIP retrieves the public IP from Cloudflare's trace endpoint.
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
