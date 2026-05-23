package core

import (
	"fmt"
	"net"
	"sort"
	"sync"
	"time"
)

// PortResult holds the scan result for a single port.
type PortResult struct {
	Port    int    `json:"port"`
	Open    bool   `json:"open"`
	Service string `json:"service"` // best-guess service name
}

// ScanResult is the complete output of a port scan.
type ScanResult struct {
	Target    string       `json:"target"`
	OpenPorts []PortResult `json:"open_ports"`
	Scanned   int          `json:"scanned"`
	DurationMs float64     `json:"duration_ms"`
}

// commonPorts is the default fast-scan list — well-known services only.
var commonPorts = []int{
	21, 22, 23, 25, 53, 80, 110, 119, 123, 143,
	161, 194, 443, 445, 465, 587, 631, 993, 995,
	1080, 1194, 1433, 1521, 1723, 2049, 2181, 3000,
	3306, 3389, 4444, 5000, 5432, 5900, 6379, 6443,
	8080, 8443, 8888, 9000, 9200, 9300, 27017,
}

// serviceNames is a minimal port→service mapping.
var serviceNames = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
	53: "dns", 80: "http", 110: "pop3", 119: "nntp",
	123: "ntp", 143: "imap", 161: "snmp", 194: "irc",
	443: "https", 445: "smb", 465: "smtps", 587: "submission",
	631: "ipp", 993: "imaps", 995: "pop3s", 1080: "socks",
	1194: "openvpn", 1433: "mssql", 1521: "oracle", 1723: "pptp",
	2049: "nfs", 2181: "zookeeper", 3000: "dev-server", 3306: "mysql",
	3389: "rdp", 4444: "meterpreter", 5000: "flask", 5432: "postgres",
	5900: "vnc", 6379: "redis", 6443: "k8s-api", 8080: "http-alt",
	8443: "https-alt", 8888: "jupyter", 9000: "php-fpm", 9200: "elasticsearch",
	9300: "elasticsearch-transport", 27017: "mongodb",
}

// ScanPorts performs a concurrent TCP connect scan on the target host.
// If ports is nil, the built-in commonPorts list is used.
// concurrency controls how many goroutines dial simultaneously (default 100).
func ScanPorts(host string, ports []int, concurrency int, timeout time.Duration) (ScanResult, error) {
	if len(ports) == 0 {
		ports = commonPorts
	}
	if concurrency <= 0 {
		concurrency = 100
	}
	if timeout == 0 {
		timeout = 500 * time.Millisecond
	}

	start := time.Now()
	result := ScanResult{Target: host, Scanned: len(ports)}

	type item struct {
		port int
		open bool
	}

	sem := make(chan struct{}, concurrency)
	var mu sync.Mutex
	var wg sync.WaitGroup
	var results []item

	for _, port := range ports {
		wg.Add(1)
		port := port
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()

			addr := fmt.Sprintf("%s:%d", host, port)
			conn, err := net.DialTimeout("tcp", addr, timeout)
			open := err == nil
			if open {
				conn.Close()
			}
			if open {
				mu.Lock()
				results = append(results, item{port, open})
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	sort.Slice(results, func(i, j int) bool { return results[i].port < results[j].port })
	for _, r := range results {
		svc := serviceNames[r.port]
		if svc == "" {
			svc = "unknown"
		}
		result.OpenPorts = append(result.OpenPorts, PortResult{
			Port:    r.port,
			Open:    true,
			Service: svc,
		})
	}

	result.DurationMs = float64(time.Since(start).Milliseconds())
	return result, nil
}
