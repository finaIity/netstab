package core

import (
	"os/exec"
	"strconv"
	"strings"
)

type HopResult struct {
	TTL     int     `json:"ttl"`
	Address string  `json:"address"`
	RTTms   float64 `json:"rtt_ms"`
	Timeout bool    `json:"timeout"`
}

func Traceroute(target string, maxHops int) ([]HopResult, error) {
	out, err := exec.Command(lookupTool("traceroute"), "-m", strconv.Itoa(maxHops), "-w", "2", target).Output()
	if err != nil && len(out) == 0 {
		return nil, err
	}

	var hops []HopResult
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ttl, err := strconv.Atoi(fields[0])
		if err != nil {
			continue
		}
		hop := HopResult{TTL: ttl}
		if fields[1] == "*" {
			hop.Timeout = true
			hop.Address = "*"
		} else {
			hop.Address = fields[1]
			// parse first rtt — format is "1.234 ms"
			for i, f := range fields {
				if f == "ms" && i > 0 {
					ms, err := strconv.ParseFloat(fields[i-1], 64)
					if err == nil {
						hop.RTTms = ms
					}
					break
				}
			}
		}
		hops = append(hops, hop)
	}
	return hops, nil
}
