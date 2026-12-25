package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"sort"
	"time"
)

const (
	cfBase      = "https://speed.cloudflare.com"
	httpTimeout = 30 * time.Second
)

// ── 3. Speed test ─────────────────────────────────────────────────────────────

func runSpeedTest(cfg speedConfig) speedResult {
	fmt.Print("  Measuring download")
	dlMbps := measureDownload(cfg)
	fmt.Println()

	fmt.Print("  Measuring upload")
	ulMbps := measureUpload(cfg)
	fmt.Println()

	return speedResult{
		downloadMbps: dlMbps,
		uploadMbps:   ulMbps,
	}
}

func measureDownload(cfg speedConfig) float64 {
	client := &http.Client{Timeout: httpTimeout}
	var samples []float64

	for i := 0; i < cfg.dlSamples; i++ {
		url := fmt.Sprintf("%s/__down?bytes=%d", cfBase, cfg.dlBytes)
		start := time.Now()
		resp, err := client.Get(url)
		if err != nil {
			fmt.Print(".")
			continue
		}
		n, err := io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		elapsed := time.Since(start)
		if err != nil || n == 0 {
			fmt.Print(".")
			continue
		}
		m := speedMeasurement{bytes: n, duration: elapsed}
		samples = append(samples, m.mbps())
		fmt.Print(".")
	}

	return medianFloat(trimLowest(samples))
}

func measureUpload(cfg speedConfig) float64 {
	client := &http.Client{Timeout: httpTimeout}
	var samples []float64

	for i := 0; i < cfg.ulSamples; i++ {
		payload := make([]byte, cfg.ulBytes)
		url := fmt.Sprintf("%s/__up", cfBase)
		start := time.Now()
		resp, err := client.Post(url, "application/octet-stream", bytes.NewReader(payload))
		if err != nil {
			fmt.Print(".")
			continue
		}
		io.Copy(io.Discard, resp.Body) //nolint:errcheck
		resp.Body.Close()
		elapsed := time.Since(start)
		m := speedMeasurement{bytes: int64(cfg.ulBytes), duration: elapsed}
		samples = append(samples, m.mbps())
		fmt.Print(".")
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
