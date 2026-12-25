package main

import (
	"net"
	"time"
)

// ── speed test config ─────────────────────────────────────────────────────────

// speedConfig controls how many samples are collected and at what payload size.
// The lowest sample is always trimmed before the median is taken to reduce
// TCP slow-start bias.
type speedConfig struct {
	dlSamples int
	dlBytes   int
	ulSamples int
	ulBytes   int
}

var (
	speedDefault  = speedConfig{dlSamples: 5, ulSamples: 5, dlBytes: 10_000_000, ulBytes: 10_000_000}
	speedThorough = speedConfig{dlSamples: 8, ulSamples: 6, dlBytes: 25_000_000, ulBytes: 25_000_000}
)

// speedMeasurement holds a single sample's bytes and duration.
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

// ── result types ─────────────────────────────────────────────────────────────

type statusResult struct {
	online    bool
	localIP   net.IP
	iface     string
	ifaceType string // "wifi" | "ethernet" | "unknown"
	publicIP  string
}

type strengthResult struct {
	signalDBm  int
	signalOK   bool
	linkMbps   int
	signalDesc string
}

type speedResult struct {
	downloadMbps float64
	uploadMbps   float64
}

type stabilityResult struct {
	sent       int
	received   int
	packetLoss float64
	minMs      float64
	avgMs      float64
	maxMs      float64
	jitterMs   float64
}
