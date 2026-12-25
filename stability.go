package main

import (
	"fmt"
	"math"
	"net"
	"os"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

const (
	pingTarget   = "1.1.1.1"
	pingTargetV6 = "2606:4700:4700::1111"
	pingCount    = 20
	pingDeadline = 3 * time.Second
	pingInterval = 50 * time.Millisecond
	bufferSize   = 1500
)

// ── 4. Stability (ping, jitter, packet loss) ──────────────────────────────────

func checkStability(useIPv6 bool) stabilityResult {
	r := stabilityResult{sent: pingCount}

	target := pingTarget
	resolveNet := "ip4"
	network := "ip4:icmp"
	listenAddr := "0.0.0.0"
	if useIPv6 {
		target = pingTargetV6
		resolveNet = "ip6"
		network = "ip6:ipv6-icmp"
		listenAddr = "::"
	}

	ip, err := net.ResolveIPAddr(resolveNet, target)
	if err != nil {
		fmt.Printf("    Error resolving %s: %v\n", target, err)
		r.packetLoss = 100
		return r
	}

	conn, err := icmp.ListenPacket(network, listenAddr)
	if err != nil {
		fmt.Printf("    Error opening ICMP socket: %v\n", err)
		r.packetLoss = 100
		return r
	}
	defer conn.Close()

	pid := os.Getpid() & 0xffff
	var rtts []float64

	for i := 0; i < pingCount; i++ {
		msg := icmpMessage(useIPv6, pid, i)
		msgBytes, err := msg.Marshal(nil)
		if err != nil {
			fmt.Printf("    Error marshaling ICMP: %v\n", err)
			continue
		}

		start := time.Now()
		_, err = conn.WriteTo(msgBytes, &net.IPAddr{IP: ip.IP})
		if err != nil {
			continue
		}

		reply := make([]byte, bufferSize)
		err = conn.SetReadDeadline(time.Now().Add(pingDeadline))
		if err != nil {
			continue
		}
		_, _, err = conn.ReadFrom(reply)
		if err != nil {
			continue
		}

		rtt := float64(time.Since(start).Microseconds()) / 1000.0
		rtts = append(rtts, rtt)
		time.Sleep(pingInterval)
	}

	r.received = len(rtts)
	r.packetLoss = float64(r.sent-r.received) / float64(r.sent) * 100

	if len(rtts) == 0 {
		return r
	}

	var sum float64
	r.minMs = rtts[0]
	r.maxMs = rtts[0]
	for _, rtt := range rtts {
		sum += rtt
		if rtt < r.minMs {
			r.minMs = rtt
		}
		if rtt > r.maxMs {
			r.maxMs = rtt
		}
	}
	r.avgMs = sum / float64(len(rtts))

	if len(rtts) > 1 {
		var jitterSum float64
		for i := 1; i < len(rtts); i++ {
			jitterSum += math.Abs(rtts[i] - rtts[i-1])
		}
		r.jitterMs = jitterSum / float64(len(rtts)-1)
	}

	return r
}

// icmpMessage builds the appropriate ICMP echo message for the address family.
func icmpMessage(useIPv6 bool, pid, seq int) icmp.Message {
	if useIPv6 {
		return icmp.Message{
			Type: ipv6.ICMPTypeEchoRequest,
			Code: 0,
			Body: &icmp.Echo{
				ID:   pid,
				Seq:  seq,
				Data: []byte("netstab"),
			},
		}
	}
	return icmp.Message{
		Type: ipv4.ICMPTypeEcho,
		Code: 0,
		Body: &icmp.Echo{
			ID:   pid,
			Seq:  seq,
			Data: []byte("netstab"),
		},
	}
}
