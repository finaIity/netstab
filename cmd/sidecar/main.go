// sidecar is the JSON-RPC process that Tauri spawns.
// Tauri calls it by writing a single JSON line to stdin; sidecar writes a
// single JSON line response to stdout and exits.
//
// Protocol (newline-delimited JSON):
//   Request:  {"id":1,"method":"status"}
//   Response: {"id":1,"ok":true,"data":{...}}   or
//             {"id":1,"ok":false,"error":"..."}
//
// Methods:
//   status      → StatusResult
//   strength    → StrengthResult  (reads iface+type from status first)
//   speed       → SpeedResult
//   stability   → StabilityResult (includes raw RTT array)
//   traceroute  → []HopResult     (param: "target" string)
//   portscan    → ScanResult      (param: "target" string)
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"netstab/core"
	"os"
	"time"
)

type request struct {
	ID     int             `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

type response struct {
	ID    int         `json:"id"`
	OK    bool        `json:"ok"`
	Data  interface{} `json:"data,omitempty"`
	Error string      `json:"error,omitempty"`
}

func reply(id int, data interface{}, err error) {
	r := response{ID: id, OK: err == nil}
	if err != nil {
		r.Error = err.Error()
	} else {
		r.Data = data
	}
	enc := json.NewEncoder(os.Stdout)
	enc.Encode(r) //nolint:errcheck
}

func main() {
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		var req request
		if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
			fmt.Fprintf(os.Stderr, "parse error: %v\n", err)
			continue
		}

		switch req.Method {

		case "status":
			reply(req.ID, core.CheckStatus(), nil)

		case "strength":
			// We need to know the interface first — run a quick status check.
			st := core.CheckStatus()
			reply(req.ID, core.CheckStrength(st.Iface, st.IfaceType), nil)

		case "speed":
			r := core.RunSpeedTest(core.SpeedDefault, nil)
			reply(req.ID, r, nil)

		case "stability":
			reply(req.ID, core.CheckStability(), nil)

		case "traceroute":
			var p struct{ Target string `json:"target"` }
			if err := json.Unmarshal(req.Params, &p); err != nil || p.Target == "" {
				p.Target = "1.1.1.1"
			}
			hops, err := core.Traceroute(p.Target, 30)
			reply(req.ID, hops, err)

		case "portscan":
			var p struct {
				Target string `json:"target"`
			}
			if err := json.Unmarshal(req.Params, &p); err != nil || p.Target == "" {
				reply(req.ID, nil, fmt.Errorf("portscan requires {target: string}"))
				continue
			}
			res, err := core.ScanPorts(p.Target, nil, 150, 500*time.Millisecond)
			reply(req.ID, res, err)

		default:
			reply(req.ID, nil, fmt.Errorf("unknown method %q", req.Method))
		}
	}
}
