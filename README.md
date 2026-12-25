# netstab

A single-binary network diagnostic tool. Connection status, signal strength,
speed test, and latency/jitter, all in one terminal command.

## Features

- Connection status (online/offline, local + public IP, interface type)
- WiFi signal strength (dBm) / Ethernet link speed
- Download & upload speed test (via speed.cloudflare.com)
- ICMP ping: latency, jitter, packet loss
- IPv4 and IPv6 support (`-6`)
- JSON output for scripting (`--json`)
- Exit codes that mean something

## Install

```sh
go build -o netstab
sudo setcap cap_net_raw+ep ./netstab   # Linux: allow ICMP without root
```

Pre-built binary is a work in progress. [Releases](../../releases). 

Requirements:
- Go 1.21+
- Linux: `iw` (WiFi), `ethtool` (Ethernet) — optional, for signal info

## Usage

```sh
./netstab                  # standard run (~10s speed test)
./netstab --thorough       # longer speed test (~20s)
./netstab -6               # IPv6 discovery + ping
./netstab --json           # machine-readable output
```

## Exit codes

| Code | Meaning |
|------|---------|
| 0    | All clear |
| 1    | Offline |
| 2    | Packet loss > 10% |
| 3    | Download speed < 1 Mbps |

## Privileges

ICMP ping requires raw sockets on Linux. Grant the capability once:

```sh
sudo setcap cap_net_raw+ep ./netstab
```

Without it, the stability section will show 100% packet loss (the rest of the
tool still works fine).

## License

MIT

If you would like to analyze, critize, add things, feel free to open a pull request!
