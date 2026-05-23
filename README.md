# netstab

A network stability and security analyzer with a native desktop GUI (Tauri) and a classic terminal CLI. Runs on **Windows** and **Linux** as a single standalone binary.

## Features

| Feature | CLI | GUI |
|---------|-----|-----|
| Connection status + public IP | ✓ | ✓ |
| WiFi signal / Ethernet link speed | ✓ | ✓ |
| Download / upload speed test | ✓ | ✓ |
| Ping latency, jitter, packet loss | ✓ | ✓ |
| Live RTT chart | — | ✓ |
| Traceroute (hop-by-hop) | `--trace` | ✓ tab |
| Port scanner (common ports, concurrent) | `--scan <host>` | ✓ tab |

## Download

Pre-built binaries are available on the [Releases](../../releases) page — no dependencies needed.

- **Windows**: download `netstab_windows_x64.exe`, run as Administrator
- **Linux**: download `netstab_linux_x64.AppImage`, `chmod +x` and run

## Requirements (building from source)

- Go 1.21+
- Rust + `cargo`
- `tauri-cli`: `cargo install tauri-cli`
- Linux: `iw` (WiFi signal), `ethtool` (Ethernet speed)
- Privileges: `CAP_NET_RAW` on Linux, Administrator on Windows

## Setup (building from source)

**Linux / WSL2:**
```sh
chmod +x scripts/setup.sh
./scripts/setup.sh
```

**Windows (PowerShell as Administrator):**
```powershell
.\scripts\setup-windows.ps1
```

## Quick start — GUI

```sh
make dev
```

## Quick start — CLI

```sh
make cli
sudo setcap cap_net_raw+ep ./netstab-cli   # Linux only
./netstab-cli
./netstab-cli --thorough     # longer speed test
./netstab-cli --trace        # + traceroute to 1.1.1.1
./netstab-cli --scan 192.168.1.1
```

## Distribution builds

```sh
make build
# Outputs:
#   src-tauri/target/release/bundle/deb/       (Linux .deb)
#   src-tauri/target/release/bundle/appimage/
#   src-tauri/target/release/bundle/nsis/      (Windows installer)
```

## Privileges

netstab uses raw ICMP sockets for ping and traceroute.

**Linux (recommended):**
```sh
sudo setcap cap_net_raw+ep ./netstab-cli
```

**WSL2:** raw ICMP is handled automatically via system `ping` and `traceroute` — no extra setup needed.

**Windows:** run as Administrator, or the app will prompt on launch.

## License
MIT — use, modify, enjoy!
