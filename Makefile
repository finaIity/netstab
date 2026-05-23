# netstab Makefile
# Builds the Go sidecar binary for both platforms, then invokes Tauri.
#
# Usage:
#   make sidecar-linux    — build Go sidecar for Linux x86-64
#   make sidecar-windows  — build Go sidecar for Windows x86-64
#   make sidecars         — build both
#   make dev              — start Tauri dev mode (hot-reload UI)
#   make build            — build final Tauri app bundles (.exe / AppImage / deb)
#   make cli              — build the original CLI for the current platform

SIDECAR_PKG  := ./cmd/sidecar
CLI_PKG      := ./cmd/cli
OUT_DIR      := src-tauri/binaries
CGO          := CGO_ENABLED=0

# Detect OS
ifeq ($(OS),Windows_NT)
  SIDECAR_SRC  := src-tauri/binaries/netstab-sidecar-x86_64-pc-windows-msvc.exe
  SIDECAR_DEST := src-tauri/target/debug/netstab-sidecar.exe
  SETCAP       :=
else
  SIDECAR_SRC  := src-tauri/binaries/netstab-sidecar-x86_64-unknown-linux-gnu
  SIDECAR_DEST := src-tauri/target/debug/netstab-sidecar
  SETCAP       := sudo setcap cap_net_raw+ep $(SIDECAR_DEST) 2>/dev/null || true
endif

.PHONY: all sidecars sidecar-linux sidecar-windows cli dev build clean

all: sidecars

$(OUT_DIR):
	mkdir -p $(OUT_DIR)

# ── Go sidecar ────────────────────────────────────────────────────────────────
# Tauri resolves sidecar binaries by the target triple it is compiling for.
# The filename convention is: <name>-<arch>-<os>  (with .exe on Windows).

sidecar-linux: $(OUT_DIR)
	$(CGO) GOOS=linux GOARCH=amd64 \
	  go build -ldflags="-s -w" -trimpath -o $(OUT_DIR)/netstab-sidecar-x86_64-unknown-linux-gnu \
	  $(SIDECAR_PKG)
	@echo "✓ Linux sidecar → $(OUT_DIR)/netstab-sidecar-x86_64-unknown-linux-gnu"

sidecar-windows: $(OUT_DIR)
	$(CGO) GOOS=windows GOARCH=amd64 \
	  go build -ldflags="-s -w" -trimpath -o $(OUT_DIR)/netstab-sidecar-x86_64-pc-windows-msvc.exe \
	  $(SIDECAR_PKG)
	@echo "✓ Windows sidecar → $(OUT_DIR)/netstab-sidecar-x86_64-pc-windows-msvc.exe"

sidecars: sidecar-linux sidecar-windows

# ── CLI ───────────────────────────────────────────────────────────────────────
cli:
	$(CGO) go build -ldflags="-s -w" -trimpath -o netstab-cli $(CLI_PKG)
	@echo "✓ CLI → ./netstab-cli"

# ── Tauri ─────────────────────────────────────────────────────────────────────
dev: sidecars
	mkdir -p src-tauri/target/debug
	cp $(SIDECAR_SRC) $(SIDECAR_DEST)
	chmod +x $(SIDECAR_DEST) 2>/dev/null || true
	$(SETCAP)
	cd src-tauri && cargo tauri dev

build: sidecars
	mkdir -p src-tauri/target/debug
	cp $(SIDECAR_SRC) $(SIDECAR_DEST)
	chmod +x $(SIDECAR_DEST) 2>/dev/null || true
	$(SETCAP)
	cd src-tauri && cargo tauri build

# ── Clean ─────────────────────────────────────────────────────────────────────
clean:
	rm -f netstab-cli
	rm -rf $(OUT_DIR)
	cargo clean --manifest-path src-tauri/Cargo.toml
