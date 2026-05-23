#!/usr/bin/env bash
# netstab setup script
# Installs all system dependencies needed to build and run netstab on Ubuntu/Debian.

set -e

BOLD="\033[1m"
GREEN="\033[32m"
YELLOW="\033[33m"
RED="\033[31m"
CYAN="\033[36m"
RESET="\033[0m"

info()    { echo -e "${CYAN}${BOLD}[netstab]${RESET} $1"; }
success() { echo -e "${GREEN}✓${RESET} $1"; }
warn()    { echo -e "${YELLOW}⚠${RESET} $1"; }
error()   { echo -e "${RED}✗${RESET} $1"; exit 1; }

IS_WSL=false
if uname -r | grep -qi microsoft; then
  IS_WSL=true
  warn "WSL2 detected — some features (raw ICMP) use system ping/traceroute instead of raw sockets."
fi

if ! command -v apt &>/dev/null; then
  error "This script requires apt (Ubuntu/Debian). For other distros, see README.md#dependencies."
fi

info "Installing system dependencies..."
sudo apt update -qq

sudo apt install -y \
  build-essential pkg-config curl wget git \
  libwebkit2gtk-4.1-dev libgtk-3-dev libgdk-pixbuf-2.0-dev \
  libpango1.0-dev libatk1.0-dev libcairo2-dev libglib2.0-dev \
  libssl-dev libayatana-appindicator3-dev librsvg2-dev \
  libsoup-3.0-dev libjavascriptcoregtk-4.1-dev \
  patchelf traceroute iputils-ping iw ethtool \
  imagemagick python3-pip 2>/dev/null || true

if ! dpkg -l libwebkit2gtk-4.1-dev &>/dev/null; then
  warn "libwebkit2gtk-4.1-dev not found, trying 4.0..."
  sudo apt install -y \
    libwebkit2gtk-4.0-dev \
    libjavascriptcoregtk-4.0-dev \
    libsoup2.4-dev || error "Could not install WebKitGTK. Check your Ubuntu version."
fi

success "System packages installed."

if ! command -v go &>/dev/null; then
  info "Installing Go 1.21..."
  GO_VERSION="1.21.6"
  wget -q "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" -O /tmp/go.tar.gz
  sudo rm -rf /usr/local/go
  sudo tar -C /usr/local -xzf /tmp/go.tar.gz
  rm /tmp/go.tar.gz
  echo 'export PATH=$PATH:/usr/local/go/bin' >> ~/.bashrc
  export PATH=$PATH:/usr/local/go/bin
  success "Go ${GO_VERSION} installed."
else
  success "Go already installed: $(go version)"
fi

if ! command -v cargo &>/dev/null; then
  info "Installing Rust..."
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path
  source "$HOME/.cargo/env"
  success "Rust installed."
else
  success "Rust already installed: $(rustc --version)"
fi

if ! command -v cargo-tauri &>/dev/null; then
  info "Installing Tauri CLI..."
  cargo install tauri-cli
  success "Tauri CLI installed."
else
  success "Tauri CLI already installed."
fi

info "Installing Pillow for icon generation..."
pip3 install Pillow --break-system-packages -q
success "Pillow installed."

ICON_PATH="src-tauri/icons/icon.png"
if [ ! -f "$ICON_PATH" ]; then
  info "Generating placeholder icon..."
  mkdir -p src-tauri/icons
  python3 -c "from PIL import Image; Image.new('RGBA', (128, 128), (43, 94, 167, 255)).save('${ICON_PATH}')"
  success "Icon generated."
else
  success "Icon already exists."
fi

info "Building Go sidecars..."
make sidecars
success "Sidecars built."

info "Setting up dev sidecar..."
mkdir -p src-tauri/target/debug
cp src-tauri/binaries/netstab-sidecar-x86_64-unknown-linux-gnu \
   src-tauri/target/debug/netstab-sidecar
chmod +x src-tauri/target/debug/netstab-sidecar

if [ "$IS_WSL" = false ]; then
  sudo setcap cap_net_raw+ep src-tauri/target/debug/netstab-sidecar
  success "cap_net_raw granted to sidecar."
else
  warn "WSL2: skipping setcap — using system ping/traceroute instead."
fi

success "Setup complete. Run ${BOLD}make dev${RESET} to launch netstab."
