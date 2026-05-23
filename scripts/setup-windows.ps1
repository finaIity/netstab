# netstab Windows setup script
# Run in PowerShell as Administrator

Write-Host "[netstab] Checking dependencies..." -ForegroundColor Cyan

# Check for winget
if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
    Write-Error "winget not found. Install App Installer from the Microsoft Store."
    exit 1
}

# Go
if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    Write-Host "Installing Go..." -ForegroundColor Cyan
    winget install -e --id GoLang.Go
} else {
    Write-Host "✓ Go already installed" -ForegroundColor Green
}

# Rust
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    Write-Host "Installing Rust..." -ForegroundColor Cyan
    winget install -e --id Rustlang.Rustup
    rustup default stable
} else {
    Write-Host "✓ Rust already installed" -ForegroundColor Green
}

# make
if (-not (Get-Command make -ErrorAction SilentlyContinue)) {
    Write-Host "Installing make..." -ForegroundColor Cyan
    winget install -e --id GnuWin32.Make
} else {
    Write-Host "✓ make already installed" -ForegroundColor Green
}

# Tauri CLI
if (-not (Get-Command cargo-tauri -ErrorAction SilentlyContinue)) {
    Write-Host "Installing Tauri CLI..." -ForegroundColor Cyan
    cargo install tauri-cli
} else {
    Write-Host "✓ Tauri CLI already installed" -ForegroundColor Green
}

# Python + Pillow for icon generation
if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    Write-Host "Installing Python..." -ForegroundColor Cyan
    winget install -e --id Python.Python.3
}
pip install Pillow

# Generate icon if missing
$iconPath = "src-tauri\icons\icon.png"
if (-not (Test-Path $iconPath)) {
    Write-Host "Generating icon..." -ForegroundColor Cyan
    New-Item -ItemType Directory -Force -Path "src-tauri\icons" | Out-Null
    python -c "from PIL import Image; Image.new('RGBA', (128, 128), (43, 94, 167, 255)).save('$iconPath')"
}

Write-Host "`n✓ Setup complete. Run 'make dev' to launch netstab." -ForegroundColor Green
Write-Host "  Note: run PowerShell or Git Bash as Administrator for port scanning features." -ForegroundColor Yellow
