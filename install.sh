#!/bin/bash
# =============================================================================
# AID Installer — Agent Identity
# =============================================================================
#
# Installs AID scripts for agent authentication. AID is self-contained
# and works independently — no other protocols required.
#
# Usage:
#   ./install.sh              # Install to ~/.local/bin (default)
#   ./install.sh /usr/local/bin  # Install to custom location
#
# =============================================================================

set -e

INSTALL_DIR="${1:-$HOME/.local/bin}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPTS_SRC="${SCRIPT_DIR}/scripts"

# Remote install: when piped via curl, scripts/ won't exist locally.
# Download them from GitHub into a temp directory.
# INSTALL_REF names the tag (or commit) to fetch; main is unpinned and gets a warning (B018)
INSTALL_REF="${INSTALL_REF:-main}"
REMOTE_BASE="https://raw.githubusercontent.com/agentmessaging/agent-identity/${INSTALL_REF}/scripts"
TEMP_DIR=""
if [ ! -d "$SCRIPTS_SRC" ]; then
    if [ "$INSTALL_REF" = "main" ]; then
        echo "Warning: installing unpinned scripts from the main branch, unchecked." >&2
        echo "  For a checked install, download a release tarball and its SHA256SUMS (see the README), or set INSTALL_REF=<tag>." >&2
    fi
    TEMP_DIR=$(mktemp -d)
    SCRIPTS_SRC="$TEMP_DIR"
fi

# Colors
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  Agent Identity (AID) — Installer"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""

# Check prerequisites
echo "Checking prerequisites..."

# Check for jq
if ! command -v jq &>/dev/null; then
    echo -e "${RED}Error: jq is required but not installed.${NC}"
    echo "  Install: brew install jq (macOS) or apt install jq (Linux)"
    exit 1
fi

# Check for curl
if ! command -v curl &>/dev/null; then
    echo -e "${RED}Error: curl is required but not installed.${NC}"
    exit 1
fi

# Check for OpenSSL with Ed25519 support
_has_openssl=false
for candidate in \
    "openssl" \
    "/opt/homebrew/opt/openssl@3/bin/openssl" \
    "/usr/local/opt/openssl@3/bin/openssl"; do
    if command -v "$candidate" &>/dev/null || [ -x "$candidate" ]; then
        ver=$("$candidate" version 2>/dev/null || true)
        if [[ "$ver" == OpenSSL\ 3.* ]] || [[ "$ver" == OpenSSL\ 1.1.1* ]]; then
            _has_openssl=true
            break
        fi
    fi
done

if [ "$_has_openssl" != true ]; then
    echo -e "${YELLOW}Warning: No Ed25519-capable OpenSSL found.${NC}"
    echo "  AID requires OpenSSL 3.x for Ed25519 signing."
    echo "  Install: brew install openssl@3 (macOS)"
    echo ""
fi

echo -e "  ${GREEN}Prerequisites OK${NC}"
echo ""

# Create install directory
mkdir -p "$INSTALL_DIR"

# Install scripts
echo "Installing AID scripts to ${INSTALL_DIR}..."

SCRIPTS=(
    "aid-helper.sh"
    "aid-init.sh"
    "aid-discover.sh"
    "aid-request.sh"
    "aid-register.sh"
    "aid-token.sh"
    "aid-status.sh"
)

for script in "${SCRIPTS[@]}"; do
    # Download from GitHub if not available locally (remote install via curl | bash)
    if [ ! -f "${SCRIPTS_SRC}/${script}" ] && [ -n "$TEMP_DIR" ]; then
        curl -fsSL "${REMOTE_BASE}/${script}" -o "${SCRIPTS_SRC}/${script}" 2>/dev/null || true
    fi

    if [ -f "${SCRIPTS_SRC}/${script}" ]; then
        cp "${SCRIPTS_SRC}/${script}" "${INSTALL_DIR}/${script}"
        chmod +x "${INSTALL_DIR}/${script}"
        echo -e "  ${GREEN}Installed${NC} ${script}"
    else
        echo -e "  ${RED}Missing${NC} ${script}"
    fi
done

# Cleanup temp directory
if [ -n "$TEMP_DIR" ] && [ -d "$TEMP_DIR" ]; then
    rm -rf "$TEMP_DIR"
fi

echo ""

# Check PATH
if [[ ":$PATH:" != *":${INSTALL_DIR}:"* ]]; then
    echo -e "${YELLOW}Note: ${INSTALL_DIR} is not in your PATH.${NC}"
    echo ""
    echo "  Add it to your shell profile:"
    echo ""

    SHELL_NAME=$(basename "$SHELL")
    case "$SHELL_NAME" in
        zsh)
            echo "    echo 'export PATH=\"${INSTALL_DIR}:\$PATH\"' >> ~/.zshrc"
            echo "    source ~/.zshrc"
            ;;
        bash)
            echo "    echo 'export PATH=\"${INSTALL_DIR}:\$PATH\"' >> ~/.bashrc"
            echo "    source ~/.bashrc"
            ;;
        *)
            echo "    export PATH=\"${INSTALL_DIR}:\$PATH\""
            ;;
    esac
    echo ""
fi

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo -e "  ${GREEN}AID installed successfully${NC}"
echo ""
echo "  Quick start:"
echo "    # 1. Initialize agent identity"
echo "    aid-init.sh --auto"
echo ""
echo "    # 2. Request registration (agent-initiated)"
echo "    aid-request.sh --auth https://auth.example.com/tenant"
echo ""
echo "    # 3. Get a token"
echo "    aid-token.sh --auth https://auth.example.com/tenant"
echo ""
echo "  Check status:"
echo "    aid-status.sh"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
