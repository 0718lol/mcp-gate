#!/usr/bin/env sh
# Universal installer for mcp-gate (macOS & Linux)
# Usage: curl -fsSL https://raw.githubusercontent.com/0718lol/mcp-gate/main/install.sh | sh

set -eu

REPO="0718lol/mcp-gate"
INSTALL_DIR="${MCP_GATE_INSTALL_DIR:-$HOME/.local/bin}"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}-${ARCH}" in
  Darwin-arm64)            TARGET="aarch64-apple-darwin" ;;
  Darwin-x86_64)           TARGET="x86_64-apple-darwin" ;;
  Linux-x86_64)            TARGET="x86_64-unknown-linux-gnu" ;;
  Linux-aarch64|Linux-arm64) TARGET="aarch64-unknown-linux-gnu" ;;
  *)
    echo "Unsupported platform: ${OS}-${ARCH}" >&2
    echo "Install from source with Cargo: cargo install --git https://github.com/${REPO} gate-cli" >&2
    exit 1
    ;;
esac

if [ -n "${MCP_GATE_VERSION:-}" ]; then
  TAG="$MCP_GATE_VERSION"
else
  # Resolve via GitHub web redirect first to avoid unauthenticated api.github.com 60 req/hr 403 limits on shared IPs.
  LATEST_URL="$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest" 2>/dev/null || true)"
  TAG="$(printf '%s\n' "$LATEST_URL" | sed -n 's#.*/releases/tag/\([^/?#]*\).*#\1#p')"
  if [ -z "$TAG" ]; then
    TAG="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
      | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
      | head -n 1)"
  fi
fi

if [ -z "$TAG" ]; then
  echo "Could not determine latest release tag from GitHub." >&2
  exit 1
fi

ARCHIVE="mcp-gate-${TAG}-${TARGET}.tar.gz"
URL="https://github.com/${REPO}/releases/download/${TAG}/${ARCHIVE}"
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

echo "Downloading mcp-gate ${TAG} (${TARGET})..."
curl -fsSL "$URL" -o "${TMPDIR}/${ARCHIVE}"

if [ "${MCP_GATE_SKIP_VERIFY:-0}" = "1" ]; then
  echo "Warning: skipping SHA-256 verification because MCP_GATE_SKIP_VERIFY=1 is set." >&2
else
  if ! curl -fsSL "https://github.com/${REPO}/releases/download/${TAG}/SHA256SUMS.txt" -o "${TMPDIR}/SHA256SUMS.txt"; then
    echo "Error: failed to download SHA256SUMS.txt for ${TAG}. Aborting install (fail-closed)." >&2
    echo "Set MCP_GATE_SKIP_VERIFY=1 only if you explicitly want to bypass checksum verification." >&2
    exit 1
  fi

  EXPECTED="$(tr -d '\r' < "${TMPDIR}/SHA256SUMS.txt" | awk -v f="${ARCHIVE}" '$2 == f || $2 == ("*" f) { print $1; exit }')"
  if [ -z "$EXPECTED" ]; then
    echo "Error: no SHA-256 entry found for ${ARCHIVE} in SHA256SUMS.txt. Aborting install." >&2
    exit 1
  fi

  if command -v shasum >/dev/null 2>&1; then
    ACTUAL="$(shasum -a 256 "${TMPDIR}/${ARCHIVE}" | awk '{print $1}')"
  elif command -v sha256sum >/dev/null 2>&1; then
    ACTUAL="$(sha256sum "${TMPDIR}/${ARCHIVE}" | awk '{print $1}')"
  else
    echo "Error: neither shasum nor sha256sum is installed; cannot verify archive integrity." >&2
    echo "Install shasum/sha256sum or set MCP_GATE_SKIP_VERIFY=1 to bypass." >&2
    exit 1
  fi

  if [ "$EXPECTED" != "$ACTUAL" ]; then
    echo "SHA-256 checksum mismatch! Expected ${EXPECTED}, got ${ACTUAL}" >&2
    exit 1
  fi
  echo "SHA-256 checksum verified."
fi

tar -xzf "${TMPDIR}/${ARCHIVE}" -C "${TMPDIR}"
mkdir -p "${INSTALL_DIR}"
install -m 755 "${TMPDIR}/mcp-gate" "${INSTALL_DIR}/mcp-gate"

echo ""
echo "Installed mcp-gate ${TAG} to ${INSTALL_DIR}/mcp-gate"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "Add to your PATH:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
echo ""
echo "Try it now:"
echo "  mcp-gate scan   # audit your local Claude/Cursor MCP configs in 1 second"
echo "  mcp-gate demo   # 15-second interactive firewall & rollback showcase"
