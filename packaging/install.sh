#!/usr/bin/env sh
# Production one-line installer for WSP-TP (`wsp` CLI + `libwsp` C-ABI library + `wsp.h`).
# Usage: curl -fsSL https://raw.githubusercontent.com/aggiekouv10/wsp-protocol/main/packaging/install.sh | sh
set -eu

REPO="aggiekouv10/wsp-protocol"
VERSION="${WSP_VERSION:-latest}"
PREFIX="${WSP_PREFIX:-$HOME/.local}"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"

case "${OS}-${ARCH}" in
  linux-x86_64|linux-amd64)   ASSET="wsp-linux-x64.tar.gz" ;;
  darwin-arm64|darwin-aarch64) ASSET="wsp-macos-arm64.tar.gz" ;;
  darwin-x86_64)               ASSET="wsp-macos-x64.tar.gz" ;;
  *)
    echo "Unsupported platform: ${OS}-${ARCH}. Build from source with: cargo install --git https://github.com/${REPO}" >&2
    exit 1
    ;;
esac

if [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading ${ASSET} from ${BASE_URL}..."
curl -fsSL "${BASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

if command -v sha256sum >/dev/null 2>&1; then
  (cd "$TMP_DIR" && grep " ${ASSET}\$" SHA256SUMS.txt | sha256sum -c -)
elif command -v shasum >/dev/null 2>&1; then
  (cd "$TMP_DIR" && grep " ${ASSET}\$" SHA256SUMS.txt | shasum -a 256 -c -)
fi

tar -xzf "${TMP_DIR}/${ASSET}" -C "$TMP_DIR"
EXTRACTED="$(find "$TMP_DIR" -maxdepth 1 -type d -name 'wsp-*' | head -n 1)"

mkdir -p "${PREFIX}/bin" "${PREFIX}/lib" "${PREFIX}/include"
install -m 0755 "${EXTRACTED}/bin/wsp" "${PREFIX}/bin/wsp"
cp "${EXTRACTED}/lib/"* "${PREFIX}/lib/"
install -m 0644 "${EXTRACTED}/include/wsp.h" "${PREFIX}/include/wsp.h"

echo "Installed wsp -> ${PREFIX}/bin/wsp"
echo "Installed libwsp -> ${PREFIX}/lib/"
echo "Installed wsp.h -> ${PREFIX}/include/wsp.h"
echo "Run 'wsp doctor' to verify."
