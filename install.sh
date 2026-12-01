#!/usr/bin/env bash
set -euo pipefail

REPO="simon-im-security/straycat"
INSTALL_DIR="${HOME}/.local/share/straycat"
BIN_DIR="${HOME}/.local/bin"
TARBALL_URL="https://github.com/${REPO}/archive/refs/heads/main.tar.gz"

echo "Installing straycat (Ubuntu / Linux / WSL2)..."

if ! command -v python3 >/dev/null 2>&1; then
    echo "Error: python3 is not installed. Run: sudo apt-get update && sudo apt-get install -y python3" >&2
    exit 1
fi

if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'; then
    PY_VER="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
    echo "Error: Python 3.10+ is required (found Python ${PY_VER})." >&2
    exit 1
fi

if ! command -v curl >/dev/null 2>&1; then
    echo "Error: curl is required. Run: sudo apt-get install -y curl" >&2
    exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

curl -fsSL "${TARBALL_URL}" | tar -xz -C "${TMP_DIR}"
EXTRACTED="$(find "${TMP_DIR}" -mindepth 1 -maxdepth 1 -type d | head -n 1)"

rm -rf "${INSTALL_DIR}"
mkdir -p "${INSTALL_DIR}" "${BIN_DIR}"
cp -R "${EXTRACTED}/." "${INSTALL_DIR}/"

cat <<EOF > "${BIN_DIR}/straycat"
#!/usr/bin/env bash
PYTHONPATH="${INSTALL_DIR}" exec python3 -m straycat "\$@"
EOF
chmod +x "${BIN_DIR}/straycat"

if [[ ":${PATH}:" != *":${BIN_DIR}:"* ]]; then
    for rc in "${HOME}/.bashrc" "${HOME}/.zshrc"; do
        if [[ -f "${rc}" ]] && ! grep -q '\.local/bin' "${rc}"; then
            echo 'export PATH="$HOME/.local/bin:$PATH"' >> "${rc}"
        fi
    done
    echo ""
    echo "Added ~/.local/bin to your shell PATH. Run:"
    echo "  export PATH=\"\$HOME/.local/bin:\$PATH\""
fi

echo ""
echo "Done! Run 'straycat' from any directory to get started."
