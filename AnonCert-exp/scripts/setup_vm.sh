#!/usr/bin/env bash
# One-shot environment setup for the AnonCert experiments on Ubuntu 22.04 / 24.04 (x86_64).
#
#   bash scripts/setup_vm.sh            # everything
#   CN_MIRROR=1 bash scripts/setup_vm.sh  # use Gitee / Tsinghua mirrors (recommended inside mainland China)
#
# What it does
#   1. apt packages (build tools, GMP for fastecdsa, openssl, curl, git)
#   2. Python 3.10 + virtualenv at ~/acx-venv (python-sdk does not support Python >= 3.11)
#   3. FISCO BCOS 3.x Air: 4 nodes on 127.0.0.1 (P2P 30300-30303, RPC 20200-20203) in ~/fisco
#   4. FISCO python-sdk in ~/python-sdk + C SDK library + bcos3_sdk_config.ini
#   5. Python requirements of this project
#   6. accounts (admin, ca1..ca16, node1..node4) and solc 0.8.11 + contract compilation
set -euo pipefail

FISCO_VERSION="${FISCO_VERSION:-v3.6.0}"      # node version; v3.6.0 matches the C SDK 3.4.0 used by python-sdk
CSDK_VERSION="${CSDK_VERSION:-3.4.0}"
FISCO_DIR="${FISCO_DIR:-$HOME/fisco}"
SDK_DIR="${SDK_DIR:-$HOME/python-sdk}"
VENV="${VENV:-$HOME/acx-venv}"
PROJECT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CN_MIRROR="${CN_MIRROR:-0}"

log() { printf '\n\033[1;32m==> %s\033[0m\n' "$*"; }
fetch() {  # fetch <output> <url> [<url> ...]  - try each URL in turn
  local out="$1"; shift
  for u in "$@"; do
    echo "    downloading $u"
    if curl -fL --retry 3 --connect-timeout 20 -o "$out" "$u"; then return 0; fi
  done
  echo "!! could not download $out" >&2; return 1
}

# ---------------------------------------------------------------- 1. apt
log "Installing apt packages"
sudo apt-get update
sudo apt-get install -y build-essential curl wget git openssl unzip libgmp-dev zlib1g-dev libffi-dev \
  software-properties-common

# ---------------------------------------------------------------- 2. python 3.10
if ! command -v python3.10 >/dev/null 2>&1; then
  log "Installing Python 3.10 (deadsnakes PPA)"
  sudo add-apt-repository -y ppa:deadsnakes/ppa
  sudo apt-get update
fi
sudo apt-get install -y python3.10 python3.10-venv python3.10-dev
if [ ! -d "$VENV" ]; then
  log "Creating virtualenv $VENV"
  python3.10 -m venv "$VENV"
fi
# shellcheck disable=SC1091
source "$VENV/bin/activate"
PIP_ARGS=()
if [ "$CN_MIRROR" = "1" ]; then PIP_ARGS=(-i https://pypi.tuna.tsinghua.edu.cn/simple); fi
python -m pip install -U pip wheel "${PIP_ARGS[@]}"

# ---------------------------------------------------------------- 3. FISCO BCOS Air
log "Building a 4-node FISCO BCOS ${FISCO_VERSION} Air chain in $FISCO_DIR"
mkdir -p "$FISCO_DIR"
cd "$FISCO_DIR"
if [ ! -f build_chain.sh ]; then
  fetch build_chain.sh \
    "https://github.com/FISCO-BCOS/FISCO-BCOS/releases/download/${FISCO_VERSION}/build_chain.sh" \
    "https://raw.githubusercontent.com/FISCO-BCOS/FISCO-BCOS/${FISCO_VERSION}/tools/BcosAirBuilder/build_chain.sh"
  chmod u+x build_chain.sh
fi
# build_chain.sh always fetches tassl from a COS mirror that now answers 403.
# tassl is only needed for SM (guomi) certificates; for ECDSA the system openssl works.
if [ ! -e "$HOME/.fisco/tassl-1.1.1b" ]; then
  mkdir -p "$HOME/.fisco"
  ln -sf "$(command -v openssl)" "$HOME/.fisco/tassl-1.1.1b"
fi
if [ ! -d nodes/127.0.0.1 ]; then
  rm -rf nodes
  bash build_chain.sh -l 127.0.0.1:4 -p 30300,20200
fi
bash nodes/127.0.0.1/start_all.sh || true
sleep 5
if ! pgrep -f fisco-bcos >/dev/null; then echo "!! FISCO nodes are not running, see $FISCO_DIR/nodes/127.0.0.1/node0/log" >&2; exit 1; fi

# ---------------------------------------------------------------- 4. python-sdk
log "Installing FISCO python-sdk in $SDK_DIR"
if [ ! -d "$SDK_DIR" ]; then
  if [ "$CN_MIRROR" = "1" ]; then
    git clone --depth 1 https://gitee.com/FISCO-BCOS/python-sdk "$SDK_DIR" \
      || git clone --depth 1 https://github.com/FISCO-BCOS/python-sdk "$SDK_DIR"
  else
    git clone --depth 1 https://github.com/FISCO-BCOS/python-sdk "$SDK_DIR" \
      || git clone --depth 1 https://gitee.com/FISCO-BCOS/python-sdk "$SDK_DIR"
  fi
fi
cd "$SDK_DIR"
pip install -r requirements.txt "${PIP_ARGS[@]}"
[ -f client_config.py ] || cp client_config.py.template client_config.py
mkdir -p bin/accounts bcos3sdklib/sdk

# C SDK shared library (download_c_libs.py hard-codes a local proxy, so fetch it directly)
if [ ! -f bcos3sdklib/libbcos-c-sdk.so ]; then
  fetch bcos3sdklib/libbcos-c-sdk.so \
    "https://github.com/FISCO-BCOS/bcos-c-sdk/releases/download/v${CSDK_VERSION}/libbcos-c-sdk.so" \
    || (cd bcos3sdklib && python download_c_libs.py)
fi

# SSL certificates of the chain + C SDK config with absolute paths
cp -f "$FISCO_DIR"/nodes/127.0.0.1/sdk/* bcos3sdklib/sdk/
cat > bcos3sdklib/bcos3_sdk_config.ini <<EOF
[common]
    thread_pool_size = 8
    message_timeout_ms = 30000

[cert]
    ssl_type = ssl
    ca_path = $SDK_DIR/bcos3sdklib/sdk
    ca_cert = ca.crt
    sdk_key = sdk.key
    sdk_cert = sdk.crt

[peers]
    node.0 = 127.0.0.1:20200
    node.1 = 127.0.0.1:20201
    node.2 = 127.0.0.1:20202
    node.3 = 127.0.0.1:20203
EOF
python "$PROJECT/scripts/patch_client_config.py" "$SDK_DIR"

# ---------------------------------------------------------------- 5. project requirements
log "Installing project requirements"
cd "$PROJECT"
pip install -r requirements.txt "${PIP_ARGS[@]}"
pip install "fastecdsa>=2.3" "${PIP_ARGS[@]}" \
  || echo "!! fastecdsa could not be built; the pure-Python P-256 backend will be used (slower crypto timings)"

# ---------------------------------------------------------------- 6. accounts + contracts
log "Creating accounts"
python scripts/make_accounts.py --sdk "$SDK_DIR" --password anoncert123 --cas 16 --nodes 4
log "Compiling contracts"
bash scripts/compile_contracts.sh

log "Done. Next:  source $VENV/bin/activate && cd $PROJECT && python scripts/check_fisco.py"
