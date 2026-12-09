#!/usr/bin/env bash
# Compile contracts/*.sol with solc 0.8.11 into build/<Name>.abi and build/<Name>.bin
#   SOLC=/path/to/solc bash scripts/compile_contracts.sh   # use your own solc
#   EVM_VERSION=istanbul bash scripts/compile_contracts.sh # if the node rejects newer opcodes
set -euo pipefail
PROJECT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT"
SOLC="${SOLC:-$PROJECT/bin/solc-0.8.11}"
EVM_VERSION="${EVM_VERSION:-london}"

if [ ! -x "$SOLC" ]; then
  mkdir -p bin
  for u in "https://github.com/ethereum/solidity/releases/download/v0.8.11/solc-static-linux" \
           "https://binaries.soliditylang.org/linux-amd64/solc-linux-amd64-v0.8.11+commit.d7f03943"; do
    echo "downloading solc from $u"
    if curl -fL --retry 3 -o "$SOLC" "$u"; then break; fi
  done
  chmod +x "$SOLC"
fi
"$SOLC" --version | tail -1

rm -rf build && mkdir -p build
for f in contracts/*.sol; do
  "$SOLC" --optimize --optimize-runs 200 --evm-version "$EVM_VERSION" --bin --abi --overwrite -o build "$f"
done
# normalise names like contracts_X_sol_X.bin (solcjs style) to X.bin
for p in build/*_sol_*; do
  [ -e "$p" ] || continue
  mv -f "$p" "build/${p##*_sol_}"
done
for n in AnonCertRegistry CertChainRegistry ProcessRegistry; do
  test -s "build/$n.bin" && test -s "build/$n.abi" || { echo "!! build/$n.{abi,bin} missing" >&2; exit 1; }
  printf '  %-20s %6d bytes of bytecode\n' "$n" $(( $(wc -c < "build/$n.bin") / 2 ))
done
echo "contracts compiled into $PROJECT/build"
