#!/usr/bin/env bash
# joinstr pools that vortex-ng shares with joinstr's own command line client (ADR 0006), on regtest.
#
#   kata-run --net --cwd ~/Projects/vortex-ng -- bash tools/joinstr-interop/run.sh
#
# In a throwaway VM only: it installs packages, fetches joinstr at its pin (docs/upstream-pins.md), runs it and a
# regtest Bitcoin Core that holds its wallets, and builds vortex-ng from this tree. Who is in which pool stands at the
# head of crates/vortex-ng-cli/tests/joinstr_interop.rs, which also runs the relay, and the proxy that stands in for
# Tor: joinstr's client refuses to go without one. peer.py says what it replaces in joinstr's daemon.
# Not covered: joinstr's Electrum plugin, and so the recovery round, which only the plugin has.
set -euo pipefail

JOINSTR_REPO=https://gitlab.com/invincible-privacy/joinstr.git
JOINSTR_COMMIT=d1290d6c3dedc64766aa123ec97ba638915db035
CORE_VERSION=32.1
CORE_SHA256=61545c17c3120fb7412f896d248b11993af04ec8817aad3649c55b2afb044963
PORT=${VORTEX_NG_REGTEST_PORT:-18443}

repo=$(cd "$(dirname "$0")/../.." && pwd)
. "$repo/tools/download.sh"
work=$(mktemp -d)
pid=
cleanup() {
  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then kill "$pid"; wait "$pid" 2>/dev/null || true; fi
  rm -rf "$work"
}
trap cleanup EXIT

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends python3 python3-venv python3-dev git ca-certificates curl \
  build-essential pkg-config libssl-dev >/dev/null 2>&1

git -c advice.detachedHead=false clone -q "$JOINSTR_REPO" "$work/joinstr"
git -C "$work/joinstr" -c advice.detachedHead=false checkout -q "$JOINSTR_COMMIT"
[ "$(git -C "$work/joinstr" rev-parse HEAD)" = "$JOINSTR_COMMIT" ] || { echo "joinstr is not at the pin" >&2; exit 97; }
python3 -m venv "$work/venv"
"$work/venv/bin/pip" install -q --disable-pip-version-check -r "$work/joinstr/cli/requirements.txt" \
  >"$work/pip.log" 2>&1 || { tail -20 "$work/pip.log"; exit 21; }
echo "joinstr ${JOINSTR_COMMIT:0:12}, $("$work/venv/bin/python" --version)"

tarball="bitcoin-${CORE_VERSION}-x86_64-linux-gnu.tar.gz"
download "https://bitcoincore.org/bin/bitcoin-core-${CORE_VERSION}/${tarball}" "$work/$tarball"
echo "${CORE_SHA256}  ${work}/${tarball}" | sha256sum -c - >/dev/null
tar -xzf "$work/$tarball" -C "$work"
bin=$(dirname "$(find "$work/bitcoin-${CORE_VERSION}" -type f -name bitcoind | head -1)")
mkdir "$work/data"
"$bin/bitcoind" -regtest -datadir="$work/data" -listen=0 -dnsseed=0 \
  -rpcbind=127.0.0.1 -rpcallowip=127.0.0.1 -rpcport="$PORT" -printtoconsole=0 &
pid=$!
cookie="$work/data/regtest/.cookie"
for _ in $(seq 1 60); do [ -s "$cookie" ] && break; sleep 1; done
[ -s "$cookie" ] || { echo "bitcoind did not start" >&2; exit 97; }
cli() { "$bin/bitcoin-cli" -regtest -datadir="$work/data" -rpcport="$PORT" -rpcwait -rpcwaittimeout=60 "$@"; }
# joinstr's client signs with the node's wallet: one for each of its peers in the two pools.
addresses=
for wallet in creator joiner joiner2; do
  cli createwallet "$wallet" >/dev/null
  addresses+="$wallet=$(cli -rpcwallet="$wallet" getnewaddress "" bech32),"
done

cd "$repo"
VORTEX_NG_REGTEST_RPC="http://127.0.0.1:${PORT}" VORTEX_NG_REGTEST_COOKIE="$cookie" \
  VORTEX_NG_JOINSTR="$work/joinstr/cli" VORTEX_NG_JOINSTR_PYTHON="$work/venv/bin/python" \
  VORTEX_NG_JOINSTR_ADDRESSES="$addresses" \
  cargo test --locked -p vortex-ng-cli --test joinstr_interop -- --nocapture --test-threads=1
