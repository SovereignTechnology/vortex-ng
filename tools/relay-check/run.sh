#!/usr/bin/env bash
# The Nostr draft's relay conformance check (`vortex-ng relay-check`) against real relay software and, over Tor,
# against public relays. Runs in a throwaway Kata VM (root, Debian, network on):
#
#   kata-run --net -- bash tools/relay-check/run.sh            # local relays, then public ones over Tor
#   WHICH=local kata-run --net -- bash tools/relay-check/run.sh # strfry and nostr-rs-relay only
#   WHICH=public ...                                            # public relays over Tor only
#
# Local: strfry and nostr-rs-relay, built from pinned tags with their own lock files, each on 127.0.0.1 with its
# shipped defaults (only the database path, the address and what a container needs are set), checked directly;
# and a second strfry that keeps ephemeral events one second instead of 300.
# Public: a Tor daemon is started and the relays in PUBLIC_RELAYS are checked through it, from fresh keys. Their
# test events name the network `relay-check` and expire within two minutes.
#
# Prints one report per relay and a summary line; exits 0 once the checks ran, whatever they found.
set -euo pipefail

STRFRY_TAG=1.1.3
STRFRY_COMMIT=16c00df04e264f4d68db5e10a48127f015c7824b
NRR_TAG=0.10.0
NRR_COMMIT=b5c1f642e4f4c3b9c54f5d18d66f4c53642076b4
PUBLIC_RELAYS=${PUBLIC_RELAYS:-wss://relay.damus.io,wss://nos.lol,wss://relay.primal.net,wss://relay.snort.social}
WHICH=${WHICH:-all}

src=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  rm -rf "$work"
}
trap cleanup EXIT

say() { printf '== %s\n' "$*"; }

wait_port() { # host port seconds
  for _ in $(seq 1 "$3"); do
    if (exec 3<>"/dev/tcp/$1/$2") 2>/dev/null; then return 0; fi
    sleep 1
  done
  return 1
}

clone_at() { # url tag commit dir
  git -c advice.detachedHead=false clone -q --depth 1 --branch "$2" "$1" "$4"
  local got
  got=$(git -C "$4" rev-parse HEAD)
  [ "$got" = "$3" ] || { echo "$1 $2 is $got, not the pinned $3" >&2; exit 1; }
}

say "build vortex-ng"
(cd "$src" && cargo build --locked -q -p vortex-ng-cli)
vortex="$src/target/debug/vortex-ng"

say "packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
packages=(git ca-certificates)
if [ "$WHICH" != public ]; then
  packages+=(g++ make pkg-config libssl-dev zlib1g-dev liblmdb-dev libflatbuffers-dev libsecp256k1-dev libzstd-dev
    libyaml-perl libtemplate-perl libregexp-grammars-perl protobuf-compiler cmake)
fi
if [ "$WHICH" != local ]; then packages+=(tor); fi
apt-get install -y -qq --no-install-recommends "${packages[@]}" >/dev/null

declare -A result

if [ "$WHICH" != public ]; then
  say "strfry $STRFRY_TAG"
  clone_at https://github.com/hoytech/strfry.git "$STRFRY_TAG" "$STRFRY_COMMIT" "$work/strfry"
  # Two compilers at a time: each C++ unit takes about a gigabyte, more than a small VM has for -j$(nproc).
  (cd "$work/strfry" && git submodule update -q --init && make -s setup-golpe >/dev/null 2>&1 && make -s -j2 >/dev/null)
  mkdir -p "$work/strfry-db"
  sed -e "s|^db = .*|db = \"$work/strfry-db/\"|" \
      -e 's|^\( *\)bind = .*|\1bind = "127.0.0.1"|' \
      -e 's|^\( *\)port = .*|\1port = 7777|' \
      -e 's|^\( *\)nofiles = .*|\1nofiles = 0|' \
      "$work/strfry/strfry.conf" > "$work/strfry.conf"
  "$work/strfry/strfry" --config="$work/strfry.conf" relay > "$work/strfry.log" 2>&1 &
  pids+=($!)
  wait_port 127.0.0.1 7777 30 || { tail -20 "$work/strfry.log"; exit 1; }
  # The same strfry keeping ephemeral events one second instead of 300 (its default stores them and serves them
  # to later queries, which the draft forbids for kind 21402).
  mkdir -p "$work/strfry-db-eph"
  sed -e "s|^db = .*|db = \"$work/strfry-db-eph/\"|" \
      -e 's|^\( *\)port = .*|\1port = 7779|' \
      -e 's|^\( *\)ephemeralEventsLifetimeSeconds = .*|\1ephemeralEventsLifetimeSeconds = 1|' \
      "$work/strfry.conf" > "$work/strfry-eph.conf"
  "$work/strfry/strfry" --config="$work/strfry-eph.conf" relay > "$work/strfry-eph.log" 2>&1 &
  pids+=($!)
  wait_port 127.0.0.1 7779 30 || { tail -20 "$work/strfry-eph.log"; exit 1; }

  say "nostr-rs-relay $NRR_TAG"
  clone_at https://github.com/scsibug/nostr-rs-relay.git "$NRR_TAG" "$NRR_COMMIT" "$work/nrr"
  (cd "$work/nrr" && RUSTUP_TOOLCHAIN="$(cd "$src" && rustc --version | cut -d' ' -f2)" cargo build -q --release --locked)
  mkdir -p "$work/nrr-db"
  cat > "$work/nrr.toml" <<EOF
[info]
relay_url = "ws://127.0.0.1:7778/"
name = "relay-check"
[database]
data_directory = "$work/nrr-db"
[network]
address = "127.0.0.1"
port = 7778
EOF
  "$work/nrr/target/release/nostr-rs-relay" --config "$work/nrr.toml" --db "$work/nrr-db" > "$work/nrr.log" 2>&1 &
  pids+=($!)
  wait_port 127.0.0.1 7778 30 || { tail -20 "$work/nrr.log"; exit 1; }

  say "relay-check: local relays, direct"
  set +e
  echo "ws://127.0.0.1:7777 = strfry $STRFRY_TAG, ws://127.0.0.1:7779 = the same with ephemeralEventsLifetimeSeconds = 1, ws://127.0.0.1:7778 = nostr-rs-relay $NRR_TAG"
  "$vortex" relay-check --direct --relays ws://127.0.0.1:7777,ws://127.0.0.1:7779,ws://127.0.0.1:7778
  result[local]=$?
  set -e
fi

if [ "$WHICH" != local ]; then
  say "tor"
  tor --SocksPort 127.0.0.1:9050 --DataDirectory "$work/tor" --Log "notice file $work/tor.log" > /dev/null 2>&1 &
  pids+=($!)
  for _ in $(seq 1 180); do
    if grep -q 'Bootstrapped 100%' "$work/tor.log" 2>/dev/null; then break; fi
    sleep 1
  done
  grep -q 'Bootstrapped 100%' "$work/tor.log" || { tail -5 "$work/tor.log"; exit 1; }

  say "relay-check: public relays, over Tor"
  set +e
  "$vortex" relay-check --relays "$PUBLIC_RELAYS"
  result[public]=$?
  set -e
fi

say "done: local=${result[local]:-skipped} public=${result[public]:-skipped} (exit 1 = some check failed)"
