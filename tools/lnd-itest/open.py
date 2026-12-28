#!/usr/bin/env python3
"""Channels opened inside CoinJoin rounds: two LND nodes A and B on regtest with taproot channels on, and a Rust
test whose taker opens channels from A to B as its own CoinJoin output.

- `open`: crates/vortex-ng-cli/tests/regtest_open.rs, `vortex-ng coinjoin --open-channel` (issue #65).
- `daemon`: crates/vortexd/tests/regtest_daemon.rs, the same asked of `vortexd` over its socket, and `vortexd` killed
  in the middle.

A gets a macaroon baked with the calls the README names for it, and no more. For `daemon` there is the command's as
well, which must not be enough.

Usage (tools/lnd-itest/run.sh): open.py open|daemon <empty work directory>, with bitcoind, lnd and lncli on PATH.
"""
import json
import os
import subprocess
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import drive  # noqa: E402

TAPROOT = ("--protocol.simple-taproot-chans", "--protocol.option-scid-alias", "--trickledelay=50")
# What `--open-channel` needs, by `uri:`: the network check, the four calls of the open, and the wallet's
# balance for a `--public` one (the anchor reserve).
OPEN_PERMISSIONS = ["uri:/lnrpc.Lightning/GetInfo", "uri:/lnrpc.Lightning/OpenChannel",
                    "uri:/lnrpc.Lightning/FundingStateStep", "uri:/lnrpc.Lightning/AbandonChannel",
                    "uri:/lnrpc.Lightning/ConnectPeer", "uri:/lnrpc.Lightning/WalletBalance"]
# For each test: the macaroon's calls, the pending channels B takes from one peer, and what to run. LND's default is
# one, and what most peers have: B refuses an open while it holds one pending. The daemon's test leaves B with one
# each time it has A abandon a channel.
TESTS = {
    "open": (OPEN_PERMISSIONS, 1, [["test", "-p", "vortex-ng-cli", "--test", "regtest_open"]]),
    "daemon": (OPEN_PERMISSIONS + ["uri:/lnrpc.Lightning/PendingChannels"], 5,
               [["build", "-p", "vortex-ng-cli"], ["test", "-p", "vortexd", "--test", "regtest_daemon"]]),
}


def cargo(args, env):
    more = ["--", "--nocapture"] if args[0] == "test" else []
    return subprocess.run(["cargo", args[0], "--locked", *args[1:], *more], env={**os.environ, **env},
                          stdin=subprocess.DEVNULL, check=False).returncode


def main():
    permissions, max_pending, commands = TESTS[sys.argv[1]]
    root = os.path.abspath(sys.argv[2])
    os.makedirs(root, mode=0o700)
    procs = []
    try:
        server = drive.http.server.ThreadingHTTPServer(("127.0.0.1", drive.FEE_PORT), drive.FeeHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        core = drive.Core(root)
        procs.append(core.proc)
        core.call("generatetoaddress", 1, drive.NOBODY)
        a = drive.Lnd(root, "a", core, 0, TAPROOT)
        procs.append(a.proc)
        b = drive.Lnd(root, "b", core, 1, TAPROOT, max_pending=max_pending)
        procs.append(b.proc)
        macaroon = f"{root}/open.macaroon"
        a.bake(macaroon, permissions)
        other = f"{root}/other.macaroon"
        b.bake(other, permissions)
        no_pending = f"{root}/no-pending.macaroon"
        a.bake(no_pending, OPEN_PERMISSIONS)
        env = {
            "VORTEX_NG_REGTEST_RPC": f"http://127.0.0.1:{drive.CORE_RPC}",
            "VORTEX_NG_REGTEST_COOKIE": core.cookie,
            "VORTEX_NG_LND_REST": f"127.0.0.1:{a.rest}",
            "VORTEX_NG_LND_CERT": f"{a.dir}/tls.cert",
            "VORTEX_NG_LND_MACAROON": macaroon,
            "VORTEX_NG_LND_MACAROON_NO_PENDING": no_pending,
            # B, as the node of somebody who mixed the two up.
            "VORTEX_NG_LND_OTHER_REST": f"127.0.0.1:{b.rest}",
            "VORTEX_NG_LND_OTHER_CERT": f"{b.dir}/tls.cert",
            "VORTEX_NG_LND_OTHER_MACAROON": other,
            "VORTEX_NG_OPEN_PEER": f"{b.pub}@127.0.0.1:{b.p2p}",
            # lncli for each node, as a JSON list (a path may hold a space).
            "VORTEX_NG_LNCLI_A": json.dumps(a.command()),
            "VORTEX_NG_LNCLI_B": json.dumps(b.command()),
        }
        status = next(filter(None, (cargo(args, env) for args in commands)), 0)
        if status != 0:
            for name in ("a", "b"):
                log = f"{root}/lnd-{name}.out"
                if os.path.exists(log):
                    with open(log, errors="replace") as f:
                        print(f"--- last lines of LND {name}:", *f.readlines()[-30:], sep="", file=sys.stderr)
        return status
    except Exception as e:  # pylint: disable=broad-except
        print(f"open: {e}", file=sys.stderr)
        return 1
    finally:
        drive.stop(procs)


if __name__ == "__main__":
    sys.exit(main())
