#!/usr/bin/env python3
"""Channels opened inside CoinJoin rounds (issue #65): two LND nodes A and B on regtest with taproot channels on,
and the Rust test crates/vortex-ng-cli/tests/regtest_open.rs, whose taker opens channels from A to B as its own
CoinJoin output. A gets a macaroon baked with the calls the README names for `--open-channel`, and no more.

Usage (tools/lnd-itest/run.sh): open.py <empty work directory>, with bitcoind, lnd and lncli on PATH.
"""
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


def main():
    root = os.path.abspath(sys.argv[1])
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
        b = drive.Lnd(root, "b", core, 1, TAPROOT)
        procs.append(b.proc)
        macaroon = f"{root}/open.macaroon"
        a.bake(macaroon, OPEN_PERMISSIONS)
        lncli = lambda node: " ".join(node.command())  # noqa: E731 (paths here have no spaces)
        env = {
            "VORTEX_NG_REGTEST_RPC": f"http://127.0.0.1:{drive.CORE_RPC}",
            "VORTEX_NG_REGTEST_COOKIE": core.cookie,
            "VORTEX_NG_LND_REST": f"127.0.0.1:{a.rest}",
            "VORTEX_NG_LND_CERT": f"{a.dir}/tls.cert",
            "VORTEX_NG_LND_MACAROON": macaroon,
            "VORTEX_NG_OPEN_PEER": f"{b.pub}@127.0.0.1:{b.p2p}",
            "VORTEX_NG_LNCLI_A": lncli(a),
            "VORTEX_NG_LNCLI_B": lncli(b),
        }
        test = subprocess.run(
            ["cargo", "test", "--locked", "-p", "vortex-ng-cli", "--test", "regtest_open", "--", "--nocapture"],
            env={**os.environ, **env}, stdin=subprocess.DEVNULL, check=False)
        if test.returncode != 0:
            for name in ("a", "b"):
                log = f"{root}/lnd-{name}.out"
                if os.path.exists(log):
                    with open(log, errors="replace") as f:
                        print(f"--- last lines of LND {name}:", *f.readlines()[-30:], sep="", file=sys.stderr)
        return test.returncode
    except Exception as e:  # pylint: disable=broad-except
        print(f"open: {e}", file=sys.stderr)
        return 1
    finally:
        for proc in reversed(procs):
            proc.terminate()
        for proc in reversed(procs):
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    sys.exit(main())
