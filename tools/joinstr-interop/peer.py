#!/usr/bin/env python3
"""joinstr's own daemon, for tools/joinstr-interop/run.sh: `peer.py <joinstr checkout>/cli`.

joinstr is not changed on disk. Its daemon asks the internet two things, and those two functions are replaced in memory:
whether its proxy is Tor (check.torproject.org), and the fee rate for a new pool (mempool.space). The proxy and the relay
are the test's, named in config.ini in JOINSTR_DIR. JOINSTRD_PORT is where its API listens, on loopback.
"""
import os
import sys

sys.path.insert(0, sys.argv[1])
import joinstrd  # noqa: E402
import uvicorn  # noqa: E402

joinstrd.ensure_tor = lambda: None
joinstrd.fetch_hour_fee = lambda: 1
# As it does itself when it is started as a program.
joinstrd.nostr_relay = joinstrd.rpc_config["relay"]
uvicorn.run(joinstrd.app, host="127.0.0.1", port=int(os.environ["JOINSTRD_PORT"]), log_level="warning")
