#!/usr/bin/env python3
"""Spike S1/S2 (bipnip's CoinJoin channel cycle plan): what LND v0.21 does with channels opened through its
PSBT funding shim (from a CoinJoin-shaped transaction the opening node's own wallet builds), and with payments over
private taproot channels. Prints one `SPIKE <name>: PASS|FAIL|INFO …`
line per question and exits 0 once the lab ran, whatever the answers.

Four nodes on regtest: I (the initiator), S (the liquidity seller, public), P (the accepting peer), M (the Mostro
instance's node). Throwaway keys and coins only; everything binds to loopback.

Usage (tools/lnd-spike/run.sh): spike.py <empty work directory>, with bitcoind, lnd and lncli on PATH.
"""
import base64
import hashlib
import json
import os
import queue
import re
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lnd-itest"))
import drive  # noqa: E402  (the itest's Core, fee server and wait_for)

AMOUNT = 1_000_000
TAPROOT = os.environ.get("SPIKE_TAPROOT_TYPE", "TAPROOT")
RESULTS = []


def report(name, verdict, detail=""):
    line = f"SPIKE {name}: {verdict} {detail}".rstrip()
    RESULTS.append(line)
    print(line, flush=True)


class Node(drive.Lnd):
    """drive.Lnd with taproot channels, scid aliases and fast gossip switched on."""

    def __init__(self, root, name, core, offset):  # pylint: disable=super-init-not-called
        self.name = name
        self.dir = f"{root}/lnd-{name}"
        self.p2p = 19735 + offset
        self.rpc = 11009 + offset
        self.rest = 18080 + offset
        self.log_path = f"{root}/lnd-{name}.out"
        os.makedirs(self.dir, mode=0o700)
        self.log = open(self.log_path, "wb")
        self.proc = subprocess.Popen(
            ["lnd", f"--lnddir={self.dir}", "--bitcoin.regtest", "--bitcoin.node=bitcoind",
             f"--bitcoind.rpchost=127.0.0.1:{drive.CORE_RPC}", f"--bitcoind.rpccookie={core.cookie}",
             "--bitcoind.rpcpolling", "--bitcoind.blockpollinginterval=1s", "--bitcoind.txpollinginterval=1s",
             "--noseedbackup", "--nobootstrap", f"--listen=127.0.0.1:{self.p2p}",
             f"--rpclisten=127.0.0.1:{self.rpc}", f"--restlisten=127.0.0.1:{self.rest}", "--tlsdisableautofill",
             f"--fee.url=http://127.0.0.1:{drive.FEE_PORT}/fee.json", "--debuglevel=info", "--maxpendingchannels=10",
             "--protocol.simple-taproot-chans", "--protocol.option-scid-alias", "--trickledelay=50",
             f"--alias=spike-{name}"],
            stdin=subprocess.DEVNULL, stdout=self.log, stderr=self.log)
        try:
            drive.wait_for(f"{name} active", lambda: self.cli("state").get("state") == "SERVER_ACTIVE", 180, 1)
            self.pub = drive.wait_for(f"{name} info", lambda: self.cli("getinfo").get("identity_pubkey"))
            with open(f"{self.dir}/data/chain/bitcoin/regtest/admin.macaroon", "rb") as f:
                self._macaroon = f.read().hex()
            self._tls = ssl.create_default_context(cafile=f"{self.dir}/tls.cert")
            self._tls.check_hostname = False
        except Exception:
            # main() only stops nodes that came up: this one is stopped here, and gone before this returns.
            self.proc.terminate()
            try:
                self.proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
            self.log.close()
            raise

    def _request(self, path, body):
        return urllib.request.Request(f"https://127.0.0.1:{self.rest}{path}", json.dumps(body).encode(), {
            "content-type": "application/json", "Grpc-Metadata-macaroon": self._macaroon})

    def post(self, path, body):
        try:
            return json.load(urllib.request.urlopen(self._request(path, body), context=self._tls, timeout=120))
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"{path}: {e.code} {e.read()[:300]!r}") from None

    def delete(self, path):
        request = urllib.request.Request(f"https://127.0.0.1:{self.rest}{path}", method="DELETE",
                                         headers={"Grpc-Metadata-macaroon": self._macaroon})
        try:
            return json.load(urllib.request.urlopen(request, context=self._tls, timeout=120))
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"{path}: {e.code} {e.read()[:300]!r}") from None

    def stream(self, path, body):
        """A server-streaming call: its messages arrive on the returned queue, then None."""
        out = queue.Queue()

        def read():
            try:
                with urllib.request.urlopen(self._request(path, body), context=self._tls, timeout=600) as resp:
                    for line in resp:
                        if line.strip():
                            out.put(json.loads(line))
            except urllib.error.HTTPError as e:
                out.put({"error": {"message": f"{e.code} {e.read()[:300]!r}"}})
            except Exception as e:  # pylint: disable=broad-except
                out.put({"error": {"message": f"{type(e).__name__}: {e}"}})
            out.put(None)
        threading.Thread(target=read, daemon=True).start()
        return out


def next_message(stream, limit=120):
    try:
        message = stream.get(timeout=limit)
    except queue.Empty:
        raise RuntimeError("no message on the open stream") from None
    if message is None:
        raise RuntimeError("the open stream ended")
    if "error" in message:
        raise RuntimeError(f"open stream error: {message['error'].get('message')}")
    return message.get("result", message)


class Lab:
    def __init__(self, core, nodes):
        self.core = core
        self.nodes = nodes
        self.sink = nodes["M"].cli("newaddress", "p2tr")["address"]

    def mine(self, blocks, to=None):
        while blocks > 0:
            n = min(blocks, 20)
            self.core.call("generatetoaddress", n, to or self.sink)
            blocks -= n
        tip = self.core.call("getblockcount")
        for node in self.nodes.values():
            drive.wait_for(f"{node.name} at {tip}", lambda n=node: n.synced(tip), 180, 0.5)

    def open_psbt(self, funder, peer, *, private, ctype, scid_alias=False, extra_outputs=2):
        """Opens funder→peer with a funding shim and a transaction funder's wallet builds with `extra_outputs`
        more outputs of the same amount (a CoinJoin's shape). Returns (stream, pending id, funded psbt)."""
        pid = os.urandom(32)
        body = {"node_pubkey": base64.b64encode(bytes.fromhex(peer.pub)).decode(),
                "local_funding_amount": str(AMOUNT), "private": private, "commitment_type": ctype,
                "funding_shim": {"psbt_shim": {"pending_chan_id": base64.b64encode(pid).decode(),
                                               "no_publish": True}}}
        if scid_alias:
            body["scid_alias"] = True
        stream = funder.stream("/v1/channels/stream", body)
        fund = next_message(stream)["psbt_fund"]
        outputs = {fund["funding_address"]: int(fund["funding_amount"])}
        for _ in range(extra_outputs):
            outputs[funder.cli("newaddress", "p2tr")["address"]] = AMOUNT
        funded = funder.cli("wallet", "psbt", "fund", "--outputs", json.dumps(outputs), "--sat_per_vbyte", "3")
        return stream, pid, funded["psbt"], fund["funding_address"]

    def verify(self, funder, pid, psbt):
        funder.post("/v1/funding/step", {"psbt_verify": {
            "pending_chan_id": base64.b64encode(pid).decode(), "funded_psbt": psbt, "skip_finalize": True}})

    def sign_and_send(self, funder, psbt):
        final = funder.cli("wallet", "psbt", "finalize", "--funded_psbt", psbt)
        return self.core.call("sendrawtransaction", final["final_tx"])

    def wait_open(self, stream, limit=180):
        until = time.monotonic() + limit
        seen = []
        while time.monotonic() < until:
            message = next_message(stream, max(1, until - time.monotonic()))
            seen.append(next(iter(message)))
            if "chan_open" in message:
                return seen
            self.mine(1)
        raise RuntimeError(f"never opened; saw {seen}")

    def channel(self, node, txid):
        for c in node.cli("listchannels").get("channels", []):
            if c["channel_point"].startswith(txid + ":"):
                return c
        return None

    def in_graph(self, node, point):
        graph = node.cli("describegraph")
        return any(e.get("chan_point") == point for e in graph.get("edges", []))


def scenario_private_taproot(lab, i, s):
    stream, pid, psbt, address = lab.open_psbt(i, s, private=True, ctype=TAPROOT, scid_alias=True)
    lab.verify(i, pid, psbt)
    txid = lab.sign_and_send(i, psbt)
    seen = lab.wait_open(stream)
    tx = lab.core.call("getrawtransaction", txid, True)
    equal = [o for o in tx["vout"] if round(o["value"] * 1e8) == AMOUNT]
    types = sorted({o["scriptPubKey"]["type"] for o in equal})
    chan = lab.channel(i, txid)
    ok = chan is not None and chan.get("private") and len(equal) == 3 and types == ["witness_v1_taproot"]
    report("S1.private-taproot-psbt", "PASS" if ok else "FAIL",
           f"stream={seen} commitment_type={chan and chan.get('commitment_type')} private={chan and chan.get('private')}"
           f" equal_outputs={len(equal)} types={types} funding_at={address[:12]}…")
    return chan


def scenario_private_not_in_graph(lab, i_chan, anchors, s, m):
    """Run after the public anchors channel was announced and reached M: that is the positive control (gossip
    works, and had the time). The private taproot channel, deeper still by then, must be in neither S's graph
    nor M's. Checked any sooner, a channel announced by mistake would pass: LND opens before six confirmations."""
    if not anchors or not anchors[1]:
        report("S1.private-taproot-not-in-graph", "FAIL",
               "no positive control: the anchors channel never reached M's graph")
        return
    txid = i_chan["channel_point"].split(":")[0]
    depth = lab.core.call("getrawtransaction", txid, True).get("confirmations", 0)
    seen = [n.name for n in (s, m) if lab.in_graph(n, i_chan["channel_point"])]
    report("S1.private-taproot-not-in-graph", "PASS" if not seen and depth >= 6 else "FAIL",
           f"funding depth={depth}; the anchors channel is in M's graph (control); private seen in={seen}")


def scenario_public_taproot(lab, i, s):
    # Only LND's own answer to the open request counts as a refusal. A failure to prepare the PSBT, a stream
    # that times out, or a failed cancel after an accepted open goes to the probe's failure handler in main().
    try:
        _, pid, _, _ = lab.open_psbt(i, s, private=False, ctype=TAPROOT, extra_outputs=0)
    except RuntimeError as e:
        if "must be private" not in str(e).lower():
            raise
        report("S1.public-taproot", "INFO", f"refused: {str(e)[:200]}")
        return
    report("S1.public-taproot", "INFO", "LND ACCEPTED an announced taproot open request; not funding it")
    i.post("/v1/funding/step", {"shim_cancel": {"pending_chan_id": base64.b64encode(pid).decode()}})


def scenario_public_anchors(lab, i, s, m):
    stream, pid, psbt, _ = lab.open_psbt(i, s, private=False, ctype="ANCHORS")
    lab.verify(i, pid, psbt)
    txid = lab.sign_and_send(i, psbt)
    lab.wait_open(stream)
    lab.mine(6)
    chan = lab.channel(i, txid)
    tx = lab.core.call("getrawtransaction", txid, True)
    funding = tx["vout"][int(chan["channel_point"].split(":")[1])]["scriptPubKey"]["type"]
    announced = drive.wait_for("the anchors channel in M's graph",
                               lambda: lab.in_graph(m, chan["channel_point"]), 120, 2) if chan else False
    report("S1.public-anchors-psbt", "PASS" if chan and announced and funding == "witness_v0_scripthash" else "FAIL",
           f"commitment_type={chan and chan.get('commitment_type')} funding_type={funding} in_M_graph={announced}")
    return (chan["channel_point"], announced) if chan else None


def scenario_cancel(lab, i, s):
    # Checked on this probe's own shim: LND does not list funding shims in `pendingchannels`, and another
    # scenario's channel may still be pending there. The cancel must end this open's stream, and the pending
    # channel id must then be unknown to LND: a `psbt_verify` for it is refused.
    stream, pid, psbt, _ = lab.open_psbt(i, s, private=True, ctype=TAPROOT, extra_outputs=0)
    i.post("/v1/funding/step", {"shim_cancel": {"pending_chan_id": base64.b64encode(pid).decode()}})
    try:
        next_message(stream, 30)
        ended, stream_ended = "stream went on", False
    except RuntimeError as e:
        ended, stream_ended = str(e)[:160], True
    try:
        lab.verify(i, pid, psbt)
        gone, verify = False, "verify accepted"
    except RuntimeError as e:
        gone, verify = True, f"verify refused: {str(e)[:120]}"
    report("S1.shim-cancel-before-verify", "PASS" if stream_ended and gone else "FAIL", f"{ended}; {verify}")


def pending_points(node):
    return {p["channel"]["channel_point"] for p in node.cli("pendingchannels").get("pending_open_channels", [])}


def funding_point(lab, psbt, address):
    """The outpoint `psbt` pays to the channel's funding `address`: its unsigned transaction's txid is the
    funding txid, as finalizing adds only witnesses."""
    tx = lab.core.call("decodepsbt", psbt)["tx"]
    index = [o["n"] for o in tx["vout"] if o["scriptPubKey"].get("address") == address]
    if len(index) != 1:
        raise RuntimeError(f"the PSBT pays the funding address {len(index)} times, not once")
    return f"{tx['txid']}:{index[0]}"


def scenario_abandon(lab, i, s):
    _, pid, psbt, address = lab.open_psbt(i, s, private=True, ctype=TAPROOT, extra_outputs=0)
    lab.verify(i, pid, psbt)
    # This probe's own channel, by the outpoint its PSBT funds: another scenario's may still be pending on I,
    # and is never touched. If this one does not show up, nothing is abandoned.
    point = funding_point(lab, psbt, address)
    try:
        drive.wait_for("this probe's pending channel", lambda: point in pending_points(i), 30, 1)
    except RuntimeError:
        report("S1.abandon-after-verify", "FAIL", f"{point} never pending on I: nothing abandoned")
        return
    txid, index = point.split(":")
    tried = []
    try:  # the RPC field vortex-ng's draft names; lncli has no flag for it
        i.delete(f"/v1/channels/abandon/{txid}/{index}?pending_funding_shim_only=true")
        tried.append("rest pending_funding_shim_only=ok")
    except RuntimeError as e:
        tried.append(f"rest pending_funding_shim_only=refused({str(e)[-120:]})")
    for extra in ([], ["--i_know_what_i_am_doing"]):
        if tried[0].endswith("=ok"):
            break
        try:
            i.cli("abandonchannel", "--funding_txid", txid, "--output_index", index, *extra)
            tried.append(f"{extra or 'plain'}=ok")
            break
        except RuntimeError as e:
            tried.append(f"{extra or 'plain'}=refused({str(e)[:90]})")
    left = [p for p in i.cli("pendingchannels").get("pending_open_channels", [])
            if p["channel"]["channel_point"] == point]
    peer_left = [p for p in s.cli("pendingchannels").get("pending_open_channels", [])
                 if p["channel"]["channel_point"] == point]
    report("S1.abandon-after-verify", "PASS" if not left else "FAIL",
           f"{tried}; I still pending={len(left)}; S still pending={len(peer_left)}")


def scid_of(channel):
    """The channel's real short channel id as lncli prints it, whichever field holds the number."""
    for key in ("scid", "chan_id"):
        value = channel.get(key)
        if isinstance(value, str) and value.isdigit():
            return value
    return None


def pay(node, invoice, *extra, attempts=6):
    """payinvoice, again while pathfinding still says the new channels cannot carry it."""
    out = ""
    for attempt in range(1, attempts + 1):
        done = subprocess.run(node.command("payinvoice", "--pay_req", invoice, *extra, "-f"),
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=150, check=False)
        out = (done.stdout + done.stderr).strip()
        if "SUCCEEDED" in out:
            return True, out, attempt
        if "INSUFFICIENT_BALANCE" not in out and "NO_ROUTE" not in out:
            break
        time.sleep(5)
    return False, out, attempt


def scenario_routing(lab, nodes, i_chan):
    i, s, p, m = nodes["I"], nodes["S"], nodes["P"], nodes["M"]
    report("S2.channel-fields", "INFO", f"listchannels keys={sorted(i_chan)} chan_id={i_chan.get('chan_id')!r} "
           f"scid={i_chan.get('scid')!r} alias_scids={i_chan.get('alias_scids')!r} "
           f"peer_scid_alias={i_chan.get('peer_scid_alias')!r}")
    # S sells P a private taproot channel (the lease), M has a public channel to S.
    stream, pid, psbt, _ = lab.open_psbt(s, p, private=True, ctype=TAPROOT, scid_alias=True)
    lab.verify(s, pid, psbt)
    lab.sign_and_send(s, psbt)
    lab.wait_open(stream)
    # M pushes half to S, so both directions have liquidity: S→M for the payer's leg, M→S for the payout.
    m.cli("openchannel", "--node_key", s.pub, "--local_amt", str(3 * AMOUNT), "--push_amt", str(3 * AMOUNT // 2),
          "--sat_per_vbyte", "3")
    lab.mine(8)
    amount = 50_000

    def ready():
        ms = [c for c in m.cli("listchannels")["channels"] if c.get("remote_pubkey") == s.pub and c.get("active")]
        sp = [c for c in s.cli("listchannels")["channels"] if c.get("remote_pubkey") == p.pub and c.get("active")]
        return bool(ms and sp and int(ms[0].get("local_balance", 0)) > 10 * amount)
    drive.wait_for("M→S and S→P active", ready, 120, 1)
    drive.wait_for("P knows S's public channel", lambda: len(p.cli("describegraph").get("edges", [])) >= 1, 120, 2)
    time.sleep(5)
    fee_limit = max(10, amount * 2 // 1000)  # bipnipd's routing_fee_cap_sats for this size: 0.2 %, at least 10
    sp = [c for c in s.cli("listchannels")["channels"] if c.get("remote_pubkey") == p.pub][0]
    sp_real = scid_of(sp)
    sp_aliases = set(map(str, sp.get("alias_scids") or [])) | {str(sp.get("peer_scid_alias") or "")}
    for kind, args in (("hint", ["--private"]),
                       ("blinded-1hop", ["--blind", "--min_real_blinded_hops", "1", "--num_blinded_hops", "1"]),
                       ("blinded-default", ["--blind"])):
        try:
            invoice = p.cli("addinvoice", "--amt", str(amount), "--expiry", "7200", *args)["payment_request"]
            decoded = p.cli("decodepayreq", invoice)
            hint = "-"
            if kind == "hint":
                hops = [str(h.get("chan_id")) for r in decoded.get("route_hints") or [] for h in r.get("hop_hints", [])]
                hint = ["real" if h == sp_real else "alias" if h in sp_aliases else f"other:{h}" for h in hops]
            ok, out, tries = pay(m, invoice, "--fee_limit", str(fee_limit), "--cltv_limit", "1008", "--timeout", "60s")
            if not ok:
                last = m.cli("listpayments", "--include_incomplete", "--max_payments", "1", "--paginate_forwards=false")
                for payment in last.get("payments", [])[-1:]:
                    fails = [(h.get("failure") or {}) for h in payment.get("htlcs", [])]
                    out += (f" | htlcs={len(payment.get('htlcs', []))} failures="
                            f"{[(f.get('code'), f.get('failure_source_index')) for f in fails]}")
                for node in (m, s, p):
                    with open(node.log_path, errors="replace") as f:
                        lines = [ln.strip()[-180:] for ln in f if "blind" in ln.lower() and
                                 any(w in ln for w in ("ERR", "WRN", "fail", "Fail", "unable"))]
                    if lines:
                        report(f"S2.payout-{kind}-log-{node.name}", "INFO", " || ".join(lines[-3:]))
            report(f"S2.payout-{kind}", "PASS" if ok else "FAIL",
                   f"tries={tries} min_final_cltv={decoded.get('cltv_expiry')} expiry={decoded.get('expiry')} "
                   f"hints={len(decoded.get('route_hints') or [])} hint_scid={hint} "
                   f"blinded={len(decoded.get('blinded_paths') or [])} fee_limit={fee_limit} out={out[-260:]!r}")
        except (RuntimeError, subprocess.TimeoutExpired) as e:
            report(f"S2.payout-{kind}", "FAIL", str(e)[:200])
    # The initiator pays M's hold invoice over its own private taproot channel, first hop pinned.
    i_now = [c for c in i.cli("listchannels")["channels"] if c["channel_point"] == i_chan["channel_point"]][0]
    first_hop = scid_of(i_now)
    preimage = os.urandom(32)
    digest = hashlib.sha256(preimage).hexdigest()
    hold = m.cli("addholdinvoice", digest, "--amt", "30000", "--cltv_expiry_delta", "144")["payment_request"]
    settled = False
    try:
        settled = pay_hold_invoice(i, m, hold, digest, preimage, first_hop)
    finally:
        # Nothing may stay held on I's channel when the close probe runs. A cancel that fails raises, and
        # main() then skips the close probe.
        if not settled:
            m.cli("cancelinvoice", digest)


def pay_hold_invoice(i, m, hold, digest, preimage, first_hop):
    """I pays M's hold invoice with the first hop pinned; True once M has settled it."""
    out = ""
    for attempt in range(1, 7):
        paying = subprocess.Popen(i.command("payinvoice", "--pay_req", hold, "--fee_limit", "60", "--outgoing_chan_id",
                                            str(first_hop), "--timeout", "120s", "-f"),
                                  stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        until = time.monotonic() + 90
        while time.monotonic() < until and paying.poll() is None:
            if m.cli("lookupinvoice", digest).get("state") == "ACCEPTED":
                break
            time.sleep(1)
        if paying.poll() is None and m.cli("lookupinvoice", digest).get("state") == "ACCEPTED":
            m.cli("settleinvoice", preimage.hex())
            out, _ = paying.communicate(timeout=90)
            report("S2.payer-hold-invoice-pinned", "PASS" if "SUCCEEDED" in out else "FAIL",
                   f"tries={attempt} first_hop={first_hop} {out.strip()[-140:]!r}")
            return True
        if paying.poll() is None:
            paying.kill()
        out, _ = paying.communicate()
        if m.cli("lookupinvoice", digest).get("state") == "ACCEPTED":
            # Accepted just as the attempt was stopped: settled, so that no HTLC stays on I's channel.
            m.cli("settleinvoice", preimage.hex())
            report("S2.payer-hold-invoice-pinned", "PASS",
                   f"tries={attempt} first_hop={first_hop} (accepted as the attempt was stopped)")
            return True
        if "INSUFFICIENT_BALANCE" not in out and "NO_ROUTE" not in out:
            break
        time.sleep(5)
    report("S2.payer-hold-invoice-pinned", "FAIL", f"first_hop={first_hop} payer said {out.strip()[-200:]!r}")
    return False


def scenario_close(lab, i, i_chan, m):
    delivery = m.cli("newaddress", "p2tr")["address"]
    txid, index = i_chan["channel_point"].split(":")
    closing = subprocess.Popen(i.command("closechannel", "--funding_txid", txid, "--output_index", index,
                                         "--delivery_addr", delivery, "--sat_per_vbyte", "3"),
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    # Without --block, lncli returns once the closing transaction is broadcast, and prints its txid.
    try:
        out, _ = closing.communicate(timeout=60)
    except subprocess.TimeoutExpired:
        closing.kill()
        out, _ = closing.communicate()
    out = out or ""
    found = re.search(r'"closing_txid":\s*"([0-9a-f]{64})"', out)
    if not found:
        report("S1.coop-close-taproot", "FAIL", f"lncli named no closing transaction: {out.strip()[-160:]!r}")
        return
    closing_txid = found.group(1)
    # Mined only once Core's mempool holds it: blocks mined any sooner would not confirm it.
    try:
        drive.wait_for("the closing transaction in the mempool",
                       lambda: lab.core.call("getmempoolentry", closing_txid), 60, 1)
    except RuntimeError:
        report("S1.coop-close-taproot", "FAIL", f"{closing_txid} never reached Core's mempool")
        return
    lab.mine(3)

    def gone():
        return [c for c in i.cli("closedchannels").get("channels", [])
                if c.get("channel_point") == i_chan["channel_point"]]

    try:
        closed = drive.wait_for("the channel in I's closed channels", gone, 60, 1)
    except RuntimeError:
        report("S1.coop-close-taproot", "FAIL", f"{closing_txid} mined, the channel not closed on I")
        return
    tx = lab.core.call("getrawtransaction", closed[0]["closing_tx_hash"], True)
    witness = tx["vin"][0].get("txinwitness", [])
    to_delivery = [o for o in tx["vout"] if o["scriptPubKey"].get("address") == delivery]
    keypath = len(witness) == 1 and len(witness[0]) == 128
    report("S1.coop-close-taproot", "PASS" if keypath and to_delivery else "FAIL",
           f"inputs={len(tx['vin'])} witness_items={len(witness)} keypath_sig={keypath} "
           f"to_delivery={bool(to_delivery)} outputs={[o['scriptPubKey']['type'] for o in tx['vout']]}")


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
        nodes = {}
        for offset, name in enumerate("ISPM"):
            nodes[name] = Node(root, name, core, offset)
            procs.append(nodes[name].proc)
        lab = Lab(core, nodes)
        i, s, p, m = (nodes[k] for k in "ISPM")
        for funded in (i, s, m):
            lab.mine(3, funded.cli("newaddress", "p2tr")["address"])
        lab.mine(101)
        for funded in (i, s, m):
            drive.wait_for(f"{funded.name}'s balance",
                           lambda n=funded: int(n.cli("walletbalance").get("confirmed_balance", 0)) > 0)
        for a, b in ((i, s), (s, p), (m, s)):
            a.cli("connect", f"{b.pub}@127.0.0.1:{b.p2p}")
        print("lab up:", {k: v.cli("getinfo")["version"] for k, v in nodes.items()}, flush=True)
        print("openchannel --help (channel types):",
              [ln.strip() for ln in subprocess.run(i.command("openchannel", "--help"), capture_output=True,
                                                   text=True, check=False).stdout.splitlines()
               if "channel_type" in ln or "taproot" in ln.lower()][:6], flush=True)
        i_chan = anchors = None
        for name, run in (("private-taproot", lambda: scenario_private_taproot(lab, i, s)),
                          ("public-taproot", lambda: scenario_public_taproot(lab, i, s)),
                          ("public-anchors", lambda: scenario_public_anchors(lab, i, s, m)),
                          ("cancel", lambda: scenario_cancel(lab, i, s)),
                          ("abandon", lambda: scenario_abandon(lab, i, s))):
            try:
                value = run()
                if name == "private-taproot":
                    i_chan = value
                elif name == "public-anchors":
                    anchors = value
            except Exception as e:  # pylint: disable=broad-except
                report(f"S1.{name}", "FAIL", f"{type(e).__name__}: {str(e)[:240]}")
        if i_chan:
            try:
                scenario_private_not_in_graph(lab, i_chan, anchors, s, m)
            except Exception as e:  # pylint: disable=broad-except
                report("S1.private-taproot-not-in-graph", "FAIL", f"{type(e).__name__}: {str(e)[:240]}")
        else:
            # Measured on the private taproot channel, which S1.private-taproot did not open: said, not left out.
            for name in ("S1.private-taproot-not-in-graph", "S2.routing", "S1.coop-close-taproot"):
                report(name, "SKIP", "no private taproot channel to measure on (see S1.private-taproot)")
        if i_chan:
            try:
                scenario_routing(lab, nodes, i_chan)
            except Exception as e:  # pylint: disable=broad-except
                report("S2.routing", "FAIL", f"{type(e).__name__}: {str(e)[:240]}")
                # A probe HTLC may still be held on I's channel: a close now would measure that, not the close.
                report("S1.coop-close-taproot", "SKIP", "the routing probe did not end cleanly")
            else:
                try:
                    scenario_close(lab, i, i_chan, m)
                except Exception as e:  # pylint: disable=broad-except
                    report("S1.coop-close-taproot", "FAIL", f"{type(e).__name__}: {str(e)[:240]}")
        print("==== SPIKE SUMMARY ====", *RESULTS, sep="\n", flush=True)
        return 0
    except Exception as e:  # pylint: disable=broad-except
        print(f"spike setup failed: {type(e).__name__}: {e}", file=sys.stderr)
        for name in "ISPM":
            log = f"{root}/lnd-{name}.out"
            if os.path.exists(log):
                with open(log, errors="replace") as f:
                    print(f"--- last lines of LND {name}:", *f.readlines()[-20:], sep="", file=sys.stderr)
        return 1
    finally:
        for proc in reversed(procs):
            proc.terminate()
        for proc in reversed(procs):
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                # Gone before the runner removes the lab directory under it.
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    sys.exit(main())
