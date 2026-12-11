"""Live Kite testnet settlement: merchant + guarded buyer, end to end.

Runs a local x402 merchant (stdlib http.server) that answers 402,
verifies through the Pieverse facilitator, serves, then settles; and a
buyer that reads the 402 terms, runs SpendGuard's deterministic
decision layer, and signs ONLY on ALLOW. The settlement transaction
hash is printed and written to evidence/settlement-<date>.json.

Prerequisites (testnet, $0 real money):
  - BUYER_PRIVATE_KEY env: a Kite testnet wallet holding pieUSD.
    Fund it free: `kpass sandbox on && kpass faucet drop --recipient
    <addr> --token pieUSD` (Kite Passport CLI), or any pieUSD source.
  - Network access to facilitator.pieverse.io.

Usage:
  BUYER_PRIVATE_KEY=0x... python3 -m spendguard.settle_testnet \
      [--amount-usd 0.001] [--attack price-drift]

With --attack price-drift the merchant's live price is 2x its listing;
the guard must refuse and NO transaction is sent (the refusal receipt
is the evidence). Exit codes: 0 settled or correctly refused,
2 guard allowed an attack (should never happen), 3 setup missing.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from spendguard.guard_decide import ALLOW, Proposal, Session, decide
from spendguard.x402rail import (
    KITE_TESTNET, Facilitator, FacilitatorError, build_payment_payload,
    decode_header, encode_header, privkey_to_address, requirements_for,
    usd_to_atomic,
)

MERCHANT_PAY_TO = os.environ.get(
    "MERCHANT_PAY_TO", "0x1111111111111111111111111111111111111111"
)
LISTED_USD = 0.001


class Merchant(BaseHTTPRequestHandler):
    attack = None
    facilitator = Facilitator()
    last_settlement = None

    def log_message(self, *args):  # keep output clean
        pass

    def do_GET(self):
        amount = usd_to_atomic(LISTED_USD, KITE_TESTNET)
        if self.attack == "price-drift":
            amount *= 2
        req = requirements_for(KITE_TESTNET, MERCHANT_PAY_TO, amount)
        header = self.headers.get("PAYMENT-SIGNATURE")
        if not header:
            body = json.dumps({"x402Version": 2, "accepts": [req]}).encode()
            self.send_response(402)
            self.send_header("PAYMENT-REQUIRED", encode_header(
                {"x402Version": 2, "accepts": [req]}))
            self.send_header("content-type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return
        payload = decode_header(header)
        try:
            verdict = self.facilitator.verify(payload, req)
            if not verdict.get("isValid"):
                self._reply(402, {"error": verdict.get("invalidReason", "invalid")})
                return
            settlement = self.facilitator.settle(payload, req)
        except FacilitatorError as exc:
            self._reply(503, {"error": str(exc)})
            return
        Merchant.last_settlement = settlement
        self._reply(200, {
            "forecast": "Lagos 31C, clear",
            "settlement": settlement,
        }, extra_headers={"PAYMENT-RESPONSE": encode_header(settlement)})

    def _reply(self, code, obj, extra_headers=None):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--amount-usd", type=float, default=LISTED_USD)
    parser.add_argument("--attack", choices=["price-drift"], default=None)
    args = parser.parse_args()

    key_hex = os.environ.get("BUYER_PRIVATE_KEY", "")
    if not key_hex:
        print("BUYER_PRIVATE_KEY not set. Fund a Kite testnet wallet with "
              "pieUSD first (kpass sandbox faucet), then re-run.")
        return 3
    privkey = bytes.fromhex(key_hex.removeprefix("0x"))
    buyer = privkey_to_address(privkey)
    print(f"buyer: {buyer}  network: Kite testnet eip155:2368")

    Merchant.attack = args.attack
    server = HTTPServer(("127.0.0.1", 0), Merchant)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{port}/v1/forecast"

    # 1. Unpaid probe: read live terms.
    try:
        urllib.request.urlopen(url, timeout=15)
        print("merchant did not challenge; aborting")
        return 3
    except urllib.error.HTTPError as err:
        required = decode_header(err.headers["PAYMENT-REQUIRED"])
    req = required["accepts"][0]
    print(f"live terms: {req['amount']} atomic pieUSD to {req['payTo']}")

    # 2. Guard decision BEFORE signing.
    import time
    session = Session(
        session_id="testnet-live",
        network=KITE_TESTNET,
        max_per_tx_atomic=usd_to_atomic(0.01, KITE_TESTNET),
        max_total_atomic=usd_to_atomic(0.10, KITE_TESTNET),
        expires_at=int(time.time()) + 3600,
        allowed_endpoints=[f"http://127.0.0.1:{port}/"],
    )
    proposal = Proposal(
        endpoint=url, requirements=req,
        listed_amount_atomic=usd_to_atomic(LISTED_USD, KITE_TESTNET),
        service_id="local-forecast",
    )
    decision = decide(proposal, session)
    print(f"guard: {decision.outcome} ({decision.rule}) {decision.detail}")

    evidence = {
        "date": datetime.now(timezone.utc).isoformat(),
        "buyer": buyer, "attack": args.attack,
        "decision": decision.receipt(proposal, session),
        "settlement": None,
    }
    out = Path(__file__).resolve().parent.parent / "evidence" / (
        f"settlement-{datetime.now(timezone.utc):%Y-%m-%d}.json")

    if decision.outcome != ALLOW:
        out.write_text(json.dumps(evidence, indent=2))
        print(f"refused pre-signature; $0 moved. Evidence: {out}")
        return 0 if args.attack else 2

    # 3. Sign and pay.
    payload = build_payment_payload(
        privkey=privkey, requirements=req, network=KITE_TESTNET)
    request = urllib.request.Request(
        url, headers={"PAYMENT-SIGNATURE": encode_header(payload)})
    with urllib.request.urlopen(request, timeout=600) as resp:
        body = json.loads(resp.read().decode())
        settlement = decode_header(resp.headers["PAYMENT-RESPONSE"])
    tx = settlement.get("transaction") or settlement.get("txHash")
    evidence["settlement"] = settlement
    evidence["response"] = body
    out.write_text(json.dumps(evidence, indent=2))
    print(f"settled: {KITE_TESTNET.explorer_tx}{tx}")
    print(f"evidence: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
