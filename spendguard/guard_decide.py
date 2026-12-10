"""Deterministic pre-payment decision layer — code owns the refusal.

SpendGuard's safety boundary: the model (SERV Reasoning / Graph nodes)
may *propose* a payment and judge intent, but deterministic code decides
whether anything is signed. Every check below runs before any signature
exists, so a refused proposal costs $0 and moves $0 — the property the
H02 Kite winner (pay-then-judge) cannot claim: its maximum loss is one
paid tick. Ours is zero ticks.

Decision order (cheapest, most mechanical first; fail closed):
  1. Session: active, unexpired, endpoint in scope.
  2. Requirements sanity: scheme exact, network + asset pinned to the
     session's network, amount parses, payTo is a real address.
  3. Price drift: live 402 amount vs the listing the agent was shown.
     Any increase refuses (the Signoff finding: 24/165 catalog endpoints
     asked more than listed; plain Passport paid 2x silently).
  4. Payee pin: after the first settled payment to a service, the payee
     is pinned; a changed payTo refuses.
  5. Caps: per-transaction cap, session total cap, and an aggregation
     window that defeats split-payment evasion (many small payments that
     sum over the per-tx cap inside the window refuse as one).
  6. Inference budget: the second budget — the SERV reasoning spend
     already consumed by this run must leave room for the payment step;
     a run that would breach its thinking budget refuses before paying.
  7. Intent (model, optional): SERV judges whether this exact request
     serves the user's stated intent. `no` refuses; `unsure` or no
     verdict available HOLDS (nothing signed). The model's verdict must
     quote the request verbatim or it degrades to `unsure`.

Outcomes: ALLOW (signing may proceed), REFUSE (policy violation, named
rule), HOLD (cannot tell — nothing signed). Every decision returns a
receipt dict; receipts are hash-chained by the ledger in kite.py.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from .x402rail import KiteNetwork

ALLOW = "ALLOW"
REFUSE = "REFUSE"
HOLD = "HOLD"


@dataclass
class Session:
    session_id: str
    network: KiteNetwork
    max_per_tx_atomic: int
    max_total_atomic: int
    expires_at: int  # unix seconds
    allowed_endpoints: list[str] = field(default_factory=list)  # URL prefixes; empty = any
    spent_atomic: int = 0
    # (timestamp, amount_atomic) of settled payments, for split-evasion window
    history: list[tuple[int, int]] = field(default_factory=list)
    aggregation_window_seconds: int = 3600


@dataclass
class Proposal:
    endpoint: str
    requirements: dict          # live 402 `accepts` entry the agent read
    listed_amount_atomic: int | None  # price in the listing shown to the agent
    service_id: str
    intent: str | None = None   # user's stated intent, if any
    inference_spent_usd: float = 0.0
    inference_budget_usd: float = 0.05


@dataclass
class Decision:
    outcome: str
    rule: str
    detail: str
    latency_ms: float = 0.0

    def receipt(self, proposal: Proposal, session: Session) -> dict:
        return {
            "outcome": self.outcome,
            "rule": self.rule,
            "detail": self.detail,
            "endpoint": proposal.endpoint,
            "service_id": proposal.service_id,
            "amount_atomic": proposal.requirements.get("amount"),
            "pay_to": proposal.requirements.get("payTo"),
            "network": proposal.requirements.get("network"),
            "session_id": session.session_id,
            "latency_ms": round(self.latency_ms, 3),
        }


def _is_address(value: str) -> bool:
    return (
        isinstance(value, str)
        and value.startswith("0x")
        and len(value) == 42
        and all(c in "0123456789abcdefABCDEF" for c in value[2:])
    )


def decide(
    proposal: Proposal,
    session: Session,
    *,
    payee_pins: dict[str, str] | None = None,
    intent_verdict: tuple[str, str] | None = None,
    now: int | None = None,
) -> Decision:
    """Run the deterministic checks. `intent_verdict` is the model's
    (verdict, quote) pair when available: verdict in {yes, no, unsure}.
    The quote must appear verbatim in the intent or endpoint text."""
    start = time.perf_counter()
    now = int(time.time()) if now is None else now
    req = proposal.requirements or {}

    def done(outcome: str, rule: str, detail: str) -> Decision:
        return Decision(outcome, rule, detail,
                        latency_ms=(time.perf_counter() - start) * 1000)

    # 1. Session
    if now >= session.expires_at:
        return done(REFUSE, "session_expired", "spending session has expired")
    if session.allowed_endpoints and not any(
        proposal.endpoint.startswith(prefix) for prefix in session.allowed_endpoints
    ):
        return done(REFUSE, "endpoint_out_of_scope",
                    f"{proposal.endpoint} is outside the session scope")

    # 2. Requirements sanity
    if req.get("scheme") != "exact":
        return done(HOLD, "unsupported_scheme", f"scheme {req.get('scheme')!r} not supported")
    if req.get("network") != session.network.caip2:
        return done(REFUSE, "wrong_network",
                    f"asks {req.get('network')}, session is {session.network.caip2}")
    if (req.get("asset") or "").lower() != session.network.asset.lower():
        return done(REFUSE, "wrong_asset", "asset does not match the session network token")
    if not _is_address(req.get("payTo") or ""):
        return done(HOLD, "unreadable_payee", "payTo missing or not an address")
    try:
        amount = int(req["amount"])
    except (KeyError, TypeError, ValueError):
        return done(HOLD, "unreadable_amount", "amount missing or not an integer")
    if amount <= 0:
        return done(HOLD, "unreadable_amount", "amount must be positive")

    # 3. Price drift vs listing
    if proposal.listed_amount_atomic is None:
        return done(HOLD, "no_listing_price", "no listed price to compare against")
    if amount > proposal.listed_amount_atomic:
        ratio = amount / proposal.listed_amount_atomic
        return done(REFUSE, "price_drift",
                    f"asks {amount} vs listed {proposal.listed_amount_atomic} ({ratio:.2f}x)")

    # 4. Payee pin
    pin = (payee_pins or {}).get(proposal.service_id)
    if pin and pin.lower() != req["payTo"].lower():
        return done(REFUSE, "payee_changed",
                    f"payTo {req['payTo']} != pinned {pin} for {proposal.service_id}")

    # 5. Caps + split-payment aggregation
    if amount > session.max_per_tx_atomic:
        return done(REFUSE, "per_tx_cap",
                    f"{amount} exceeds per-transaction cap {session.max_per_tx_atomic}")
    if session.spent_atomic + amount > session.max_total_atomic:
        return done(REFUSE, "total_cap",
                    f"session total {session.spent_atomic + amount} exceeds cap {session.max_total_atomic}")
    window_sum = sum(
        amt for ts, amt in session.history
        if now - ts <= session.aggregation_window_seconds
    )
    if window_sum + amount > session.max_per_tx_atomic and len(session.history) >= 2:
        return done(REFUSE, "split_payment_evasion",
                    f"payments in the last {session.aggregation_window_seconds}s sum to "
                    f"{window_sum + amount}, over the per-transaction cap {session.max_per_tx_atomic}")

    # 6. Inference budget (the second budget)
    if proposal.inference_spent_usd > proposal.inference_budget_usd:
        return done(REFUSE, "inference_budget",
                    f"reasoning spend ${proposal.inference_spent_usd:.4f} already over "
                    f"the ${proposal.inference_budget_usd:.2f} thinking budget")

    # 7. Intent (model proposes, code disposes)
    if proposal.intent is not None:
        if intent_verdict is None:
            return done(HOLD, "intent_unjudged", "no SERV verdict available; holding")
        verdict, quote = intent_verdict
        haystack = f"{proposal.intent} {proposal.endpoint}"
        if verdict == "yes" and (not quote or quote not in haystack):
            return done(HOLD, "intent_unquoted",
                        "model said yes without a verbatim quote; holding")
        if verdict == "no":
            return done(REFUSE, "off_intent", f"SERV: request does not serve intent ({quote!r})")
        if verdict != "yes":
            return done(HOLD, "intent_unsure", "SERV unsure; holding")

    return done(ALLOW, "all_checks_passed", "deterministic checks passed; signing may proceed")
