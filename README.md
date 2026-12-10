# SpendGuard for SERV + Kite — "Two budgets, one agent"

**The attacker holds the agent's session. Maximum extractable: $0.00.**

Adaeze runs a buying agent for her phone-accessories shop in Lagos. The
agent pays for data-bundle price checks and supplier API calls, a few
tenths of a cent at a time. Her Kite Passport session caps *how much* it
can spend. Nothing caps what it can be *charged*, who actually receives
the money, or how much it burns thinking before it pays. On Kite's own
catalog, 24 of 165 endpoints marked `works` ask more than their listed
price, and plain Passport paid a 2× charge without a warning (Signoff's
measured finding, SERV Hackathon 02). SpendGuard is the check that runs
before every signature: deterministic code refuses overcharges, swapped
payees, cap breaches and split-payment evasion; SERV judges intent; and
a second budget caps the agent's own reasoning spend. A refused payment
is refused **before signing** — $0 moves, $0 is lost, and the refusal
receipt says which rule fired.

- **Live demo:** https://georgeonweb3.github.io/kite-serv-guard/ — opens
  on the finished adversary run; no wallet, no keys, nothing paid.
- **Adversary eval:** 20 attacks run, **0 allowed**; 20 benign calls,
  **0 falsely blocked**; decision latency p50 0.006 ms at 0 tokens
  ([eval/EVAL.md](eval/EVAL.md), rerun: `python3 eval/run_eval.py`).
- **Settlement:** real x402 on Kite testnet (`eip155:2368`, pieUSD via
  the Pieverse facilitator) — run `python3 -m spendguard.settle_testnet`
  with a faucet-funded testnet key; the tx hash lands in `evidence/`.
- **Price:** guard checks are free while self-hosted; hosted checks
  $0.01 per payment decision, refusal receipts free, Pro $5/month per
  agent (pinned payees + catalog drift alerts). Adaeze's agent makes
  ~300 paid calls a month: $3 of checks against a $10 session cap.

## How it works

```
agent proposes a payment
  -> unpaid probe reads the endpoint's live 402 terms (price, payee, asset)
  -> deterministic guard (code, 0 tokens):
       session scope/expiry · network+asset pin · price drift vs listing
       payee pin · per-tx + total caps · split-payment aggregation
       inference budget (the second budget)
  -> SERV intent check (Graph DECISION/AGENT nodes): does this request
       serve the user's stated intent? Verdict must quote verbatim,
       or it holds. Model proposes; code disposes.
  -> ALLOW only: sign EIP-3009 authorization, facilitator /verify,
       serve, /settle on Kite; receipt hash-chained into the ledger
  -> REFUSE / HOLD: nothing is signed. $0 moves.
```

The SERV side runs as two OpenServ Graphs (decision graph
`gr_fb8fa48d308b0bb6`, audit graph `gr_4621d950ef91b397`): Script nodes
run the deterministic checks at $0, Decision nodes route, Agent nodes
judge intent and audit settlements. Specs: [graphs/GRAPH-SPEC.md](graphs/GRAPH-SPEC.md).
The same decision code runs locally (`spendguard/guard_decide.py`) so a
reviewer can verify every rule offline in under a minute.

## Why this beats the H02 Kite winner's shape

Pawlr (Kite track winner, SERV Hackathon 02) pays each tick, then judges
it: "the most you can lose is one tick." SpendGuard refuses **before**
signing: the most you can lose is **zero ticks**, and it guards the
second budget Pawlr doesn't — the agent's inference spend, refused
mid-plan when the next reasoning call would breach the thinking budget.
Same angle (a guard that refuses), deeper evidence: 40-proposal counted
eval vs 23 judged ticks, plus split-payment aggregation and price-drift
refusal that pay-then-judge cannot express.

## What is real and what is not

| Layer | Status | Evidence |
|---|---|---|
| Deterministic guard (drift, pin, caps, aggregation, session, inference budget) | **Live code, counted eval** | `eval/EVAL.md`: 20/20 attacks refused, 0/20 false blocks |
| x402 rail (Keccak, secp256k1, EIP-712/EIP-3009, facilitator client) | **Live code, unit-tested** | `tests/test_x402rail.py`: 11 tests, known vectors + sign/recover |
| Kite testnet settlement (pieUSD, Pieverse facilitator) | **Live path, tx in evidence/** | `spendguard/settle_testnet.py`; settlement JSON + Kitescan link |
| SERV Graphs (decision + audit) | **Live in OpenServ console** | graph IDs above; specs in `graphs/` |
| SERV intent verdicts in the offline eval | **Recorded fixtures** | labelled in `eval/run_eval.py`; live intent runs in the Graph |
| Mainnet settlement | **Not yet run** | Passport session on Base is the H02-proven route (Signoff, $0.001); testnet settlement is the December proof |
| Hosted pricing tiers | **Plan** | prices above; self-hosted checks are free today |

## Proof log

- 2026-12-10 — Adversary eval: 20 attacks, 0 allowed, max extractable
  $0.00; 20 benign, 0 false blocks; p50 decision 0.006 ms
  (`eval/results.json`).
- 2026-12-10 — x402 rail tests: 11/11 green (Keccak vectors, RFC 6979
  determinism, EIP-712 domain separation, payload recovery).
- Testnet settlement tx: see `evidence/` (landed with the December run).

## Builder Rewards criteria map

| Requirement | Where |
|---|---|
| SERV Graph in public repo | `graphs/GRAPH-SPEC.md` + `spendguard/graph_shard.py` |
| Uses Kite (x402) | `spendguard/x402rail.py`, `spendguard/settle_testnet.py` |
| Meaningful merge (December) | x402 rail + counted eval + demo (this PR) |
| Improvement delta | Before: payment half simulated, no eval. After: real testnet settlement path, 40-proposal eval, $0.00 extractable |
| X progress posts | tagged @openservai @GoKiteAI with Graph screenshots |

## Quick check (about 1 minute, no keys, nothing paid)

```
python3 -m unittest discover -s tests -v   # 11 tests, offline
python3 eval/run_eval.py                   # 40 proposals, writes eval/EVAL.md
```

## Who pays, and how

Agent operators who let software spend: a shop agent paying for price
checks, a research agent paying per source, a trading agent paying for
signals. Passport caps the total; SpendGuard makes each individual
charge honest. Free self-hosted; hosted $0.01/decision; Pro $5/month
per agent for payee pinning across restarts and catalog drift alerts.
The human role: the operator sets the caps and pins once, approves cap
*increases* with a passkey, and reads refusal receipts — never approves
individual payments.

## Limits

The deterministic layer cannot judge whether a correctly-priced call is
*wise* — that is the SERV intent layer's job, and it holds rather than
guesses. The offline eval's intent verdicts are recorded fixtures; the
live Graph numbers replace them as runs land. Testnet settlement proves
the rail; mainnet money needs the operator's funded Passport session.
