# Kite testnet settlement evidence — 2026-12-10

Real-vs-simulated: Kite **testnet** (`eip155:2368`), real RPC and real
Pieverse facilitator endpoints, $0 mainnet value at risk. The attack
run below is complete and on the record. Faucet funding landed
(100 pieUSD, receipt below). The honest settlement **landed
2026-12-11** via the relay route documented at the end of this file:
tx `0x6727bbbe727529d91f37d566bac76af7ac375c1570705b4717ea5c71f97120a7`
([Kitescan](https://testnet.kitescan.ai/tx/0x6727bbbe727529d91f37d566bac76af7ac375c1570705b4717ea5c71f97120a7)),
0.001 pieUSD buyer → merchant, guard ALLOW pre-signature.

## Wallets (fresh, generated locally for this run)

- Buyer: `0x8476193e861d1c10b9fbe7f79bb36e6fbcad67b6`
- Merchant (payee): `0xbf0208726015bcd68ac98daeca66a0683d3ee0a6`
- Keys are held outside the repo (lane dir, chmod 600), never committed.

## Rail verification (2026-12-10, live reads)

- Kite testnet RPC `https://rpc-testnet.gokite.ai`: `eth_chainId` =
  `0x940` (2368). Buyer balances at start: 0 KITE, 0 pieUSD.
- Pieverse facilitator `https://facilitator.pieverse.io/v2/supported`:
  HTTP 200; `exact` scheme on `eip155:2368` listed; facilitator
  signers `0x12343e649e6b2b2b77649DFAb88f103c02F3C78b`,
  `0xfa6b2a1FC2151197cE3242D0Ea64327b798Dbd4a`.
- pieUSD token `0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A`: name and
  symbol `pieUSD`, 18 decimals, owner
  `0xcff44fa0c670644068f8b2bdab3160a9671cff52`. A simulated
  `mint(address,uint256)` from the buyer reverts
  `OwnableUnauthorizedAccount` — there is no public mint/faucet
  function on the token, so pieUSD funding goes through the official
  Passport sandbox faucet (`kpass sandbox on`, then
  `kpass faucet drop --recipient <buyer> --token pieUSD`).

## Attack run: price drift — REFUSED pre-signature ($0 moved)

Command: `python3 -m spendguard.settle_testnet --attack price-drift`
(merchant live price 2x its $0.001 listing).

Guard decision, before any signature:

- Outcome: `REFUSE`, rule `price_drift`
- Detail: asks 2000000000000000 atomic pieUSD vs listed
  1000000000000000 (2.00x)
- Decision latency: 0.032 ms
- Settlement: none — nothing was signed, no transaction sent, $0 moved
- Receipt: `settlement-attack-price-drift-2026-12-10.json`
  (also written by the runner as `settlement-2026-12-10.json`; the
  honest run will replace that file with the settlement record)

## Faucet funding: LANDED (2026-12-10 23:44 UTC)

With George's approval to run the installer, the `kpass` CLI was
installed and used against the dev Passport backend
(`https://passport.dev.gokite.ai`, sandbox mode): email-code login
for `georgeterlumun3@gmail.com` completed, then:

- `kpass faucet drop --recipient 0x8476193e861d1c10b9fbe7f79bb36e6fbcad67b6 --token pieUSD`
- Result: **100 pieUSD dropped**, tx
  `0x9e497f7f9c0d8edf8b3cfdddcab0e7cebebc2939c613bc45ecb713d0e1dfc2c1`
  ([Kitescan](https://testnet.kitescan.ai/tx/0x9e497f7f9c0d8edf8b3cfdddcab0e7cebebc2939c613bc45ecb713d0e1dfc2c1)),
  from faucet wallet `0x1315a1E8832F72dd77Cce24427B8dF7C9aee7836`,
  chain 2368.
- Buyer balance verified on-chain via RPC `balanceOf`:
  100.0 pieUSD (0 KITE; gas is facilitator-paid under x402 exact).

## Honest settlement: attempted, blocked at facilitator transport (no tx)

Run at 2026-12-10 ~23:47 UTC:
`python3 -m spendguard.settle_testnet` ($0.001 honest call).

- Live terms read: 1000000000000000 atomic pieUSD to the merchant.
- Guard decision: **ALLOW** (`all_checks_passed`).
- The merchant's facilitator `/verify` + `/settle` path then failed
  (HTTP 503 from the merchant handler wrapping a facilitator error;
  a direct read of `https://facilitator.pieverse.io/v2/supported`
  from this machine at 23:49 UTC returned HTTP 403, whereas it
  returned 200 earlier the same evening — egress-dependent).
- Balances after the attempt: buyer 100.0 pieUSD, merchant 0.0 —
  **no settlement transaction exists yet, and none is claimed.**
  The signed EIP-3009 authorization from the attempt was never
  settled and expires unused.

### Retry 2026-12-11 (00:32–02:18 UTC): two transport root causes found

1. **User-Agent 403 (fixed).** `GET /v2/supported` returns HTTP 403
   to Python's default `Python-urllib` user-agent from this egress,
   and HTTP 200 to any explicit user-agent (verified side by side,
   2026-12-11 ~00:52 UTC: default-urllib 403, named UA 200). The
   facilitator client in `spendguard/x402rail.py` now sends an
   explicit `User-Agent: kite-serv-guard/1.0
   (+https://github.com/georgeonweb3/kite-serv-guard)` on
   `/supported`, `/verify` and `/settle`, with longer timeouts
   (240s POST, 600s buyer wait in `settle_testnet.py`) for slow
   egress paths. With the fix, `/supported` returns 200 and lists
   `exact` on `eip155:2368`.
2. **POST transport stall (open, egress-side).** Every POST to
   `facilitator.pieverse.io` from this machine times out with no
   response: 28 probe POSTs to `/v2/verify` over 30 minutes
   (01:48–02:18 UTC, all `000`), POST `/v2/supported` likewise,
   via both curl (HTTP/1.1 and HTTP/2) and Python urllib, while
   GETs to the same host succeed (200/404) and POSTs to the Kite
   testnet RPC host succeed. The facilitator itself is up — the
   same `/v2/supported` read through an independent route returns
   200 with `eip155:2368` listed. The stall sits in this machine's
   egress path for POSTs to that host, not in the guard, the
   merchant, or the facilitator.

Settlement attempts in this window (00:38, ~01:05, ~01:35 UTC) all
reached guard **ALLOW** and then failed at the merchant's
facilitator verify call (`facilitator call failed: The read
operation timed out`, surfaced as merchant HTTP 503). Balances
re-verified on-chain via RPC after the attempts: buyer 100.0
pieUSD, merchant 0.0 — **no funds moved, no settlement transaction
exists, none is claimed.** Signed authorizations from the attempts
were never settled and expire unused.

- Next step: one retry of the same command once POSTs to the
  facilitator complete from this egress (or from any other
  network); the settlement tx hash and Kitescan link land here
  with that run. Buyer funding is in place, so the retry needs no
  further setup.

## Honest settlement: LANDED via relay (2026-12-11 ~05:40 UTC)

Route: facilitator calls routed through the net-relay Cloudflare
Worker (`FACILITATOR_VIA_RELAY=1` in `spendguard/x402rail.py`,
env-switchable, direct by default) because direct POSTs stall in
this machine's egress proxy (root cause 2 above). Relay GET
`/v2/supported` returned 200 with `eip155:2368`; relay POSTs reach
the facilitator.

Two more live fixes from this run, both in `x402rail.py`:

3. **Missing `resource` fields (fixed).** The facilitator schema
   requires `paymentPayload.resource.url/description/mimeType` as
   strings; our payload sent `{}` and `/verify` returned HTTP 400
   with validation issues. `build_payment_payload` now always sends
   the three strings. After the fix, `/verify` returned
   `{"isValid": true, "payer": "0x8476…67b6"}`.
4. **Settle response drop (handled).** One `/settle` call's response
   connection closed while the transaction still landed on-chain.
   `Facilitator.settle` now retries once on connection-close/timeout
   (safe: the EIP-3009 nonce cannot settle twice) to recover the
   settlement record; HTTP error bodies are surfaced in
   `FacilitatorError` instead of a bare status.

Settlement record (full runner, `python3 -m spendguard.settle_testnet`,
2026-12-11T05:40:18Z):

- Guard decision: **ALLOW** (`all_checks_passed`, 0.025 ms) before signing.
- Terms: 1000000000000000 atomic pieUSD (0.001) to merchant
  `0xbf0208726015bcd68ac98daeca66a0683d3ee0a6`.
- Settlement tx:
  `0x6727bbbe727529d91f37d566bac76af7ac375c1570705b4717ea5c71f97120a7`
  ([Kitescan](https://testnet.kitescan.ai/tx/0x6727bbbe727529d91f37d566bac76af7ac375c1570705b4717ea5c71f97120a7)),
  receipt status `0x1`, block 22046079, submitted by facilitator
  signer `0x12343e649e6b2b2b77649DFAb88f103c02F3C78b`.
- Receipt file: `settlement-2026-12-11.json`.
- Balances after (RPC `balanceOf`): buyer 99.998 pieUSD, merchant
  0.002 pieUSD. The merchant's second 0.001 came from the
  transport-debugging settle minutes earlier (tx
  `0xf68b5975adfdee21f972a924de6d53bb791d3aea3fd11a3371db86e4e85c4b7b`,
  block 22046078, status `0x1`) — same buyer, same merchant, same
  amount, guard-approved payload; its settle response was the
  dropped connection in fix 4. Both transfers are real testnet
  settlements of the guarded flow; the runner tx above is the
  end-to-end record.

## Tests

`python3 -m unittest discover -s tests -v` — 11/11 green before and
after the attack run, after the 2026-12-11 facilitator client fix,
and after the relay-route settlement (Keccak vectors, RFC 6979
determinism, EIP-712 domain separation, sign/recover).
