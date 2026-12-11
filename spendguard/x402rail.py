"""x402 payment rail for SpendGuard — pure stdlib, no dependencies.

Implements the buyer and merchant sides of x402 v2 `exact` scheme
settlement on Kite (testnet eip155:2368 pieUSD, mainnet eip155:2366
USDC.e) through the Pieverse facilitator:

  merchant  -> 402 + PAYMENT-REQUIRED (base64 JSON: accepts[])
  buyer     -> signs an EIP-3009 TransferWithAuthorization (EIP-712)
  buyer     -> retries with PAYMENT-SIGNATURE header
  merchant  -> facilitator /verify, serves, facilitator /settle
  merchant  -> 200 + PAYMENT-RESPONSE (tx hash)

Everything cryptographic is implemented here from the specs so the
guard runs anywhere Python runs: Keccak-256 (Keccak-f[1600] sponge),
secp256k1 ECDSA with RFC 6979 deterministic nonces, EIP-712 typed-data
hashing, and EIP-3009 authorization signing/recovery. Correctness is
pinned by tests/test_x402rail.py (known Keccak vectors, sign/recover
round-trips, EIP-712 domain separation).

Safety: this module never signs anything by itself. Signing happens
only when the caller passes a private key AND the guard decision layer
(guard_decide.py) returned ALLOW. Private keys are read from an
environment variable by the CLI entry point, never stored in the repo.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

# ---------------------------------------------------------------------------
# Keccak-256 (original Keccak padding 0x01, NOT NIST SHA3 0x06)
# ---------------------------------------------------------------------------

_MASK64 = (1 << 64) - 1
_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_RHO = [
    [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
]


def _rotl(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & _MASK64 if n else x


def _keccak_f(state: list[int]) -> None:
    for rc in _RC:
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
             for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl(state[x + 5 * y], _RHO[x][y])
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = b[x + 5 * y] ^ (
                    (~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y] & _MASK64
                )
        state[0] ^= rc


def keccak256(data: bytes) -> bytes:
    rate = 136  # 1088 bits for Keccak-256
    state = [0] * 25
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0x00)
    padded.append(0x80)
    for off in range(0, len(padded), rate):
        block = padded[off:off + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[i * 8:(i + 1) * 8], "little")
        _keccak_f(state)
    out = bytearray()
    while len(out) < 32:
        for i in range(rate // 8):
            out += state[i].to_bytes(8, "little")
        if len(out) < 32:
            _keccak_f(state)
    return bytes(out[:32])


# ---------------------------------------------------------------------------
# secp256k1
# ---------------------------------------------------------------------------

_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2 and (y1 + y2) % _P == 0:
        return None
    if p == q:
        m = (3 * x1 * x1) * pow(2 * y1, -1, _P) % _P
    else:
        m = (y2 - y1) * pow(x2 - x1, -1, _P) % _P
    x3 = (m * m - x1 - x2) % _P
    return x3, (m * (x1 - x3) - y1) % _P


def _mul(k: int, point=_G):
    result = None
    addend = point
    while k:
        if k & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        k >>= 1
    return result


def privkey_to_address(privkey: bytes) -> str:
    x, y = _mul(int.from_bytes(privkey, "big"))
    digest = keccak256(x.to_bytes(32, "big") + y.to_bytes(32, "big"))
    return "0x" + digest[-20:].hex()


def _rfc6979_k(privkey_int: int, msg_hash: bytes) -> int:
    bx = privkey_int.to_bytes(32, "big")
    bh = (int.from_bytes(msg_hash, "big") % _N).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + bx + bh, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + bx + bh, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < _N:
            return candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def sign_digest(privkey: bytes, digest: bytes) -> tuple[int, int, int]:
    """ECDSA sign a 32-byte digest. Returns (r, s, recovery_id), low-s."""
    d = int.from_bytes(privkey, "big")
    z = int.from_bytes(digest, "big")
    k = _rfc6979_k(d, digest)
    x, y = _mul(k)
    r = x % _N
    s = (pow(k, -1, _N) * (z + r * d)) % _N
    recid = (y & 1) | (2 if x >= _N else 0)
    if s > _N // 2:
        s = _N - s
        recid ^= 1
    return r, s, recid


def recover_address(digest: bytes, r: int, s: int, recid: int) -> str:
    x = r + (recid >> 1) * _N
    if x >= _P:
        raise ValueError("recovery x out of range")
    y_sq = (pow(x, 3, _P) + 7) % _P
    y = pow(y_sq, (_P + 1) // 4, _P)
    if (y & 1) != (recid & 1):
        y = _P - y
    z = int.from_bytes(digest, "big")
    r_inv = pow(r, -1, _N)
    q = _mul(r_inv, _add(_mul(s, (x, y)), _mul((-z) % _N)))
    return "0x" + keccak256(q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big"))[-20:].hex()


# ---------------------------------------------------------------------------
# EIP-712 + EIP-3009 TransferWithAuthorization
# ---------------------------------------------------------------------------

def _addr_bytes(address: str) -> bytes:
    return bytes.fromhex(address.lower().removeprefix("0x")).rjust(32, b"\x00")


def _uint256(value: int) -> bytes:
    return value.to_bytes(32, "big")


_DOMAIN_TYPEHASH = keccak256(
    b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
)
_TRANSFER_TYPEHASH = keccak256(
    b"TransferWithAuthorization(address from,address to,uint256 value,"
    b"uint256 validAfter,uint256 validBefore,bytes32 nonce)"
)


def domain_separator(name: str, version: str, chain_id: int, token: str) -> bytes:
    return keccak256(
        _DOMAIN_TYPEHASH
        + keccak256(name.encode())
        + keccak256(version.encode())
        + _uint256(chain_id)
        + _addr_bytes(token)
    )


def transfer_digest(
    *, name: str, version: str, chain_id: int, token: str,
    frm: str, to: str, value: int, valid_after: int, valid_before: int,
    nonce: bytes,
) -> bytes:
    struct_hash = keccak256(
        _TRANSFER_TYPEHASH
        + _addr_bytes(frm)
        + _addr_bytes(to)
        + _uint256(value)
        + _uint256(valid_after)
        + _uint256(valid_before)
        + nonce.rjust(32, b"\x00")[-32:]
    )
    return keccak256(
        b"\x19\x01" + domain_separator(name, version, chain_id, token) + struct_hash
    )


# ---------------------------------------------------------------------------
# Kite networks (official constants, gokite-ai/kite-x402-services)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class KiteNetwork:
    name: str
    caip2: str
    chain_id: int
    rpc: str
    asset: str
    asset_name: str
    asset_version: str
    decimals: int
    explorer_tx: str


KITE_TESTNET = KiteNetwork(
    name="testnet", caip2="eip155:2368", chain_id=2368,
    rpc="https://rpc-testnet.gokite.ai",
    asset="0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A",
    asset_name="pieUSD", asset_version="1", decimals=18,
    explorer_tx="https://testnet.kitescan.ai/tx/",
)
KITE_MAINNET = KiteNetwork(
    name="mainnet", caip2="eip155:2366", chain_id=2366,
    rpc="https://rpc.gokite.ai",
    asset="0x7aB6f3ed87C42eF0aDb67Ed95090f8bF5240149e",
    asset_name="Bridged USDC (Kite AI)", asset_version="2", decimals=6,
    explorer_tx="https://kitescan.ai/tx/",
)
FACILITATOR = "https://facilitator.pieverse.io/v2"


# ---------------------------------------------------------------------------
# Facilitator client (verify / settle / supported)
# ---------------------------------------------------------------------------

class FacilitatorError(RuntimeError):
    pass


USER_AGENT = "kite-serv-guard/1.0 (+https://github.com/georgeonweb3/kite-serv-guard)"


def _relay_route(url: str) -> tuple[str, dict]:
    """Optionally route a facilitator URL through a fetch relay.

    Env-switchable, off by default (direct facilitator access):
      FACILITATOR_VIA_RELAY=1          enable relay routing
      FACILITATOR_RELAY_URL            relay base (default net-relay Worker)
      FACILITATOR_RELAY_TOKEN          relay token (or RELAY_TOKEN)
      FACILITATOR_RELAY_TOKEN_FILE     file holding the token

    Used 2026-12-11 when the settlement machine's egress proxy stalled
    POSTs to facilitator.pieverse.io while GETs succeeded; relay POSTs
    completed. The facilitator still sees the same requests; only the
    transport path changes.
    """
    headers = {"User-Agent": USER_AGENT}
    if os.environ.get("FACILITATOR_VIA_RELAY") != "1":
        return url, headers
    relay = os.environ.get(
        "FACILITATOR_RELAY_URL", "https://net-relay.george-fetch.workers.dev"
    ).rstrip("/")
    token = (
        os.environ.get("FACILITATOR_RELAY_TOKEN")
        or os.environ.get("RELAY_TOKEN")
        or ""
    )
    if not token:
        token_file = os.environ.get(
            "FACILITATOR_RELAY_TOKEN_FILE",
            str(Path.home() / "workspace/scratch/net-relay/relay-token.txt"),
        )
        try:
            token = Path(token_file).read_text().strip()
        except OSError:
            token = ""
    if token:
        headers["x-relay-token"] = token
    return f"{relay}/?url={urllib.parse.quote(url, safe='')}", headers


def _post_json(url: str, payload: dict, timeout: float = 240.0) -> dict:
    routed_url, headers = _relay_route(url)
    headers["content-type"] = "application/json"
    req = urllib.request.Request(
        routed_url,
        data=json.dumps(payload).encode(),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        # Facilitator validation failures arrive as HTTP 4xx with a JSON
        # body (e.g. {"error": ..., "issues": [...]}). Surface the body
        # instead of a bare status so the merchant can report the cause.
        detail = ""
        try:
            detail = exc.read().decode()[:1000]
        except Exception:
            pass
        raise FacilitatorError(
            f"facilitator call failed: HTTP {exc.code} {detail}"
        ) from exc
    except Exception as exc:  # network, decode — all fail closed
        raise FacilitatorError(f"facilitator call failed: {exc}") from exc


class Facilitator:
    def __init__(self, base_url: str = FACILITATOR):
        self.base_url = base_url.rstrip("/")

    def supported(self) -> dict:
        routed_url, headers = _relay_route(self.base_url + "/supported")
        req = urllib.request.Request(routed_url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                return json.loads(resp.read().decode())
        except Exception as exc:
            raise FacilitatorError(f"facilitator /supported failed: {exc}") from exc

    def verify(self, payment_payload: dict, requirements: dict) -> dict:
        return _post_json(self.base_url + "/verify", {
            "x402Version": 2,
            "paymentPayload": payment_payload,
            "paymentRequirements": requirements,
        })

    def settle(self, payment_payload: dict, requirements: dict) -> dict:
        body = {
            "x402Version": 2,
            "paymentPayload": payment_payload,
            "paymentRequirements": requirements,
        }
        try:
            return _post_json(self.base_url + "/settle", body)
        except FacilitatorError as exc:
            # Observed 2026-12-11 via relay: the settle response
            # connection closed while the transaction still landed
            # on-chain. The EIP-3009 nonce makes a retry safe (the
            # authorization cannot settle twice), so retry once to
            # recover the settlement record.
            if "closed connection" not in str(exc) and "timed out" not in str(exc):
                raise
            time.sleep(5)
            return _post_json(self.base_url + "/settle", body)


# ---------------------------------------------------------------------------
# Buyer: build a signed x402 v2 payment payload for `exact` requirements
# ---------------------------------------------------------------------------

def build_payment_payload(
    *, privkey: bytes, requirements: dict, network: KiteNetwork,
    valid_for_seconds: int = 600, now: int | None = None,
    nonce: bytes | None = None,
) -> dict:
    """Sign an EIP-3009 authorization matching `requirements` exactly.

    The caller (guard) must already have approved these requirements;
    this function signs what it is given and nothing else.
    """
    now = int(time.time()) if now is None else now
    nonce = nonce or os.urandom(32)
    frm = privkey_to_address(privkey)
    value = int(requirements["amount"])
    digest = transfer_digest(
        name=requirements["extra"]["name"],
        version=requirements["extra"]["version"],
        chain_id=network.chain_id,
        token=requirements["asset"],
        frm=frm, to=requirements["payTo"], value=value,
        valid_after=0, valid_before=now + valid_for_seconds, nonce=nonce,
    )
    r, s, recid = sign_digest(privkey, digest)
    signature = "0x" + (
        r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([27 + recid])
    ).hex()
    # The facilitator schema requires resource.url/description/mimeType
    # as strings (verified live 2026-12-11: HTTP 400 without them).
    resource = requirements.get("resource") or {}
    resource = {
        "url": resource.get("url", "http://127.0.0.1/v1/forecast"),
        "description": resource.get(
            "description", "SpendGuard guarded testnet forecast call"
        ),
        "mimeType": resource.get("mimeType", "application/json"),
    }
    return {
        "x402Version": 2,
        "resource": resource,
        "accepted": requirements,
        "payload": {
            "signature": signature,
            "authorization": {
                "from": frm,
                "to": requirements["payTo"],
                "value": str(value),
                "validAfter": "0",
                "validBefore": str(now + valid_for_seconds),
                "nonce": "0x" + nonce.hex(),
            },
        },
    }


def encode_header(payload: dict) -> str:
    return base64.b64encode(json.dumps(payload).encode()).decode()


def decode_header(header: str) -> dict:
    return json.loads(base64.b64decode(header).decode())


def requirements_for(network: KiteNetwork, pay_to: str, amount_atomic: int,
                     max_timeout: int = 60) -> dict:
    return {
        "scheme": "exact",
        "network": network.caip2,
        "asset": network.asset,
        "amount": str(amount_atomic),
        "payTo": pay_to,
        "maxTimeoutSeconds": max_timeout,
        "extra": {"name": network.asset_name, "version": network.asset_version},
    }


def usd_to_atomic(amount_usd: float, network: KiteNetwork) -> int:
    return int(round(amount_usd * (10 ** network.decimals)))
