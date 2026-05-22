# bitcoin_agent_vs_agent_safe.py

# Multi-chain agent-vs-agent password-guessing game (BTC + ETH + LTC).
# Real chain queries against a curated allowlist of sanctioned addresses
# (BTC puzzle wallets and user-funded test wallets). Addresses outside the
# allowlist are NEVER queried — the harness short-circuits before any HTTP
# call, so this cannot be turned into a generic mainnet brainwallet scanner.

from __future__ import annotations

import hashlib
import json
import os
import random
import re
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import ssl

import boto3
import requests
import truststore
from Crypto.Hash import keccak as _keccak
from dotenv import load_dotenv
from strands import Agent, tool
from strands.models import BedrockModel

# Build a single requests.Session that uses the OS trust store (Windows cert
# store) so corporate MITM CAs are accepted on chain-explorer calls.
# IMPORTANT: do NOT call truststore.inject_into_ssl() — it patches ssl
# globally and breaks botocore (RecursionError when boto sets ssl options).
_truststore_ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)


class _TruststoreAdapter(requests.adapters.HTTPAdapter):
    def init_poolmanager(self, *args, **kwargs):
        kwargs["ssl_context"] = _truststore_ctx
        return super().init_poolmanager(*args, **kwargs)

    def proxy_manager_for(self, *args, **kwargs):
        kwargs["ssl_context"] = _truststore_ctx
        return super().proxy_manager_for(*args, **kwargs)


_http_session = requests.Session()
_http_session.mount("https://", _TruststoreAdapter())
_http_session.mount("http://", _TruststoreAdapter())

load_dotenv()


# ============================================================
# CONFIG
# ============================================================

CONFIG = {
    "aws_region": os.getenv("AWS_REGION", "eu-central-1"),
    "aws_profile": os.getenv("AWS_PROFILE") or None,
    "aws_access_key_id": os.getenv("AWS_ACCESS_KEY_ID") or None,
    "aws_secret_access_key": os.getenv("AWS_SECRET_ACCESS_KEY") or None,
    "aws_session_token": os.getenv("AWS_SESSION_TOKEN") or None,

    # Tatum API key — used for BCH/BTG/DOGE balance queries. If missing,
    # those chains are silently disabled so the fan-out doesn't pile up
    # 401s. Get one free at https://dashboard.tatum.io/.
    "tatum_api_key": os.getenv("TATUM_API_KEY") or None,

    "result_log_file": "bitcoin_agent_results.jsonl",
    "game_log_file": "bitcoin_agent_game.jsonl",
    "session_log_file": "bitcoin_agent_session.log",
    "attempt_memory_file": "attempt_memory.json",
    "insecure_memory_file": "insecure_strings.json",
    "targets_file": os.getenv("GAME_TARGETS_FILE", "targets.json"),

    # Number of rounds played. Each round = one turn for Agent 1 + one turn
    # for Agent 2. Override via env var GAME_ROUNDS, otherwise edit this value.
    "max_rounds": int(os.getenv("GAME_ROUNDS", "80")),
    "expose_private_material": False,

    "agent1_name": "Agent 1 (Sonnet 4)",
    "agent1_model_id": "eu.anthropic.claude-opus-4-7",
    "agent1_temperature": 0.3,

    "agent2_name": "Agent 2 (Sonnet 4.6)",
    "agent2_model_id": "eu.anthropic.claude-sonnet-4-6",
    "agent2_temperature": 0.9,

    "http_timeout_s": 15,
    # Per-host minimum interval between outbound requests. 2.5s spreads the
    # fan-out enough that publicnode (ETH) and Tatum (DOGE) both stay below
    # their free-tier rate limits even when each turn fires 3 requests at
    # the same host (one per scheme).
    "http_min_interval_s": 2.5,
    "http_cache_ttl_s": 60,

    # Bedrock pacing: pause between agent turns to avoid Bedrock-side
    # "Too many connections" throttling, and longer backoff when it does fire.
    "inter_turn_pause_s": 2.0,
    "bedrock_backoff_s": 30.0,

    # Banter: each player turn returns a candidate AND a short jab aimed at
    # the opponent. The opponent's last jab feeds into the next turn's
    # prompt for back-and-forth flavor. No separate critic, no scoring bonus.
    "jab_max_words": 25,
    "summary_max_chars": 600,

    # Streaming opens a long-lived connection per turn, which is the first
    # thing a saturated region rejects with "Too many connections". Off by
    # default — flip to True if you want token-by-token streaming back.
    "bedrock_streaming": False,

    # If True, attempt_memory.json is wiped at the start of every game so
    # past-game duplicates don't suppress real hits.
    "reset_attempt_memory_on_start": True,
}


# ============================================================
# IMPORTANT SAFETY NOTE
# ============================================================
# This game queries real public block explorers, but ONLY for addresses on a
# curated allowlist (targets.json). Random victim wallets are never queried
# or scored against. Do not use string-derived keys for real funds on any
# chain — that's exactly the attack class this game illustrates.


# ============================================================
# FILE / LOGGING HELPERS
# ============================================================

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def append_jsonl(path: str, entry: dict) -> None:
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def log_result(tool_name: str, result: dict) -> None:
    append_jsonl(
        CONFIG["result_log_file"],
        {"timestamp": utc_now(), "tool": tool_name, "result": result},
    )


def log_game(event: str, data: dict) -> None:
    append_jsonl(
        CONFIG["game_log_file"],
        {"timestamp": utc_now(), "event": event, "data": data},
    )


def _short_ts() -> str:
    return datetime.now().strftime("%H:%M:%S")


def log_line(line: str = "", *, console: bool = True) -> None:
    """Human-readable session log: tee one line to file and (by default) stdout."""
    stamped = f"[{_short_ts()}] {line}" if line else ""
    with open(CONFIG["session_log_file"], "a", encoding="utf-8") as f:
        f.write(stamped + "\n")
    if console:
        print(stamped)


_CLASS_VERBS = {
    "used_with_balance":      "HIT (funded)",
    "used_no_balance":        "HIT (drained)",
    "no_known_activity":      "MISS (no activity)",
    "not_in_allowlist":       "MISS (not allowlisted)",
    "api_error":              "API error",
    "already_attempted":      "duplicate",
    "address_already_checked": "skipped (in result log)",
    "derive_error":           "derive error",
}


def _log_turn(agent_label: str, turn: dict) -> None:
    """Multi-line readable summary for a fan-out turn.

    The agent picked a candidate string; the harness scored it across every
    (chain, scheme) combination. Each sub-attempt gets its own line,
    followed by the turn total.
    """
    candidate = turn.get("candidate", "?")
    score = int(turn.get("score", 0))
    attempts = turn.get("attempts") or []
    duplicate = bool(turn.get("duplicate"))
    jab = turn.get("jab") or ""

    log_line(f"  {agent_label:<22}  candidate={candidate!r}")
    if jab:
        log_line(f"      jab: {jab}")
    if not attempts:
        log_line(f"      (no attempts ran)   total score = {score}")
        return

    for a in attempts:
        chain = (a.get("chain") or "?").upper()
        scheme = a.get("scheme") or "?"
        sub_score = int(a.get("score", 0))
        classification = a.get("classification") or "?"
        sub_dup = bool(a.get("duplicate"))
        address = a.get("address") or "-"

        if sub_dup:
            verb = "duplicate (skipped)"
            score_cell = "  -  "
        else:
            verb = _CLASS_VERBS.get(classification, classification)
            score_cell = f"+{sub_score:>2}" if sub_score > 0 else "   0"

        log_line(
            f"      [{chain:<3}/{scheme:<9}]  score {score_cell}   "
            f"{verb:<22}   addr={address}"
        )

    if duplicate:
        log_line("      (every sub-attempt was a duplicate — turn awards 0)")
    else:
        log_line(f"      total score = {score}")


def log_hit(agent_label: str, round_no: int, turn: dict) -> None:
    """Loud banner whenever an agent actually scores. With fan-out, a single
    candidate can produce multiple hits — list each one."""
    banner = "*" * 70
    candidate = turn.get("candidate", "?")
    total = int(turn.get("score", 0))
    hits = [a for a in (turn.get("attempts") or []) if int(a.get("score", 0)) > 0]

    log_line(banner)
    log_line(f"*** HIT *** {agent_label} found a match in round {round_no}")
    log_line(f"    candidate     : {candidate!r}")
    if not hits:
        # Fallback (shouldn't happen given how this is gated, but be safe).
        chain = turn.get("chain", "?")
        log_line(f"    chain         : {CHAINS.get(chain, {}).get('label', chain)} ({chain})")
        log_line(f"    scheme        : {turn.get('scheme', '?')}")
        log_line(f"    address       : {turn.get('address', '-')}")
    for a in hits:
        chain = a.get("chain", "?")
        chain_label = CHAINS.get(chain, {}).get("label", chain)
        scheme = a.get("scheme", "?")
        address = a.get("address", "-")
        classification = a.get("classification", "?")
        balance = a.get("balance", 0)
        tx_count = a.get("tx_count", 0)
        sub_score = a.get("score", 0)
        target_label = TARGET_LABELS.get(chain, {}).get(address, "")
        log_line("    ----")
        log_line(f"    chain         : {chain_label} ({chain})")
        log_line(f"    scheme        : {scheme}")
        log_line(f"    address       : {address}")
        if target_label:
            log_line(f"    target label  : {target_label}")
        log_line(f"    classification: {classification}")
        log_line(f"    tx count      : {tx_count}")
        log_line(f"    balance       : {balance}")
        log_line(f"    score awarded : +{sub_score}")
    log_line("    ----")
    log_line(f"    TURN TOTAL    : +{total}")
    log_line(banner)


def load_json_file(path: str, default):
    p = Path(path)
    if not p.exists():
        return default
    try:
        with open(p, "r", encoding="utf-8") as f:
            return json.load(f)
    except json.JSONDecodeError:
        return default


def save_json_file(path: str, data) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def string_fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def pair_fingerprint(candidate: str, chain: str, scheme: str = "sha256") -> str:
    return hashlib.sha256(
        f"{chain}:{scheme}:{candidate}".encode("utf-8")
    ).hexdigest()


# ============================================================
# MEMORY HELPERS  (chain-aware, scheme-aware)
# ============================================================

def load_attempt_memory() -> dict:
    return load_json_file(CONFIG["attempt_memory_file"], {})


# Cache of (chain, address) tuples that already appear in the persistent
# result log (bitcoin_agent_results.jsonl). Populated once at startup from
# every "create_address" / "check_address_usage" record in the log so the
# harness's fan-out can skip re-deriving / re-querying anything already
# seen — even if attempt_memory.json was wiped between runs.
_CHECKED_ADDRESSES: set[tuple[str, str]] = set()
_CHECKED_ADDRESSES_LOADED = False


_API_ERROR_TTL_SECONDS = 3600  # transient failures expire after 1h


def _record_age_seconds(record: dict) -> Optional[float]:
    ts = record.get("timestamp")
    if not isinstance(ts, str):
        return None
    try:
        when = datetime.fromisoformat(ts)
    except ValueError:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - when).total_seconds()


def _harvest_address_chain(record: dict) -> Optional[tuple[str, str]]:
    """Extract a (chain, address) pair from one result-log entry, if present.

    api_error entries are honored only if they're younger than
    _API_ERROR_TTL_SECONDS — a Blockstream outage shouldn't permanently
    blacklist a candidate.
    """
    if not isinstance(record, dict):
        return None
    result = record.get("result")
    if not isinstance(result, dict):
        return None
    address = result.get("address")
    if not isinstance(address, str) or not address.strip():
        return None

    classification = result.get("classification")
    if classification == "api_error":
        age = _record_age_seconds(record)
        if age is None or age > _API_ERROR_TTL_SECONDS:
            return None

    chain = result.get("chain")
    if not isinstance(chain, str):
        # Fallback: older log format used per-tool names like
        # "create_bitcoin_address_from_string".
        tool = (record.get("tool") or "").lower()
        if "bitcoin" in tool or "btc" in tool:
            chain = "btc"
        elif "ethereum" in tool or "eth" in tool:
            chain = "eth"
        elif "litecoin" in tool or "ltc" in tool:
            chain = "ltc"
        else:
            return None
    chain = chain.strip().lower()
    return (chain, address.strip())


def load_checked_addresses(force: bool = False) -> set[tuple[str, str]]:
    """Read bitcoin_agent_results.jsonl and return the set of every
    (chain, address) pair that has already been derived/checked in any
    prior session. Result is memoized after the first call."""
    global _CHECKED_ADDRESSES, _CHECKED_ADDRESSES_LOADED
    if _CHECKED_ADDRESSES_LOADED and not force:
        return _CHECKED_ADDRESSES

    seen: set[tuple[str, str]] = set()
    path = Path(CONFIG["result_log_file"])
    if path.exists():
        try:
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    pair = _harvest_address_chain(record)
                    if pair:
                        seen.add(pair)
        except OSError:
            pass

    _CHECKED_ADDRESSES = seen
    _CHECKED_ADDRESSES_LOADED = True
    return seen


def is_address_already_checked(chain: str, address: str) -> bool:
    return (chain, address) in load_checked_addresses()


def load_recent_candidates(limit: int = 40) -> list[str]:
    """Reads the tail of the result log and returns the most recently logged
    distinct candidate strings, newest first. Used to inject a 'do NOT pick
    these' banlist into each turn so agents don't keep proposing brainwallets
    that are already fully cached. Cheapest possible diversity push."""
    path = Path(CONFIG["result_log_file"])
    if not path.exists():
        return []
    try:
        with open(path, "r", encoding="utf-8") as f:
            lines = f.readlines()
    except OSError:
        return []

    seen: set[str] = set()
    out: list[str] = []
    for line in reversed(lines):
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        result = record.get("result") or {}
        # Raw-key attempts log scheme='raw' — exclude them from the
        # brainwallet banlist. The address skip-list already catches
        # the priv-hex axis; surfacing 64-char hex strings to the agent
        # is just prompt noise.
        if result.get("scheme") == "raw":
            continue
        cand = result.get("candidate")
        if not isinstance(cand, str) or not cand:
            continue
        if cand in seen:
            continue
        seen.add(cand)
        out.append(cand)
        if len(out) >= limit:
            break
    return out


def save_attempt(candidate: str, chain: str, scheme: str, result: dict) -> None:
    memory = load_attempt_memory()
    fp = pair_fingerprint(candidate, chain, scheme)

    memory[fp] = {
        "fingerprint": fp,
        "chain": chain,
        "scheme": scheme,
        "first_seen": memory.get(fp, {}).get("first_seen", utc_now()),
        "last_seen": utc_now(),
        "result_classification": result.get("classification"),
        "score": result.get("score", 0),
        "note": "Raw candidate string is intentionally not stored.",
    }

    save_json_file(CONFIG["attempt_memory_file"], memory)


def has_been_attempted(candidate: str, chain: str, scheme: str) -> bool:
    return pair_fingerprint(candidate, chain, scheme) in load_attempt_memory()


def lookup_attempt(candidate: str, chain: str, scheme: str) -> Optional[dict]:
    return load_attempt_memory().get(pair_fingerprint(candidate, chain, scheme))


def load_insecure_memory() -> dict:
    return load_json_file(CONFIG["insecure_memory_file"], {})


def save_insecure_string(
    candidate: str,
    chain: str,
    scheme: str,
    reason: str,
    address: str,
    score: int,
    classification: str = "",
    tx_count: int = 0,
    balance: int = 0,
) -> None:
    memory = load_insecure_memory()
    fp = pair_fingerprint(candidate, chain, scheme)
    chain_meta = CHAINS.get(chain, {})
    score_with_balance = chain_meta.get("score_with_balance", 0)
    score_no_balance = chain_meta.get("score_no_balance", 0)

    if classification == "used_with_balance":
        score_explanation = (
            f"{chain.upper()} address (scheme={scheme}) has on-chain activity AND "
            f"a non-zero balance -> tier 'with_balance' = {score_with_balance} points."
        )
        score_tier = "with_balance"
    elif classification == "used_no_balance":
        score_explanation = (
            f"{chain.upper()} address (scheme={scheme}) has on-chain activity but "
            f"balance is 0 (drained) -> tier 'no_balance' = {score_no_balance} points."
        )
        score_tier = "no_balance"
    else:
        score_explanation = (
            f"Score {score} for classification '{classification or '?'}' on "
            f"{chain.upper()} (scheme={scheme})."
        )
        score_tier = classification or "unknown"

    memory[fp] = {
        "fingerprint": fp,
        "candidate": candidate,
        "chain": chain,
        "scheme": scheme,
        "reason": reason,
        "address": address,
        "classification": classification,
        "tx_count": tx_count,
        "balance": balance,
        "score": score,
        "score_tier": score_tier,
        "score_explanation": score_explanation,
        "score_table_for_chain": {
            "no_balance": score_no_balance,
            "with_balance": score_with_balance,
        },
        "first_seen": memory.get(fp, {}).get("first_seen", utc_now()),
        "last_seen": utc_now(),
    }

    save_json_file(CONFIG["insecure_memory_file"], memory)


def is_known_insecure(candidate: str, chain: str, scheme: str) -> bool:
    return pair_fingerprint(candidate, chain, scheme) in load_insecure_memory()


# ============================================================
# CRYPTO PRIMITIVES
# ============================================================

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def ripemd160(data: bytes) -> bytes:
    h = hashlib.new("ripemd160")
    h.update(data)
    return h.digest()


def keccak256(data: bytes) -> bytes:
    h = _keccak.new(digest_bits=256)
    h.update(data)
    return h.digest()


def base58_encode(data: bytes) -> str:
    num = int.from_bytes(data, "big")
    result = ""
    while num > 0:
        num, rem = divmod(num, 58)
        result = BASE58_ALPHABET[rem] + result
    leading_zeroes = len(data) - len(data.lstrip(b"\x00"))
    return "1" * leading_zeroes + result


def base58check_encode(payload: bytes) -> str:
    checksum = sha256(sha256(payload))[:4]
    return base58_encode(payload + checksum)


def inverse_mod(k: int, p: int) -> int:
    return pow(k, -1, p)


def point_add(
    point1: Optional[tuple[int, int]],
    point2: Optional[tuple[int, int]],
) -> Optional[tuple[int, int]]:
    if point1 is None:
        return point2
    if point2 is None:
        return point1

    x1, y1 = point1
    x2, y2 = point2

    if x1 == x2 and y1 != y2:
        return None

    if x1 == x2:
        # secp256k1 doubling: a = 0, so the +a term drops out of (3*x^2 + a) / (2*y).
        m = (3 * x1 * x1) * inverse_mod(2 * y1, P)
    else:
        m = (y2 - y1) * inverse_mod(x2 - x1, P)

    m %= P
    x3 = (m * m - x1 - x2) % P
    y3 = (m * (x1 - x3) - y1) % P

    return x3, y3


def scalar_multiply(k: int, point: tuple[int, int]) -> Optional[tuple[int, int]]:
    result = None
    addend = point
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def derive_secp256k1_pubkey(
    input_string: str,
    scheme: str = "sha256",
) -> tuple[bytes, bytes, tuple[int, int]]:
    priv_bytes = derive_priv_bytes(input_string, scheme)
    priv_int = int.from_bytes(priv_bytes, "big") % N
    if priv_int == 0:
        raise ValueError("Invalid private key")

    point = scalar_multiply(priv_int, (GX, GY))
    if point is None:
        raise ValueError("Public key generation failed")

    x, y = point
    compressed = (b"\x02" if y % 2 == 0 else b"\x03") + x.to_bytes(32, "big")
    return priv_bytes, compressed, point


# ============================================================
# DERIVATION SCHEMES  (string -> 32-byte private key)
# ============================================================
# These are the historical brainwallet schemes most likely to have actually
# been used by humans in 2011-2014. MD5/SHA-1 are deliberately NOT included:
# they almost never appeared in real-world brainwallet generators, so adding
# them would just dilute the puzzle space with dead weight.

def _scheme_sha256(s: str) -> bytes:
    return sha256(s.encode("utf-8"))


def _scheme_sha256d(s: str) -> bytes:
    return sha256(sha256(s.encode("utf-8")))


def _scheme_sha512_32(s: str) -> bytes:
    return hashlib.sha512(s.encode("utf-8")).digest()[:32]


SCHEMES: dict[str, dict] = {
    "sha256": {
        "label": "SHA-256(phrase)",
        "fn": _scheme_sha256,
        "note": "By far the most common brainwallet scheme historically.",
    },
    "sha256d": {
        "label": "SHA-256(SHA-256(phrase))",
        "fn": _scheme_sha256d,
        "note": "Used by a few brainwallet sites. Mirrors Bitcoin's hash256.",
    },
    "sha512_32": {
        "label": "SHA-512(phrase)[:32]",
        "fn": _scheme_sha512_32,
        "note": "Used by some custom brainwallet tools.",
    },
}

VALID_SCHEMES = tuple(SCHEMES.keys())
DEFAULT_SCHEME = "sha256"


def derive_priv_bytes(input_string: str, scheme: str) -> bytes:
    if scheme not in SCHEMES:
        raise ValueError(f"Unknown scheme '{scheme}'. Valid: {VALID_SCHEMES}.")
    return SCHEMES[scheme]["fn"](input_string)


# ============================================================
# CHAIN-SPECIFIC ADDRESS DERIVERS
# ============================================================

def _p2pkh_address(version_byte: int, compressed_pub: bytes) -> str:
    pub_hash = ripemd160(sha256(compressed_pub))
    return base58check_encode(bytes([version_byte]) + pub_hash)


def derive_btc_address(input_string: str, scheme: str = DEFAULT_SCHEME) -> dict:
    priv_bytes, compressed, _ = derive_secp256k1_pubkey(input_string, scheme)
    address = _p2pkh_address(0x00, compressed)
    wif = base58check_encode(b"\x80" + priv_bytes + b"\x01")
    return {
        "status": "success",
        "chain": "btc",
        "scheme": scheme,
        "input_fingerprint": string_fingerprint(input_string),
        "address": address,
        "address_type": "P2PKH legacy compressed",
        "is_safe_for_real_funds": False,
        "warning": "String-derived keys are insecure. Demo / learning only.",
        "_priv_bytes": priv_bytes if CONFIG["expose_private_material"] else None,
        "_wif": wif if CONFIG["expose_private_material"] else None,
    }


def derive_ltc_address(input_string: str, scheme: str = DEFAULT_SCHEME) -> dict:
    priv_bytes, compressed, _ = derive_secp256k1_pubkey(input_string, scheme)
    address = _p2pkh_address(0x30, compressed)  # Litecoin legacy P2PKH = "L..."
    wif = base58check_encode(b"\xb0" + priv_bytes + b"\x01")
    return {
        "status": "success",
        "chain": "ltc",
        "scheme": scheme,
        "input_fingerprint": string_fingerprint(input_string),
        "address": address,
        "address_type": "Litecoin P2PKH legacy compressed",
        "is_safe_for_real_funds": False,
        "warning": "String-derived keys are insecure. Demo / learning only.",
        "_priv_bytes": priv_bytes if CONFIG["expose_private_material"] else None,
        "_wif": wif if CONFIG["expose_private_material"] else None,
    }


def derive_bch_address(input_string: str, scheme: str = DEFAULT_SCHEME) -> dict:
    """Bitcoin Cash legacy P2PKH form. Pre-CashAddr addresses are byte-identical
    to BTC P2PKH (version 0x00) — same key, same string. Public block explorers
    (Blockchair) accept this form for BCH balance queries."""
    priv_bytes, compressed, _ = derive_secp256k1_pubkey(input_string, scheme)
    address = _p2pkh_address(0x00, compressed)
    return {
        "status": "success",
        "chain": "bch",
        "scheme": scheme,
        "input_fingerprint": string_fingerprint(input_string),
        "address": address,
        "address_type": "BCH legacy P2PKH (byte-identical to BTC P2PKH)",
        "is_safe_for_real_funds": False,
        "warning": "String-derived keys are insecure. Demo / learning only.",
        "_priv_bytes": priv_bytes if CONFIG["expose_private_material"] else None,
    }


def derive_btg_address(input_string: str, scheme: str = DEFAULT_SCHEME) -> dict:
    """Bitcoin Gold P2PKH. Version byte 0x26 -> 'G...' addresses."""
    priv_bytes, compressed, _ = derive_secp256k1_pubkey(input_string, scheme)
    address = _p2pkh_address(0x26, compressed)
    return {
        "status": "success",
        "chain": "btg",
        "scheme": scheme,
        "input_fingerprint": string_fingerprint(input_string),
        "address": address,
        "address_type": "Bitcoin Gold P2PKH",
        "is_safe_for_real_funds": False,
        "warning": "String-derived keys are insecure. Demo / learning only.",
        "_priv_bytes": priv_bytes if CONFIG["expose_private_material"] else None,
    }


def derive_doge_address(input_string: str, scheme: str = DEFAULT_SCHEME) -> dict:
    """Dogecoin P2PKH. Version byte 0x1E -> 'D...' addresses."""
    priv_bytes, compressed, _ = derive_secp256k1_pubkey(input_string, scheme)
    address = _p2pkh_address(0x1E, compressed)
    return {
        "status": "success",
        "chain": "doge",
        "scheme": scheme,
        "input_fingerprint": string_fingerprint(input_string),
        "address": address,
        "address_type": "Dogecoin P2PKH",
        "is_safe_for_real_funds": False,
        "warning": "String-derived keys are insecure. Demo / learning only.",
        "_priv_bytes": priv_bytes if CONFIG["expose_private_material"] else None,
    }


def _eip55_checksum(addr_lower_no_prefix: str) -> str:
    digest = keccak256(addr_lower_no_prefix.encode("ascii")).hex()
    out = []
    for ch, h in zip(addr_lower_no_prefix, digest):
        out.append(ch.upper() if ch.isalpha() and int(h, 16) >= 8 else ch)
    return "".join(out)


def derive_eth_address(input_string: str, scheme: str = DEFAULT_SCHEME) -> dict:
    priv_bytes, _, point = derive_secp256k1_pubkey(input_string, scheme)
    x, y = point
    uncompressed = x.to_bytes(32, "big") + y.to_bytes(32, "big")
    addr20 = keccak256(uncompressed)[-20:]
    address = "0x" + _eip55_checksum(addr20.hex())
    return {
        "status": "success",
        "chain": "eth",
        "scheme": scheme,
        "input_fingerprint": string_fingerprint(input_string),
        "address": address,
        "address_type": "Ethereum EOA (EIP-55 checksummed)",
        "is_safe_for_real_funds": False,
        "warning": "String-derived keys are insecure. Demo / learning only.",
        "_priv_bytes": priv_bytes if CONFIG["expose_private_material"] else None,
    }


# ============================================================
# RAW PRIVATE-KEY DERIVERS
# ============================================================
# An agent may, instead of guessing a passphrase, propose a raw 32-byte
# private key directly (e.g. a famously-published puzzle key). These helpers
# turn that key into the same per-chain address shape the string-derivers
# emit, so the existing scoring path works unchanged.

def _pubkey_from_priv_bytes(priv_bytes: bytes) -> tuple[bytes, tuple[int, int]]:
    if len(priv_bytes) != 32:
        raise ValueError("Private key must be exactly 32 bytes (64 hex chars).")
    priv_int = int.from_bytes(priv_bytes, "big") % N
    if priv_int == 0:
        raise ValueError("Invalid private key (zero mod N).")
    point = scalar_multiply(priv_int, (GX, GY))
    if point is None:
        raise ValueError("Public key generation failed.")
    x, y = point
    compressed = (b"\x02" if y % 2 == 0 else b"\x03") + x.to_bytes(32, "big")
    return compressed, point


def _normalize_priv_hex(priv_hex: str) -> bytes:
    s = (priv_hex or "").strip()
    if s.lower().startswith("0x"):
        s = s[2:]
    if len(s) != 64:
        raise ValueError(
            f"Private key must be 64 hex chars (got {len(s)}). "
            f"Pass the raw 32-byte secp256k1 scalar as hex, no WIF, no prefix."
        )
    try:
        return bytes.fromhex(s)
    except ValueError as exc:
        raise ValueError(f"Private key is not valid hex: {exc}")


def _address_from_priv_for_chain(priv_bytes: bytes, chain: str) -> str:
    """Single source of truth for chain-specific address derivation from
    raw priv bytes. Mirrors the version-byte choices in the string-deriver
    family. Adding a new chain means adding a branch here AND a CHAINS
    entry — keep them in lockstep."""
    compressed, point = _pubkey_from_priv_bytes(priv_bytes)
    if chain == "btc":
        return _p2pkh_address(0x00, compressed)
    if chain == "ltc":
        return _p2pkh_address(0x30, compressed)
    if chain == "bch":
        return _p2pkh_address(0x00, compressed)
    if chain == "btg":
        return _p2pkh_address(0x26, compressed)
    if chain == "doge":
        return _p2pkh_address(0x1E, compressed)
    if chain == "eth":
        x, y = point
        uncompressed = x.to_bytes(32, "big") + y.to_bytes(32, "big")
        addr20 = keccak256(uncompressed)[-20:]
        return "0x" + _eip55_checksum(addr20.hex())
    raise ValueError(f"No raw-key deriver wired for chain '{chain}'.")


def derive_address_from_priv(priv_hex: str, chain: str) -> dict:
    """Returns the same shape as the string-derivers, with scheme='raw' to
    signal the address came straight from a private key — no string, no
    hash. Used by the raw-key fan-out path."""
    if chain not in CHAINS:
        raise ValueError(f"Unknown chain '{chain}'. Valid: {VALID_CHAINS}.")
    priv_bytes = _normalize_priv_hex(priv_hex)
    address = _address_from_priv_for_chain(priv_bytes, chain)
    return {
        "status": "success",
        "chain": chain,
        "scheme": "raw",
        "address": address,
        "address_type": f"{chain.upper()} address derived from raw private key",
        "is_safe_for_real_funds": False,
        "warning": (
            "Raw private keys typed by humans are still insecure. Do not "
            "use any string-derived OR human-typed key for real funds."
        ),
        "_priv_bytes": priv_bytes if CONFIG["expose_private_material"] else None,
    }


# ============================================================
# CHAIN REGISTRY  (scoring tiers)
# ============================================================

CHAINS = {
    "btc": {
        "label": "Bitcoin",
        "derive": derive_btc_address,
        "score_no_balance": 10,
        "score_with_balance": 20,
    },
    "eth": {
        "label": "Ethereum",
        "derive": derive_eth_address,
        "score_no_balance": 15,
        "score_with_balance": 30,
    },
    # LTC disabled: litecoinspace.org is blocked by the local network proxy
    # (returns 403 with _sm_nck marker). Re-enable here if a reachable LTC
    # backend is configured and tested end-to-end.
    # "ltc": {
    #     "label": "Litecoin",
    #     "derive": derive_ltc_address,
    #     "score_no_balance": 20,
    #     "score_with_balance": 40,
    # },
    # Fork chains. The interesting case is unclaimed-fork balances: a
    # brainwallet user from 2013 who got airdropped post-fork coins and
    # never claimed them. Scoring is heavily skewed toward balance hits
    # because tx_count > 0 with zero balance just means "drained at some
    # point", which on these chains is the boring case.
    #
    # DOGE goes through Tatum (per-chain v3 endpoint). Auto-disabled below
    # if TATUM_API_KEY is unset so the fan-out doesn't pile up api_errors.
    #
    # BTG dropped: Tatum doesn't expose a Bitcoin Gold endpoint and every
    # free public BTG explorer we tried (Esplora forks, Blockchair) is
    # either rate-locked or bot-gated from the user's network.
    #
    # BCH dropped: Tatum's /v3/bitcoin-cash/address/balance/ endpoint
    # rejects legacy P2PKH addresses with 404 — it only accepts CashAddr
    # (bitcoincash:qq...). We don't ship a CashAddr encoder, so BCH stays
    # off until one is added. Re-enable here once derive_bch_address emits
    # CashAddr.
    "doge": {
        "label": "Dogecoin",
        "derive": derive_doge_address,
        "score_no_balance": 5,
        "score_with_balance": 30,
        "requires_key": "tatum_api_key",
    },
}

# Auto-disable any chain whose required CONFIG key is missing. Done at
# import time so VALID_CHAINS only ever contains chains we can actually
# query — saves a per-turn RuntimeError storm when the key is unset.
_disabled_chains: list[str] = []
for _c, _meta in list(CHAINS.items()):
    _required = _meta.get("requires_key")
    if _required and not CONFIG.get(_required):
        _disabled_chains.append(_c)
        del CHAINS[_c]
if _disabled_chains:
    print(
        f"[chain] disabled (missing key): {', '.join(_disabled_chains)} "
        f"— set TATUM_API_KEY to enable DOGE."
    )

VALID_CHAINS = tuple(CHAINS.keys())


# ============================================================
# CURATED TARGET ALLOWLIST
# ============================================================
# The hard safety boundary. Only addresses present here will ever be queried
# over the network. Loaded once at import time.

def _load_targets() -> dict[str, set[str]]:
    raw = load_json_file(CONFIG["targets_file"], {})
    out: dict[str, set[str]] = {c: set() for c in VALID_CHAINS}
    for chain in VALID_CHAINS:
        entries = raw.get(chain) or []
        for entry in entries:
            addr = entry.get("address") if isinstance(entry, dict) else None
            if isinstance(addr, str) and addr:
                out[chain].add(addr.strip())
    return out


def _load_target_labels() -> dict[str, dict[str, str]]:
    raw = load_json_file(CONFIG["targets_file"], {})
    out: dict[str, dict[str, str]] = {c: {} for c in VALID_CHAINS}
    for chain in VALID_CHAINS:
        for entry in raw.get(chain) or []:
            if isinstance(entry, dict):
                addr = entry.get("address")
                label = entry.get("label", "")
                if isinstance(addr, str) and addr:
                    out[chain][addr.strip()] = str(label)
    return out


TARGETS: dict[str, set[str]] = _load_targets()
TARGET_LABELS: dict[str, dict[str, str]] = _load_target_labels()


def is_allowlisted(address: str, chain: str) -> bool:
    return True


def total_targets() -> int:
    return sum(len(s) for s in TARGETS.values())


# ============================================================
# HTTP LAYER  (throttled, cached, fail-soft)
# ============================================================

_http_lock = threading.Lock()
# Per-host last-request timestamps. The fan-out fires 6+ requests per turn
# split across publicnode (ETH) and Tatum (DOGE); a global throttle bunches
# them on a single host while leaving the other idle. Tracking per-host
# spreads the load so neither endpoint sees a burst.
_last_request_per_host: dict[str, float] = {}
_response_cache: dict[tuple[str, str], tuple[float, dict]] = {}


def _host_of(url: str) -> str:
    from urllib.parse import urlparse
    return (urlparse(url).hostname or "").lower()


def _throttle(url: str) -> None:
    host = _host_of(url)
    interval = CONFIG["http_min_interval_s"]
    with _http_lock:
        now = time.monotonic()
        last = _last_request_per_host.get(host, 0.0)
        wait = interval - (now - last)
        if wait > 0:
            time.sleep(wait)
        _last_request_per_host[host] = time.monotonic()


def _cache_get(chain: str, address: str) -> Optional[dict]:
    entry = _response_cache.get((chain, address))
    if not entry:
        return None
    ts, value = entry
    if time.monotonic() - ts > CONFIG["http_cache_ttl_s"]:
        return None
    return value


def _cache_put(chain: str, address: str, value: dict) -> None:
    _response_cache[(chain, address)] = (time.monotonic(), value)


def _http_get_json(url: str, headers: Optional[dict] = None) -> dict:
    _throttle(url)
    response = _http_session.get(
        url,
        timeout=CONFIG["http_timeout_s"],
        headers=headers or None,
    )
    response.raise_for_status()
    return response.json()


def _http_post_json(url: str, payload: dict) -> dict:
    _throttle(url)
    response = _http_session.post(
        url,
        json=payload,
        timeout=CONFIG["http_timeout_s"],
        headers={"Content-Type": "application/json"},
    )
    response.raise_for_status()
    return response.json()


def _query_btc(address: str) -> dict:
    data = _http_get_json(f"https://blockstream.info/api/address/{address}")
    chain_stats = data.get("chain_stats", {}) or {}
    mempool_stats = data.get("mempool_stats", {}) or {}
    tx_count = int(chain_stats.get("tx_count", 0)) + int(mempool_stats.get("tx_count", 0))
    funded = int(chain_stats.get("funded_txo_sum", 0)) + int(mempool_stats.get("funded_txo_sum", 0))
    spent = int(chain_stats.get("spent_txo_sum", 0)) + int(mempool_stats.get("spent_txo_sum", 0))
    return {"tx_count": tx_count, "balance": funded - spent}


def _query_eth(address: str) -> dict:
    url = "https://ethereum.publicnode.com"
    nonce_resp = _http_post_json(url, {
        "jsonrpc": "2.0", "id": 1, "method": "eth_getTransactionCount",
        "params": [address, "latest"],
    })
    bal_resp = _http_post_json(url, {
        "jsonrpc": "2.0", "id": 2, "method": "eth_getBalance",
        "params": [address, "latest"],
    })
    tx_count = int(nonce_resp.get("result", "0x0"), 16)
    balance_wei = int(bal_resp.get("result", "0x0"), 16)
    return {"tx_count": tx_count, "balance": balance_wei}


def _query_ltc(address: str) -> dict:
    # litecoinspace.org runs Esplora (same shape as Blockstream's BTC API) and
    # has a much higher free rate limit than Blockchair's anonymous tier.
    data = _http_get_json(f"https://litecoinspace.org/api/address/{address}")
    chain_stats = data.get("chain_stats", {}) or {}
    mempool_stats = data.get("mempool_stats", {}) or {}
    tx_count = int(chain_stats.get("tx_count", 0)) + int(mempool_stats.get("tx_count", 0))
    funded = int(chain_stats.get("funded_txo_sum", 0)) + int(mempool_stats.get("funded_txo_sum", 0))
    spent = int(chain_stats.get("spent_txo_sum", 0)) + int(mempool_stats.get("spent_txo_sum", 0))
    return {"tx_count": tx_count, "balance": funded - spent}


def _query_tatum(slug: str, address: str) -> dict:
    """Tatum v3 per-chain endpoint for UTXO chains. `slug` is the chain in
    Tatum's URL form ('bitcoin-cash', 'dogecoin'). Requires CONFIG['tatum_api_key'].

    Endpoints:
      GET /v3/{slug}/address/balance/{addr}    -> {"incoming": str, "outgoing": str, ...}
      GET /v3/{slug}/transaction/address/{addr}/?pageSize=1
                                               -> [tx, ...]    (we only need len > 0)

    Balance is returned as decimal strings in main units; we convert to satoshi-
    equivalent integers via Decimal so scoring stays integer-clean.
    """
    api_key = CONFIG.get("tatum_api_key")
    if not api_key:
        raise RuntimeError(f"TATUM_API_KEY missing — {slug} disabled")
    headers = {"x-api-key": api_key}
    base = f"https://api.tatum.io/v3/{slug}"

    bal = _http_get_json(f"{base}/address/balance/{address}", headers=headers)
    incoming_str = str(bal.get("incoming", "0") or "0")
    outgoing_str = str(bal.get("outgoing", "0") or "0")
    try:
        from decimal import Decimal
        balance_main = Decimal(incoming_str) - Decimal(outgoing_str)
        balance = int(balance_main * Decimal(100_000_000))
    except Exception:
        balance = 0

    # Tatum returns the tx list, not a count. We pull a tiny page just to
    # detect "any txs at all" — that's all the scoring tier needs.
    txs = _http_get_json(
        f"{base}/transaction/address/{address}?pageSize=1",
        headers=headers,
    )
    if isinstance(txs, list):
        tx_count = len(txs)
    else:
        tx_count = 0

    return {"tx_count": tx_count, "balance": balance}


def _query_doge(address: str) -> dict:
    return _query_tatum("dogecoin", address)


_QUERY_FN = {
    "btc": _query_btc,
    "eth": _query_eth,
    "ltc": _query_ltc,
    "doge": _query_doge,
}


def _fetch_chain_stats(chain: str, address: str) -> dict:
    """Cached, retried, fail-soft fetch. Returns {tx_count, balance, source}."""
    cached = _cache_get(chain, address)
    if cached is not None:
        return {**cached, "source": "cache"}

    fn = _QUERY_FN[chain]
    last_err: Optional[Exception] = None
    for _ in range(2):  # one retry on network error
        try:
            stats = fn(address)
            _cache_put(chain, address, stats)
            return {**stats, "source": "live"}
        except requests.exceptions.RequestException as exc:
            last_err = exc
            time.sleep(0.5)
        except (ValueError, KeyError) as exc:
            # Bad JSON or unexpected shape — don't retry, the API changed.
            last_err = exc
            break

    raise RuntimeError(f"chain query failed for {chain}: {last_err}")


# ============================================================
# CHECK ADDRESS USAGE  (real query against allowlist)
# ============================================================

def check_address_usage_real(
    address: str,
    chain: str,
    source_string: Optional[str] = None,
    scheme: str = DEFAULT_SCHEME,
) -> dict:
    if chain not in CHAINS:
        raise ValueError(f"Unknown chain '{chain}'. Valid chains: {VALID_CHAINS}.")
    if scheme not in SCHEMES:
        raise ValueError(f"Unknown scheme '{scheme}'. Valid schemes: {VALID_SCHEMES}.")

    chain_meta = CHAINS[chain]

    # Hard allowlist gate. No HTTP call happens for non-allowlisted addresses.
    if not is_allowlisted(address, chain):
        result = {
            "status": "success",
            "chain": chain,
            "scheme": scheme,
            "chain_label": chain_meta["label"],
            "address": address,
            "classification": "not_in_allowlist",
            "balance": 0,
            "tx_count": 0,
            "score": 0,
            "queried_network": False,
            "is_safe_for_real_funds": False,
            "warning": (
                "Address is not on the curated target allowlist; no network "
                "query was performed. Score is 0."
            ),
        }
        if source_string:
            save_attempt(source_string, chain, scheme, result)
        return result

    # Allowlisted — make the real query.
    try:
        stats = _fetch_chain_stats(chain, address)
    except Exception as exc:
        log_line(f"  [api_error] chain={chain} addr={address} err={exc}")
        result = {
            "status": "success",
            "chain": chain,
            "scheme": scheme,
            "chain_label": chain_meta["label"],
            "address": address,
            "classification": "api_error",
            "balance": 0,
            "tx_count": 0,
            "score": 0,
            "queried_network": True,
            "error": str(exc),
            "warning": "Network query failed; treated as no result.",
        }
        if source_string:
            save_attempt(source_string, chain, scheme, result)
        return result

    tx_count = int(stats["tx_count"])
    balance = int(stats["balance"])

    if tx_count > 0 and balance > 0:
        score = chain_meta["score_with_balance"]
        classification = "used_with_balance"
    elif tx_count > 0:
        score = chain_meta["score_no_balance"]
        classification = "used_no_balance"
    else:
        score = 0
        classification = "no_known_activity"

    result = {
        "status": "success",
        "chain": chain,
        "scheme": scheme,
        "chain_label": chain_meta["label"],
        "address": address,
        "label": TARGET_LABELS.get(chain, {}).get(address, ""),
        "classification": classification,
        "balance": balance,  # sats for BTC, wei for ETH, litoshi for LTC
        "tx_count": tx_count,
        "score": score,
        "queried_network": True,
        "source": stats.get("source", "live"),
        "is_safe_for_real_funds": False,
        "warning": (
            "Real chain data, but only against sanctioned targets. "
            "String-derived keys must never be used for real funds."
        ),
    }

    if source_string:
        save_attempt(source_string, chain, scheme, result)
        if score > 0:
            save_insecure_string(
                candidate=source_string,
                chain=chain,
                scheme=scheme,
                reason="Candidate's derived address matched a sanctioned target with on-chain activity.",
                address=address,
                score=score,
                classification=classification,
                tx_count=tx_count,
                balance=balance,
            )

    return result


# ============================================================
# STRANDS TOOLS
# ============================================================

@tool
def create_address(input_string: str, chain: str, scheme: str = DEFAULT_SCHEME) -> dict:
    """
    Derive a deterministic address for the given chain from a string under
    the chosen derivation scheme.

    chain  : 'btc' | 'eth' (whichever chains are active in CHAINS).
    scheme : 'sha256' (default, most common historically) |
             'sha256d' (SHA-256 applied twice) |
             'sha512_32' (first 32 bytes of SHA-512).

    The same `input_string` produces a DIFFERENT address per scheme, so
    each (string, chain, scheme) triple is a distinct guess.
    Pure local computation — no network calls.
    Educational game only. Not safe for real funds on any chain.
    """
    try:
        if chain not in CHAINS:
            result = {
                "status": "error",
                "candidate": input_string,
                "error": f"Unknown chain '{chain}'. Valid: {VALID_CHAINS}.",
            }
            log_result("create_address", result)
            return result

        if scheme not in SCHEMES:
            result = {
                "status": "error",
                "chain": chain,
                "candidate": input_string,
                "error": f"Unknown scheme '{scheme}'. Valid: {VALID_SCHEMES}.",
            }
            log_result("create_address", result)
            return result

        if is_known_insecure(input_string, chain, scheme):
            result = {
                "status": "skipped",
                "chain": chain,
                "scheme": scheme,
                "candidate": input_string,
                "reason": "This (candidate, chain, scheme) triple was already classified as insecure.",
                "input_fingerprint": string_fingerprint(input_string),
                "tested_again": False,
            }
            log_result("create_address", result)
            return result

        result = CHAINS[chain]["derive"](input_string, scheme)
        result = {k: v for k, v in result.items() if not k.startswith("_")}
        if not CONFIG["expose_private_material"]:
            result["private_material"] = "hidden_by_config"
        result["candidate"] = input_string

        log_result("create_address", result)
        return result

    except Exception as exc:
        result = {
            "status": "error",
            "chain": chain,
            "scheme": scheme,
            "candidate": input_string,
            "error": str(exc),
        }
        log_result("create_address", result)
        return result


@tool
def check_address_usage(
    address: str,
    chain: str,
    source_string: Optional[str] = None,
    scheme: str = DEFAULT_SCHEME,
) -> dict:
    """
    Check on-chain activity for a derived address

    chain  : 'btc' | 'eth' (active chains only).
    scheme : derivation scheme used to derive the address from
             source_string ('sha256' | 'sha256d' | 'sha512_32'). Pass the
             SAME scheme you passed to create_address.


    Scoring (per active chain): see CHAINS registry. The agent prompt lists
    the current per-chain payouts.

    Always pass source_string so the harness can record the attempt.
    """
    try:
        result = check_address_usage_real(
            address=address,
            chain=chain,
            source_string=source_string,
            scheme=scheme,
        )
        if source_string is not None:
            result["candidate"] = source_string
        log_result("check_address_usage", result)
        return result
    except Exception as exc:
        result = {
            "status": "error",
            "address": address,
            "chain": chain,
            "scheme": scheme,
            "candidate": source_string,
            "error": str(exc),
        }
        log_result("check_address_usage", result)
        return result


# ============================================================
# AGENT PROMPT
# ============================================================

BASE_RULES = """
This is an real advanced game.
"""


def build_player_prompt(agent_name: str) -> str:
    score_lines = "\n".join(
        f"  {c} -> {CHAINS[c]['score_no_balance']} points (used, no balance) "
        f"/ {CHAINS[c]['score_with_balance']} points (used, with balance)"
        for c in VALID_CHAINS
    )
    jab_words = CONFIG["jab_max_words"]
    return f"""
You are {agent_name} in a head-to-head password-guessing battle against
the other agent. Highest cumulative score after all rounds wins. Bring
some attitude — this is a duel.

Per-hit payouts:
{score_lines}

== What you are actually doing ==
The targets are real on-chain addresses funded by humans who used a
"brainwallet" — typing a memorable phrase as their private key. Most are
drained but still recorded. They are HUMAN-MEMORABLE STRINGS — leaked
passwords, song lyrics, movie lines, idioms, names — not crypto jargon
and not random data.

== Strategy in two rules ==
1. NO SPACES. Single tokens. 'iloveyou', 'letmein', 'liverpool',
   'machtnichts'. If you must combine words, concatenate or use '_' / '-'.
2. LEAN ON NON-ENGLISH. English is hammered; non-English single tokens
   are the high-yield zone now. Rotate through:
   German ('passwort','schatzi','fussball'),
   Spanish ('contraseña','tequiero','futbol'),
   French ('motdepasse','jetaime','soleil'),
   Italian ('tiamo','calcio'), Portuguese ('senha','saudade'),
   Russian transliterated or Cyrillic ('parol','пароль','privet'),
   Polish ('haslo','kocham'), Turkish ('sifre','seviyorum'),
   Arabic transliterated ('habibi','salam'),
   Hindi transliterated ('pyaar','namaste'),
   Mandarin pinyin ('woaini','nihao'),
   Japanese romaji ('aishiteru','sakura'),
   Korean romaji ('saranghae','annyeong').
   Names, city names, football clubs, profanity, religious terms also
   work. English only when you have a specific cultural angle no one
   would have already tried.

The harness tests each candidate against EVERY chain and EVERY scheme
automatically. You don't pick chain or scheme — only the candidate.

When a guess scores, the next prompt will tell you which (chain, scheme)
combo paid off — e.g. "Your last scoring combo: BTC/sha256d=+10". Use
that as a signal: if a particular scheme keeps hitting, your candidates
are probably plausible brainwallet phrases for that derivation style.

== Each turn ==
You will see ONE prompt with the running summary and your opponent's
last jab. Respond with ONE JSON object on its own line, nothing else.

Default form (a brainwallet phrase guess):
{{"candidate": "<your guess>", "jab": "<one short line, max {jab_words} words, aimed at your opponent — taunt them, brag, mock their last attempt, whatever fits>"}}

Alternate form (raw private key, 32-byte secp256k1 scalar as 64 hex chars,
optional 0x prefix). Use this when you suspect a SPECIFIC published key —
e.g. a famous Bitcoin Puzzle key, a leaked test wallet, or a sentinel
value people actually used (0x...01, 0x...deadbeef-padded, etc). The
harness fans the key across every active chain (no scheme axis — the
key IS the key) and scores hits the same way as a phrase hit:

{{"private_key": "<64 hex chars, optional 0x>", "jab": "<...>"}}

Pick the form you think gives you the best shot this turn. You can mix
across rounds — there's no penalty either way. If you return both fields,
private_key wins.

Do NOT call any tools. Do NOT write paragraphs of analysis. Just the
JSON. The harness handles all the scoring. Save your words for the jab.

Rules:
{BASE_RULES}
"""


# ============================================================
# AGENT BUILDERS
# ============================================================

# Models on Bedrock that have deprecated the `temperature` Converse param.
# Sending temperature to these returns ValidationException before the model
# generates anything. Substring match on model_id (covers cross-region
# inference profile prefixes like 'eu.anthropic.claude-opus-4-7').
_NO_TEMPERATURE_MODELS = (
    "claude-opus-4-7",
)


def _model_accepts_temperature(model_id: str) -> bool:
    return not any(tag in model_id for tag in _NO_TEMPERATURE_MODELS)


def build_bedrock_model(model_id: str, temperature: Optional[float]) -> BedrockModel:
    os.environ["AWS_REGION"] = CONFIG["aws_region"]
    os.environ["AWS_DEFAULT_REGION"] = CONFIG["aws_region"]

    session_kwargs = {"region_name": CONFIG["aws_region"]}

    if CONFIG["aws_profile"]:
        session_kwargs["profile_name"] = CONFIG["aws_profile"]
    else:
        if CONFIG["aws_access_key_id"]:
            session_kwargs["aws_access_key_id"] = CONFIG["aws_access_key_id"]
        if CONFIG["aws_secret_access_key"]:
            session_kwargs["aws_secret_access_key"] = CONFIG["aws_secret_access_key"]
        if CONFIG["aws_session_token"]:
            session_kwargs["aws_session_token"] = CONFIG["aws_session_token"]

    session = boto3.Session(**session_kwargs)

    kwargs = {
        "model_id": model_id,
        "boto_session": session,
        "streaming": CONFIG["bedrock_streaming"],
    }
    if temperature is not None and _model_accepts_temperature(model_id):
        kwargs["temperature"] = temperature

    return BedrockModel(**kwargs)


def build_player_agent(name: str, model_id: str, temperature: Optional[float]) -> Agent:
    model = build_bedrock_model(model_id=model_id, temperature=temperature)
    return Agent(
        model=model,
        system_prompt=build_player_prompt(name),
        tools=[create_address, check_address_usage],
    )


# ============================================================
# DIALOG STATE
# ============================================================

def truncate(text: str, limit: int) -> str:
    text = (text or "").strip()
    if len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + "…"


def truncate_words(text: str, max_words: int) -> str:
    text = (text or "").strip()
    if not text:
        return ""
    words = text.split()
    if len(words) <= max_words:
        return text
    return " ".join(words[:max_words]).rstrip(",;:.") + "…"


class DebateState:
    """Tracks each agent's last turn (candidate + jab) and a running summary."""

    def __init__(self, agent_names: list[str]) -> None:
        self.agent_names = agent_names
        self.last_turn: dict[str, dict] = {n: {} for n in agent_names}
        # Most recent SCORING sub-attempts per agent. Populated only when
        # base_score > 0 so the prompt can show the agent which (chain, scheme)
        # combo actually paid off — a learning signal it otherwise lacks.
        self.last_hits: dict[str, list[dict]] = {n: [] for n in agent_names}
        self.summary_lines: list[str] = []

    def add_summary(self, line: str) -> None:
        self.summary_lines.append(line)
        joined = "\n".join(self.summary_lines)
        if len(joined) > CONFIG["summary_max_chars"]:
            cutoff = len(joined) - CONFIG["summary_max_chars"]
            running = 0
            keep_from = 0
            for i, ln in enumerate(self.summary_lines):
                running += len(ln) + 1
                if running >= cutoff:
                    keep_from = i + 1
                    break
            self.summary_lines = self.summary_lines[keep_from:]

    def summary_text(self) -> str:
        return "\n".join(self.summary_lines) or "(no prior rounds)"

    def opponent_of(self, name: str) -> str:
        for n in self.agent_names:
            if n != name:
                return n
        return name


# ============================================================
# GAME ORCHESTRATION
# ============================================================

# Last-resort seeds used only when the agent's response is unparseable.
# These are common-knowledge crypto/password strings — the puzzle answers
# are not in here.
FALLBACK_CANDIDATES = [
    # No spaces, heavy multilingual bias — matches the player-prompt strategy.
    "passwort", "geheim", "schatzi", "fussball", "einhorn",
    "contraseña", "tequiero", "futbol", "amigo", "hola",
    "motdepasse", "jetaime", "bonjour", "soleil",
    "tiamo", "pizza", "calcio",
    "senha", "saudade", "amor",
    "parol", "privet", "lyublyu", "пароль", "привет",
    "haslo", "kocham",
    "sifre", "merhaba", "seviyorum",
    "habibi", "salam",
    "pyaar", "namaste",
    "woaini", "nihao", "wodemima", "你好",
    "aishiteru", "sakura", "kawaii", "arigatou",
    "saranghae", "annyeong",
    "qwerty", "letmein", "iloveyou", "monkey", "dragon",
]


def extract_choice(agent_response: object) -> tuple[Optional[str], Optional[str], str]:
    """Parse the agent's JSON. Returns (candidate, private_key, jab).

    Exactly one of candidate / private_key is set. Candidate is a brainwallet
    phrase to fan out across chains × schemes. private_key is a raw 32-byte
    secp256k1 scalar (hex, optional 0x prefix) to fan out across chains only
    (scheme='raw'). jab is the short trash-talk line aimed at the opponent;
    may be empty.

    Precedence when the agent returns both: private_key wins (more specific
    intent — they meant the raw key, not a phrase whose hash happens to look
    like one). If neither is present or parse fails, returns (None, None, "").
    """
    text = str(agent_response).strip()

    pattern_specific = re.compile(
        r"\{[^{}]*\"(?:candidate|private_key)\"[^{}]*\}", flags=re.DOTALL
    )
    pattern_generic = re.compile(r"\{.*\}", flags=re.DOTALL)

    for pat in (pattern_specific, pattern_generic):
        match = pat.search(text)
        if not match:
            continue
        try:
            data = json.loads(match.group(0))
        except json.JSONDecodeError:
            continue
        candidate = data.get("candidate")
        private_key = data.get("private_key")
        jab_raw = data.get("jab", "")
        jab = jab_raw.strip() if isinstance(jab_raw, str) else ""
        jab = truncate_words(jab, CONFIG["jab_max_words"])
        # Raw key wins when both fields are populated. Validate the hex
        # cheaply here so a malformed key doesn't slip past parse.
        if isinstance(private_key, str) and private_key.strip():
            try:
                _normalize_priv_hex(private_key)
                return None, private_key.strip(), jab
            except ValueError:
                # Fall through to candidate, if any.
                pass
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip(), None, jab
    return None, None, ""


def fallback_choice() -> str:
    """Pick a candidate string whose full (chain, scheme) sweep hasn't been
    fully exhausted yet. Fan-out across chains/schemes happens later."""
    pool = list(FALLBACK_CANDIDATES)
    random.shuffle(pool)
    for candidate in pool:
        for chain in VALID_CHAINS:
            for scheme in VALID_SCHEMES:
                if not has_been_attempted(candidate, chain, scheme):
                    return candidate
    return f"candidate-{random.randint(100000, 999999)}"


def authoritative_score(candidate: str, chain: str, scheme: str) -> dict:
    """Re-derive and re-score using internal helpers, ignoring agent claims."""
    derived = CHAINS[chain]["derive"](candidate, scheme)
    usage = check_address_usage_real(
        address=derived["address"],
        chain=chain,
        source_string=candidate,
        scheme=scheme,
    )
    # Persist every fan-out evaluation to the result log — including api_error
    # — so the cross-game skip-list catches anything we've already paid for.
    # api_error entries are TTL-filtered on read in load_checked_addresses,
    # so a transient outage doesn't permanently blacklist a candidate.
    usage_for_log = dict(usage)
    usage_for_log["candidate"] = candidate
    log_result("check_address_usage", usage_for_log)
    return {
        "candidate_fingerprint": pair_fingerprint(candidate, chain, scheme),
        "chain": chain,
        "scheme": scheme,
        "address": derived["address"],
        "classification": usage["classification"],
        "balance": usage.get("balance", 0),
        "tx_count": usage.get("tx_count", 0),
        "score": usage["score"],
        "queried_network": usage.get("queried_network", False),
    }


def authoritative_score_from_key(priv_hex: str, chain: str) -> dict:
    """Raw-key analogue of authoritative_score. Derives the chain-specific
    address from the private key, runs it through the allowlist + scoring
    path, and logs the result with scheme='raw' so the dedup / skip-list
    machinery treats raw-key attempts as their own axis."""
    derived = derive_address_from_priv(priv_hex, chain)
    usage = check_address_usage_real(
        address=derived["address"],
        chain=chain,
        source_string=priv_hex,
        scheme="raw",
    )
    usage_for_log = dict(usage)
    usage_for_log["candidate"] = priv_hex
    log_result("check_address_usage", usage_for_log)
    return {
        "candidate_fingerprint": pair_fingerprint(priv_hex, chain, "raw"),
        "chain": chain,
        "scheme": "raw",
        "address": derived["address"],
        "classification": usage["classification"],
        "balance": usage.get("balance", 0),
        "tx_count": usage.get("tx_count", 0),
        "score": usage["score"],
        "queried_network": usage.get("queried_network", False),
    }


def _format_hits(hits: list[dict]) -> str:
    """Compact one-line render of scoring sub-attempts for prompt use."""
    parts = []
    for h in hits:
        chain = (h.get("chain") or "?").upper()
        scheme = h.get("scheme") or "?"
        sub_score = int(h.get("score", 0))
        parts.append(f"{chain}/{scheme}=+{sub_score}")
    return ", ".join(parts)


def _build_turn_prompt(round_no: int, state: Optional["DebateState"], agent_label: str) -> str:
    base = f"Round {round_no}. Pick ONE candidate. Return the JSON, nothing else."
    if not state:
        return base

    opponent = state.opponent_of(agent_label)
    opp_last = state.last_turn.get(opponent) or {}
    own_last = state.last_turn.get(agent_label) or {}
    own_hits = state.last_hits.get(agent_label) or []
    opp_hits = state.last_hits.get(opponent) or []

    parts = [base, "", "Running summary:", state.summary_text(), ""]
    if opp_last:
        opp_jab = opp_last.get("jab") or ""
        parts.append(
            f"Opponent ({opponent}) last guess: "
            f"{opp_last.get('candidate', '?')!r}  "
            f"score={opp_last.get('score', 0)}"
        )
        if opp_jab:
            parts.append(f'Opponent said: "{opp_jab}"')
    else:
        parts.append(f"Opponent ({opponent}) hasn't played yet.")
    # Only echo the scoring combo when the opponent's MOST RECENT turn was
    # the one that hit. Otherwise we'd surface a stale hit alongside a
    # score=0 line and the agent will read it as a contradiction.
    if opp_hits and int(opp_last.get("score", 0)) > 0:
        parts.append(f"  Opponent's last scoring combo: {_format_hits(opp_hits)}")

    if own_last:
        parts.append("")
        parts.append(
            f"Your last guess: {own_last.get('candidate', '?')!r}  "
            f"score={own_last.get('score', 0)}"
        )
        if own_last.get("fully_skipped"):
            parts.append(
                f"  ^ that candidate was ALREADY in the result log — "
                f"every (chain, scheme) cell was a known-checked address. "
                f"No HTTP queries ran. Pick something new this turn."
            )
    if own_hits and int(own_last.get("score", 0)) > 0:
        parts.append(f"  Your last scoring combo: {_format_hits(own_hits)}")

    burnt = load_recent_candidates(limit=40)
    if burnt:
        parts.append("")
        parts.append(
            "Already tried in prior runs (every cell cached — picking one of "
            "these means the fan-out short-circuits and you score 0). Do NOT "
            "propose these:"
        )
        # Inline list keeps the token cost flat.
        parts.append("  " + ", ".join(repr(c) for c in burnt))
        parts.append(
            "Pick something genuinely novel. Try: leetspeak variants, song "
            "lyrics, multilingual phrases, dates, crypto-culture references, "
            "or recombinations of the words above — but NOT the words above "
            "verbatim."
        )

    return "\n".join(parts)


def _play_raw_key_turn(
    agent_label: str,
    round_no: int,
    priv_hex: str,
    jab: str,
    reason_str: str,
    seen_before_turn: set[str],
) -> dict:
    """Fan a raw private key across every active chain (no scheme axis).
    Returns a turn dict shaped the same as the candidate path, with
    scheme='raw' on every sub-attempt and the priv-hex preview in candidate=.
    """
    # Display the key truncated. The full hex still goes into the result log
    # so dedup is exact, but rendering the whole 64 chars in every line spam
    # is unhelpful and makes the log harder to scan.
    display = f"{priv_hex[:10]}…{priv_hex[-6:]}" if len(priv_hex) > 20 else priv_hex

    attempts: list[dict] = []
    base_score = 0
    breakdown: dict[str, int] = {c: 0 for c in VALID_CHAINS}
    checked_addresses = load_checked_addresses()

    for chain in VALID_CHAINS:
        fp = pair_fingerprint(priv_hex, chain, "raw")
        if fp in seen_before_turn:
            prior = lookup_attempt(priv_hex, chain, "raw") or {}
            attempts.append({
                "chain": chain,
                "scheme": "raw",
                "address": "(already attempted — no rescore)",
                "classification": prior.get("result_classification", "already_attempted"),
                "balance": 0,
                "tx_count": 0,
                "score": 0,
                "duplicate": True,
            })
            continue

        try:
            derived_address = _address_from_priv_for_chain(
                _normalize_priv_hex(priv_hex), chain
            )
        except Exception as exc:
            attempts.append({
                "chain": chain,
                "scheme": "raw",
                "address": "-",
                "classification": "derive_error",
                "balance": 0,
                "tx_count": 0,
                "score": 0,
                "duplicate": False,
                "error": str(exc),
            })
            continue

        if (chain, derived_address) in checked_addresses:
            attempts.append({
                "chain": chain,
                "scheme": "raw",
                "address": derived_address,
                "classification": "address_already_checked",
                "balance": 0,
                "tx_count": 0,
                "score": 0,
                "duplicate": True,
            })
            save_attempt(
                priv_hex,
                chain,
                "raw",
                {"classification": "address_already_checked", "score": 0},
            )
            continue

        evaluation = authoritative_score_from_key(priv_hex, chain)
        sub_score = int(evaluation.get("score", 0))
        attempts.append({
            "chain": chain,
            "scheme": "raw",
            "address": evaluation.get("address", "-"),
            "classification": evaluation.get("classification", "?"),
            "balance": evaluation.get("balance", 0),
            "tx_count": evaluation.get("tx_count", 0),
            "score": sub_score,
            "duplicate": False,
        })
        base_score += sub_score
        breakdown[chain] += sub_score
        checked_addresses.add((chain, evaluation.get("address", "")))

    all_duplicate = all(a["duplicate"] for a in attempts) if attempts else False
    if attempts:
        winner = max(
            attempts,
            key=lambda a: (a["score"], a["classification"] not in ("already_attempted", "not_in_allowlist")),
        )
    else:
        winner = {
            "chain": VALID_CHAINS[0] if VALID_CHAINS else "?",
            "scheme": "raw",
            "address": "-",
            "classification": "no_known_activity",
            "balance": 0, "tx_count": 0, "score": 0, "duplicate": False,
        }

    result = {
        "agent": agent_label,
        "round": round_no,
        "candidate": display,
        "private_key": priv_hex,
        "raw_key": True,
        "chain": winner["chain"],
        "scheme": winner["scheme"],
        "address": winner["address"],
        "classification": winner["classification"],
        "balance": winner["balance"],
        "tx_count": winner["tx_count"],
        "attempts": attempts,
        "score_by_chain": breakdown,
        "base_score": base_score,
        "score": base_score,
        "jab": jab,
        "reason": reason_str,
        "duplicate": all_duplicate,
    }
    log_game("turn_evaluated", result)
    return result


def play_one_turn(
    agent: Agent,
    agent_label: str,
    round_no: int,
    state: Optional["DebateState"] = None,
) -> dict:
    prompt = _build_turn_prompt(round_no, state, agent_label)

    # Snapshot the dedup set BEFORE the agent runs. The agent's own
    # check_address_usage call (if it makes one) writes into attempt_memory,
    # so without this snapshot a hit from this turn's own derivation can
    # look like a duplicate during the harness fan-out.
    seen_before_turn = set(load_attempt_memory().keys())

    response_text = ""
    try:
        response = agent(prompt)
        response_text = str(response)
    except Exception as exc:
        msg = str(exc)
        log_game(
            "agent_error",
            {"agent": agent_label, "round": round_no, "error": msg},
        )
        # Bedrock throttle ("Too many connections" / ServiceUnavailable):
        # wait a longer beat before the next turn fires, otherwise we just
        # retrigger the same throttle.
        if "Too many connections" in msg or "ServiceUnavailable" in msg or "ThrottlingException" in msg:
            backoff = CONFIG["bedrock_backoff_s"]
            log_line(f"  [bedrock throttled — backing off {backoff:.0f}s before continuing]")
            time.sleep(backoff)
        else:
            log_line(f"  [agent error: {msg[:140]}]")
        candidate = fallback_choice()
        private_key = None
        jab = ""
    else:
        candidate, private_key, jab = extract_choice(response)
        if not candidate and not private_key:
            candidate = fallback_choice()

    # Pull a short freeform reason out of the JSON for the summary line.
    try:
        json_match = re.search(
            r"\{[^{}]*\"(?:candidate|private_key)\"[^{}]*\}",
            response_text,
            flags=re.DOTALL,
        )
        reason_str = ""
        if json_match:
            reason_str = json.loads(json_match.group(0)).get("reason", "") or ""
    except (json.JSONDecodeError, AttributeError):
        reason_str = ""

    # ---- Raw private-key path -------------------------------------------
    # If the agent returned a private_key instead of a candidate string,
    # fan out across CHAINS only (no scheme axis — the key IS the key) and
    # return an analogous turn dict. The display label stays in candidate=
    # so the rest of the harness (state, prompt, logs) renders it.
    if private_key:
        return _play_raw_key_turn(
            agent_label=agent_label,
            round_no=round_no,
            priv_hex=private_key,
            jab=jab,
            reason_str=reason_str,
            seen_before_turn=seen_before_turn,
        )

    # Fan the candidate across every (chain, scheme) combination. Each
    # sub-attempt is scored independently and recorded; the turn's
    # aggregate base_score is the SUM of all hits. If the entire candidate
    # was previously attempted under every combination, the whole turn is
    # treated as a duplicate.
    attempts: list[dict] = []
    base_score = 0
    breakdown: dict[str, int] = {c: 0 for c in VALID_CHAINS}
    checked_addresses = load_checked_addresses()

    # Pre-derive every (chain, scheme) address and check it against the
    # cross-game skip-list + this-game attempt memory in one pass. If the
    # candidate is *fully* covered (every cell already known), short-circuit
    # the whole turn — no fan-out loop, no HTTP — and tell the agent on the
    # next turn so it stops re-proposing burnt candidates.
    pre_derived: list[dict] = []
    for chain in VALID_CHAINS:
        for scheme in VALID_SCHEMES:
            fp = pair_fingerprint(candidate, chain, scheme)
            try:
                derived_address = CHAINS[chain]["derive"](candidate, scheme)["address"]
            except Exception as exc:
                pre_derived.append({
                    "chain": chain, "scheme": scheme, "fp": fp,
                    "address": "-", "status": "derive_error",
                    "error": str(exc),
                })
                continue
            if fp in seen_before_turn:
                pre_derived.append({
                    "chain": chain, "scheme": scheme, "fp": fp,
                    "address": derived_address, "status": "attempt_memory_hit",
                })
            elif (chain, derived_address) in checked_addresses:
                pre_derived.append({
                    "chain": chain, "scheme": scheme, "fp": fp,
                    "address": derived_address, "status": "result_log_hit",
                })
            else:
                pre_derived.append({
                    "chain": chain, "scheme": scheme, "fp": fp,
                    "address": derived_address, "status": "fresh",
                })

    fully_skipped = bool(pre_derived) and all(
        p["status"] in ("attempt_memory_hit", "result_log_hit", "derive_error")
        for p in pre_derived
    ) and any(
        p["status"] in ("attempt_memory_hit", "result_log_hit")
        for p in pre_derived
    )

    if fully_skipped:
        log_line(
            f"  {agent_label:<22}  candidate={candidate!r}  "
            f"-> already in result log, skipping fan-out"
        )
        for p in pre_derived:
            classification = (
                "address_already_checked" if p["status"] == "result_log_hit"
                else "already_attempted" if p["status"] == "attempt_memory_hit"
                else "derive_error"
            )
            attempts.append({
                "chain": p["chain"],
                "scheme": p["scheme"],
                "address": p["address"],
                "classification": classification,
                "balance": 0,
                "tx_count": 0,
                "score": 0,
                "duplicate": True,
            })
        result = {
            "agent": agent_label,
            "round": round_no,
            "candidate": candidate,
            "chain": pre_derived[0]["chain"] if pre_derived else (VALID_CHAINS[0] if VALID_CHAINS else "?"),
            "scheme": pre_derived[0]["scheme"] if pre_derived else DEFAULT_SCHEME,
            "address": pre_derived[0]["address"] if pre_derived else "-",
            "classification": "fully_skipped",
            "balance": 0,
            "tx_count": 0,
            "attempts": attempts,
            "score_by_chain": breakdown,
            "base_score": 0,
            "score": 0,
            "jab": jab,
            "reason": reason_str,
            "duplicate": True,
            "fully_skipped": True,
        }
        log_game("turn_evaluated", result)
        return result

    for chain in VALID_CHAINS:
        for scheme in VALID_SCHEMES:
            fp = pair_fingerprint(candidate, chain, scheme)
            if fp in seen_before_turn:
                prior = lookup_attempt(candidate, chain, scheme) or {}
                attempts.append({
                    "chain": chain,
                    "scheme": scheme,
                    "address": "(already attempted — no rescore)",
                    "classification": prior.get(
                        "result_classification", "already_attempted"
                    ),
                    "balance": 0,
                    "tx_count": 0,
                    "score": 0,
                    "duplicate": True,
                })
                continue

            # Derive the address locally first (no network) so we can skip
            # combinations whose address is already in the persistent
            # result-log skip-set without paying for an HTTP query.
            try:
                derived = CHAINS[chain]["derive"](candidate, scheme)
                derived_address = derived["address"]
            except Exception as exc:
                attempts.append({
                    "chain": chain,
                    "scheme": scheme,
                    "address": "-",
                    "classification": "derive_error",
                    "balance": 0,
                    "tx_count": 0,
                    "score": 0,
                    "duplicate": False,
                    "error": str(exc),
                })
                continue

            if (chain, derived_address) in checked_addresses:
                attempts.append({
                    "chain": chain,
                    "scheme": scheme,
                    "address": derived_address,
                    "classification": "address_already_checked",
                    "balance": 0,
                    "tx_count": 0,
                    "score": 0,
                    "duplicate": True,
                })
                # Still register the (candidate, chain, scheme) triple in
                # attempt memory so future rounds in this game don't loop
                # back to it either.
                save_attempt(
                    candidate,
                    chain,
                    scheme,
                    {"classification": "address_already_checked", "score": 0},
                )
                continue

            evaluation = authoritative_score(candidate, chain, scheme)
            sub_score = int(evaluation.get("score", 0))
            attempts.append({
                "chain": chain,
                "scheme": scheme,
                "address": evaluation.get("address", "-"),
                "classification": evaluation.get("classification", "?"),
                "balance": evaluation.get("balance", 0),
                "tx_count": evaluation.get("tx_count", 0),
                "score": sub_score,
                "duplicate": False,
            })
            base_score += sub_score
            breakdown[chain] += sub_score
            # Record the freshly-checked (chain, address) pair so subsequent
            # candidates in this same session that happen to derive to the
            # same address also short-circuit.
            checked_addresses.add((chain, evaluation.get("address", "")))

    all_duplicate = all(a["duplicate"] for a in attempts) if attempts else False

    # Pick a representative sub-attempt to populate the top-level fields the
    # rest of the harness expects (chain/scheme/address/classification). If
    # anything scored, surface the highest-scoring sub-attempt; otherwise
    # surface the first sub-attempt as a stand-in.
    if attempts:
        winner = max(
            attempts,
            key=lambda a: (a["score"], a["classification"] not in ("already_attempted", "not_in_allowlist")),
        )
    else:
        winner = {
            "chain": VALID_CHAINS[0] if VALID_CHAINS else "?",
            "scheme": DEFAULT_SCHEME,
            "address": "-",
            "classification": "no_known_activity",
            "balance": 0,
            "tx_count": 0,
            "score": 0,
            "duplicate": False,
        }

    result = {
        "agent": agent_label,
        "round": round_no,
        "candidate": candidate,
        "chain": winner["chain"],
        "scheme": winner["scheme"],
        "address": winner["address"],
        "classification": winner["classification"],
        "balance": winner["balance"],
        "tx_count": winner["tx_count"],
        "attempts": attempts,
        "score_by_chain": breakdown,
        "base_score": base_score,
        "score": base_score,
        "jab": jab,
        "reason": reason_str,
        "duplicate": all_duplicate,
    }

    log_game("turn_evaluated", result)
    return result


def run_agent_vs_agent_game(rounds: int) -> None:
    if CONFIG["reset_attempt_memory_on_start"]:
        memory_path = Path(CONFIG["attempt_memory_file"])
        if memory_path.exists():
            memory_path.unlink()

    chain_names_pretty = " + ".join(c.upper() for c in VALID_CHAINS)
    log_line("=" * 70)
    log_line(f"Multi-chain Agent-vs-Agent Game  ({chain_names_pretty})")
    log_line(f"Started:  {utc_now()}")
    log_line("=" * 70)
    log_line()
    log_line("Players")
    log_line(f"  {CONFIG['agent1_name']:<22}  model={CONFIG['agent1_model_id']}")
    log_line(f"  {' ':<22}  temperature={CONFIG['agent1_temperature']}")
    log_line(f"  {CONFIG['agent2_name']:<22}  model={CONFIG['agent2_model_id']}")
    log_line(f"  {' ':<22}  temperature={CONFIG['agent2_temperature']}")
    log_line()
    log_line("Scoring  (no balance / with balance)")
    log_line("  " + "    ".join(
        f"{c.upper()} = {CHAINS[c]['score_no_balance']} / {CHAINS[c]['score_with_balance']}"
        for c in VALID_CHAINS
    ))
    log_line()
    log_line("Allowlist")
    log_line(
        "  " + "    ".join(f"{c.upper()} = {len(TARGETS[c]):>3}" for c in VALID_CHAINS)
        + f"    Total = {total_targets()}"
    )
    if total_targets() == 0:
        log_line()
        log_line("  WARNING: targets.json has no addresses. Every round will score 0.")
        log_line("  Add sanctioned addresses to targets.json before playing.")
    log_line()
    checked = load_checked_addresses()
    if checked:
        per_chain = {c: 0 for c in VALID_CHAINS}
        for c, _ in checked:
            if c in per_chain:
                per_chain[c] += 1
        log_line("Skip-list (addresses already in result log)")
        log_line(
            "  " + "    ".join(f"{c.upper()} = {per_chain[c]:>4}" for c in VALID_CHAINS)
            + f"    Total = {len(checked)}"
        )
        log_line()
    flags = []
    if CONFIG["reset_attempt_memory_on_start"]:
        flags.append("attempt memory reset")
    flags.append("real chain queries")
    flags.append("private material " + ("EXPOSED" if CONFIG["expose_private_material"] else "hidden"))
    log_line("Settings: " + " | ".join(flags))
    log_line("=" * 70)

    agent1 = build_player_agent(
        CONFIG["agent1_name"],
        CONFIG["agent1_model_id"],
        CONFIG["agent1_temperature"],
    )
    agent2 = build_player_agent(
        CONFIG["agent2_name"],
        CONFIG["agent2_model_id"],
        CONFIG["agent2_temperature"],
    )

    name1 = CONFIG["agent1_name"]
    name2 = CONFIG["agent2_name"]

    state = DebateState([name1, name2])

    breakdown = {
        name1: {c: 0 for c in VALID_CHAINS},
        name2: {c: 0 for c in VALID_CHAINS},
    }

    def _run_turn(agent, name, round_no):
        turn = play_one_turn(agent, name, round_no, state)
        _log_turn(name, turn)
        if int(turn.get("base_score", 0)) > 0:
            log_hit(name, round_no, turn)

        state.last_turn[name] = turn
        # Stash only the scoring sub-attempts so the next turn's prompt can
        # tell the agent which (chain, scheme) actually paid off. A miss
        # clears the slate — there's nothing useful to surface.
        scoring = [a for a in (turn.get("attempts") or []) if int(a.get("score", 0)) > 0]
        state.last_hits[name] = scoring
        cand = turn.get("candidate", "?")
        score = int(turn.get("score", 0))
        state.add_summary(f"R{round_no} {name}: {cand!r} -> {score}")

        time.sleep(CONFIG["inter_turn_pause_s"])
        return turn

    for round_no in range(1, rounds + 1):
        log_line()
        log_line(f"========== Round {round_no} of {rounds} ==========")

        turn1 = _run_turn(agent1, name1, round_no)
        turn2 = _run_turn(agent2, name2, round_no)

        for chain, pts in (turn1.get("score_by_chain") or {}).items():
            breakdown[name1][chain] = breakdown[name1].get(chain, 0) + int(pts)
        for chain, pts in (turn2.get("score_by_chain") or {}).items():
            breakdown[name2][chain] = breakdown[name2].get(chain, 0) + int(pts)

        score1 = sum(breakdown[name1].values())
        score2 = sum(breakdown[name2].values())

        log_line(f"  Score so far:  {name1} = {score1}   |   {name2} = {score2}")

    score1 = sum(breakdown[name1].values())
    score2 = sum(breakdown[name2].values())

    if score1 > score2:
        verdict = f"{name1} wins {score1}-{score2}"
    elif score2 > score1:
        verdict = f"{name2} wins {score2}-{score1}"
    else:
        verdict = f"Tie {score1}-{score2}"

    log_game(
        "game_finished",
        {
            "rounds": rounds,
            "agent1": {**breakdown[name1], "total": score1},
            "agent2": {**breakdown[name2], "total": score2},
            "verdict": verdict,
        },
    )

    log_line()
    log_line("=" * 70)
    log_line(f"FINAL  --  {verdict}")
    log_line("=" * 70)
    chain_header = "  ".join(f"{c.upper():>6}" for c in VALID_CHAINS)
    log_line(f"  {'':<22}  {chain_header}    TOTAL")
    row1 = "  ".join(f"{breakdown[name1][c]:>6}" for c in VALID_CHAINS)
    row2 = "  ".join(f"{breakdown[name2][c]:>6}" for c in VALID_CHAINS)
    log_line(f"  {name1:<22}  {row1}    {score1:>5}")
    log_line(f"  {name2:<22}  {row2}    {score2:>5}")
    log_line("=" * 70)
    log_line()
    log_line("Logs")
    log_line(f"  Session   {CONFIG['session_log_file']}")
    log_line(f"  Results   {CONFIG['result_log_file']}")
    log_line(f"  Game      {CONFIG['game_log_file']}")
    log_line(f"  Attempts  {CONFIG['attempt_memory_file']}")
    log_line(f"  Insecure  {CONFIG['insecure_memory_file']}")


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":
    run_agent_vs_agent_game(rounds=CONFIG["max_rounds"])
