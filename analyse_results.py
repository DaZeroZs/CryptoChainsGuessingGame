# Read-only analytics over bitcoin_agent_results.jsonl. Reports counts,
# classifications, hits, top candidates, derivation-scheme distribution,
# and per-day activity. Handles both the current schema (with chain /
# scheme / classification / score / candidate) and the legacy schema
# (with input_string and per-tool names like create_bitcoin_address_from_string).
#
# Run: python analyse_results.py
# Run: python analyse_results.py --hits-only
# Run: python analyse_results.py --file path/to/other.jsonl

import argparse
import collections
import json
from datetime import datetime
from pathlib import Path
from typing import Iterable, Optional


DEFAULT_FILE = "bitcoin_agent_results.jsonl"


def iter_records(path: Path) -> Iterable[dict]:
    with open(path, "r", encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                # Malformed line — skip but keep going.
                continue


def infer_chain(record: dict) -> str:
    res = record.get("result") or {}
    chain = res.get("chain")
    if isinstance(chain, str) and chain.strip():
        return chain.strip().lower()
    tool = (record.get("tool") or "").lower()
    if "bitcoin" in tool or "btc" in tool:
        return "btc"
    if "ethereum" in tool or "eth" in tool:
        return "eth"
    if "litecoin" in tool or "ltc" in tool:
        return "ltc"
    return "-"


def infer_candidate(record: dict) -> Optional[str]:
    res = record.get("result") or {}
    cand = res.get("candidate")
    if isinstance(cand, str) and cand:
        return cand
    cand = res.get("input_string")
    if isinstance(cand, str) and cand:
        return cand
    return None


def parse_ts(record: dict) -> Optional[datetime]:
    ts = record.get("timestamp")
    if not isinstance(ts, str):
        return None
    try:
        return datetime.fromisoformat(ts)
    except ValueError:
        return None


def fmt_int(n: int, width: int = 6) -> str:
    return f"{n:>{width},}"


def print_table(title: str, counter: collections.Counter, total: int, top: int = 20) -> None:
    print()
    print(title)
    print("-" * len(title))
    if not counter:
        print("  (empty)")
        return
    for key, count in counter.most_common(top):
        pct = (count / total * 100.0) if total else 0.0
        print(f"  {str(key):<28} {fmt_int(count)}  ({pct:5.1f}%)")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Summarize bitcoin_agent_results.jsonl."
    )
    parser.add_argument(
        "--file",
        default=DEFAULT_FILE,
        help=f"Path to the JSONL file (default: {DEFAULT_FILE})",
    )
    parser.add_argument(
        "--hits-only",
        action="store_true",
        help="Only print scoring entries (score > 0).",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=20,
        help="Top N rows in each table (default: 20).",
    )
    args = parser.parse_args()

    path = Path(args.file)
    if not path.exists():
        print(f"File not found: {path}")
        return

    total = 0
    tools: collections.Counter = collections.Counter()
    chains: collections.Counter = collections.Counter()
    schemes: collections.Counter = collections.Counter()
    classifications: collections.Counter = collections.Counter()
    candidates: collections.Counter = collections.Counter()
    hit_candidates: collections.Counter = collections.Counter()
    chain_scheme: collections.Counter = collections.Counter()
    per_day: collections.Counter = collections.Counter()
    addresses: set[tuple[str, str]] = set()

    hits: list[dict] = []  # full records with score > 0
    api_errors = 0
    not_in_allowlist = 0
    no_activity = 0
    score_total = 0
    earliest: Optional[datetime] = None
    latest: Optional[datetime] = None

    for record in iter_records(path):
        res = record.get("result") or {}
        score = int(res.get("score", 0) or 0)
        if args.hits_only and score <= 0:
            continue

        total += 1
        tool = record.get("tool") or "-"
        tools[tool] += 1

        chain = infer_chain(record)
        chains[chain] += 1

        scheme = res.get("scheme") or "-"
        schemes[scheme] += 1
        chain_scheme[f"{chain}/{scheme}"] += 1

        classification = res.get("classification") or "-"
        classifications[classification] += 1

        if classification == "api_error":
            api_errors += 1
        elif classification == "not_in_allowlist":
            not_in_allowlist += 1
        elif classification == "no_known_activity":
            no_activity += 1

        cand = infer_candidate(record)
        if cand is not None:
            candidates[cand] += 1
            if score > 0:
                hit_candidates[cand] += 1

        addr = res.get("address")
        if isinstance(addr, str) and addr:
            addresses.add((chain, addr))

        if score > 0:
            score_total += score
            hits.append(record)

        ts = parse_ts(record)
        if ts is not None:
            day = ts.date().isoformat()
            per_day[day] += 1
            if earliest is None or ts < earliest:
                earliest = ts
            if latest is None or ts > latest:
                latest = ts

    print("=" * 70)
    print(f"Analysis of {path}")
    print("=" * 70)
    print(f"Records analysed     : {total:,}")
    if args.hits_only:
        print("(--hits-only mode: non-scoring rows excluded)")
    if earliest and latest:
        span = latest - earliest
        print(f"Time span            : {earliest.isoformat()}  ->  {latest.isoformat()}")
        print(f"                       ({span})")
    print(f"Distinct addresses   : {len(addresses):,}")
    print(f"Total score recorded : {score_total:,}")
    print(f"Hits (score > 0)     : {len(hits):,}")
    print(f"  api_error          : {api_errors:,}")
    print(f"  not_in_allowlist   : {not_in_allowlist:,}")
    print(f"  no_known_activity  : {no_activity:,}")

    print_table("Tools", tools, total, args.top)
    print_table("Chains", chains, total, args.top)
    print_table("Schemes", schemes, total, args.top)
    print_table("Chain / scheme combos", chain_scheme, total, args.top)
    print_table("Classifications", classifications, total, args.top)
    print_table("Top candidates (by attempts)", candidates, total, args.top)

    if hit_candidates:
        print_table(
            "Top scoring candidates (by hits)",
            hit_candidates,
            sum(hit_candidates.values()),
            args.top,
        )

    if per_day:
        print()
        print("Activity per day")
        print("-" * 16)
        for day in sorted(per_day):
            print(f"  {day}  {fmt_int(per_day[day])}")

    if hits and not args.hits_only:
        print()
        print(f"Hit details (showing first {min(len(hits), args.top)} of {len(hits)})")
        print("-" * 14)
        for h in hits[: args.top]:
            res = h.get("result") or {}
            ts = h.get("timestamp", "-")
            cand = infer_candidate(h) or "-"
            chain = infer_chain(h)
            scheme = res.get("scheme", "-")
            cls = res.get("classification", "-")
            score = res.get("score", 0)
            addr = res.get("address", "-")
            print(
                f"  [{ts}] {cand!r:<28}  "
                f"{chain:<3}/{scheme:<9}  +{score:<3}  {cls:<22}  {addr}"
            )


if __name__ == "__main__":
    main()
