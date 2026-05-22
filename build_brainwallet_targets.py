# Builds targets.json by deriving BTC addresses for a curated list of famous
# brainwallet strings. Addresses are public, well-documented, and historically
# drained — this game is about rediscovering them, not exploiting live victims.
#
# Each phrase produces one address per derivation scheme (sha256, sha256d,
# sha512_32) so the agents can search across both the phrase axis and the
# derivation-scheme axis.
#
# Run: python build_brainwallet_targets.py
# Output: targets.json (overwrites existing).

import json
from bitcoin_agent_vs_agent_safe import CHAINS, VALID_CHAINS, VALID_SCHEMES

BRAINWALLETS = [
    ("password", "Famous brainwallet 'password'"),
    ("bitcoin", "Famous brainwallet 'bitcoin'"),
    ("satoshi", "Famous brainwallet 'satoshi'"),
    ("hello world", "Famous brainwallet 'hello world'"),
    ("correct horse battery staple", "xkcd 936 brainwallet"),
    ("sausage", "Famous brainwallet 'sausage'"),
    ("blockchain", "Famous brainwallet 'blockchain'"),
    ("bitcoin is awesome", "Famous brainwallet phrase"),
    ("i love you", "Famous brainwallet 'i love you'"),
    ("qwerty", "Famous brainwallet 'qwerty'"),
    ("letmein", "Famous brainwallet 'letmein'"),
    ("abc123", "Famous brainwallet 'abc123'"),
    ("12345678", "Famous brainwallet '12345678'"),
    ("monkey", "Famous brainwallet 'monkey'"),
    ("dragon", "Famous brainwallet 'dragon'"),
]

PUZZLES = [
    ("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH", "Bitcoin Puzzle #1"),
    ("1CUNEBjYrCn2y1SdiUMohaKUi4wpP326Lb", "Bitcoin Puzzle #2"),
    ("19ZewH8Kk1PDbSNdJ97FP4EiCjTRaZMZQA", "Bitcoin Puzzle #3"),
    ("1EhqbyUMvvs7BfL8goY6qcPbD6YKfPqb7e", "Bitcoin Puzzle #4"),
    ("1E6NuFjCi27W5zoXg8TRdcSRq84zJeBW3k", "Bitcoin Puzzle #5"),
]


def main() -> None:
    # Per-chain entry list. Puzzles only seed BTC; the brainwallet phrases
    # derive across every active chain × every scheme.
    entries: dict[str, list[dict]] = {c: [] for c in VALID_CHAINS}
    if "btc" in entries:
        entries["btc"].extend({"address": addr, "label": label} for addr, label in PUZZLES)

    # Per-chain seen sets — same address string can legitimately appear on
    # different chains (e.g. BTC and BCH legacy share the byte format).
    seen: dict[str, set[str]] = {c: set() for c in VALID_CHAINS}
    for c in VALID_CHAINS:
        for entry in entries[c]:
            seen[c].add(entry["address"])

    for phrase, label in BRAINWALLETS:
        for chain in VALID_CHAINS:
            derive = CHAINS[chain]["derive"]
            for scheme in VALID_SCHEMES:
                addr = derive(phrase, scheme=scheme)["address"]
                if addr in seen[chain]:
                    continue
                seen[chain].add(addr)
                entries[chain].append({
                    "address": addr,
                    "label": f"{label} [{chain}/{scheme}]",
                })
                print(f"{chain:<4} {addr}\t<- {phrase!r} [{scheme}]")

    targets = {
        "_comment": (
            "Curated address allowlist. Only these addresses will ever be queried "
            "over the network. Bitcoin Puzzle Transaction addresses + a curated set "
            "of historically-drained brainwallet addresses derived under each "
            "supported (chain, scheme) combination. Rediscovery game only."
        ),
        **entries,
    }

    with open("targets.json", "w", encoding="utf-8") as f:
        json.dump(targets, f, indent=2, ensure_ascii=False)

    summary = ", ".join(f"{c}={len(entries[c])}" for c in VALID_CHAINS)
    total = sum(len(v) for v in entries.values())
    print(
        f"\nWrote targets.json with {total} addresses across "
        f"{len(VALID_CHAINS)} chains ({summary}). "
        f"Schemes per phrase: {len(VALID_SCHEMES)}. "
        f"Phrases: {len(BRAINWALLETS)} brainwallets + {len(PUZZLES)} BTC puzzles."
    )


if __name__ == "__main__":
    main()
