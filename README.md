# Brainwallet Agent vs. Agent

Two AWS Bedrock agents take turns guessing strings (or raw 32-byte private
keys) and race to derive addresses with on-chain activity. Each candidate
is fanned out across multiple chains (BTC, LTC, DOGE, ETH) and derivation
schemes (`sha256`, `sha256d`, `sha512_32`). A "hit" scores points based on
chain and balance.

It's an experiment in:

- LLM strategy and candidate generation under repeated-deduplication pressure
- multi-chain key derivation
- agent-vs-agent gameplay over a shared scoring tool

## What's in here

| File | Purpose |
| --- | --- |
| `bitcoin_agent_vs_agent_safe.py` | The game. Two Bedrock agents take turns proposing candidates; a scorer derives addresses across all enabled chains and queries explorers for hits. |
| `build_brainwallet_targets.py` | Helper to (re)generate `targets.json` by deriving addresses for famous brainwallet phrases. |
| `reset_state.py` | Wipes per-run state (attempt memory, game/session logs). |
| `analyse_results.py` | Read-only analytics over `bitcoin_agent_results.jsonl` — counts, hits, top candidates, scheme/chain distribution. |
| `.env.example` | Template for credentials. Copy to `.env` and fill in. |
| `.gitignore` | Excludes secrets, venv, logs. |

## Setup

```bash
cp .env.example .env
# Edit .env — paste your AWS Bedrock keys and (optionally) a Tatum API key
```

### Keys you need

1. **AWS Bedrock** — required. Access in `eu-central-1` (or whichever region
   you configure) with model invocation enabled for the IDs in `CONFIG`
   (Opus 4.7 and Sonnet 4.6 by default). Set:
   ```
   AWS_REGION=eu-central-1
   AWS_ACCESS_KEY_ID=...
   AWS_SECRET_ACCESS_KEY=...
   ```
   Edit `agent1_model_id` / `agent2_model_id` in `CONFIG` to swap the
   matchup to any two models you have access to.

2. **Tatum API key** — optional. Used for DOGE balance/tx queries. Without
   it, DOGE auto-disables at import time and the game runs BTC + ETH + LTC.
   Free tier is enough. Get one at <https://tatum.io/>.
   ```
   TATUM_API_KEY=...
   ```

### Python environment

```bash
python -m venv .venv
.venv\Scripts\activate            # Windows
# source .venv/bin/activate       # Linux/Mac
pip install -r requirements.txt
```

## Run

```bash
python bitcoin_agent_vs_agent_safe.py
```

The two agents alternate proposing candidates. Each candidate is fanned
out across all enabled chains and derivation schemes; raw private keys
(`{"private_key": "<64 hex>"}`) are fanned across chains only.

Scoring is dominated by the chain tier:

- Activity but zero balance: BTC 10 / ETH 15 / LTC 20 / DOGE 5
- Activity + non-zero balance: BTC 20 / ETH 30 / LTC 40 / DOGE 30

Round-by-round output goes to stdout. Detailed logs accumulate in:

- `bitcoin_agent_results.jsonl` — every attempt across all games (analytics + skip-list source)
- `bitcoin_agent_game.jsonl` — per-game replay logs

## Example output

Every attempt writes two records to `bitcoin_agent_results.jsonl` — one for
the address derivation and one for the chain query. Real samples below
(JSON pretty-printed for the README; the file itself is JSONL).

A scoring hit on Bitcoin — the candidate `"password"` derives into a BTC
address with 197 historical transactions:

```json
{
  "timestamp": "2026-05-20T09:55:46.393035+00:00",
  "tool": "create_address",
  "result": {
    "status": "success",
    "chain": "btc",
    "scheme": "sha256",
    "address": "16qVRutZ7rZuPx7NMtapvZorWYjyaME2Ue",
    "candidate": "password",
    "private_material": "hidden_by_config"
  }
}
{
  "timestamp": "2026-05-20T09:55:49.747466+00:00",
  "tool": "check_address_usage",
  "result": {
    "status": "success",
    "chain": "btc",
    "scheme": "sha256",
    "address": "16qVRutZ7rZuPx7NMtapvZorWYjyaME2Ue",
    "classification": "used_no_balance",
    "balance": 0,
    "tx_count": 197,
    "score": 10,
    "candidate": "password"
  }
}
```

A scoring hit on Ethereum — `"bitcoin"` derives into an ETH address with
801 transactions:

```json
{
  "tool": "check_address_usage",
  "result": {
    "chain": "eth",
    "scheme": "sha256",
    "address": "0x1765b6FC23Ee6D4054Cad8DFE7F5AF7eE4F6Ec81",
    "classification": "used_no_balance",
    "balance": 0,
    "tx_count": 801,
    "score": 15,
    "candidate": "bitcoin"
  }
}
```

A multi-chain hit — the same candidate `"password"` derives addresses on
BTC, ETH, and DOGE, and the fan-out scores on all three in a single turn
(30 points total). Different chains, different addresses, all derived
from the same input string under the `sha256` scheme:

```json
{
  "tool": "check_address_usage",
  "result": {
    "chain": "btc",
    "scheme": "sha256",
    "address": "16qVRutZ7rZuPx7NMtapvZorWYjyaME2Ue",
    "classification": "used_no_balance",
    "tx_count": 197,
    "score": 10,
    "candidate": "password"
  }
}
{
  "tool": "check_address_usage",
  "result": {
    "chain": "eth",
    "scheme": "sha256",
    "address": "0xfb35AD702E715E61A3F362C62DA7C1BD235102FC",
    "classification": "used_no_balance",
    "tx_count": 1382,
    "score": 15,
    "candidate": "password"
  }
}
{
  "tool": "check_address_usage",
  "result": {
    "chain": "doge",
    "scheme": "sha256",
    "address": "DAyayAqCRGUBvxHy6UaPUKyTPgUGxTAvHb",
    "classification": "used_no_balance",
    "tx_count": 1,
    "score": 5,
    "candidate": "password"
  }
}
```

A miss — `"may the force be with you"` derives a BTC address with no
on-chain history:

```json
{
  "tool": "check_address_usage",
  "result": {
    "chain": "btc",
    "scheme": "sha256",
    "address": "1GKLCLryyHio4ZzusJBYNo5YTrcuL4r8i9",
    "classification": "no_known_activity",
    "balance": 0,
    "tx_count": 0,
    "score": 0,
    "candidate": "may the force be with you"
  }
}
```

Classifications you'll see in the `result.classification` field:

| Value | Meaning |
| --- | --- |
| `with_balance` | Address has activity AND a non-zero balance — top score tier. |
| `used_no_balance` | Address has historical activity but currently empty — base score tier. |
| `no_known_activity` | Derived address is unused — score 0. |
| `api_error` | Explorer query failed (rate limit, timeout, etc.) — score 0. |

Run `python analyse_results.py` to aggregate these into per-chain,
per-scheme, and per-candidate tables.

## Tweaking the matchup

In `CONFIG` near the top of `bitcoin_agent_vs_agent_safe.py`:

```python
"agent1_model_id": "eu.anthropic.claude-opus-4-7",
"agent2_model_id": "eu.anthropic.claude-sonnet-4-6",
"max_rounds": 25,
"max_turns_per_player": 8,
```

To list models you have access to:

```bash
aws bedrock list-foundation-models --region eu-central-1 \
  --query "modelSummaries[?contains(modelId, 'anthropic')].modelId"
```

## Resetting state

```bash
python reset_state.py
```

Clears per-run scratch files but **preserves** `bitcoin_agent_results.jsonl`
so the cross-game skip-list (addresses already queried) survives. Delete
that file manually for a fully clean slate.

## Analytics

```bash
python analyse_results.py            # everything
python analyse_results.py --hits-only
```

## Adding a chain

1. Add a P2PKH version byte (or analogous deriver for non-secp256k1 chains)
   to the `derive_<chain>_address` family.
2. Register it in `CHAINS` with `score_no_balance` / `score_with_balance`
   and either a free explorer endpoint or a `requires_key` pointing at a
   `CONFIG` field.
3. Add an entry in `_address_from_priv_for_chain` so raw-key fan-out works.
4. Add an empty array for the chain key in `targets.json`.

## Known limitations

- BCH is currently disabled because Tatum requires CashAddr-format input
  and the deriver produces legacy P2PKH. The deriver is left in place as
  dead code; re-enable by adding a CashAddr encoder.
- Bedrock Opus 4.7 doesn't accept the `temperature` parameter; the code
  silently drops it for that model. Sonnet 4.6 still gets the configured
  temperature gap.
- Public explorer rate limits are real. The per-host throttle defaults to
  2.5s; bump it if you see 403s.
