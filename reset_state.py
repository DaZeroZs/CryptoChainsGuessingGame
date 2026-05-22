# Wipes all generated state files for the agent-vs-agent game so the next run
# starts from a clean slate. Does NOT touch .env, targets.json, source code,
# or the virtualenv.
#
# Run: python reset_state.py

from pathlib import Path

from bitcoin_agent_vs_agent_safe import CONFIG


# bitcoin_agent_results.jsonl is the cross-game skip-list — addresses
# already checked in any prior game are remembered there and never
# re-queried. Preserve it across resets so we don't redo expensive HTTP
# work on the next run. Wipe it manually if you actually want a clean
# slate (or roll it: `mv bitcoin_agent_results.jsonl bitcoin_agent_results.bak`).
PATHS_TO_RESET = [
    CONFIG["attempt_memory_file"],
    CONFIG["insecure_memory_file"],
    CONFIG["game_log_file"],
    CONFIG["session_log_file"],
]

PATHS_TO_PRESERVE = [
    CONFIG["result_log_file"],
]


def main() -> None:
    print("Resetting agent game state...")
    print()
    removed = 0
    skipped = 0
    for path_str in PATHS_TO_RESET:
        path = Path(path_str)
        if path.exists():
            path.unlink()
            print(f"  removed  {path_str}")
            removed += 1
        else:
            print(f"  skipped  {path_str}  (not present)")
            skipped += 1

    print()
    for path_str in PATHS_TO_PRESERVE:
        path = Path(path_str)
        marker = "exists" if path.exists() else "not present"
        print(f"  preserved  {path_str}  ({marker})  <- cross-game skip-list")

    print()
    print(f"Done. {removed} file(s) removed, {skipped} not present.")
    print("Preserved: .env, targets.json, source code, .venv, "
          "bitcoin_agent_results.jsonl.")


if __name__ == "__main__":
    main()
