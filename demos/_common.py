"""Shared helpers for the proof-of-work demos.

All demos run against the local zkool testnet wallet server and the
shielded_evidence CLI library. Testnet only.
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import shielded_evidence as se

URL = se.DEFAULT_ZKOOL_URL


def wait_and_verify(bundle_path: str, txid: str, account_id: int = 1,
                    timeout_s: int = 900, poll_s: int = 20) -> dict:
    """Wait until the anchor tx is confirmed and its memo is readable,
    then verify. Retries while the wallet is still syncing/decrypting."""
    deadline = time.time() + timeout_s
    last = None
    while time.time() < deadline:
        last = se.verify(URL, bundle_path, txid, account_id)
        reason = last.get("reason", "")
        if "not found" not in reason and "no SEA1 memo" not in reason:
            return last
        print(f"  ... waiting for anchor to sync ({reason}); retry in {poll_s}s",
              flush=True)
        time.sleep(poll_s)
    return last


def print_result(title: str, result: dict) -> None:
    print(f"\n== {title} ==")
    print(json.dumps(result, indent=2))
