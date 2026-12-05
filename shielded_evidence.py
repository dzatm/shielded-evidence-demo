#!/usr/bin/env python3
"""Shielded Evidence Attestations — proof-of-work demo CLI (Zcash testnet).

Anchors the SHA-256 hash of an evidence bundle in a Zcash *shielded* memo
(Sapling) on testnet, and verifies it back using the wallet's viewing key.

What this proves: the bundle existed, byte-for-byte identical (after JSON
canonicalization), no later than the block that contains the anchor
transaction — while the bundle itself stays private until its owner chooses
to disclose it.

What this does NOT prove: that the claims inside the bundle are true.
Claim-checking is the verifier's job (see sentinel-delphi); anchoring only
proves existence + integrity + timing of the hash.

Backend: a local zkool2 `zkool_graphql` wallet server (testnet) talking to a
public lightwalletd. See README.md for setup. Testnet only — this tool
refuses to operate if the connected chain is not testnet.

License: MIT.
"""

import argparse
import hashlib
import json
import os
import sys
import time
import urllib.request

MEMO_PREFIX = "SEA1:"
MEMO_MAX_BYTES = 512
DEFAULT_ZKOOL_URL = os.environ.get("ZKOOL_URL", "http://127.0.0.1:18080/graphql")
DEFAULT_ACCOUNT_ID = int(os.environ.get("ZKOOL_ACCOUNT_ID", "1"))
# Small self-payment that carries the memo. Amount is in TAZ (testnet ZEC).
ANCHOR_AMOUNT_TAZ = "0.001"


# ---------------------------------------------------------------------------
# Bundle hashing
# ---------------------------------------------------------------------------

def canonical_bundle_bytes(path: str) -> bytes:
    """Return the canonical byte representation of a bundle file.

    If the file parses as JSON, the canonical form is compact JSON with
    sorted keys (UTF-8). Otherwise the raw file bytes are used. The rule is
    deterministic and documented so any third party can recompute the hash.
    """
    raw = open(path, "rb").read()
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return raw
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def bundle_sha256(path: str) -> str:
    return hashlib.sha256(canonical_bundle_bytes(path)).hexdigest()


def pack_memo(sha256_hex: str, ts: int | None = None) -> str:
    """Pack a bundle hash into a shielded-memo payload string.

    Format:  SEA1:{"sha256":"<64 hex>","ts":<unix seconds>}
    Well under the 512-byte Sapling memo limit.
    """
    payload = {"sha256": sha256_hex, "ts": int(time.time()) if ts is None else ts}
    memo = MEMO_PREFIX + json.dumps(payload, separators=(",", ":"))
    if len(memo.encode("utf-8")) > MEMO_MAX_BYTES:
        raise ValueError("memo exceeds 512 bytes")
    return memo


def unpack_memo(memo: str) -> dict | None:
    if not memo or not memo.startswith(MEMO_PREFIX):
        return None
    try:
        return json.loads(memo[len(MEMO_PREFIX):])
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# zkool GraphQL client (stdlib urllib only)
# ---------------------------------------------------------------------------

class ZkoolError(RuntimeError):
    pass


def gql(url: str, query: str) -> dict:
    req = urllib.request.Request(
        url,
        data=json.dumps({"query": query}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=180) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    if "errors" in body:
        raise ZkoolError(json.dumps(body["errors"]))
    return body["data"]


def require_testnet(url: str) -> None:
    """Fail fast unless the wallet's Sapling address is a testnet address."""
    data = gql(url, "{ addressByAccount(idAccount: %d) { sapling } }" % DEFAULT_ACCOUNT_ID)
    addr = (data.get("addressByAccount") or {}).get("sapling") or ""
    if not addr.startswith("ztestsapling1"):
        raise ZkoolError(
            f"Refusing to operate: Sapling address {addr!r} is not a testnet "
            "address (expected ztestsapling1...). This demo is testnet-only."
        )


def sync(url: str) -> int:
    data = gql(url, "mutation { synchronizeAccount(idAccount: %d, fast: true) }" % DEFAULT_ACCOUNT_ID)
    return data["synchronizeAccount"]


def get_sapling_address(url: str) -> str:
    data = gql(url, "{ addressByAccount(idAccount: %d) { sapling ua } }" % DEFAULT_ACCOUNT_ID)
    return data["addressByAccount"]["sapling"]


def get_balance(url: str) -> dict:
    data = gql(url, "{ balanceByAccount(idAccount: %d) { height sapling total } }" % DEFAULT_ACCOUNT_ID)
    return data["balanceByAccount"]


def anchor(url: str, bundle_path: str) -> dict:
    """Anchor a bundle hash in a shielded memo. Returns a receipt dict."""
    require_testnet(url)
    sha = bundle_sha256(bundle_path)
    memo = pack_memo(sha)
    to_addr = get_sapling_address(url)
    sync(url)
    bal = get_balance(url)
    if float(bal["total"]) <= 0:
        raise ZkoolError("Wallet balance is zero — fund the testnet wallet first (see README).")
    # GraphQL string escaping for the memo (it is JSON text with quotes).
    memo_gql = memo.replace("\\", "\\\\").replace('"', '\\"')
    mutation = (
        'mutation { pay(idAccount: %d, payment: {recipients: '
        '[{address: "%s", amount: "%s", memo: "%s"}]}) }'
        % (DEFAULT_ACCOUNT_ID, to_addr, ANCHOR_AMOUNT_TAZ, memo_gql)
    )
    data = gql(url, mutation)
    txid = data["pay"]
    receipt = {
        "bundle": os.path.basename(bundle_path),
        "sha256": sha,
        "memo": memo,
        "txid": txid,
        "to": to_addr,
        "amount_taz": ANCHOR_AMOUNT_TAZ,
        "network": "testnet",
        "anchored_at_unix": int(time.time()),
    }
    return receipt


def find_tx(url: str, txid: str) -> dict | None:
    data = gql(url, "{ transactionsByAccount(idAccount: %d) { id txid height time value fee } }"
               % DEFAULT_ACCOUNT_ID)
    for tx in data["transactionsByAccount"]:
        if tx["txid"] == txid:
            return tx
    return None


def get_memos(url: str, id_transaction: int) -> list:
    data = gql(url, "{ memosByTransaction(idAccount: %d, idTransaction: %d) }"
               % (DEFAULT_ACCOUNT_ID, id_transaction))
    return data["memosByTransaction"]


def verify(url: str, bundle_path: str, txid: str) -> dict:
    """Verify a bundle against its on-chain shielded-memo anchor.

    Uses the wallet's viewing key (via zkool's sync/decryption) to read the
    memo of the anchor transaction, then compares the anchored hash with the
    recomputed bundle hash. Reports block height and block time.
    """
    require_testnet(url)
    sha = bundle_sha256(bundle_path)
    sync(url)
    tx = find_tx(url, txid)
    if tx is None:
        return {"ok": False, "reason": f"txid {txid} not found in wallet after sync",
                "sha256": sha}
    memos = get_memos(url, tx["id"])
    anchored = None
    for m in memos:
        parsed = unpack_memo(m if isinstance(m, str) else (m.get("memo") or ""))
        if parsed and "sha256" in parsed:
            anchored = parsed
            break
    if anchored is None:
        return {"ok": False, "reason": "no SEA1 memo found on that transaction",
                "sha256": sha, "tx": tx}
    ok = anchored["sha256"] == sha
    return {
        "ok": ok,
        "sha256_recomputed": sha,
        "sha256_anchored": anchored["sha256"],
        "txid": txid,
        "block_height": tx["height"],
        "block_time": tx["time"],
        "memo_ts": anchored.get("ts"),
        "network": "testnet",
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Shielded Evidence Attestations demo (Zcash testnet)")
    p.add_argument("--url", default=DEFAULT_ZKOOL_URL, help="zkool GraphQL endpoint")
    sub = p.add_subparsers(dest="cmd", required=True)

    ph = sub.add_parser("hash", help="print the canonical SHA-256 of a bundle")
    ph.add_argument("bundle")

    pa = sub.add_parser("anchor", help="anchor a bundle hash in a shielded memo")
    pa.add_argument("bundle")
    pa.add_argument("--receipt", default=None, help="write receipt JSON to this path")

    pv = sub.add_parser("verify", help="verify a bundle against an anchor txid")
    pv.add_argument("bundle")
    pv.add_argument("--txid", required=True)

    sub.add_parser("status", help="show chain height, address and balance")

    args = p.parse_args(argv)
    url = args.url

    try:
        if args.cmd == "hash":
            print(bundle_sha256(args.bundle))
        elif args.cmd == "anchor":
            receipt = anchor(url, args.bundle)
            print(json.dumps(receipt, indent=2))
            if args.receipt:
                with open(args.receipt, "w", encoding="utf-8") as f:
                    json.dump(receipt, f, indent=2)
        elif args.cmd == "verify":
            result = verify(url, args.bundle, args.txid)
            print(json.dumps(result, indent=2))
            return 0 if result.get("ok") else 1
        elif args.cmd == "status":
            require_testnet(url)
            data = gql(url, "{ currentHeight }")
            print(json.dumps({
                "current_height": data["currentHeight"],
                "sapling_address": get_sapling_address(url),
                "balance": get_balance(url),
            }, indent=2))
    except ZkoolError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
