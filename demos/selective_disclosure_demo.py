#!/usr/bin/env python3
"""Demo 3 — Selective disclosure (second-party verification).

Scenario: an evidence owner anchors a bundle hash in a shielded memo.
Later, the owner discloses ONLY three things to a second party (the
"verifier"): the bundle file, the anchor txid, and a *viewing key* for
the anchoring wallet. A viewing key can decrypt incoming shielded memos
but CANNOT spend funds — so the verifier can check the anchor without
ever being able to move the owner's money, and without the owner having
to publish the evidence to the world.

This demo performs that flow for real on Zcash testnet:

  1. Owner side: read account 1's unified full viewing key (UFVK) from
     the local wallet server. (The key is never printed or stored.)
  2. Verifier side: import that UFVK as a separate watch-only account
     ("verifier-watchonly") in the same wallet server — standing in for
     the verifier's own wallet software.
  3. The verifier account syncs (full sync) and verifies the disclosed
     bundle against the anchor txid, using only bundle + txid + UFVK.

Defaults verify the original example bundle against its known anchor
tx. Use --bundle/--txid to verify e.g. the real-evidence demo bundle.

Usage:
  python3 demos/selective_disclosure_demo.py [--bundle PATH --txid TXID]

Exit code 0 iff the verifier account's verification returns ok:true.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import shielded_evidence as se
from _common import URL, print_result, wait_and_verify

OWNER_ACCOUNT_ID = 1
VERIFIER_NAME = "verifier-watchonly"
# Before the first demo transaction (faucet at 4,699,591).
BIRTH_HEIGHT = 4699580
DEFAULT_BUNDLE = os.path.join(os.path.dirname(__file__), "..", "examples",
                              "evidence-bundle.json")
DEFAULT_TXID = "2276275caf9218b691cdcee8878c4ba9f8ae9d10229295d44964295d98b37ca3"


def get_ufvk(account_id: int) -> str:
    """Fetch the unified full viewing key. NEVER print the return value."""
    data = se.gql(URL, "{ unifiedFullViewingKey(idAccount: %d, pools: 7, "
                       "incoming: false) }" % account_id)
    ufvk = data.get("unifiedFullViewingKey") or ""
    if not ufvk.startswith("uviewtest1"):
        raise se.ZkoolError("unexpected UFVK format from wallet server")
    return ufvk


def find_account(name: str) -> dict | None:
    data = se.gql(URL, "{ accounts { id name incomingOnly } }")
    for a in data["accounts"]:
        if a["name"] == name:
            return a
    return None


def ensure_verifier_account() -> dict:
    existing = find_account(VERIFIER_NAME)
    if existing:
        print(f"Verifier account already exists: id={existing['id']} "
              f"name={existing['name']} incomingOnly={existing['incomingOnly']}")
        return existing
    ufvk = get_ufvk(OWNER_ACCOUNT_ID)
    mutation = ('mutation { createAccount(newAccount: {name: "%s", key: "%s", '
                'aindex: 0, birth: %d}) }' % (VERIFIER_NAME, ufvk, BIRTH_HEIGHT))
    data = se.gql(URL, mutation)
    new_id = data["createAccount"]
    acct = find_account(VERIFIER_NAME)
    if acct is None:
        raise se.ZkoolError(f"createAccount returned {new_id} but account not listed")
    print(f"Created watch-only verifier account: id={acct['id']} "
          f"name={acct['name']} incomingOnly={acct['incomingOnly']}")
    return acct


def assert_cannot_spend(account_id: int) -> None:
    """Prove the verifier account has no spending power: a pay attempt
    must fail with 'No Signing Key' (a viewing key cannot sign)."""
    addr = se.get_sapling_address(URL, account_id)
    mutation = ('mutation { pay(idAccount: %d, payment: {recipients: '
                '[{address: "%s", amount: "0.001", memo: "spend-test"}]}) }'
                % (account_id, addr))
    try:
        se.gql(URL, mutation)
    except se.ZkoolError as e:
        if "No Signing Key" in str(e):
            print(f"Spend attempt from verifier account {account_id} refused: "
                  "'No Signing Key' — viewing key cannot spend. OK.")
            return
        raise
    raise se.ZkoolError("verifier account was able to spend — NOT watch-only!")


def main() -> int:
    ap = argparse.ArgumentParser(description="Selective-disclosure demo")
    ap.add_argument("--bundle", default=DEFAULT_BUNDLE)
    ap.add_argument("--txid", default=DEFAULT_TXID)
    args = ap.parse_args()

    print("Owner account: 1 (shielded-evidence-demo)")
    verifier = ensure_verifier_account()
    vid = verifier["id"]

    # The verifier holds only a viewing key. Note: zkool's `incomingOnly`
    # flag is False for a *full* viewing key (it can also view outgoing
    # transactions); what matters is that no signing key exists. Prove it:
    assert_cannot_spend(vid)

    print(f"\nVerifier (account {vid}) checks disclosed bundle "
          f"{os.path.basename(args.bundle)} against tx {args.txid} ...")
    result = wait_and_verify(args.bundle, args.txid, account_id=vid)
    print_result("Verification by the watch-only verifier account", result)

    if result.get("ok"):
        print("\nDEMO PASSED: a second party holding only the bundle, the "
              "txid, and a viewing key (no spending power) verified the "
              "shielded anchor.")
        return 0
    print("\nDEMO FAILED: verifier-side verification did not return ok:true.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
