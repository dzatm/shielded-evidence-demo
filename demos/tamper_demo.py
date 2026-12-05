#!/usr/bin/env python3
"""Demo 1 — Tamper detection.

Anchors a bundle on Zcash testnet, then shows three verification outcomes
against the SAME anchor transaction:

  1. Original bundle          -> ok: true   (hash matches the anchored memo)
  2. Reformatted bundle       -> ok: true   (key order / whitespace changes
     (same JSON, keys reordered)              do not matter: the hash rule is
                                              canonical JSON, documented in
                                              the README)
  3. Tampered bundle          -> ok: false  (one value changed: 42.0 -> 43.0;
     (one value altered)                      the recomputed hash no longer
                                              matches the anchored hash)

This is the integrity guarantee of Shielded Evidence Attestations: after
anchoring, ANY change to the evidence content is detectable by anyone
holding the bundle + the anchor txid (+ viewing key for the memo).

Usage:
  python3 demos/tamper_demo.py [--txid <existing-anchor-txid>]

Without --txid the demo anchors the bundle itself (0.001 TAZ testnet
self-payment) and waits for confirmation (~2 blocks). With --txid it
reuses an existing anchor of examples/tamper-bundle.json.

Exit code 0 iff all three outcomes match expectations.
"""
import argparse
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import shielded_evidence as se
from _common import URL, print_result, wait_and_verify

BUNDLE = os.path.join(os.path.dirname(__file__), "..", "examples", "tamper-bundle.json")


def main() -> int:
    ap = argparse.ArgumentParser(description="Tamper-detection demo")
    ap.add_argument("--txid", default=None,
                    help="reuse an existing anchor txid for the tamper bundle")
    args = ap.parse_args()

    print(f"Bundle: {os.path.normpath(BUNDLE)}")
    print(f"Bundle SHA-256: {se.bundle_sha256(BUNDLE)}")

    if args.txid:
        txid = args.txid
        print(f"Reusing anchor txid: {txid}")
    else:
        receipt = se.anchor(URL, BUNDLE)
        txid = receipt["txid"]
        print(f"Anchored. txid: {txid}")
        receipt_path = os.path.join(os.path.dirname(__file__), "tamper-receipt.json")
        with open(receipt_path, "w", encoding="utf-8") as f:
            json.dump(receipt, f, indent=2)
        print(f"Receipt written to {receipt_path}")

    failures = []

    # 1. Original bundle must verify.
    r1 = wait_and_verify(BUNDLE, txid)
    print_result("1. Original bundle", r1)
    if not r1.get("ok"):
        failures.append("original bundle did not verify ok:true")

    with tempfile.TemporaryDirectory() as td:
        obj = json.load(open(BUNDLE, encoding="utf-8"))

        # 2. Reformatted bundle (reversed key order + pretty whitespace)
        #    must still verify: canonical JSON hashing.
        reformatted = os.path.join(td, "reformatted.json")
        with open(reformatted, "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=4, sort_keys=False)
        # reverse top-level key order for good measure
        rev = dict(reversed(list(obj.items())))
        with open(reformatted, "w", encoding="utf-8") as f:
            json.dump(rev, f, indent=4)
        r2 = se.verify(URL, reformatted, txid)
        print_result("2. Reformatted bundle (key order + whitespace)", r2)
        if not r2.get("ok"):
            failures.append("reformatted bundle did not verify ok:true")

        # 3. Tampered bundle (one value changed) must FAIL verification.
        tampered_obj = json.loads(json.dumps(obj))
        tampered_obj["experiment"]["result_mean"] = 43.0
        tampered = os.path.join(td, "tampered.json")
        with open(tampered, "w", encoding="utf-8") as f:
            json.dump(tampered_obj, f)
        r3 = se.verify(URL, tampered, txid)
        print_result("3. Tampered bundle (result_mean 42.0 -> 43.0)", r3)
        if r3.get("ok"):
            failures.append("tampered bundle incorrectly verified ok:true")
        if r3.get("sha256_recomputed") == r3.get("sha256_anchored"):
            failures.append("tampered bundle hash unexpectedly equals anchored hash")

    print()
    if failures:
        print("DEMO FAILED:")
        for f_ in failures:
            print(f"  - {f_}")
        return 1
    print("DEMO PASSED: original + reformatted verify ok:true; "
          "tampered bundle is detected (ok:false, hash mismatch).")
    print(f"Anchor txid: {txid}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
