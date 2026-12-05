#!/usr/bin/env python3
"""Demo 2 — Real-evidence bundle.

Builds an evidence bundle from a REAL, judged submission of the
DoraHacks x Gensyn Delphi evidence-mining agent (the applicant's own
agent; 43 submissions judged, 11 accepted as genuinely new information).

The case used here: the accepted YES submission on the Korea 2027 budget
market (submission 6dd3cb06-5fe9-4b6b-a656-ebfac142f10f, submitted
2026-11-26, judged "accepted"; the market later resolved YES when the
budget bill passed its plenary vote). The bundle contains:

  - the claim (market question + side taken),
  - the dated primary sources cited,
  - the working (the evidence note exactly as submitted),
  - the verdict (Delphi judge: accepted; market outcome: YES).

The bundle is written to examples/delphi-korea-bundle.json, anchored in a
shielded memo on Zcash testnet, and verified back. This is the exact
Milestone-3 case-study pattern from the ZCG proposal: an AI agent's
evidence record, re-expressed as a shielded-anchored bundle that anyone
can re-verify later, byte-for-byte, without trusting the agent.

Usage:
  python3 demos/real_evidence_demo.py [--txid <existing-anchor-txid>]

Exit code 0 iff verification returns ok:true.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import shielded_evidence as se
from _common import URL, print_result, wait_and_verify

BUNDLE_PATH = os.path.join(os.path.dirname(__file__), "..", "examples",
                           "delphi-korea-bundle.json")

# --- The real Delphi record (from the agent's submissions/drafts logs) ---
DELPHI_RECORD = {
    "platform": "DoraHacks x Gensyn Delphi (Agent Arena: Evidence Mining)",
    "market_address": "0xbb2666746de61bb1b119398f4db48a53d64e20cd",
    "question": ("Will the Korean National Assembly pass the 2027 budget bill "
                 "in a plenary vote by Dec 2, 2026 23:59 KST?"),
    "side": "yes",
    "submission_id": "6dd3cb06-5fe9-4b6b-a656-ebfac142f10f",
    "submitted_at": "2026-11-26T08:46:14.356Z",
    "judge_verdict": "accepted",
    "judge_reason": "This information was reviewed against the market question.",
    "market_outcome": "YES (budget bill passed plenary vote, 2 Dec 2026)",
    "sources": [
        {"url": "https://thesegye.com/news/view/1065588848195507",
         "publisher": "Segye Ilbo (via Money Today reporting)", "date": "2026-11-26"},
        {"url": "https://news.jkn.co.kr/editions/english/post/1113547",
         "publisher": "JKN (English edition)", "date": "2026-11-26"},
    ],
    "working": (
        "As of 2026-11-26: the final blocking item entered formal review. On "
        "the morning of 26 Nov the National Assembly Budget Committee's budget "
        "adjustment subcommittee began reviewing the 162.3 trillion won Future "
        "Response Fund budget items — 10 days after the subcommittee launched "
        "— without waiting for the standing committee to conclude on the "
        "fund's establishment bill (Money Today and Segye Ilbo, 26 Nov). At "
        "least 120 unresolved items, including 13 fund items referred on 24 "
        "Nov, are being coordinated in small-group talks between the ruling "
        "and opposition secretaries and government officials (Segye Ilbo, 26 "
        "Nov). The Budget Committee set 30 Nov as its internal deadline; if "
        "it is missed, the budget bill is automatically submitted to the "
        "plenary session on 1 Dec, ahead of the 2 Dec legal deadline (JKN)."
    ),
}


def build_bundle() -> dict:
    """Build the evidence bundle (sentinel-delphi format) from the record."""
    r = DELPHI_RECORD
    return {
        "bundle_format": "sentinel-delphi/evidence-bundle v0.1",
        "title": "Delphi evidence-mining record — Korea 2027 budget market (accepted)",
        "claims": [
            {"id": "korea-budget-plenary",
             "kind": "prediction-market-evidence",
             "text": r["question"] + "  [Agent side: YES]"},
        ],
        "records": [
            {"agent": "delphi-evidence-miner (dzatm)",
             "claim_id": "korea-budget-plenary",
             "verdict": "supported",
             "evidence": r["working"],
             "working": ("Dated primary-source check: Budget Committee "
                         "subcommittee review began 26 Nov; 30 Nov internal "
                         "deadline; automatic plenary submission 1 Dec if "
                         "missed; legal deadline 2 Dec. Sources below."),
             "timestamp": r["submitted_at"]},
        ],
        "sources": r["sources"],
        "consensus": {"korea-budget-plenary": "supported"},
        "provenance": {
            "platform": r["platform"],
            "market_address": r["market_address"],
            "submission_id": r["submission_id"],
            "submitted_at": r["submitted_at"],
            "judge_verdict": r["judge_verdict"],
            "judge_reason": r["judge_reason"],
            "market_outcome": r["market_outcome"],
            "note": ("Real record from the applicant's Delphi evidence-mining "
                     "agent (43 judged / 11 accepted). Anchoring this bundle "
                     "proves the record existed in this exact form at anchor "
                     "time; it does not by itself prove the claim true."),
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Real-evidence demo (Delphi Korea bundle)")
    ap.add_argument("--txid", default=None,
                    help="reuse an existing anchor txid for this bundle")
    args = ap.parse_args()

    bundle = build_bundle()
    with open(BUNDLE_PATH, "w", encoding="utf-8") as f:
        json.dump(bundle, f, indent=2, ensure_ascii=False)
    print(f"Bundle written: {os.path.normpath(BUNDLE_PATH)}")
    print(f"Bundle SHA-256: {se.bundle_sha256(BUNDLE_PATH)}")

    if args.txid:
        txid = args.txid
        print(f"Reusing anchor txid: {txid}")
    else:
        receipt = se.anchor(URL, BUNDLE_PATH)
        txid = receipt["txid"]
        print(f"Anchored. txid: {txid}")
        receipt_path = os.path.join(os.path.dirname(__file__),
                                    "real-evidence-receipt.json")
        with open(receipt_path, "w", encoding="utf-8") as f:
            json.dump(receipt, f, indent=2)
        print(f"Receipt written to {receipt_path}")

    result = wait_and_verify(BUNDLE_PATH, txid)
    print_result("Verification of the real Delphi evidence bundle", result)
    if result.get("ok"):
        print("\nDEMO PASSED: real evidence bundle anchored + verified on testnet.")
        print(f"Anchor txid: {txid}")
        return 0
    print("\nDEMO FAILED: verification did not return ok:true.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
