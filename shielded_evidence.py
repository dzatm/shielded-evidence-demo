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
import re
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

class AmbiguousBundleError(ValueError):
    """Bundle parses as JSON but has no single canonical meaning.

    Raised instead of silently picking one interpretation: an evidence
    anchor must never commit to a hash that another verifier, parsing the
    same bytes differently, would not reproduce.
    """


def _strict_json_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise AmbiguousBundleError(
                f"duplicate JSON object key {key!r}: refusing to anchor "
                "an ambiguous bundle (last-value-wins would make two "
                "different bundles hash identically)")
        obj[key] = value
    return obj


def _reject_json_constant(name):
    # Python's json accepts NaN/Infinity/-Infinity; strict JSON does not,
    # so other implementations would reject or hash these differently.
    raise AmbiguousBundleError(
        f"non-JSON constant {name} in bundle: refusing to anchor")


def canonical_bundle_bytes(path: str) -> bytes:
    """Return the canonical byte representation of a bundle file.

    If the file parses as JSON, the canonical form is compact JSON with
    sorted keys (UTF-8). Otherwise the raw file bytes are used. The rule is
    deterministic and documented so any third party can recompute the hash.

    Two JSON inputs are refused outright (AmbiguousBundleError) rather
    than canonicalised: duplicate object keys (including duplicates that
    only appear after \\uXXXX unescaping), where last-value-wins would
    silently drop data, and the non-JSON constants NaN/Infinity.
    """
    with open(path, "rb") as f:
        raw = f.read()
    try:
        obj = json.loads(raw.decode("utf-8"),
                         object_pairs_hook=_strict_json_object,
                         parse_constant=_reject_json_constant)
    except AmbiguousBundleError:
        raise
    except (ValueError, UnicodeDecodeError):
        return raw
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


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


def classify_memo_bytes(memo: bytes) -> str:
    """Classify a raw 512-byte memo field per ZIP 302's first-byte rules.

    Returns one of:
      "empty"     -- 0xF6 followed by 511 zero bytes (no memo)
      "arbitrary" -- first byte 0xFF (arbitrary data)
      "text"      -- first byte <= 0xF4 (UTF-8 text, trailing zeros padding)
      "reserved"  -- any other first byte, or a malformed empty marker

    This is a classifier for verification tooling, not an encoder: the
    current demo anchors use the text form (``SEA1:{...}``), and a future
    binary payload must use the 0xFF arbitrary-data form rather than
    emitting raw bytes that a wallet would render as text.
    """
    if len(memo) != MEMO_MAX_BYTES:
        raise ValueError("memo field must be exactly 512 bytes")
    first = memo[0]
    if first == 0xF6:
        return "empty" if memo[1:] == bytes(MEMO_MAX_BYTES - 1) else "reserved"
    if first == 0xFF:
        return "arbitrary"
    if first <= 0xF4:
        return "text"
    return "reserved"


# ---------------------------------------------------------------------------
# Binary memo encoding (ZIP 302 arbitrary-data form)
# ---------------------------------------------------------------------------
#
# Layout of the 512-byte memo field:
#   byte 0      0xFF (ZIP 302 arbitrary data marker)
#   bytes 1-4   b"SEA1" magic + format version
#   byte 5      network: 0 = testnet, 1 = mainnet (bound in, so an anchor
#               made on one network can never be replayed as the other)
#   bytes 6-37  bundle SHA-256 (raw bytes, not hex)
#   bytes 38-45 timestamp, unsigned 64-bit big-endian unix seconds
#   bytes 46+   zero padding (must be all zero; non-zero padding is
#               rejected so there is exactly one encoding per anchor)
#
# This is the encoder counterpart to classify_memo_bytes(). The live
# testnet anchors so far use the text form (pack_memo); this binary form
# is offline-verified only until a wallet path that can send raw memo
# bytes is wired up -- it is not claimed as on-chain yet.

_BINARY_MAGIC = b"SEA1"
_BINARY_NETWORKS = {"testnet": 0, "mainnet": 1}
_BINARY_PAYLOAD_LEN = 46


def encode_memo_binary(sha256_hex: str, ts: int, network: str) -> bytes:
    """Encode a bundle hash as a 512-byte ZIP 302 arbitrary-data memo."""
    if network not in _BINARY_NETWORKS:
        raise ValueError("network must be 'testnet' or 'mainnet'")
    if not _is_hex(sha256_hex, 32):
        raise ValueError("sha256 must be 64 hex characters")
    if not isinstance(ts, int) or isinstance(ts, bool) or not 0 <= ts < 2**64:
        raise ValueError("ts must be an unsigned 64-bit integer")
    payload = (b"\xff" + _BINARY_MAGIC + bytes([_BINARY_NETWORKS[network]])
               + bytes.fromhex(sha256_hex) + ts.to_bytes(8, "big"))
    return payload + bytes(MEMO_MAX_BYTES - len(payload))


def decode_memo_binary(memo: bytes) -> dict | None:
    """Decode a binary memo field.

    Returns None for a memo that is not ours (text/empty/reserved, or
    arbitrary data without our magic). Raises ValueError for a memo that
    carries our magic but is malformed (unknown network byte, non-zero
    padding), so a verifier can distinguish "not an anchor" from
    "a broken/forged anchor" instead of silently ignoring both.
    """
    if classify_memo_bytes(memo) != "arbitrary":
        return None
    if memo[1:5] != _BINARY_MAGIC:
        return None
    network = {v: k for k, v in _BINARY_NETWORKS.items()}.get(memo[5])
    if network is None:
        raise ValueError(f"unknown network byte {memo[5]}")
    if memo[_BINARY_PAYLOAD_LEN:] != bytes(MEMO_MAX_BYTES - _BINARY_PAYLOAD_LEN):
        raise ValueError("non-zero padding after binary memo payload")
    return {"sha256": memo[6:38].hex(),
            "ts": int.from_bytes(memo[38:46], "big"),
            "network": network}


# ---------------------------------------------------------------------------
# Offline memo-anchor check (ties text + binary forms to one verifier rule)
# ---------------------------------------------------------------------------
#
# A verifier handed a decrypted 512-byte memo field should get one answer
# with a distinguishable reason, not a bare True/False: "not an anchor",
# "malformed anchor", "hash mismatch" and "network mismatch" need
# different handling (ignore / investigate / reject / reject-as-replay).
# The legacy text form carries no network byte, so it can never satisfy a
# network expectation on its own -- that is reported explicitly instead
# of silently passing, which is exactly why the binary form binds the
# network in.

def check_memo_anchor(memo: bytes, bundle_sha256_hex: str,
                      network: str) -> dict:
    """Check a decrypted memo field against an expected bundle hash.

    Returns {"ok": bool, "reason": str, ...}. This is offline memo
    checking only: it does not prove the memo is in a given transaction
    (that needs the disclosure package: txid + action index + esk +
    recipient address, then note decryption / cmx recomputation).
    """
    if network not in _BINARY_NETWORKS:
        raise ValueError("network must be 'testnet' or 'mainnet'")
    if not _is_hex(bundle_sha256_hex, 32):
        raise ValueError("bundle_sha256 must be 64 hex characters")
    kind = classify_memo_bytes(memo)  # raises unless exactly 512 bytes
    if kind == "arbitrary":
        try:
            decoded = decode_memo_binary(memo)
        except ValueError as e:
            return {"ok": False, "reason": "malformed_anchor",
                    "detail": str(e), "form": "binary"}
        if decoded is None:
            return {"ok": False, "reason": "not_an_anchor",
                    "form": "binary"}
        if decoded["network"] != network:
            return {"ok": False, "reason": "network_mismatch",
                    "form": "binary", "anchored_network": decoded["network"],
                    "expected_network": network}
        if decoded["sha256"] != bundle_sha256_hex.lower():
            return {"ok": False, "reason": "hash_mismatch",
                    "form": "binary", "anchored_sha256": decoded["sha256"]}
        return {"ok": True, "reason": "match", "form": "binary",
                "sha256": decoded["sha256"], "ts": decoded["ts"],
                "network": decoded["network"]}
    if kind == "text":
        text = memo.rstrip(b"\x00").decode("utf-8", errors="replace")
        parsed = unpack_memo(text)
        if not parsed or not _is_hex(parsed.get("sha256"), 32):
            return {"ok": False, "reason": "not_an_anchor", "form": "text"}
        if parsed["sha256"].lower() != bundle_sha256_hex.lower():
            return {"ok": False, "reason": "hash_mismatch", "form": "text",
                    "anchored_sha256": parsed["sha256"]}
        return {"ok": False, "reason": "network_unbound", "form": "text",
                "sha256": parsed["sha256"], "ts": parsed.get("ts"),
                "detail": "text memo matches the hash but carries no "
                          "network binding; do not accept it as a "
                          f"{network} anchor without tx-level proof"}
    return {"ok": False, "reason": "not_an_anchor", "form": kind}


# ---------------------------------------------------------------------------
# Disclosure package format (v1, structural validation only)
# ---------------------------------------------------------------------------
#
# Selective disclosure must never hand over a full viewing key (an FVK
# exposes every incoming and outgoing transaction of the account). The
# package below carries only what a verifier needs for ONE anchor:
#
#   memo anchor:  txid + action_index + esk + recipient_address, so the
#                 verifier can decrypt that single note and recompute cmx,
#                 proving the memo really is in that transaction (memo +
#                 txid alone does not prove inclusion).
#   bound note:   the >=256-bit secret that binds the bundle hash into the
#                 note, so the record cannot be guessed before disclosure.
#
# validate_disclosure_package() checks structure only -- field presence,
# hex lengths, network/version pinning, and a hard rejection of any
# viewing-key material. It does not decrypt notes or recompute cmx; that
# needs Orchard tooling and is Milestone 1 work.

DISCLOSURE_PACKAGE_VERSION = 1
_HEX = set("0123456789abcdef")
# Every flavour of account-wide key material, not only the Sapling FVK:
# unified keys (UFVK/UIVK) and the outgoing viewing key (OVK) expose
# just as much history, and a mnemonic / seed phrase / private key is
# worse. An earlier version of this list missed all of those, so a
# package carrying e.g. {"meta": {"ufvk": ...}} validated cleanly.
_FORBIDDEN_FIELDS = {"fvk", "full_viewing_key", "viewing_key", "ivk",
                     "incoming_viewing_key", "spending_key", "seed",
                     "ufvk", "unified_full_viewing_key", "uivk",
                     "unified_incoming_viewing_key", "ovk",
                     "outgoing_viewing_key", "mnemonic", "seed_phrase",
                     "private_key"}


def _is_hex(value, nbytes: int) -> bool:
    return (isinstance(value, str) and len(value) == nbytes * 2
            and all(c in _HEX for c in value.lower()))


def _normalise_field(name) -> str:
    # "full-viewing-key", "fullViewingKey" and "full_viewing_key" are the
    # same field for leak-check purposes.
    return "".join(c for c in str(name).lower() if c.isalnum())


_FORBIDDEN_NORMALISED = {_normalise_field(f) for f in _FORBIDDEN_FIELDS}
# Key-material markers that also count when they appear as one token of a
# longer field name ("my_fvk", "full_viewing_key_backup", "backupUfvk"):
# renaming the field must not smuggle the key past the scan. Matching is
# per token, not substring, so innocent names like "seedling_count" or
# "keyboard_layout" still pass.
_FORBIDDEN_TOKENS = {"fvk", "ufvk", "ivk", "uivk", "ovk", "mnemonic"}
_FORBIDDEN_TOKEN_PAIRS = {("viewing", "key"), ("spending", "key"),
                          ("private", "key"), ("seed", "phrase")}


def _field_tokens(name) -> list:
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", str(name))
    return [t for t in re.split(r"[^a-z0-9]+", spaced.lower()) if t]


def _is_forbidden_field(name) -> bool:
    if _normalise_field(name) in _FORBIDDEN_NORMALISED:
        return True
    tokens = _field_tokens(name)
    if any(t in _FORBIDDEN_TOKENS for t in tokens):
        return True
    return any(pair in _FORBIDDEN_TOKEN_PAIRS
               for pair in zip(tokens, tokens[1:]))


def _find_forbidden_fields(node, path: str = "") -> list:
    """Paths of viewing/spending-key fields anywhere in the package.

    The scan is recursive (nested objects and lists) because a key buried
    under e.g. "meta" or "attachments" leaks exactly as much as a
    top-level one; the earlier top-level-only check missed those.
    """
    found = []
    if isinstance(node, dict):
        for key, value in node.items():
            here = f"{path}.{key}" if path else str(key)
            if _is_forbidden_field(key):
                found.append(here)
            found.extend(_find_forbidden_fields(value, here))
    elif isinstance(node, (list, tuple)):
        for i, value in enumerate(node):
            found.extend(_find_forbidden_fields(value, f"{path}[{i}]"))
    return found


def validate_disclosure_package(pkg: dict) -> list:
    """Return a list of structural errors ([] means the package is valid)."""
    errors = []
    if not isinstance(pkg, dict):
        return ["package must be a JSON object"]
    leaked = _find_forbidden_fields(pkg)
    if leaked:
        errors.append(
            "package must never contain viewing/spending key material: "
            + ", ".join(sorted(leaked)))
    version = pkg.get("version")
    if not isinstance(version, int) or isinstance(version, bool) \
            or version != DISCLOSURE_PACKAGE_VERSION:
        errors.append(f"version must be {DISCLOSURE_PACKAGE_VERSION}")
    if pkg.get("network") not in ("testnet", "mainnet"):
        errors.append("network must be 'testnet' or 'mainnet'")
    if not _is_hex(pkg.get("bundle_sha256"), 32):
        errors.append("bundle_sha256 must be 64 hex characters")
    anchor_type = pkg.get("anchor_type")
    if anchor_type == "memo":
        if not _is_hex(pkg.get("txid"), 32):
            errors.append("memo anchor: txid must be 64 hex characters")
        idx = pkg.get("action_index")
        if not isinstance(idx, int) or isinstance(idx, bool) or idx < 0:
            errors.append("memo anchor: action_index must be a non-negative integer")
        if not _is_hex(pkg.get("esk"), 32):
            errors.append("memo anchor: esk must be 64 hex characters")
        addr = pkg.get("recipient_address")
        if not isinstance(addr, str) or not addr:
            errors.append("memo anchor: recipient_address is required")
    elif anchor_type == "bound_note":
        secret = pkg.get("secret")
        if not isinstance(secret, str) or not _is_hex(secret, len(secret) // 2) \
                or len(secret) < 64:
            errors.append("bound_note anchor: secret must be at least "
                          "256 bits (64 hex characters)")
        if not _is_hex(pkg.get("txid"), 32):
            errors.append("bound_note anchor: txid must be 64 hex characters")
    else:
        errors.append("anchor_type must be 'memo' or 'bound_note'")
    return errors


# ---------------------------------------------------------------------------
# Bound-note rseed derivation (draft ZIP, offline only)
# ---------------------------------------------------------------------------
#
# Encoding adopted from the Applied Zcash bound-notes reference and
# zns-verify, as pointed to by Daniel Gorgonha (forum topic 59928,
# 22 Dec 2026); pinned commits: appliedzcash.com 4c1c7e8b,
# zns-verify 98245871. The spec is a draft ZIP, unpublished, and the
# format can still change -- pinning the commits is what makes this
# checkable today.
#
#   rseed = BLAKE2b-256(person=domain,
#                       input=kind || I2LEOSP64(len(fields)) || fields || prev)
#
# kind is a single byte; prev is the cmx of the note being spent, or
# 32 zero bytes for the first note in a chain, which is what makes a
# version chain verifiable link by link.
#
# Reference vector (TimeStamp domain): personalization
# b"TimeStamp_v1____", kind 1, fields b"abc", prev 32 zero bytes ->
# d2f399f655fe3681d102710498fda085bd3b00b7a1cccd69e191cc3c0fc79f03
#
# Honest limits: this derives the rseed only. It does not create a
# note, compute cmx, or wire the rseed into ZIP 2005 psi/rcm
# derivation, and nothing here is on-chain yet.

BOUND_NOTE_DOMAIN = b"ShieldedEvid_v1_"  # exactly 16 bytes
# Kind 1 = evidence-bundle bound note, fields = bundle_hash || secret.
# A future record type gets a new kind byte, never a reinterpretation
# of this one.
BOUND_NOTE_KIND_EVIDENCE_BUNDLE = 1


def derive_bound_note_rseed(personalization: bytes, kind: int,
                            fields: bytes, prev: bytes) -> bytes:
    """Derive a bound-note rseed (32 bytes) per the draft-ZIP encoding.

    Strict validation, no silent coercion: a wrong-length domain or
    prev would derive a valid-looking rseed that no other
    implementation reproduces.
    """
    if not isinstance(personalization, (bytes, bytearray)) \
            or len(personalization) != 16:
        raise ValueError("personalization must be exactly 16 bytes")
    if not isinstance(kind, int) or isinstance(kind, bool) \
            or not 0 <= kind <= 255:
        raise ValueError("kind must be an integer in byte range 0-255")
    if not isinstance(fields, (bytes, bytearray)) or not fields:
        raise ValueError("fields must be non-empty bytes")
    if not isinstance(prev, (bytes, bytearray)) or len(prev) != 32:
        raise ValueError("prev must be exactly 32 bytes "
                         "(previous note cmx, or 32 zero bytes first)")
    data = (bytes([kind]) + len(fields).to_bytes(8, "little")
            + bytes(fields) + bytes(prev))
    return hashlib.blake2b(data, digest_size=32,
                           person=bytes(personalization)).digest()


def derive_evidence_bound_note_rseed(bundle_hash: bytes, secret: bytes,
                                     prev: bytes = bytes(32)) -> bytes:
    """rseed for an evidence-bundle bound note under our own domain.

    fields = bundle_hash (32 bytes) || secret (>= 32 bytes). The
    secret is what keeps the record unguessable before disclosure;
    below 256 bits it is refused, matching the disclosure-package
    validator. prev defaults to 32 zero bytes (first note); pass the
    previous note's cmx to chain a new version to the old one.
    """
    if not isinstance(bundle_hash, (bytes, bytearray)) \
            or len(bundle_hash) != 32:
        raise ValueError("bundle_hash must be exactly 32 bytes")
    if not isinstance(secret, (bytes, bytearray)) or len(secret) < 32:
        raise ValueError("secret must be at least 256 bits (32 bytes)")
    return derive_bound_note_rseed(
        BOUND_NOTE_DOMAIN, BOUND_NOTE_KIND_EVIDENCE_BUNDLE,
        bytes(bundle_hash) + bytes(secret), prev)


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


def require_testnet(url: str, account_id: int = DEFAULT_ACCOUNT_ID) -> None:
    """Fail fast unless the wallet's Sapling address is a testnet address."""
    data = gql(url, "{ addressByAccount(idAccount: %d) { sapling } }" % account_id)
    addr = (data.get("addressByAccount") or {}).get("sapling") or ""
    if not addr.startswith("ztestsapling1"):
        raise ZkoolError(
            f"Refusing to operate: Sapling address {addr!r} is not a testnet "
            "address (expected ztestsapling1...). This demo is testnet-only."
        )


def sync(url: str, account_id: int = DEFAULT_ACCOUNT_ID, fast: bool = True) -> int:
    """Synchronize an account. fast=False does a full sync (needed before
    shielded memos of recent transactions become readable)."""
    data = gql(url, "mutation { synchronizeAccount(idAccount: %d, fast: %s) }"
               % (account_id, "true" if fast else "false"))
    return data["synchronizeAccount"]


def get_sapling_address(url: str, account_id: int = DEFAULT_ACCOUNT_ID) -> str:
    data = gql(url, "{ addressByAccount(idAccount: %d) { sapling ua } }" % account_id)
    return data["addressByAccount"]["sapling"]


def get_balance(url: str, account_id: int = DEFAULT_ACCOUNT_ID) -> dict:
    data = gql(url, "{ balanceByAccount(idAccount: %d) { height sapling total } }" % account_id)
    return data["balanceByAccount"]


def anchor(url: str, bundle_path: str, account_id: int = DEFAULT_ACCOUNT_ID) -> dict:
    """Anchor a bundle hash in a shielded memo. Returns a receipt dict."""
    require_testnet(url, account_id)
    sha = bundle_sha256(bundle_path)
    memo = pack_memo(sha)
    to_addr = get_sapling_address(url, account_id)
    sync(url, account_id)
    bal = get_balance(url, account_id)
    if float(bal["total"]) <= 0:
        raise ZkoolError("Wallet balance is zero — fund the testnet wallet first (see README).")
    # GraphQL string escaping for the memo (it is JSON text with quotes).
    memo_gql = memo.replace("\\", "\\\\").replace('"', '\\"')
    mutation = (
        'mutation { pay(idAccount: %d, payment: {recipients: '
        '[{address: "%s", amount: "%s", memo: "%s"}]}) }'
        % (account_id, to_addr, ANCHOR_AMOUNT_TAZ, memo_gql)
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


def find_tx(url: str, txid: str, account_id: int = DEFAULT_ACCOUNT_ID) -> dict | None:
    data = gql(url, "{ transactionsByAccount(idAccount: %d) { id txid height time value fee } }"
               % account_id)
    for tx in data["transactionsByAccount"]:
        if tx["txid"] == txid:
            return tx
    return None


def get_memos(url: str, id_transaction: int, account_id: int = DEFAULT_ACCOUNT_ID) -> list:
    data = gql(url, "{ memosByTransaction(idAccount: %d, idTransaction: %d) }"
               % (account_id, id_transaction))
    return data["memosByTransaction"]


def verify(url: str, bundle_path: str, txid: str,
           account_id: int = DEFAULT_ACCOUNT_ID) -> dict:
    """Verify a bundle against its on-chain shielded-memo anchor.

    Uses the wallet's viewing key (via zkool's sync/decryption) to read the
    memo of the anchor transaction, then compares the anchored hash with the
    recomputed bundle hash. Reports block height and block time.

    A full (non-fast) sync is performed first: shielded memos of recent
    transactions are not readable after a fast sync.
    """
    require_testnet(url, account_id)
    sha = bundle_sha256(bundle_path)
    sync(url, account_id, fast=False)
    tx = find_tx(url, txid, account_id)
    if tx is None:
        return {"ok": False, "reason": f"txid {txid} not found in wallet after sync",
                "sha256": sha}
    memos = get_memos(url, tx["id"], account_id)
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
    p.add_argument("--account-id", type=int, default=DEFAULT_ACCOUNT_ID,
                   help="zkool account id (default 1; use the watch-only "
                        "verifier account id for selective-disclosure checks)")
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
    account_id = args.account_id

    try:
        if args.cmd == "hash":
            print(bundle_sha256(args.bundle))
        elif args.cmd == "anchor":
            receipt = anchor(url, args.bundle, account_id)
            print(json.dumps(receipt, indent=2))
            if args.receipt:
                with open(args.receipt, "w", encoding="utf-8") as f:
                    json.dump(receipt, f, indent=2)
        elif args.cmd == "verify":
            result = verify(url, args.bundle, args.txid, account_id)
            print(json.dumps(result, indent=2))
            return 0 if result.get("ok") else 1
        elif args.cmd == "status":
            require_testnet(url, account_id)
            data = gql(url, "{ currentHeight }")
            print(json.dumps({
                "current_height": data["currentHeight"],
                "sapling_address": get_sapling_address(url, account_id),
                "balance": get_balance(url, account_id),
            }, indent=2))
    except ZkoolError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
