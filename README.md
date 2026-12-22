# Shielded Evidence Attestations — proof-of-work demo

**Anchoring evidence-bundle hashes in Zcash shielded memos (testnet).**

This is a small, working proof of the core mechanism proposed in the Zcash
Community Grants application
[ZcashCommunityGrants/zcashcommunitygrants#622](https://github.com/ZcashCommunityGrants/zcashcommunitygrants/issues/622)
("Shielded Evidence Attestations for Zcash") — Milestone 1's round-trip,
built early as proof of work:

1. Take an **evidence bundle** (claims + hashed sources + working + verdicts,
   in the [sentinel-delphi](https://github.com/dzatm/sentinel-delphi) format).
2. Compute its **SHA-256** over a canonical JSON encoding.
3. **Anchor** the hash in a Zcash **shielded memo** (Sapling) on testnet.
4. **Verify** later: recompute the hash, read the memo back with the wallet's
   viewing key, and compare — reporting the block height and block time of
   the anchor.

## What this proves — and what it doesn't

**Proves:** the bundle existed, byte-for-byte identical (after the documented
JSON canonicalization), no later than the block containing the anchor
transaction. The evidence itself stays private: only its hash goes on-chain,
inside an encrypted shielded memo that only the wallet owner (or whoever
holds the viewing key) can read.

**Does not prove:** that the claims inside the bundle are *true*. Anchoring
proves existence + integrity + timing of a hash. Checking claims against
their hashed sources is the deterministic verifier's job (Milestone 2 of the
proposal; prototype in sentinel-delphi). Anyone can anchor a hash of false
evidence — the anchor just makes the evidence tamper-evident and timestamped,
so it can be re-checked later exactly as it was.

## Memo format

```
SEA1:{"sha256":"<64 hex chars>","ts":<unix seconds>}
```

- `SEA1:` — greppable prefix ("Shielded Evidence Attestation, v1").
- Well under the 512-byte Sapling memo limit (~90 bytes).

Bundle hash rule (deterministic, so third parties can recompute it):

- If the bundle file parses as JSON: SHA-256 over compact JSON with sorted
  keys (`json.dumps(obj, sort_keys=True, separators=(",", ":"))`, UTF-8).
- Otherwise: SHA-256 over the raw file bytes.

## Quick start

Requirements: Python 3.10+ (stdlib only), plus a local
[zkool2](https://github.com/hhanh00/zkool2) `zkool_graphql` wallet server
configured for **testnet** and connected to a testnet lightwalletd
(e.g. `testnet.zec.rocks:443`). See "Wallet setup" below.

```bash
# 1. Hash a bundle (offline)
python3 shielded_evidence.py hash examples/evidence-bundle.json
# 3ae172a98806ad55cae57aeff5137dd5faa047a4e1260aae926f829beb6d3300

# 2. Anchor it (sends a 0.001 TAZ shielded self-payment carrying the memo)
python3 shielded_evidence.py anchor examples/evidence-bundle.json --receipt receipt.json

# 3. Verify it against the anchor transaction
python3 shielded_evidence.py verify examples/evidence-bundle.json --txid <txid-from-receipt>

# Wallet/chain status
python3 shielded_evidence.py status
```

The CLI refuses to operate unless the wallet's Sapling address is a testnet
address (`ztestsapling1…`) — this demo is testnet-only by construction.
`--account-id N` selects which zkool account to act as (used by Demo 3's
watch-only verifier; see the Demo 3 correction — an FVK is account-wide
disclosure, not selective disclosure). Note: `verify` performs a *full* sync first —
shielded memos of recent transactions are not readable after a fast sync.

## Demos

Three end-to-end demos, each anchored and verified on Zcash testnet
(5 Dec 2026). Each demo script anchors (0.001 TAZ self-payment) or can
reuse its recorded anchor with `--txid`, waits for confirmation, and
asserts its expected outcomes (exit code 0 = passed).

### Demo 1 — Tamper detection (`demos/tamper_demo.py`)

Anchors `examples/tamper-bundle.json`, then verifies three variants
against the same anchor: the original bundle (`ok: true`), a reformatted
copy with reordered keys/whitespace (`ok: true` — the hash rule is
canonical JSON), and a tampered copy with one value changed
(`42.0 -> 43.0`, `ok: false`, hash mismatch). Any post-anchor change to
the evidence content is detectable.

- Anchor tx: `dd44685c9b6f9d23f6ca208bc807f579fe9acdda9bf78b4405325fae2cea41f1` (block 4,699,640)
- Bundle SHA-256: `6815de9da73141b9fc7f15be65b5498d3155d1f9abcf5b31f1d1d0d2b5f1dc21`
- Explorer: https://zexplorer.app/testnet/tx/dd44685c9b6f9d23f6ca208bc807f579fe9acdda9bf78b4405325fae2cea41f1

### Demo 2 — Real-evidence bundle (`demos/real_evidence_demo.py`)

Builds `examples/delphi-korea-bundle.json` from a real, judged submission
of the applicant's Delphi evidence-mining agent (accepted YES on the
Korea 2027 budget market; submission
`6dd3cb06-5fe9-4b6b-a656-ebfac142f10f`, 26 Nov 2026; market resolved
YES) — claim, dated primary sources, working, and verdict — anchors it,
and verifies it. This is the Milestone-3 case-study pattern: an AI
agent's evidence record re-expressed as a shielded-anchored bundle.

- Anchor tx: `a7b1ea7184f668234b36928c842510d74a4af4f9d0b9be3d8e4409c3cb841c2b` (block 4,699,644)
- Bundle SHA-256: `e3531975d8d5719394619892c3460c447fba4d7c5c1a81b0745c413b34848745`
- Explorer: https://zexplorer.app/testnet/tx/a7b1ea7184f668234b36928c842510d74a4af4f9d0b9be3d8e4409c3cb841c2b

### Demo 3 — Watch-only verification (corrected; NOT selective disclosure) (`demos/selective_disclosure_demo.py`)

> **Correction (9 Dec 2026, forum review by Daniel Gorgonha):** this demo
> was originally described as "selective disclosure". That was wrong.
> Handing over a full viewing key exposes **all** incoming and outgoing
> transactions of the account, not just one anchor. It is account-wide
> disclosure to a watch-only party — useful for an auditor you fully
> trust, but not selective disclosure of a single record.

A second party (the "verifier") receives the bundle, the anchor txid,
and the owner's *full viewing key* — which can decrypt shielded memos
but cannot spend. The demo imports the owner's unified full viewing key
as a separate watch-only account (`verifier-watchonly`), proves a spend
attempt from it is refused (`No Signing Key`), then verifies Demo 2's
bundle + anchor from that account: `ok: true`.

The proposal's actual selective-disclosure design (revised 9 Dec 2026)
never shares an FVK: anchors are **bound notes** (bundle hash +
≥256-bit secret), disclosed via a package of bundle + secret — and for
memo metadata, txid + action index + note esk + recipient address so a
verifier can decrypt that one note and recompute cmx — with a dedicated
single-purpose account per anchor. Memo encoding will be ZIP
302-compliant (binary payloads start with byte `0xFF`, ZIP 302's
arbitrary-data marker; `0xF6` followed by 511 zero bytes means no memo).

```bash
python3 demos/tamper_demo.py
python3 demos/real_evidence_demo.py
python3 demos/selective_disclosure_demo.py \
  --bundle examples/delphi-korea-bundle.json \
  --txid a7b1ea7184f668234b36928c842510d74a4af4f9d0b9be3d8e4409c3cb841c2b
python3 -m unittest discover -s tests   # 59 offline tests
```

## Testnet evidence

- Wallet Sapling address: `ztestsapling15ty0v3whjvscxfhwu3rxphf5sdkugnqt0ygyxhdl0draf329kuzjx9m734vyn0wz5fvpugrts67`
- Example bundle: `examples/evidence-bundle.json` (sentinel-delphi sample)
- Bundle SHA-256: `3ae172a98806ad55cae57aeff5137dd5faa047a4e1260aae926f829beb6d3300`
- Anchor transaction: `2276275caf9218b691cdcee8878c4ba9f8ae9d10229295d44964295d98b37ca3` (block 4,699,602, 2026-12-05T15:50:07Z)
- Explorer: https://zexplorer.app/testnet/tx/2276275caf9218b691cdcee8878c4ba9f8ae9d10229295d44964295d98b37ca3

## Status (honest)

**Live anchor completed and verified on Zcash testnet (5 Dec 2026).**
The wallet was funded with 1 TAZ from the fauzec.com testnet faucet
(faucet tx `04d626ce358528672d7bd2537a35976cdea7a0710275377c525859e3773c2ce7`,
block 4,699,591). The example bundle was anchored in a shielded memo
(anchor tx `2276275caf9218b691cdcee8878c4ba9f8ae9d10229295d44964295d98b37ca3`,
block 4,699,602) and verified end-to-end: recomputed SHA-256 matches the
anchored memo hash (`ok: true`). Since then, three further demos
(tamper detection, a real Delphi evidence bundle, and selective
verification via a watch-only viewing-key account — see the Demo 3 correction above)
have been anchored and verified on testnet, each with its own on-chain
txid recorded there. 59 offline unit tests cover hashing, memo packing, ZIP 302 memo
classification (text / 0xFF arbitrary / 0xF6 empty / reserved first
bytes), disclosure-package validation (see below), tamper detection at
the hash level, and the real-evidence bundle builder
(`python3 -m unittest discover -s tests`).

**Disclosure package format v1 (15 Dec 2026).** `validate_disclosure_package()`
in `shielded_evidence.py` pins the selective-disclosure package structure:
a memo anchor discloses txid + action index + note esk + recipient address
(so a verifier can decrypt that one note and recompute cmx — memo + txid
alone does not prove inclusion); a bound-note anchor discloses the
≥256-bit secret. The validator hard-rejects any viewing/spending-key
material in the package and pins version + network. Structural validation
only for now — note decryption / cmx recomputation needs Orchard tooling
and is Milestone 1 work.

**Bound-note rseed derivation (22 Dec 2026).** Following Daniel Gorgonha's
pointer on the forum, `derive_bound_note_rseed()` implements the draft-ZIP
bound-notes encoding (BLAKE2b-256, 16-byte personalization,
`kind || I2LEOSP64(len(fields)) || fields || prev`), pinned to
appliedzcash.com `4c1c7e8b` and zns-verify `98245871`, and reproduces the
published reference vector exactly in an offline test. Our domain is
`ShieldedEvid_v1_`, kind 1 = evidence bundle, fields = bundle hash ||
≥256-bit secret. Honest limits: rseed derivation only — no bound note has
been created, no cmx computed, no ZIP 2005 psi/rcm wiring, nothing
bound-note on-chain yet; the spec is a draft ZIP and the format can still
change.

## Wallet setup (how the demo wallet was created)

1. Downloaded the prebuilt `zkool_graphql` binary (zkool2 v6.39.0-rc,
   Linux x86_64) from the project's GitHub releases.
2. Started it with a fresh testnet DB (`--coin 1`) pointed at a public
   testnet lightwalletd (`testnet.zec.rocks:443`), bound to localhost.
   (In this build environment, outbound gRPC had to go through an HTTP
   CONNECT egress proxy, so a small local forwarder terminated TLS to the
   real lightwalletd — certificate verified end-to-end — and zkool talked
   plaintext gRPC to loopback. On a normal machine, point `--lwd-url`
   straight at `https://testnet.zec.rocks:443`.)
3. Created account `shielded-evidence-demo` (birth = current height) via
   the GraphQL `createAccount` mutation. Keys live only in the local
   wallet DB (mode 700 directory); they are testnet-only and worthless.
4. Funded (or attempted to fund) via testnet faucets — see Status.

## Repository layout

```
shielded_evidence.py      CLI: hash / anchor / verify / status
demos/                    tamper / real-evidence / watch-only-verification demos
examples/                 evidence bundles (sample, tamper, Delphi-Korea)
tests/                    offline unit tests (hashing, memo, tamper, builder)
```

## License

MIT. The example bundle is from sentinel-delphi (MIT).
