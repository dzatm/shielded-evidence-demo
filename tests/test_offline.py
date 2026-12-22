"""Unit tests for the offline parts of shielded_evidence (hash + memo packing).

Run: python3 -m unittest discover -s tests
"""
import hashlib
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import shielded_evidence as se


class TestHashing(unittest.TestCase):
    def _write(self, content: bytes) -> str:
        f = tempfile.NamedTemporaryFile(delete=False, suffix=".json")
        f.write(content)
        f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def test_canonical_json_ignores_key_order_and_whitespace(self):
        a = self._write(b'{"b": 2, "a": 1}')
        b = self._write(b'{\n  "a": 1,\n  "b": 2\n}')
        self.assertEqual(se.bundle_sha256(a), se.bundle_sha256(b))

    def test_hash_matches_manual_canonical(self):
        p = self._write(b'{"x": [1, 2, 3]}')
        expected = hashlib.sha256(b'{"x":[1,2,3]}').hexdigest()
        self.assertEqual(se.bundle_sha256(p), expected)

    def test_non_json_hashes_raw_bytes(self):
        p = self._write(b"not json at all")
        expected = hashlib.sha256(b"not json at all").hexdigest()
        self.assertEqual(se.bundle_sha256(p), expected)

    def test_memo_roundtrip(self):
        sha = "ab" * 32
        memo = se.pack_memo(sha, ts=1700000000)
        self.assertTrue(memo.startswith("SEA1:"))
        self.assertLessEqual(len(memo.encode("utf-8")), 512)
        parsed = se.unpack_memo(memo)
        self.assertEqual(parsed["sha256"], sha)
        self.assertEqual(parsed["ts"], 1700000000)

    def test_unpack_rejects_foreign_memo(self):
        self.assertIsNone(se.unpack_memo("hello world"))
        self.assertIsNone(se.unpack_memo("SEA1:not-json"))


class TestCanonicalStrictness(unittest.TestCase):
    """Ambiguous JSON must be refused, not silently canonicalised:
    last-value-wins on duplicate keys would make {"a":1,"a":2} and
    {"a":2} hash identically, and NaN/Infinity are not strict JSON."""

    def _write(self, content: bytes) -> str:
        f = tempfile.NamedTemporaryFile(delete=False, suffix=".json")
        f.write(content)
        f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def test_duplicate_keys_rejected(self):
        p = self._write(b'{"a": 1, "a": 2}')
        with self.assertRaises(se.AmbiguousBundleError):
            se.canonical_bundle_bytes(p)

    def test_nested_duplicate_keys_rejected(self):
        p = self._write(b'{"x": {"a": 1, "a": 2}}')
        with self.assertRaises(se.AmbiguousBundleError):
            se.bundle_sha256(p)

    def test_escaped_duplicate_key_rejected(self):
        # "a" and "\u0061" are the same key after unescaping.
        p = self._write(b'{"a": 1, "\\u0061": 2}')
        with self.assertRaises(se.AmbiguousBundleError):
            se.canonical_bundle_bytes(p)

    def test_non_json_constants_rejected(self):
        for content in (b'{"a": NaN}', b'{"a": Infinity}',
                        b'{"a": -Infinity}'):
            with self.subTest(content=content):
                p = self._write(content)
                with self.assertRaises(se.AmbiguousBundleError):
                    se.canonical_bundle_bytes(p)

    def test_valid_and_raw_bundles_unchanged(self):
        p = self._write(b'{"a": 1, "b": [1.5, null, true]}')
        self.assertEqual(se.canonical_bundle_bytes(p),
                         b'{"a":1,"b":[1.5,null,true]}')
        raw = self._write(b"plain text, not json")
        self.assertEqual(se.canonical_bundle_bytes(raw),
                         b"plain text, not json")


class TestZip302MemoClassification(unittest.TestCase):
    def _field(self, payload: bytes) -> bytes:
        return payload + bytes(512 - len(payload))

    def test_text_memo(self):
        self.assertEqual(se.classify_memo_bytes(self._field(b"SEA1:{}")), "text")

    def test_arbitrary_data_marker(self):
        self.assertEqual(
            se.classify_memo_bytes(self._field(b"\xff\x00\x01binary")), "arbitrary")

    def test_empty_memo_marker(self):
        self.assertEqual(se.classify_memo_bytes(self._field(b"\xf6")), "empty")

    def test_malformed_empty_marker_is_reserved(self):
        # 0xF6 only means "no memo" when the remaining 511 bytes are zero.
        self.assertEqual(
            se.classify_memo_bytes(self._field(b"\xf6not-empty")), "reserved")

    def test_reserved_first_bytes(self):
        for first in (0xF5, 0xF7, 0xFE):
            self.assertEqual(
                se.classify_memo_bytes(self._field(bytes([first]))), "reserved")

    def test_wrong_length_rejected(self):
        with self.assertRaises(ValueError):
            se.classify_memo_bytes(b"too short")


class TestDisclosurePackage(unittest.TestCase):
    def _memo_pkg(self):
        return {
            "version": 1,
            "network": "testnet",
            "anchor_type": "memo",
            "bundle_sha256": "ab" * 32,
            "txid": "cd" * 32,
            "action_index": 0,
            "esk": "ef" * 32,
            "recipient_address": "ztestsapling1example",
        }

    def test_valid_memo_package(self):
        self.assertEqual(se.validate_disclosure_package(self._memo_pkg()), [])

    def test_valid_bound_note_package(self):
        pkg = {"version": 1, "network": "mainnet", "anchor_type": "bound_note",
               "bundle_sha256": "ab" * 32, "txid": "cd" * 32,
               "secret": "12" * 32}
        self.assertEqual(se.validate_disclosure_package(pkg), [])

    def test_short_secret_rejected(self):
        pkg = {"version": 1, "network": "testnet", "anchor_type": "bound_note",
               "bundle_sha256": "ab" * 32, "txid": "cd" * 32,
               "secret": "12" * 16}  # 128 bits: record would be guessable
        self.assertTrue(any("256" in e
                            for e in se.validate_disclosure_package(pkg)))

    def test_viewing_key_material_rejected(self):
        pkg = self._memo_pkg()
        pkg["fvk"] = "whatever"
        self.assertTrue(any("never contain" in e
                            for e in se.validate_disclosure_package(pkg)))

    def test_memo_package_missing_esk_rejected(self):
        pkg = self._memo_pkg()
        del pkg["esk"]
        self.assertTrue(any("esk" in e
                            for e in se.validate_disclosure_package(pkg)))

    def test_bad_version_network_and_hash_rejected(self):
        pkg = self._memo_pkg()
        pkg.update(version=2, network="regtest", bundle_sha256="xyz")
        errors = se.validate_disclosure_package(pkg)
        self.assertEqual(len(errors), 3)

    def test_negative_action_index_rejected(self):
        pkg = self._memo_pkg()
        pkg["action_index"] = -1
        self.assertTrue(any("action_index" in e
                            for e in se.validate_disclosure_package(pkg)))


class TestBinaryMemoEncoding(unittest.TestCase):
    SHA = "ab" * 32

    def test_roundtrip_and_classifier(self):
        memo = se.encode_memo_binary(self.SHA, ts=1700000000, network="testnet")
        self.assertEqual(len(memo), 512)
        self.assertEqual(se.classify_memo_bytes(memo), "arbitrary")
        self.assertEqual(se.decode_memo_binary(memo),
                         {"sha256": self.SHA, "ts": 1700000000,
                          "network": "testnet"})

    def test_network_is_bound_in(self):
        memo = se.encode_memo_binary(self.SHA, ts=1, network="mainnet")
        self.assertEqual(se.decode_memo_binary(memo)["network"], "mainnet")

    def test_foreign_memos_return_none(self):
        text = b"SEA1:{}" + bytes(512 - 7)
        self.assertIsNone(se.decode_memo_binary(text))
        foreign = b"\xffOTHER" + bytes(512 - 6)
        self.assertIsNone(se.decode_memo_binary(foreign))

    def test_nonzero_padding_rejected(self):
        memo = bytearray(se.encode_memo_binary(self.SHA, ts=1, network="testnet"))
        memo[100] = 1  # smuggled extra data must not decode as valid
        with self.assertRaises(ValueError):
            se.decode_memo_binary(bytes(memo))

    def test_unknown_network_byte_rejected(self):
        memo = bytearray(se.encode_memo_binary(self.SHA, ts=1, network="testnet"))
        memo[5] = 7
        with self.assertRaises(ValueError):
            se.decode_memo_binary(bytes(memo))

    def test_encode_rejects_bad_inputs(self):
        with self.assertRaises(ValueError):
            se.encode_memo_binary("xyz", ts=1, network="testnet")
        with self.assertRaises(ValueError):
            se.encode_memo_binary(self.SHA, ts=-1, network="testnet")
        with self.assertRaises(ValueError):
            se.encode_memo_binary(self.SHA, ts=1, network="regtest")



class TestCheckMemoAnchor(unittest.TestCase):
    SHA = "ab" * 32

    def test_binary_match(self):
        memo = se.encode_memo_binary(self.SHA, ts=1700000000, network="testnet")
        r = se.check_memo_anchor(memo, self.SHA, "testnet")
        self.assertTrue(r["ok"])
        self.assertEqual(r["reason"], "match")

    def test_binary_network_replay_rejected(self):
        memo = se.encode_memo_binary(self.SHA, ts=1, network="testnet")
        r = se.check_memo_anchor(memo, self.SHA, "mainnet")
        self.assertFalse(r["ok"])
        self.assertEqual(r["reason"], "network_mismatch")

    def test_binary_hash_mismatch_distinguished(self):
        memo = se.encode_memo_binary(self.SHA, ts=1, network="testnet")
        r = se.check_memo_anchor(memo, "cd" * 32, "testnet")
        self.assertEqual(r["reason"], "hash_mismatch")

    def test_malformed_anchor_distinguished_from_foreign(self):
        memo = bytearray(se.encode_memo_binary(self.SHA, ts=1, network="testnet"))
        memo[100] = 1
        self.assertEqual(
            se.check_memo_anchor(bytes(memo), self.SHA, "testnet")["reason"],
            "malformed_anchor")
        foreign = b"\xffOTHER" + bytes(512 - 6)
        self.assertEqual(
            se.check_memo_anchor(foreign, self.SHA, "testnet")["reason"],
            "not_an_anchor")
        empty = b"\xf6" + bytes(511)
        self.assertEqual(
            se.check_memo_anchor(empty, self.SHA, "testnet")["reason"],
            "not_an_anchor")

    def test_text_memo_hash_match_is_not_network_proof(self):
        text = se.pack_memo(self.SHA, ts=1700000000).encode("utf-8")
        memo = text + bytes(512 - len(text))
        r = se.check_memo_anchor(memo, self.SHA, "testnet")
        self.assertFalse(r["ok"])  # legacy form must not silently pass
        self.assertEqual(r["reason"], "network_unbound")

    def test_text_memo_hash_mismatch(self):
        text = se.pack_memo(self.SHA, ts=1).encode("utf-8")
        memo = text + bytes(512 - len(text))
        r = se.check_memo_anchor(memo, "cd" * 32, "testnet")
        self.assertEqual(r["reason"], "hash_mismatch")

    def test_bad_inputs_raise(self):
        memo = se.encode_memo_binary(self.SHA, ts=1, network="testnet")
        with self.assertRaises(ValueError):
            se.check_memo_anchor(memo, "xyz", "testnet")
        with self.assertRaises(ValueError):
            se.check_memo_anchor(memo, self.SHA, "regtest")
        with self.assertRaises(ValueError):
            se.check_memo_anchor(b"short", self.SHA, "testnet")


class TestDisclosurePackageKeyLeakScan(unittest.TestCase):
    """Key material must be rejected anywhere in the package, not only
    at the top level (a nested FVK leaks the whole account just the same).
    """

    def _valid_memo_pkg(self):
        return {"version": 1, "network": "testnet",
                "bundle_sha256": "ab" * 32, "anchor_type": "memo",
                "txid": "cd" * 32, "action_index": 0, "esk": "ef" * 32,
                "recipient_address": "utest1example"}

    def test_nested_object_key_field_rejected(self):
        pkg = self._valid_memo_pkg()
        pkg["meta"] = {"fvk": "x"}
        errors = se.validate_disclosure_package(pkg)
        self.assertTrue(any("meta.fvk" in e for e in errors), errors)

    def test_key_field_inside_list_rejected(self):
        pkg = self._valid_memo_pkg()
        pkg["attachments"] = [{"viewingKey": "x"}]
        errors = se.validate_disclosure_package(pkg)
        self.assertTrue(
            any("attachments[0].viewingKey" in e for e in errors), errors)

    def test_separator_and_case_variants_rejected(self):
        for name in ("full-viewing-key", "FullViewingKey", "SPENDING_KEY",
                     "incoming viewing key"):
            pkg = self._valid_memo_pkg()
            pkg[name] = "x"
            errors = se.validate_disclosure_package(pkg)
            self.assertTrue(any(name in e for e in errors), (name, errors))

    def test_valid_package_still_passes(self):
        self.assertEqual(
            se.validate_disclosure_package(self._valid_memo_pkg()), [])

    def test_unified_and_outgoing_viewing_keys_rejected(self):
        # UFVK/UIVK/OVK expose account history just like an FVK; an
        # earlier forbidden-field list missed them entirely.
        for name in ("ufvk", "uivk", "ovk", "outgoing_viewing_key",
                     "unified_full_viewing_key",
                     "unifiedIncomingViewingKey"):
            pkg = self._valid_memo_pkg()
            pkg["meta"] = {name: "x"}
            errors = se.validate_disclosure_package(pkg)
            self.assertTrue(any(name in e for e in errors), (name, errors))

    def test_mnemonic_seed_phrase_private_key_rejected(self):
        for name in ("mnemonic", "seed_phrase", "seedPhrase",
                     "private_key", "privateKey"):
            pkg = self._valid_memo_pkg()
            pkg["attachments"] = [{name: "x"}]
            errors = se.validate_disclosure_package(pkg)
            self.assertTrue(any(name in e for e in errors), (name, errors))

    def test_renamed_key_fields_rejected(self):
        # Renaming must not smuggle key material past the scan.
        for name in ("my_fvk", "full_viewing_key_backup", "backupUfvk",
                     "wallet_mnemonic_words"):
            pkg = self._valid_memo_pkg()
            pkg[name] = "x"
            errors = se.validate_disclosure_package(pkg)
            self.assertTrue(any(name in e for e in errors), (name, errors))

    def test_innocent_similar_names_still_pass(self):
        # Token matching, not substring: these are not key material.
        pkg = self._valid_memo_pkg()
        pkg["meta"] = {"seedling_count": 3, "keyboard_layout": "qwerty",
                       "private_notes": "none"}
        self.assertEqual(se.validate_disclosure_package(pkg), [])

    def test_boolean_version_rejected(self):
        # True == 1 in Python, so a bare equality check let
        # "version": true through as version 1.
        pkg = self._valid_memo_pkg()
        pkg["version"] = True
        errors = se.validate_disclosure_package(pkg)
        self.assertTrue(any("version" in e for e in errors), errors)


class TestCanonicalVectors(unittest.TestCase):
    """Published v1 canonical-JSON vectors (examples/canonical-vectors.json).

    Pins the non-ASCII rule other implementations must match: canonical
    output is raw UTF-8, never \\uXXXX-escaped; escaped input parses to the
    same value and hashes identically.
    """

    def _vectors(self):
        path = os.path.join(os.path.dirname(__file__), "..",
                            "examples", "canonical-vectors.json")
        with open(path, encoding="utf-8") as f:
            return json.load(f)["vectors"]

    def test_all_published_vectors(self):
        for v in self._vectors():
            with self.subTest(vector=v["name"]):
                with tempfile.NamedTemporaryFile(
                        delete=False, suffix=".json") as f:
                    f.write(v["input_utf8"].encode("utf-8"))
                    p = f.name
                self.addCleanup(os.unlink, p)
                canon = se.canonical_bundle_bytes(p)
                self.assertEqual(canon.hex(), v["canonical_hex"])
                self.assertEqual(canon.decode("utf-8"), v["canonical_utf8"])
                self.assertEqual(se.bundle_sha256(p), v["sha256"])

    def test_escaped_and_raw_utf8_inputs_hash_identically(self):
        by_name = {v["name"]: v for v in self._vectors()}
        self.assertEqual(by_name["non_ascii_utf8"]["sha256"],
                         by_name["non_ascii_escaped_input_same_hash"]["sha256"])


class TestBoundNoteRseed(unittest.TestCase):
    """Draft-ZIP bound-note rseed derivation (Daniel Gorgonha, forum
    topic 59928, 22 Dec 2026; appliedzcash.com 4c1c7e8b,
    zns-verify 98245871). Offline derivation only: no note creation,
    no cmx, not on-chain."""

    def test_reference_vector_exact(self):
        rseed = se.derive_bound_note_rseed(
            b"TimeStamp_v1____", 1, b"abc", bytes(32))
        self.assertEqual(
            rseed.hex(),
            "d2f399f655fe3681d102710498fda085bd3b00b7a1cccd69e191cc3c0fc79f03")

    def test_deterministic_and_32_bytes(self):
        a = se.derive_evidence_bound_note_rseed(bytes(32), b"s" * 32)
        b = se.derive_evidence_bound_note_rseed(bytes(32), b"s" * 32)
        self.assertEqual(a, b)
        self.assertEqual(len(a), 32)
        self.assertEqual(len(se.BOUND_NOTE_DOMAIN), 16)

    def test_prev_changes_output(self):
        first = se.derive_evidence_bound_note_rseed(bytes(32), b"s" * 32)
        chained = se.derive_evidence_bound_note_rseed(
            bytes(32), b"s" * 32, prev=b"\x01" * 32)
        self.assertNotEqual(first, chained)

    def test_personalization_changes_output(self):
        a = se.derive_bound_note_rseed(b"ShieldedEvid_v1_", 1, b"abc", bytes(32))
        b = se.derive_bound_note_rseed(b"TimeStamp_v1____", 1, b"abc", bytes(32))
        self.assertNotEqual(a, b)

    def test_secret_below_256_bits_rejected(self):
        with self.assertRaises(ValueError):
            se.derive_evidence_bound_note_rseed(bytes(32), b"s" * 31)

    def test_wrong_lengths_rejected(self):
        with self.assertRaises(ValueError):  # prev
            se.derive_bound_note_rseed(b"ShieldedEvid_v1_", 1, b"abc", bytes(31))
        with self.assertRaises(ValueError):  # personalization
            se.derive_bound_note_rseed(b"short", 1, b"abc", bytes(32))
        with self.assertRaises(ValueError):  # bundle hash
            se.derive_evidence_bound_note_rseed(bytes(31), b"s" * 32)
        with self.assertRaises(ValueError):  # kind out of byte range
            se.derive_bound_note_rseed(b"ShieldedEvid_v1_", 256, b"abc", bytes(32))
        with self.assertRaises(ValueError):  # empty fields
            se.derive_bound_note_rseed(b"ShieldedEvid_v1_", 1, b"", bytes(32))


if __name__ == "__main__":
    unittest.main()
