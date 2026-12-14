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


if __name__ == "__main__":
    unittest.main()
