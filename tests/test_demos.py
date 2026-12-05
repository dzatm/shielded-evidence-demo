"""Tests for the demos' offline logic: tamper detection at the hash level
and the real-evidence bundle builder. No network required.

Run: python3 -m unittest discover -s tests
"""
import copy
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "demos"))
import shielded_evidence as se
import real_evidence_demo


def _write(obj) -> str:
    f = tempfile.NamedTemporaryFile(delete=False, suffix=".json", mode="w",
                                    encoding="utf-8")
    json.dump(obj, f)
    f.close()
    return f.name


class TestTamperDetectionOffline(unittest.TestCase):
    """The hash-level core of Demo 1: any content change changes the hash;
    reformatting (key order / whitespace) does not."""

    BASE = {"experiment": {"result_mean": 42.0, "seed": 1234},
            "claims": [{"id": "c1", "text": "mean is 42.0"}]}

    def setUp(self):
        self.paths = []

    def tearDown(self):
        for p in self.paths:
            os.unlink(p)

    def _p(self, obj):
        p = _write(obj)
        self.paths.append(p)
        return p

    def test_one_value_change_changes_hash(self):
        orig = self._p(copy.deepcopy(self.BASE))
        tampered = copy.deepcopy(self.BASE)
        tampered["experiment"]["result_mean"] = 43.0
        self.assertNotEqual(se.bundle_sha256(orig),
                            se.bundle_sha256(self._p(tampered)))

    def test_one_byte_raw_change_changes_hash(self):
        orig = self._p(copy.deepcopy(self.BASE))
        with open(orig, "rb") as fh:
            raw = fh.read().replace(b"42.0", b"42.1")
        f = tempfile.NamedTemporaryFile(delete=False, suffix=".json")
        f.write(raw)
        f.close()
        self.paths.append(f.name)
        self.assertNotEqual(se.bundle_sha256(orig), se.bundle_sha256(f.name))

    def test_reformat_keeps_hash(self):
        orig = self._p(copy.deepcopy(self.BASE))
        rev = dict(reversed(list(self.BASE.items())))
        f = tempfile.NamedTemporaryFile(delete=False, suffix=".json", mode="w")
        json.dump(rev, f, indent=4)
        f.close()
        self.paths.append(f.name)
        self.assertEqual(se.bundle_sha256(orig), se.bundle_sha256(f.name))

    def test_tamper_bundle_file_hash_is_stable(self):
        # The committed demo bundle must hash deterministically.
        p = os.path.join(os.path.dirname(__file__), "..", "examples",
                         "tamper-bundle.json")
        h1 = se.bundle_sha256(p)
        self.assertEqual(h1, se.bundle_sha256(p))
        self.assertEqual(len(h1), 64)


class TestRealEvidenceBundle(unittest.TestCase):
    """Demo 2's bundle builder: structure + provenance + deterministic hash."""

    def test_bundle_structure(self):
        b = real_evidence_demo.build_bundle()
        self.assertEqual(b["bundle_format"],
                         "sentinel-delphi/evidence-bundle v0.1")
        self.assertEqual(b["consensus"]["korea-budget-plenary"], "supported")
        prov = b["provenance"]
        self.assertEqual(prov["submission_id"],
                         "6dd3cb06-5fe9-4b6b-a656-ebfac142f10f")
        self.assertEqual(prov["judge_verdict"], "accepted")
        self.assertEqual(len(b["sources"]), 2)
        for s in b["sources"]:
            self.assertTrue(s["url"].startswith("https://"))
            self.assertIn("date", s)

    def test_bundle_hash_deterministic(self):
        p = _write(real_evidence_demo.build_bundle())
        self.addCleanup(os.unlink, p)
        h = se.bundle_sha256(p)
        # Memo packing of the bundle hash must fit the 512-byte limit.
        memo = se.pack_memo(h, ts=1700000000)
        self.assertLessEqual(len(memo.encode("utf-8")), 512)
        self.assertEqual(se.unpack_memo(memo)["sha256"], h)


if __name__ == "__main__":
    unittest.main()
