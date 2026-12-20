"""Unit tests for bit-manifest."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from bit_manifest.cli import main
from bit_manifest.manifest import diff_manifests, pack_manifest, verify_manifest

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


class TestBitManifest(unittest.TestCase):
    def test_pack_and_verify_clean(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "manifest.json"
            m = pack_manifest(EXAMPLES / "pack_config.json", out, target="pynq-z2")
            self.assertEqual(m["status"], "pass")
            self.assertEqual(m["metrics"]["artifact_count"], 5)
            v = verify_manifest(out, root_dir=EXAMPLES, check_compatibility=True)
            self.assertEqual(v["status"], "pass")
            self.assertEqual(main(["verify", str(out), "--root", str(EXAMPLES), "--strict"]), 0)

    def test_tamper_detected_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            art = td / "sample_artifacts"
            art.mkdir()
            (art / "a.bit").write_text("ORIGINAL", encoding="utf-8")
            (art / "a.hwh").write_text("<HWH/>", encoding="utf-8")
            cfg = td / "cfg.json"
            cfg.write_text(json.dumps({"target": "xc7z020", "part": "xc7z020clg400-1", "artifacts": [{"role": "bitstream", "path": "sample_artifacts/a.bit"}, {"role": "hwh", "path": "sample_artifacts/a.hwh"}]}), encoding="utf-8")
            out = td / "m.json"
            pack_manifest(cfg, out)
            (art / "a.bit").write_text("TAMPERED", encoding="utf-8")
            v = verify_manifest(out, root_dir=td)
            self.assertEqual(v["status"], "fail")
            self.assertTrue(any(f["code"] == "BM_HASH_MISMATCH" for f in v["findings"]))
            self.assertEqual(main(["verify", str(out), "--root", str(td), "--strict"]), 2)

    def test_diff_detects_modified_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            art = td / "files"
            art.mkdir()
            (art / "x.bit").write_text("V1", encoding="utf-8")
            cfg = td / "cfg.json"
            cfg.write_text(json.dumps({"target": "xc7z020", "artifacts": [{"role": "bitstream", "path": "files/x.bit"}]}), encoding="utf-8")
            m1 = td / "m1.json"
            m2 = td / "m2.json"
            pack_manifest(cfg, m1)
            (art / "x.bit").write_text("V2", encoding="utf-8")
            pack_manifest(cfg, m2)
            d = diff_manifests(m1, m2)
            self.assertTrue(d["metrics"]["breaking"])
            self.assertEqual(main(["diff", str(m1), str(m2), "--strict"]), 2)


if __name__ == "__main__":
    unittest.main()
