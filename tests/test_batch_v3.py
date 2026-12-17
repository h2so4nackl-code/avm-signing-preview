import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class PreviewQueue(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        for f in ("send.json", "send-expected.json"):
            (self.root / f).write_bytes((ROOT / "fixtures" / f).read_bytes())
        self.entry = dict(name="send", draft="send.json", expect="send-expected.json")

    def run_queue(self, checks, *args):
        manifest = self.root / "queue.json"
        manifest.write_text(json.dumps({"schema": "avm-signing-check-batch/v1", "checks": checks}))
        result = subprocess.run([sys.executable, str(ROOT / "preview.py"), "check-batch", str(manifest), *args],
                                capture_output=True, text=True, check=False)
        return result.returncode, json.loads(result.stdout)

    def test_match_and_non_authenticated(self):
        code, report = self.run_queue([self.entry])
        self.assertEqual(code, 0)
        self.assertEqual(report["provenance"], "NOT_AUTHENTICATED")
        self.assertFalse(report["outer_message_verified"])

    def test_mismatch_and_unavailable_pair(self):
        altered = json.loads((self.root / "send-expected.json").read_text())
        altered["nonce"] = str(int(altered["nonce"]) + 1)
        (self.root / "different.json").write_text(json.dumps(altered))
        mismatch = dict(self.entry, expect="different.json")
        code, report = self.run_queue([mismatch])
        self.assertEqual(code, 1)
        self.assertIn("nonce", report["checks"][0]["changed_fields"])
        code, report = self.run_queue([mismatch, dict(self.entry, name="missing", draft="missing.json")])
        self.assertEqual(code, 2)
        self.assertEqual([x["status"] for x in report["checks"]], ["INTENT_MISMATCH", "INVALID_INPUT"])

    def test_traversal_and_same_file(self):
        code, report = self.run_queue([dict(self.entry, draft="../send.json"),
                                      dict(self.entry, name="same", expect="send.json")])
        self.assertEqual(code, 2)
        self.assertEqual([x["status"] for x in report["checks"]], ["INVALID_INPUT"]*2)

    def test_duplicate_name(self):
        self.assertEqual(self.run_queue([self.entry, self.entry])[0], 2)


    def test_window_boundaries_and_redacted_queue_output(self):
        for ts, state, exit_code in [(1796599999, "NOT_YET_VALID", 1),
                                     (1796600000, "IN_WINDOW", 0), (1796600299, "IN_WINDOW", 0),
                                     (1796600300, "EXPIRED", 1)]:
            with self.subTest(timestamp=ts):
                code, report = self.run_queue([self.entry], "--at-unix", str(ts))
                self.assertEqual(code, exit_code)
                self.assertEqual(report["checks"][0]["time_status"], state)
                self.assertNotIn("reference_unix_s", report["checks"][0])
