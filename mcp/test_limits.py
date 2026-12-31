"""Unit tests for the server-layer limits. Run: python mcp/test_limits.py"""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from limits import AuditLog, DailyBudget, disk_used_fraction  # noqa: E402
from ownership import HoldOwners  # noqa: E402


class Limits(unittest.TestCase):
    def test_rotation_keeps_every_record(self):
        with tempfile.TemporaryDirectory() as d:
            log = AuditLog(str(Path(d) / "audit.jsonl"), max_bytes=500)
            for i in range(100):
                log.append({"i": i, "pad": "x" * 40})
            files = sorted(Path(d).glob("audit.jsonl*"))
            self.assertGreater(len(files), 5)
            self.assertTrue(all(f.stat().st_size <= 500 for f in files))
            got = sorted(json.loads(x)["i"] for f in files
                         for x in f.read_text().splitlines())
            self.assertEqual(got, list(range(100)))

    def test_daily_budget_is_per_account_and_resets(self):
        b = DailyBudget(1000)
        self.assertTrue(b.spend("a", 900, now=0))
        self.assertFalse(b.spend("a", 200, now=10))
        self.assertTrue(b.spend("a", 100, now=10))
        self.assertTrue(b.spend("b", 1000, now=10))
        self.assertTrue(b.spend("a", 1000, now=86_401))

    def test_disk_fraction(self):
        with mock.patch("limits.shutil.disk_usage", return_value=(100, 71, 29)):
            self.assertAlmostEqual(disk_used_fraction("/tmp/x/audit"), 0.71)
        big = (10**12, 95 * 10**10, 5 * 10**10)  # 95% used, 50 GB free
        with mock.patch("limits.shutil.disk_usage", return_value=big):
            self.assertEqual(disk_used_fraction("/tmp/x/audit"), 0.0)

    def test_owner_stamp_is_not_kept_when_the_save_fails(self):
        with tempfile.TemporaryDirectory() as d:
            o = HoldOwners(str(Path(d) / "o.json"))
            with mock.patch("ownership.os.replace", side_effect=OSError):
                with self.assertRaises(OSError):
                    o.set("h1", "alice")
            self.assertIsNone(o.get("h1"))


if __name__ == "__main__":
    unittest.main()
