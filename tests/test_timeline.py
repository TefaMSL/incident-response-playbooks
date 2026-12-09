import json
import tempfile
import unittest
from pathlib import Path

from tools.ir_timeline_merger import merge_timelines


class TestTimelineMerger(unittest.TestCase):
    def test_merge_and_filter(self):
        with tempfile.TemporaryDirectory() as tmp:
            f1 = Path(tmp) / "fw.jsonl"
            f2 = Path(tmp) / "edr.jsonl"
            f1.write_text(
                json.dumps({"timestamp_utc": "2026-12-09T10:05:00Z", "severity": "high", "event": "SSH brute force"}) + "\n"
                + json.dumps({"timestamp_utc": "2026-12-09T10:01:00Z", "severity": "low", "event": "Port scan"}) + "\n",
                encoding="utf-8",
            )
            f2.write_text(
                json.dumps({"timestamp_utc": "2026-12-09T10:03:00Z", "severity": "critical", "event": "Encoded PowerShell"}) + "\n",
                encoding="utf-8",
            )
            merged = merge_timelines([f1, f2], min_severity="high")
            self.assertEqual(len(merged), 2)
            self.assertEqual(merged[0]["event"], "Encoded PowerShell")
            self.assertEqual(merged[1]["event"], "SSH brute force")


if __name__ == "__main__":
    unittest.main()
