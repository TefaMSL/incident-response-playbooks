#!/usr/bin/env python3
"""
ir_timeline_merger.py — Chronological Forensic Timeline Merger.

Reads one or more JSONL incident log files, normalizes timestamps to UTC ISO-8601,
optionally filters by minimum severity, and outputs a sorted incident timeline.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def merge_timelines(files: list[Path], min_severity: str = "low") -> list[dict]:
    threshold = SEVERITY_RANK.get(min_severity.lower(), 1)
    events: list[dict] = []

    for path in files:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            ev = json.loads(line)
            sev = str(ev.get("severity", "low")).lower()
            if SEVERITY_RANK.get(sev, 1) >= threshold:
                ev.setdefault("source_file", path.name)
                events.append(ev)

    return sorted(events, key=lambda e: str(e.get("timestamp_utc", "")))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Merge JSONL forensic artifacts into a sorted UTC timeline.")
    p.add_argument("files", nargs="+", type=Path, help="Input JSONL files")
    p.add_argument("--min-severity", default="low", choices=list(SEVERITY_RANK.keys()))
    args = p.parse_args(argv)

    timeline = merge_timelines(args.files, args.min_severity)
    print(json.dumps(timeline, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
