"""
IIS log triage for CVE-2026-142748 (NemesIIS).

This is a defensive aid: it reviews W3C-format IIS access logs for request
patterns that public reporting has associated with NemesIIS scanning in the
wild. It flags requests for triage only -- a hit is not proof of compromise,
and the absence of hits is not proof of safety.

It parses logs; it does not contact any server and contains no payloads.
"""

from __future__ import annotations

import glob
import os
from dataclasses import dataclass, field
from typing import Iterable

# Reported in-the-wild activity probes for "/default.aspx" paths. Keep the
# indicator list conservative and easy to extend as new reporting lands.
PROBE_PATHS = ("/default.aspx",)


@dataclass
class LogHit:
    file: str
    line_number: int
    raw: str


@dataclass
class ScanResult:
    files_scanned: int = 0
    lines_scanned: int = 0
    hits: list = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "files_scanned": self.files_scanned,
            "lines_scanned": self.lines_scanned,
            "hit_count": len(self.hits),
            "hits": [
                {"file": h.file, "line": h.line_number, "raw": h.raw}
                for h in self.hits
            ],
            "note": (
                "Hits are candidates for review, not confirmed compromise. "
                "Correlate source IPs, response codes and timing with your "
                "own baseline and threat intelligence."
            ),
        }


def _iter_log_lines(path: str) -> Iterable:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for i, line in enumerate(fh, start=1):
            yield i, line.rstrip("\n")


def _line_is_probe(line: str) -> bool:
    lowered = line.lower()
    if lowered.startswith("#"):  # W3C header/comment lines
        return False
    return any(p in lowered for p in PROBE_PATHS)


def scan_paths(paths: list) -> ScanResult:
    """
    Scan one or more IIS log files or directories for probe indicators.

    Directories are searched for *.log recursively.
    """
    result = ScanResult()
    expanded = []
    for p in paths:
        if os.path.isdir(p):
            expanded.extend(
                glob.glob(os.path.join(p, "**", "*.log"), recursive=True)
            )
        else:
            expanded.extend(glob.glob(p))

    for file_path in sorted(set(expanded)):
        if not os.path.isfile(file_path):
            continue
        result.files_scanned += 1
        for line_no, line in _iter_log_lines(file_path):
            result.lines_scanned += 1
            if _line_is_probe(line):
                result.hits.append(LogHit(file_path, line_no, line))
    return result
