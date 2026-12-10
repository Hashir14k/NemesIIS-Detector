"""Console and JSON reporting for the NemesIIS detector."""

from __future__ import annotations

import json

from . import versions

# ANSI colours, disabled automatically when output is not a TTY.
_COLOURS = {
    versions.AFFECTED: "\033[31m",       # red
    versions.NEEDS_REVIEW: "\033[33m",   # yellow
    versions.PATCHED: "\033[32m",        # green
    versions.NOT_APPLICABLE: "\033[90m",  # grey
}
_RESET = "\033[0m"


def _c(text: str, verdict: str, use_colour: bool) -> str:
    if not use_colour:
        return text
    return f"{_COLOURS.get(verdict, '')}{text}{_RESET}"


def render_host(result: dict, use_colour: bool = True) -> str:
    lines = []
    lines.append(f"{result['cve']} ({result['name']}) host assessment")
    lines.append(f"  source           : {result['source']}")
    lines.append(f"  runtimes found   : {result['runtimes_found']}")
    overall = result["overall_verdict"]
    lines.append("  overall verdict  : " + _c(overall, overall, use_colour))
    lines.append("")
    for rt in result["runtimes"]:
        v = rt["verdict"]
        lines.append("  - " + _c(v, v, use_colour))
        lines.append(f"      registry key : {rt.get('registry_key', '-')}")
        lines.append(f"      detected     : {rt.get('detected_build', '-')}")
        if rt.get("required_build"):
            lines.append(f"      patched build: {rt['required_build']}")
        if rt.get("note"):
            lines.append(f"      note         : {rt['note']}")
    lines.append("")
    lines.append(f"  guidance: {result['guidance']}")
    return "\n".join(lines)


def render_logs(scan: dict, use_colour: bool = True) -> str:
    lines = []
    lines.append("IIS log triage")
    lines.append(f"  files scanned : {scan['files_scanned']}")
    lines.append(f"  lines scanned : {scan['lines_scanned']}")
    hit_line = f"  probe hits    : {scan['hit_count']}"
    verdict = versions.NEEDS_REVIEW if scan["hit_count"] else versions.PATCHED
    lines.append(_c(hit_line, verdict, use_colour))
    for hit in scan["hits"][:50]:
        lines.append(f"    {hit['file']}:{hit['line']}  {hit['raw']}")
    if scan["hit_count"] > 50:
        lines.append(f"    ... {scan['hit_count'] - 50} more (see JSON output)")
    lines.append(f"  note: {scan['note']}")
    return "\n".join(lines)


def as_json(payload: dict) -> str:
    return json.dumps(payload, indent=2, sort_keys=True)
