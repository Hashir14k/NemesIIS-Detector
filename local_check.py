"""
Local (host-based) detection for CVE-2026-142748 (NemesIIS).

Reads installed .NET Framework build numbers from the Windows registry and
evaluates them against the patched-build table. This is a read-only check:
it enumerates registry values and the IIS/ASP.NET state, and sends nothing
to any vulnerable code path.

Run it on the host you are assessing, or point it at a registry export
(.reg / JSON) collected from that host, so it also works from a non-Windows
analysis box.
"""

from __future__ import annotations

import json
from typing import Optional

from . import versions

# Registry locations that expose .NET Framework build numbers.
NDP_ROOT = r"SOFTWARE\Microsoft\NET Framework Setup\NDP"
V4_FULL = NDP_ROOT + r"\v4\Full"
V35 = NDP_ROOT + r"\v3.5"


def _read_windows_registry() -> list:
    """
    Enumerate installed .NET Framework versions from the live registry.

    Only available on Windows (uses winreg). Returns a list of
    {"key": ..., "version": ...} records.
    """
    import winreg  # imported lazily so the module loads on any OS

    findings = []
    for subkey in (V4_FULL, V35):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey) as handle:
                try:
                    version, _ = winreg.QueryValueEx(handle, "Version")
                except FileNotFoundError:
                    continue
                findings.append({"key": subkey, "version": str(version)})
        except FileNotFoundError:
            continue
        except OSError:
            # Access denied or hive missing; skip rather than crash.
            continue
    return findings


def _read_json_snapshot(path: str) -> list:
    """
    Load a registry snapshot collected offline.

    Expected format: a JSON list of {"key": "...", "version": "4.8.4400.0"}
    records, or a single object with a "dotnet_versions" list of the same.
    This lets the tool run on a central analysis host from exported data.
    """
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if isinstance(data, dict) and "dotnet_versions" in data:
        data = data["dotnet_versions"]
    if not isinstance(data, list):
        raise ValueError("Snapshot must be a JSON list of version records.")
    normalised = []
    for item in data:
        if isinstance(item, str):
            normalised.append({"key": "(snapshot)", "version": item})
        elif isinstance(item, dict) and "version" in item:
            normalised.append(
                {"key": item.get("key", "(snapshot)"), "version": str(item["version"])}
            )
    return normalised


def collect_versions(snapshot_path: Optional[str] = None) -> list:
    """Gather installed .NET Framework versions, live or from a snapshot."""
    if snapshot_path:
        return _read_json_snapshot(snapshot_path)
    return _read_windows_registry()


def assess(snapshot_path: Optional[str] = None) -> dict:
    """
    Run the full host assessment and return a structured result.

    The overall verdict is the most severe across all detected runtimes:
    AFFECTED > NEEDS_REVIEW > PATCHED > NOT_APPLICABLE.
    """
    severity_order = {
        versions.AFFECTED: 3,
        versions.NEEDS_REVIEW: 2,
        versions.PATCHED: 1,
        versions.NOT_APPLICABLE: 0,
    }

    installed = collect_versions(snapshot_path)
    runtime_results = []
    for record in installed:
        result = versions.evaluate(record["version"])
        result["registry_key"] = record["key"]
        runtime_results.append(result)

    if runtime_results:
        overall = max(
            runtime_results, key=lambda r: severity_order.get(r["verdict"], 0)
        )["verdict"]
    else:
        overall = versions.NEEDS_REVIEW

    return {
        "cve": versions.CVE_ID,
        "name": versions.CVE_NAME,
        "source": "snapshot" if snapshot_path else "live-registry",
        "runtimes_found": len(runtime_results),
        "overall_verdict": overall,
        "runtimes": runtime_results,
        "guidance": _guidance(overall, bool(runtime_results)),
    }


def _guidance(overall: str, found_any: bool) -> str:
    if not found_any:
        return (
            "No .NET Framework runtime was detected. If this host runs IIS "
            "with ASP.NET, confirm the check ran with sufficient privileges, "
            "or supply a registry snapshot with --snapshot."
        )
    if overall == versions.AFFECTED:
        return (
            "At least one installed .NET Framework build predates the "
            "2026-12-08 security update. Apply the update and reboot. "
            "See remediation notes in the README."
        )
    if overall == versions.NEEDS_REVIEW:
        return (
            "A detected build could not be classified with certainty "
            "(OS-dependent fixed build). Verify the installed KB against "
            "Microsoft's advisory for this host's Windows version."
        )
    if overall == versions.PATCHED:
        return "All detected .NET Framework builds are at or above the patched build."
    return "No affected .NET Framework family detected on this host."
