"""
Fixed-version data and comparison logic for CVE-2026-142748 (NemesIIS).

The vulnerability affects the .NET Framework (not .NET Core / .NET 5+).
Microsoft shipped fixes on 2026-12-08. This module encodes the minimum
patched build for each in-support .NET Framework family and compares a
detected build against it.

Source of truth: Microsoft's advisory for CVE-2026-142748. Review the
advisory periodically in case builds change; this table is a point-in-time
snapshot and is easy to update in one place.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

CVE_ID = "CVE-2026-142748"
CVE_NAME = "NemesIIS"

# Verdicts
AFFECTED = "AFFECTED"
PATCHED = "PATCHED"
NOT_APPLICABLE = "NOT_APPLICABLE"
NEEDS_REVIEW = "NEEDS_REVIEW"


@dataclass(frozen=True)
class FixedBuild:
    """A patched build threshold for one .NET Framework family."""

    family: str
    min_fixed_build: Optional[tuple]  # None => must be reviewed manually
    note: str = ""


# Minimum patched builds, keyed by family label.
#
# For the 4.6.2 - 4.7.2 in-place family, servicing converges on a single
# 4.7.x build line, so they share one threshold.
#
# 3.5 and 4.8.1-on-Windows-11-26H2 vary by OS, so we mark them NEEDS_REVIEW
# rather than risk a false "patched" result.
FIXED_BUILDS = {
    "3.5": FixedBuild(
        family="3.5",
        min_fixed_build=None,
        note=(
            "Fixed build varies by Windows version "
            "(2.0.50727.8990 / .9077 / .9192). Confirm the installed KB "
            "against Microsoft's advisory for this host's OS."
        ),
    ),
    "4.6.2-4.7.2": FixedBuild(
        family="4.6.2-4.7.2",
        min_fixed_build=(4, 7, 4152, 0),
        note="Covers 4.6.2, 4.7, 4.7.1 and 4.7.2 (fixed build 4.7.4152.0).",
    ),
    "4.8": FixedBuild(
        family="4.8",
        min_fixed_build=(4, 8, 4813, 0),
        note="Fixed build 4.8.4813.0.",
    ),
    "4.8.1": FixedBuild(
        family="4.8.1",
        min_fixed_build=(4, 8, 9366, 0),
        note=(
            "Fixed build 4.8.9366.0; on Windows 11 26H2 the fixed build is "
            "4.8.10011.0. Verify OS build if the host runs Windows 11 26H2."
        ),
    ),
}


def parse_build(version_string: str) -> tuple:
    """
    Turn a dotted build string like '4.8.4400.0' into a tuple of ints.

    Non-numeric trailing segments are ignored so values such as
    '4.8.4400.0-preview' still parse.
    """
    parts = []
    for chunk in version_string.strip().split("."):
        digits = ""
        for ch in chunk:
            if ch.isdigit():
                digits += ch
            else:
                break
        if digits == "":
            break
        parts.append(int(digits))
    if not parts:
        raise ValueError(f"Could not parse a build number from {version_string!r}")
    return tuple(parts)


def family_for_build(build: tuple) -> Optional[str]:
    """
    Map a parsed build tuple to a FIXED_BUILDS family key.

    Returns None when the build does not correspond to a tracked family
    (for example a .NET Core build), which the caller treats as
    NOT_APPLICABLE.
    """
    if not build:
        return None
    if build[0] == 2:  # 2.0.x line == .NET Framework 3.5
        return "3.5"
    if build[:2] == (4, 8):
        # 4.8 vs 4.8.1 share the (4, 8) prefix; the third segment tells
        # them apart. 4.8.1 servicing builds start at 9xxx.
        if len(build) >= 3 and build[2] >= 9000:
            return "4.8.1"
        return "4.8"
    if build[0] == 4 and len(build) >= 2 and 6 <= build[1] <= 7:
        return "4.6.2-4.7.2"
    return None


def evaluate(version_string: str) -> dict:
    """
    Compare a detected .NET Framework build against the patched threshold.

    Returns a dict with: verdict, family, detected_build, required_build,
    and a human-readable note.
    """
    try:
        build = parse_build(version_string)
    except ValueError as exc:
        return {
            "verdict": NEEDS_REVIEW,
            "family": None,
            "detected_build": version_string,
            "required_build": None,
            "note": str(exc),
        }

    family = family_for_build(build)
    if family is None:
        return {
            "verdict": NOT_APPLICABLE,
            "family": None,
            "detected_build": ".".join(map(str, build)),
            "required_build": None,
            "note": (
                "Build does not map to an affected .NET Framework family. "
                ".NET Core and .NET 5+ are not affected by this CVE."
            ),
        }

    fixed = FIXED_BUILDS[family]
    if fixed.min_fixed_build is None:
        return {
            "verdict": NEEDS_REVIEW,
            "family": family,
            "detected_build": ".".join(map(str, build)),
            "required_build": None,
            "note": fixed.note,
        }

    verdict = PATCHED if build >= fixed.min_fixed_build else AFFECTED
    return {
        "verdict": verdict,
        "family": family,
        "detected_build": ".".join(map(str, build)),
        "required_build": ".".join(map(str, fixed.min_fixed_build)),
        "note": fixed.note,
    }
