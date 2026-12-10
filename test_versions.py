"""Unit tests for the version-evaluation logic."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nemesiis_detector import versions  # noqa: E402


def test_parse_build():
    assert versions.parse_build("4.8.4400.0") == (4, 8, 4400, 0)
    assert versions.parse_build("2.0.50727.8900") == (2, 0, 50727, 8900)
    assert versions.parse_build("4.8.4813.0-preview") == (4, 8, 4813, 0)


def test_48_unpatched_is_affected():
    r = versions.evaluate("4.8.4400.0")
    assert r["family"] == "4.8"
    assert r["verdict"] == versions.AFFECTED


def test_48_patched_is_patched():
    r = versions.evaluate("4.8.4813.0")
    assert r["family"] == "4.8"
    assert r["verdict"] == versions.PATCHED


def test_481_family_split():
    r = versions.evaluate("4.8.9200.0")
    assert r["family"] == "4.8.1"
    assert r["verdict"] == versions.AFFECTED
    r2 = versions.evaluate("4.8.9366.0")
    assert r2["verdict"] == versions.PATCHED


def test_472_family_shared_threshold():
    r = versions.evaluate("4.7.3000.0")
    assert r["family"] == "4.6.2-4.7.2"
    assert r["verdict"] == versions.AFFECTED
    r2 = versions.evaluate("4.7.4152.0")
    assert r2["verdict"] == versions.PATCHED


def test_35_needs_review():
    r = versions.evaluate("2.0.50727.8900")
    assert r["family"] == "3.5"
    assert r["verdict"] == versions.NEEDS_REVIEW


def test_net_core_not_applicable():
    r = versions.evaluate("9.0.100.0")
    assert r["verdict"] == versions.NOT_APPLICABLE


if __name__ == "__main__":
    # Minimal runner so the suite works without pytest installed.
    import traceback

    passed = failed = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                passed += 1
                print(f"PASS {name}")
            except Exception:  # noqa: BLE001
                failed += 1
                print(f"FAIL {name}")
                traceback.print_exc()
    print(f"\n{passed} passed, {failed} failed")
    raise SystemExit(1 if failed else 0)
