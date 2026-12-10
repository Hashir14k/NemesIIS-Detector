# NemesIIS Detector — CVE-2026-142748

A **read-only** detection toolkit for **CVE-2026-142748 ("NemesIIS")**, an
unauthenticated remote code execution vulnerability (code injection in
ASP.NET on the .NET Framework, reachable through IIS; CVSSv3 **9.8**).

Organizations can clone this repo and run it against **their own** assets to
answer one question: *is this host exposed to NemesIIS, and do my logs show
signs of the scanning reported in the wild?*

> **This tool does not exploit the vulnerability.** For this CVE a single
> crafted HTTP request achieves code execution, so there is no "safe" active
> probe of the vulnerable code path — any such probe would be an attack.
> Instead, this toolkit detects exposure the way vendor advisories
> recommend: by **checking installed .NET Framework build numbers against the
> patched builds**, and by **triaging IIS logs** for reported probe
> indicators. It sends nothing to any server.

---

## What it checks

| Component | What it does | How |
|-----------|--------------|-----|
| `host`  | Reads installed .NET Framework build numbers and compares them to the 2026-12-08 patched builds | Live Windows registry, or an offline JSON snapshot |
| `logs`  | Flags IIS access-log requests matching reported in-the-wild probe paths (`/default.aspx`) for analyst review | W3C IIS log parsing |
| `check` | Evaluates a single version string offline | Lookup only |

Verdicts: `AFFECTED`, `PATCHED`, `NEEDS_REVIEW` (OS-dependent fixed build —
confirm manually), `NOT_APPLICABLE` (.NET Core / .NET 5+ are not affected).

---

## Authorized use only

Run this **only** against systems you own or are explicitly authorized to
assess. It is read-only and non-destructive, but scanning and log collection
on systems you do not control may still be unlawful. You are responsible for
having permission. See [`SECURITY.md`](SECURITY.md).

---

## Install

```bash
git clone https://github.com/<your-org>/nemesiis-detector.git
cd nemesiis-detector
pip install -e .          # installs the `nemesiis-detect` command
# or run without installing:
python -m nemesiis_detector --help
```

No third-party dependencies — standard library only. Python 3.8+.

---

## Usage

### 1. Assess a host directly (run on the Windows host)

```bash
nemesiis-detect host
nemesiis-detect host --json          # machine-readable
```

### 2. Assess offline from a snapshot

Collect a read-only snapshot on each Windows host (PowerShell):

```powershell
.\collect_snapshot.ps1 -OutFile .\WEB01.json
```

Then evaluate it from any machine (handy for a central analysis box or CI):

```bash
nemesiis-detect host --snapshot WEB01.json
```

Snapshot format is documented in [`examples/snapshot.example.json`](examples/snapshot.example.json).

### 3. Triage IIS logs

```bash
nemesiis-detect logs "C:\inetpub\logs\LogFiles\W3SVC1"
nemesiis-detect logs /var/log/iis/*.log --json
```

A hit is a **candidate for review, not proof of compromise.** Correlate
source IPs, response codes, and timing against your baseline.

### Exit codes (for automation)

| Code | Meaning |
|------|---------|
| `0` | No affected build / no log hits |
| `1` | `AFFECTED` build found, or log hits present |
| `2` | Usage / input error |

---

## Affected versions & fixed builds

Fixes released **2026-12-08**. **Reboot after patching.** .NET Core and
.NET 5+ are **not** affected; the flaw is in the .NET Framework runtime
compilation pipeline used by ASP.NET on IIS.

| .NET Framework | Fixed build |
|----------------|-------------|
| 4.8.1 | `4.8.9366.0` (`4.8.10011.0` on Windows 11 26H2) |
| 4.8 | `4.8.4813.0` |
| 4.6.2 / 4.7 / 4.7.1 / 4.7.2 | `4.7.4152.0` |
| 3.5 | `2.0.50727.8990` / `.9077` / `.9192` (varies by OS) |

> The fixed-build table lives in one place —
> [`nemesiis_detector/versions.py`](nemesiis_detector/versions.py) — so it is
> easy to update if Microsoft revises its advisory. **Always confirm against
> Microsoft's official advisory for CVE-2026-142748**, which is the
> authoritative source; this repo is a convenience, not a substitute.

### Interim mitigation

Where patching must wait, one publicly suggested interim mitigation is to set
`Switch.System.IO.UseLegacyPathHandling` to `false` in the application
configuration. Treat any workaround as temporary — **patch and reboot** as
soon as you can, and validate the mitigation in a test environment first.

---

## How to extend it

- **New IoCs:** add probe paths to `PROBE_PATHS` in `log_scan.py`.
- **Revised builds:** edit the `FIXED_BUILDS` table in `versions.py`.
- **Remote collection at scale:** run `collect_snapshot.ps1` via your existing
  config-management / remote-exec tooling and evaluate the snapshots centrally.

---

## Tests

```bash
python tests/test_versions.py      # no pytest needed
# or: pytest
```

---

## Disclaimer

Provided "as is", without warranty. A `PATCHED` / clean result is **not** a
guarantee of safety: build tables can change, hosts can be misconfigured, and
log triage only surfaces known indicators. Use this alongside your vulnerability
scanner, EDR, and Microsoft's advisory — not instead of them.

Licensed under the MIT License — see [`LICENSE`](LICENSE).
