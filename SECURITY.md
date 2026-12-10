# Security & Authorized Use

## Scope of this tool

This toolkit is **defensive and read-only**. It:

- reads local .NET Framework build numbers from the registry (or an offline
  snapshot you provide);
- parses IIS access logs you supply;
- compares findings against published patched builds and reported indicators.

It does **not**:

- send any request to a target web server or service;
- contain, generate, or transmit any exploit payload;
- modify, disable, or reconfigure anything on the host.

## Authorized use

Only run this against systems you own or have **explicit, documented
authorization** to assess. Even read-only assessment and log collection on
systems you do not control may violate law or policy. You are solely
responsible for ensuring you have permission.

## Reporting an issue in this tool

If you find a bug or a false result in the detector itself, open an issue (or
email the maintainer listed in the repo). Please do **not** include real
customer hostnames, IPs, or log contents in public issues.

## Authoritative sources

Microsoft's official advisory for CVE-2026-142748 is the authoritative source
for affected products, fixed builds, and mitigations. Vendor scanners
(Tenable/Nessus, Rapid7, Qualys, etc.) and CISA KEV status should be consulted
alongside this tool. This repository is a convenience aid, not a substitute
for those sources or for a full vulnerability-management program.
