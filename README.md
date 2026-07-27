# Python File Integrity Monitor

[![Security and Quality](https://github.com/OWNER/python-file-integrity-monitor/actions/workflows/security.yml/badge.svg)](https://github.com/OWNER/python-file-integrity-monitor/actions/workflows/security.yml)

> Replace `OWNER` after publishing the repository to GitHub.

## Project Overview

Python File Integrity Monitor (FIM) creates a trusted cryptographic snapshot of
a directory, detects later content and metadata changes, applies ten transparent
detection rules, manages alert lifecycles, watches files in real time, and
exports evidence as JSON, injection-safe CSV, or autoescaped HTML.

## The Security Problem

Unauthorized file changes can indicate persistence, destructive activity,
configuration drift, web-shell deployment, privilege escalation, or
anti-forensics. File integrity monitoring supports controls referenced by
frameworks such as PCI DSS and CIS Benchmarks, but this project does not claim
certification or compliance by itself.

## Features

- Chunked SHA-256/SHA-512 hashing with file-size limits
- Symlink-aware metadata capture and centralized path containment
- Owner-only SQLite baseline storage and audited baseline updates
- Seven change classifications with unchanged-file hash fast path
- FIM-001 through FIM-010 rules and explainable heuristic risk scores
- Alert deduplication, filtering, investigation, resolution, and false positives
- JSON, formula-safe CSV, and XSS-resistant HTML reporting
- Debounced Watchdog real-time monitoring
- Ruff, strict Mypy, Bandit, pip-audit, pytest, and GitHub Actions gates

## Architecture

```text
filesystem
    │
    ├── baseline capture ──> SQLite trusted snapshot
    │
    └── batch scan / Watchdog
              │
         comparator
              │
          raw events
              │
       rules + risk score
              │
           alerts ──> lifecycle CLI ──> JSON / CSV / HTML
```

See [docs/architecture.md](docs/architecture.md) for responsibilities and trust
boundaries.

## Installation

```bash
git clone https://github.com/OWNER/python-file-integrity-monitor.git
cd python-file-integrity-monitor
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade "pip>=26.1.2"
pip install -e ".[dev]"
fim --help
```

## Usage

```bash
# Create or deliberately update a trusted baseline
fim baseline create ./sample-data
fim baseline update ./sample-data --reason "Approved release 1.1"

# Compare with the baseline; exit 0 means clean, exit 1 means changes
fim scan ./sample-data

# Monitor paths listed in config/default.yml
fim monitor

# Generate one or every report format
fim report --format all

# Triage alerts
fim alerts list --severity Critical
fim alerts show 1
fim alerts investigate 1
fim alerts resolve 1 --note "Authorized deployment confirmed"
fim alerts false-positive 2 --note "Expected package-manager change"
```

Representative output:

```text
Scan complete — 4 changes detected
MODIFIED            1
MISSING             1
NEW                 1
PERMISSIONS_CHANGED 1
Scan ID: 8f3a2b91
```

All commands accept a global config before the command, for example
`fim --config ./lab.yml scan ./sample-data`. `--verbose` and `--quiet` are
available as global switches.

## Screenshots

Place terminal and HTML report captures in `screenshots/`. Suggested evidence:
`baseline-created.png`, `scan-alerts.png`, and `html-report.png`. The repository
keeps this section as a deliberate placeholder until captures are made on the
published environment.

## Detection Rules

| Rule | Name | Severity | Detects |
|---|---|---:|---|
| FIM-001 | Critical File Modification | High | Hash change on a critical pattern |
| FIM-002 | Critical File Deleted | Critical | Missing critical file |
| FIM-003 | New Executable Created | High | New configured executable extension |
| FIM-004 | Permission Escalation | High | World-write or newly added SUID |
| FIM-005 | Ownership Change | Medium/High | Owner/group change; High for root |
| FIM-006 | Web Root Modification | High | Any change beneath a configured web root |
| FIM-007 | Suspicious Hidden File | Medium | Hidden or suspicious-pattern new file |
| FIM-008 | Bulk File Modification | High | Threshold exceeded in one time window |
| FIM-009 | Baseline Database Modification | Critical | Unauthorized baseline DB change |
| FIM-010 | Log File Tampering | High | Modified, missing, or truncated log |

Full analyst guidance is in
[docs/detection-rules.md](docs/detection-rules.md).

## Security Considerations

Paths are treated as untrusted, directory symlinks are not followed, hashing is
bounded and streamed, YAML uses `safe_load`, SQLite is `0600`, CSV formulas are
neutralized, and HTML is autoescaped. See
[docs/threat-model.md](docs/threat-model.md).

## Testing

```bash
pytest -v --cov=fim --cov-report=term-missing
ruff check src/ tests/
mypy src/
bandit -r src/ -ll
pip-audit --skip-editable
```

The final local sprint run passed 68 tests with 89% total line coverage, zero
Ruff/Mypy/Bandit findings, and no known dependency vulnerabilities.

## Threat Model

The tool assumes a trustworthy initial baseline and runtime account. Monitored
files, names, symlinks, and evidence are untrusted. A root attacker can disable
or replace the monitor; details are documented in
[docs/threat-model.md](docs/threat-model.md).

## Limitations

- Single-host design; no distributed agent or central manager
- SQLite audit data is not append-only or remotely anchored
- Heuristic risk scoring is not ML and is not a compromise probability
- Scheduled scans have gaps; real-time monitoring reduces but cannot erase races
- A root-level compromise can tamper with or stop the monitor
- No kernel-backed tamper prevention or automatic remediation

## Future Improvements

- Signed, remotely anchored baselines and audit logs
- Multi-host collector and authenticated central management
- Platform-specific Windows ACL and macOS metadata enrichment
- Native notification integrations and SIEM export
- Package-manager/deployment maintenance windows
- Content-defined hashing and parallel scanning for very large estates

## Ethical Use

Use this tool only on systems you own or are explicitly authorized to monitor.
Do not deploy it against another person’s systems without clear permission.

## License

MIT—see [LICENSE](LICENSE).
