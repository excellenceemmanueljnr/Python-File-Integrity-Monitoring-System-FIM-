# Threat Model

## Trust boundaries

FIM trusts its installed Python environment, configuration supplied by an
authorized operator, the initial baseline ceremony, and the account running the
process. Files beneath monitored roots are untrusted input. Paths, names,
symlink targets, YAML, alert evidence, and report fields are validated,
contained, safely parsed, parameterized through SQLAlchemy, or output-escaped.

The SQLite database is owner-only (`0600`). Baseline updates require a reason
and are audit-logged. Recursive walks do not follow directory symlinks. File
hashing is chunked and bounded by the configured maximum size.

## Attacker capabilities and limitations

An attacker with write access to monitored files can make changes between
scheduled scans and revert them before the next scan. Real-time monitoring
narrows but cannot eliminate that race. An attacker with the FIM account's
privileges may modify both data and the local database. A root-level attacker
can stop or replace the process, alter the clock, tamper with Python or kernel
interfaces, and bypass this single-host control entirely.

The audit log is not append-only or remotely anchored. Risk scoring is a
documented heuristic, not ML and not a probability of compromise. This tool
provides detection evidence; it does not claim tamper-proof storage,
certification, prevention, or protection against a fully compromised host.

## Tool findings

- Bandit: no high/medium findings are accepted.
- Ruff and Mypy: no suppressions are accepted without a local explanation.
- pip-audit: dependency findings must be remediated by updating constraints;
  environment-level packages outside this project are not in scope.
