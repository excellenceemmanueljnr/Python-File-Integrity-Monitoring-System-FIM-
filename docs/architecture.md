# Architecture

```text
┌────────────────────── Trust boundary: monitored host ──────────────────────┐
│                                                                            │
│  Filesystem ─┬─> Metadata collector ─┬─> Baseline capture ─> SQLite        │
│              │                       │                                     │
│              └─> Batch scanner ──────┤                                     │
│                  Watchdog handler ────┘                                     │
│                              │                                             │
│                         Comparator                                         │
│                    NEW / MISSING / MODIFIED                                │
│                permissions / owner / time / link                           │
│                              │                                             │
│                           Events                                           │
│                              │                                             │
│                  FIM-001..010 rules + risk                                 │
│                              │                                             │
│                           Alerts                                           │
│                    ┌─────────┼─────────┐                                   │
│              lifecycle CLI  reports   live console                         │
│                           JSON/CSV/HTML                                     │
└────────────────────────────────────────────────────────────────────────────┘
```

## Components

- **Configuration** safely parses YAML into validated Pydantic models. It
  controls roots, exclusions, algorithms, database location, and rule options.
- **Path validator** resolves traversal and symlink targets against explicit
  allowed roots. A preservation mode returns the link path only after validating
  its resolved target, enabling safe `lstat`.
- **Hasher** streams fixed-size chunks into SHA-256 or optional SHA-512 and
  rejects symlinks, non-files, read failures, and oversized or growing files.
- **Metadata collector** uses `lstat`, records ownership/mode/timestamps, and
  never silently substitutes a symlink target for the link entry.
- **Baseline engine** walks without following directory symlinks, applies
  exclusions and size limits, then transactionally replaces the trusted rows.
- **SQLite storage** uses parameterized SQLAlchemy/SQLModel operations and
  restricts the database to owner read/write.
- **Comparator** uses size and mtime as a fast path. It hashes when either
  differs; the digest, not the timestamp, decides content modification.
- **Detection pipeline** converts raw events into named, independently testable
  rules and deterministic heuristic risk scores.
- **Alert lifecycle** deduplicates unresolved file/rule pairs and audit-logs
  analyst transitions.
- **Reporter** derives all formats from one dataset. CSV neutralizes spreadsheet
  formula prefixes and Jinja renders with autoescaping.
- **Monitor** debounces Watchdog events and reuses comparator, rules, scoring,
  persistence, and deduplication rather than maintaining a second detector.

## Boundaries

The baseline ceremony, application install, runtime identity, and Python/kernel
interfaces are trusted. Monitored filenames, paths, file contents, symlink
targets, evidence, and report fields are untrusted. SQLite is local evidence,
not tamper-proof storage. See the full [threat model](threat-model.md).
