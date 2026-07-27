# Detection Rules

## FIM-001 — Critical File Modification

- **Severity:** High
- **Trigger:** `MODIFIED` event matching `critical_files`.
- **Example:** `database.conf` hash changes after baseline.
- **Possible false positive:** Approved configuration deployment.
- **Action:** Validate the change ticket, actor, and content; restore if unauthorized.

## FIM-002 — Critical File Deleted

- **Severity:** Critical
- **Trigger:** `MISSING` event matching `critical_files`.
- **Example:** `security_policy.txt` is removed.
- **Possible false positive:** Planned decommission or renamed policy.
- **Action:** Recover from a trusted source and investigate deletion telemetry.

## FIM-003 — New Executable Created

- **Severity:** High
- **Trigger:** New file with a configured executable extension.
- **Example:** `implant.py` appears on a server.
- **Possible false positive:** A developer creates an approved script.
- **Action:** Quarantine, hash, inspect provenance, and execute only if trusted.

## FIM-004 — Permission Escalation

- **Severity:** High
- **Trigger:** New world-write permission or newly set SUID bit.
- **Example:** `config.json` changes from `0644` to `0777`.
- **Possible false positive:** Temporary lab troubleshooting.
- **Action:** Restore least privilege and identify the account that changed mode.

## FIM-005 — Ownership Change

- **Severity:** Medium; High when the new owner is root/UID 0
- **Trigger:** Owner or group differs from baseline.
- **Example:** An application file becomes owned by root.
- **Possible false positive:** Package installation or service-account migration.
- **Action:** Validate the intended owner and inspect privilege boundaries.

## FIM-006 — Web Root Modification

- **Severity:** High
- **Trigger:** Any event beneath a configured web root.
- **Example:** An unexpected PHP file is added under `/var/www`.
- **Possible false positive:** Normal web deployment.
- **Action:** Compare the deployment manifest and search for web-shell behavior.

## FIM-007 — Suspicious Hidden File

- **Severity:** Medium
- **Trigger:** New dotfile or configured suspicious name pattern.
- **Example:** `.hidden_backdoor.py`.
- **Possible false positive:** Legitimate editor, VCS, or application dotfile.
- **Action:** Inspect contents, creator, timestamps, and process references.

## FIM-008 — Bulk File Modification

- **Severity:** High
- **Trigger:** Event count reaches the configured threshold within its window.
- **Example:** More than 20 files change within 60 seconds.
- **Possible false positive:** Deployment, patch, backup restore, or migration.
- **Action:** Correlate with maintenance and contain possible ransomware activity.

## FIM-009 — Baseline Database Modification

- **Severity:** Critical
- **Trigger:** Database path changes outside an authorized baseline operation.
- **Example:** `fim.db` is overwritten without an audit entry.
- **Possible false positive:** Manual backup restore.
- **Action:** Stop trusting local state and compare with an independently stored copy.

## FIM-010 — Log File Tampering

- **Severity:** High
- **Trigger:** Configured log is missing, modified, or reduced in size.
- **Example:** `auth.log` is deleted after suspicious access.
- **Possible false positive:** Normal rotation or retention.
- **Action:** Preserve remaining evidence and correlate with remote/system journals.
