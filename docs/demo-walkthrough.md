# Reproducible Attack Simulation

Run from a clean clone with the virtual environment activated.

## 1. Prepare an isolated lab copy and config

```bash
rm -rf /tmp/fim-safe-demo
cp -R sample-data /tmp/fim-safe-demo
cat > /tmp/fim-demo.yml <<'YAML'
database_path: /tmp/fim-demo.db
hash_algorithms: [sha256]
YAML
rm -f /tmp/fim-demo.db
```

These paths contain only disposable demo data. Do not substitute production
paths unless you are authorized to monitor them.

## 2. Create the trusted snapshot

```bash
fim --config /tmp/fim-demo.yml baseline create /tmp/fim-safe-demo
```

Expected stable fields:

```text
Baseline created
Files scanned 4
Files skipped 0
Database /tmp/fim-demo.db
```

Size and duration vary by platform.

## 3. Simulate four changes

```bash
printf '\nremote_access=true\n' >> /tmp/fim-safe-demo/database.conf
rm /tmp/fim-safe-demo/security_policy.txt
printf "print('lab-only')\n" > /tmp/fim-safe-demo/.hidden_backdoor.py
chmod 777 /tmp/fim-safe-demo/config.json
```

## 4. Scan

```bash
set +e
fim --config /tmp/fim-demo.yml scan /tmp/fim-safe-demo
scan_status=$?
set -e
test "$scan_status" -eq 1
```

Expected classifications:

```text
Scan complete — 4 changes detected
MISSING             1
MODIFIED            1
NEW                 1
PERMISSIONS_CHANGED 1
```

The new hidden Python file can legitimately match both FIM-003 and FIM-007;
alerts are rule matches, so alert count can exceed raw event count.

## 5. Generate and inspect reports

```bash
rm -rf /tmp/fim-demo-reports
fim --config /tmp/fim-demo.yml report --format all \
  --output-dir /tmp/fim-demo-reports
find /tmp/fim-demo-reports -type f -size +0c | sort
fim --config /tmp/fim-demo.yml alerts list
```

Exactly one non-empty `.json`, `.csv`, and `.html` report should exist.

## 6. Clean up

```bash
rm -rf /tmp/fim-safe-demo /tmp/fim-demo-reports
rm -f /tmp/fim-demo.db /tmp/fim-demo.yml
```
