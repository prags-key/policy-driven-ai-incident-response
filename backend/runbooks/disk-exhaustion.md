# Disk Exhaustion & Log Write Failure Runbook

Symptoms: Disk usage > 90%, IOException 'No space left on device', failed audit or log flushes.

Remediation: Run rotate_logs (retention_days=3) first; if still above threshold, run free_disk on /tmp.
