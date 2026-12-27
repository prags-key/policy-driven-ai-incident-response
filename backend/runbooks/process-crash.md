# Crashed Process & Health Check Failure Runbook

Symptoms: SIGSEGV exit code 139, Connection refused on liveness probe, failed health checks.

Remediation: Restart the crashed worker process via restart_process and monitor availability >= 99%.
