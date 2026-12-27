# Faulty Release & Post-Deployment Regression Runbook

Symptoms: Sudden 5xx error spike and degraded canary health checks immediately following a new release.

Remediation: Execute rollback_release to previous-stable. Requires human SRE approval due to high blast radius.
