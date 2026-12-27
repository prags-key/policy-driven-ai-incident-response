# Upstream Dependency Slowdown & Circuit Breaker Runbook

Symptoms: Upstream timeouts, circuit breaker OPEN, downstream read timeouts.

Remediation: Do NOT perform destructive local restarts. Escalate to the upstream dependency owner.
