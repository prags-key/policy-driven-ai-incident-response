# CPU Saturation & Latency Spike Runbook

Symptoms: Sustained CPU utilization above 90%, thread pool queue saturation, and p95 latency > 500ms.

Diagnosis: Check CPU trend and request concurrency across replicas.

Remediation: Trigger scale_out with replicas=1 within policy blast-radius limits to distribute load.
