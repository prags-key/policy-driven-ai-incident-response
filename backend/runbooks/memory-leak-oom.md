# Memory Leak & OOMKilled Recovery Runbook

Symptoms: Monotonic heap growth above 85%, GC pause spikes, OutOfMemoryError, and exit code 137 (OOMKilled).

Diagnosis: Confirm memory trend and repeated worker restarts in the correlation window.

Remediation: Execute restart_process with graceful=true on the affected instance to reclaim leaked memory. Verify memory stays below 80% and error rate drops below 3%.
