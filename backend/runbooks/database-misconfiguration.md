# Database Connection Pool Exhaustion Runbook

Symptoms: ConnectionPoolExhausted, remaining connection slots reserved, elevated query wait time.

Remediation: Increase max_pool_size via change_db_config with SRE-LEAD approval.
