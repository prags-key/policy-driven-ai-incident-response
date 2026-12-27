# Security Policy & Controls

- **Authentication:** JWT bearer tokens (`HS256`) with bcrypt-hashed passwords.
- **Authorization (RBAC):** `ADMIN`, `SRE-LEAD`, `SRE`, `VIEWER`, `AUTO`.
- **Execution Governance:** Single-use HMAC-signed decision tokens bound to `(incident_id, action_id, params, policy_version, decision)` with JTI replay prevention.
- **Secret Handling:** Never commit `.env` or API keys; `redact_sensitive_text()` strips tokens, passwords, and emails from logs.
- **Audit Integrity:** SHA-256 hash chaining + SQLite `BEFORE UPDATE` / `BEFORE DELETE` triggers (`GET /audit/verify`).

See [SECURITY_AUDIT_REPORT.md](file:///C:/Users/admin/.gemini/antigravity/scratch/ai-incident-response/SECURITY_AUDIT_REPORT.md) for test evidence and threat-model boundaries.
