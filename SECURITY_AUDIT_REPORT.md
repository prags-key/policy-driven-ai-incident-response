# Security Audit Report

**Scope:** Authentication, RBAC, Decision Tokens, Input Validation, Secret Redaction, and Audit Trail Integrity (base `3c91c54` + working tree).

## Verified Controls
1. **Password Hashing & JWT Auth:** Bcrypt password hashing (`backend/app/security/__init__.py`) and HS256 JWT access tokens.
2. **Role-Based Access Control (RBAC):** Enforced on all mutating endpoints (`ADMIN`, `SRE-LEAD`, `SRE`, `VIEWER`, `AUTO`). `test_rbac_end_to_end_enforcement` verifies `VIEWER` receives `403` on `/users` and `/alerts`, and `SRE` receives `403` on `/services/{name}/autonomy`.
3. **Single-Use Signed Decision Tokens:** HMAC-signed JWTs bound to `(incident_id, action_id, params, policy_version, decision)` with JTI replay prevention. `test_rollback_mismatch_paths_and_token_security` verifies expired (`403`), forged (`403`), wrong-action (`403`), wrong-incident (`403`), and replayed (`409`) tokens are all rejected with `0` `ExecutionRecord`s created.
4. **Prompt Injection & Non-Catalogue Action Prevention:** `validate_groundedness()` rejects unknown evidence IDs and unregistered actions; `evaluate_policy()` enforces `HARD_DENY_ALLOWLIST`, `HARD_DENY_RBAC`, and `HARD_DENY_BLAST_RADIUS`.
5. **Log Redaction:** `redact_sensitive_text()` strips bearer tokens, `api_key`/`token`/`secret`/`password` assignments, OpenAI keys (`sk-...`), and email addresses before storage or LLM submission.
6. **Append-Only Audit Trail:** SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers (`prevent_audit_logs_update`, `prevent_audit_logs_delete`) + `BEGIN IMMEDIATE` serialization + SHA-256 hash chaining verified via `GET /audit/verify`.

## Security Limitations (Disclosed)
- Unit and integration tests do not constitute formal penetration testing or security certification.
- SQLite triggers protect against application/SQL mutations, not privileged host administrators replacing the `.db` file on disk.
- JTI replay set `_CONSUMED_DECISION_JTIS` is in-memory (supplemented by unique DB constraint `ExecutionRecord.token_jti`).
