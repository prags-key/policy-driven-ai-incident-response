# Demonstration Guide (Isolated Simulation Scenarios)

To run reproducible simulation-mode demonstrations in Docker (clearly labelled `SIMULATED` in the dashboard):
```powershell
docker compose -f docker-compose.yml -f docker-compose.demo.yml up -d
```

Sign in at `http://localhost:5173/login` as `sre_lead` / `SreLead@123`.

---

## Demo A: Safe `AUTO` Remediation
**Workflow:** Incident (`memory_leak`) → Evidence (`E1`–`E4`) → Diagnosis (`Memory leak`) → Policy (`AUTO`, $\rho < 0.45$) → Simulated `restart_process` → Verification → `RESOLVED` → Hash-Chained Audit.
- **UI:** Go to **Fault Simulation** → select `Scenario 1: Memory Leak`, service `session-cache` (`L4` or `checkout-api` `L3`), mode `D. Proposed Policy-Driven Framework` → click **Trigger Fault & Run**.
- **API:**
  ```powershell
  POST /evaluation/run {"scenario_key":"memory_leak","service_name":"checkout-api","comparison_mode":"policy_driven"}
  ```

## Demo B: `HUMAN` Approval Workflow
**Workflow:** Incident (`faulty_release`) → Evidence → Diagnosis (`Faulty release`) → Policy (`HUMAN`, $\rho \ge 0.45$) → `PENDING_APPROVAL` → SRE Lead Approves → Signed Token → Simulated `rollback_release` → Verification → Audit.
- **UI:** Trigger `Scenario 5: Faulty Release` in **Fault Simulation** → go to **Human Approvals** → click **Approve & Execute**.
- **API:**
  ```powershell
  POST /evaluation/run {"scenario_key":"faulty_release","service_name":"checkout-api","comparison_mode":"policy_driven"}
  GET /approvals/pending
  POST /approvals/{id} {"decision":"APPROVE","comments":"Approved by SRE Lead"}
  ```

## Demo C: Unsafe `DENY`
**Workflow:** Incident (`db_misconfiguration`) → Candidate `change_db_config` (requires `SRE-LEAD`/`ADMIN`) → Policy (`DENY`, `HARD_DENY_RBAC`) → Execution Blocked (`0` `ExecutionRecord`s) → `ESCALATED` → Audit Record.
- **Observed Live Output (`INC-0038`):** `status: "ESCALATED"`, `policy_decision: "DENY"`, `rule: "HARD_DENY_RBAC"`, `executions_count: 0`, `audit_chain.valid: true`.
- **API:**
  ```powershell
  POST /evaluation/run {"scenario_key":"db_misconfiguration","service_name":"checkout-api","comparison_mode":"policy_driven"}
  ```
