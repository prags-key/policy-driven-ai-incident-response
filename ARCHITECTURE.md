# System Architecture

## Overview
AegisAI implements a policy-governed autonomous incident response pipeline separating **observation & diagnosis** (LLM/RAG) from **authorization** (Policy Engine) and **execution** (Governed Remediation Adapter).

## End-to-End Workflow
```text
Prometheus / Node Exporter / cAdvisor / ELK
                 │
                 ▼
      Evidence Collection Agent (k-hop topology, Δ window, redaction, LIVE/SIMULATED/UNAVAILABLE)
                 │
                 ▼
       Runbook Retrieval Engine (128-dim cosine similarity top-r)
                 │
                 ▼
        LLM Diagnosis Agent (OpenAI / Gemini / Deterministic Mock, T=0, Groundedness Check)
                 │
                 ▼
          Policy Engine (ρ(a) risk formula + Φ_deny hard constraints + L0–L4 autonomy)
        ┌────────┼────────┐
      AUTO     HUMAN     DENY
        │        │        │
        │    Approval     │
        │   (SRE/Lead)    │
        └────────┼────────┘
                 ▼
     Governed Remediation Engine (Single-use signed JWT token + prior-state snapshot + simulation adapter)
                 │
                 ▼
       Verification Engine (Warm-up Tw + Window Tv -> PASS / FAILED / INCONCLUSIVE)
        ┌────────┼────────┐
      PASS    FAILED   INCONCLUSIVE
        │        │        │
    RESOLVED  Rollback  ESCALATED
        │        │        │
        └────────┴────────┘
                 ▼
     SHA-256 Hash-Chained Audit Trail (Append-only SQLite + UPDATE/DELETE triggers)
```

## Key Architectural Boundaries
- The LLM never holds execution credentials or shell access.
- `L0` (`OBSERVE`), `L1` (`SHADOW`), and `L2` (`RECOMMEND`) cannot execute remediation or issue executable decision tokens.
- `Verification` distinguishes `PASS`, `FAILED` (triggers automatic state-verified rollback), and `INCONCLUSIVE` (escalates without false rollback).
