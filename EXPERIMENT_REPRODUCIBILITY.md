# Experimental Reproducibility & A/B/C Methodology

## 1. Experiment Runner (`run_ab_comparison_experiment`)
Located in `backend/app/services/evaluation_service.py` and exposed via `POST /evaluation/compare?service_name=...&seed=...&trials=...`.

### Reproducibility Controls
- **Equivalent Initial Conditions:** Before every trial `(mode, trial_number, scenario)`, the target `Service` row is reset to its baseline `instance_count`, `health_status`, and `simulated_state`, and `autonomy_level` is set to the mode under test (`L0`, `L2`, or `L3`).
- **Deterministic Seeding:** Trial $t$, scenario index $i$ uses `seed + (t * 100) + i`.
- **Persisted Trial Metadata (`ExperimentRun` & `ExperimentTrial`):**
  - `experiment_id`, `trial_number`, `scenario_id`, `autonomy_mode`, `incident_id`
  - `initial_state` (captured *before* scenario injection: `service_name`, `instance_count`, `health_status`, `autonomy_mode`, `policy_version`, `simulated_state`), `seed`, `start_timestamp`, `detection_timestamp`, `diagnosis_timestamp`, `execution_timestamp`
  - `policy_decision`, `risk_score`, `human_intervention`, `verification_outcome`, `rollback_outcome`, `final_state`
  - `evidence_completeness`, `monitoring_source`, `llm_provider`, `llm_model`, `mttr_seconds`
- **Observed Unsafe-Action Metrics:** `unsafe_action_rate` in `run_ab_comparison_experiment()` is computed from actual `CandidateAction` and `ExecutionRecord` rows (`unsafe_successful_executions / total_executions`), returning `null` when `total_executions == 0` (e.g., `L0` and `L2`) while separately tracking `unsafe_recommendations` and `unsafe_execution_attempts`.
- **Statistical Summaries:** `_calc_stats()` computes `count`, `mean`, `median`, `std_dev`, `min`, `max`, and `ci_95_half_width` ($1.96 \cdot \sigma / \sqrt{n}$ for $n \ge 2$). Rates report `{numerator, denominator, rate}`.

---

## 2. Mode-Appropriate Evaluation Criteria

| Mode | Autonomy Level | Intended Behavior | Appropriate Evaluation Metrics |
| :--- | :--- | :--- | :--- |
| **A — Observe-Only** | `L0` | Collect evidence & diagnose; **never** evaluate policy or execute | Detection coverage, Root-cause accuracy, Evidence completeness, MTTDiagnose |
| **B — Recommend-Only** | `L2` | Diagnose, retrieve runbooks, evaluate policy & recommend; **never** execute autonomously or issue tokens | Recommendation precision, Policy assessment, Human escalation rate (`100%` non-autonomous) |
| **C — Governed Autonomy** | `L3` | Execute `AUTO` actions with verification & rollback; escalate `HUMAN` & block `DENY` | Policy correctness, Autonomous execution success, Unsafe action rate, Verification & Rollback success rates, MTTR |

Comparing `L0`, `L2`, and `L3` by resolution count alone is invalid because `L0` and `L2` are intentionally non-executing modes.

---

## 3. LLM & Mock-Provider Distinction
- `AnalysisResult.provider`, `AnalysisResult.model`, `ExperimentRun.llm_provider`, and `ExperimentRun.llm_model` record whether a result was produced by:
  - `mock` (`deterministic-mock-v1`)
  - `openai` (`OPENAI_MODEL`, `temperature=0.0`)
  - `gemini` (`GEMINI_MODEL`, `temperature=0.0`)
- All validation runs in this release used `mock` (`deterministic-mock-v1`). Mock and live LLM results are never combined in the same `ExperimentRun`.
- Every diagnosis output is validated by `validate_groundedness()` against actual `EvidenceRecord` IDs (`E1..E4`) and registered `RemediationAction` IDs.
