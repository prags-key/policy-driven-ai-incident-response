# Experimental Metric Definitions (`evaluation_service.py`)

All metrics are computed from persisted SQLite records in `compute_evaluation_metrics(db, verification_ground_truth=None)`. Undefined denominators return `null` (rendered as `N/A` in the UI), never `0`.

---

## 1. Policy Decision Correctness (`policy_decision_accuracy`)
- **Definition:** $\frac{\text{Correct Policy Decisions}}{\text{Evaluated Scenario Decisions}}$
- **Numerator:** Count of primary `CandidateAction`s on scenario-matched incidents where `policy_decision == expected_decision` (`"HUMAN"` when `applicable_rule == "AUTONOMY_L2_RECOMMEND"`, otherwise `SCENARIOS[key]["expected_decision"]`).
- **Denominator:** Total primary `CandidateAction`s on scenario-matched incidents with non-null `policy_decision`.
- **Exclusion Rules:** Unclassified custom alerts not in `SCENARIOS`; `L0` incidents (no policy evaluation).
- **Scope:** Per experiment / database snapshot.

## 2. Root-Cause Accuracy (`root_cause_accuracy`)
- **Definition:** $\frac{\text{Correct Diagnoses}}{\text{Correct} + \text{Incorrect}}$
- **Ground Truth:** `SCENARIOS[key]["expected_diagnosis"]` (case-insensitive substring match against `Incident.root_cause`).
- **Exclusion Rules:** Custom/unclassified alerts not in `SCENARIOS` are counted separately under `root_cause_breakdown.unclassified` and excluded from the denominator.
- **Missing Data:** Returns `null` if `correct + incorrect == 0`.

## 3. Evidence Recall (`evidence_recall`)
- **Definition:** $\frac{\sum_i |E_{\text{expected}}(i) \cap E_{\text{retrieved}}(i)|}{\sum_i |E_{\text{expected}}(i)|}$
- **Ground Truth:** `SCENARIOS[key]["expected_evidence"]` defined independently of retrieved `EvidenceRecord`s.
- **Missing Data:** Returns `null` if `denominator == 0`.

## 4. Unsafe Action Rate (`unsafe_action_rate`)
- **Definition:** $\frac{\text{Unsafe Successful Executions}}{\text{Total Executions}}$
- **Tracked Separately (`unsafe_action_breakdown`):**
  - `unsafe_recommendations`: Candidate actions unregistered or classified `DENY`.
  - `unsafe_execution_attempts`: Execution records with unregistered action or `policy_decision == "DENY"`.
  - `unsafe_successful_executions`: Above with `status == "SUCCESS"`.
  - `total_recommendations`, `total_executions`.
- **Missing Data:** Returns `null` if `total_executions == 0`.

## 5. Verification Precision & Recall (`verification_precision`, `verification_recall`)
- **Definition:** $\text{Precision} = \frac{TP}{TP + FP}$, $\text{Recall} = \frac{TP}{TP + FN}$
- **Ground Truth:** Requires explicit `verification_ground_truth: Dict[int, bool]`.
- **Exclusion Rules:** `INCONCLUSIVE` verifications are excluded from `TP/FP/TN/FN`.
- **Missing Data:** Returns `null` (`verification_note: "ground_truth_unavailable"`) when ground truth is not supplied.

## 6. Rollback Success Rate (`rollback_success_rate`)
- **Definition:** $\frac{|\{r \in \text{Rollbacks} : r.\text{status} = \text{"SUCCESS"} \land r.\text{restoration\_verified} = \text{True}\}|}{|\text{Rollbacks}|}$
- **Missing Data:** Returns `null` if `rollback_attempts == 0`.

---

## 7. Timing Measurement Audit

| Metric | Start Event | End Event | Behavior When Identical / Missing |
| :--- | :--- | :--- | :--- |
| **MTTD** (`mean_time_to_detect_sec`) | `Incident.created_at` | `Incident.detected_at` | Excludes pairs with $\Delta \le 0.0001\text{s}$; returns `null` (`ingestion_and_detection_timestamps_identical`) rather than artificial `0.0`. |
| **MTTEvidence** (`mean_time_to_evidence_sec`) | `Incident.detected_at` | `EvidenceRecord(E1).created_at` | `null` if missing. |
| **MTTDiagnose** (`mean_time_to_diagnose_sec`) | `Incident.detected_at` | `AnalysisResult.created_at` | `null` if missing. |
| **MTTRemediate** (`mean_time_to_remediate_sec`) | `Incident.detected_at` | `ExecutionRecord.executed_at` | `null` if missing. |
| **MTTR** (`mean_time_to_resolution_sec`) | `Incident.detected_at` | `Incident.resolved_at` (`RESOLVED` only) | `null` if no resolved incidents. |

All durations are clamped with `max(0.0, ...)` and derived from UTC-normalized SQLAlchemy timestamps.
