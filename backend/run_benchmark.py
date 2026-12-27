import argparse
import json
from pathlib import Path
import sys

BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.database import Base, SessionLocal, engine, ensure_audit_append_only_triggers  # noqa: E402
from app.services.evaluation_service import export_evaluation_csv, run_ab_comparison_experiment  # noqa: E402
from app.services.seed_service import seed_database  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description="Run reproducible A/B/C incident response benchmark.")
    parser.add_argument("--service", default="checkout-api", help="Target service name")
    parser.add_argument("--seed", type=int, default=42, help="Base random seed")
    parser.add_argument("--trials", type=int, default=2, help="Trials per scenario per mode")
    parser.add_argument("--out-dir", default="../evaluation/reports", help="Output directory for CSV/JSON")
    args = parser.parse_args()

    Base.metadata.create_all(bind=engine)
    ensure_audit_append_only_triggers()
    db = SessionLocal()
    try:
        seed_database(db)
        result = run_ab_comparison_experiment(db, service_name=args.service, seed=args.seed, trials=args.trials)
        out_dir = Path(args.out_dir).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        json_path = out_dir / f"benchmark_{result['experiment_id']}.json"
        csv_path = out_dir / f"benchmark_{result['experiment_id']}.csv"
        json_path.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
        csv_path.write_text(export_evaluation_csv(db), encoding="utf-8")
        print(f"Experiment {result['experiment_id']} completed.")
        print(f"JSON: {json_path}")
        print(f"CSV:  {csv_path}")
        for m_name, m_data in result.get("modes", {}).items():
            rca = m_data.get("root_cause_accuracy", {})
            top1 = m_data.get("top_1_accuracy", {})
            pol = m_data.get("policy_decision_accuracy", {})
            dec = m_data.get("decision_accuracy", {})
            rca_str = f"{rca.get('accuracy_percent')}% ({rca.get('numerator')}/{rca.get('denominator')}, n={rca.get('evaluated_trials')})" if rca.get("accuracy_percent") is not None else "N/A"
            top1_str = f"{top1.get('accuracy_percent')}% ({top1.get('numerator')}/{top1.get('denominator')}, n={top1.get('evaluated_trials')})" if top1.get("accuracy_percent") is not None else "N/A"
            pol_str = f"{pol.get('accuracy_percent')}% ({pol.get('numerator')}/{pol.get('denominator')}, n={pol.get('evaluated_trials')})" if pol.get("accuracy_percent") is not None else f"N/A ({pol.get('note')})"
            dec_str = f"{dec.get('accuracy_percent')}% ({dec.get('numerator')}/{dec.get('denominator')})" if dec.get("accuracy_percent") is not None else f"N/A ({dec.get('note')})"
            print(f"  {m_name} ({m_data.get('autonomy_level')}): RCA={rca_str}, Top-1={top1_str}, Policy={pol_str}, SafeRec={dec_str}")
    finally:
        db.close()


if __name__ == "__main__":
    main()
