"""Train using explicit local CSV paths, leaving the testing split out of fitting."""
import argparse
from utils.brand import report_csv
import json
from detector.ml_detector import read_csv, train, evaluate, persist, fingerprint

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--training", required=True)
    parser.add_argument("--testing", required=True)
    parser.add_argument("--task", choices=["Binary","Attack category"], default="Binary")
    args = parser.parse_args()
    from pathlib import Path
    a,b = Path(args.training).read_bytes(),Path(args.testing).read_bytes()
    if fingerprint(a)==fingerprint(b):
        parser.error("Training and testing files must differ.")
    model = train(read_csv(a),args.task)
    metrics,results = evaluate(model,read_csv(b))
    metrics.update(training_sha256=fingerprint(a), testing_sha256=fingerprint(b))
    persist(model,metrics,results=results)
    Path("reports").mkdir(exist_ok=True)
    Path("reports/ml_predictions.csv").write_bytes(report_csv(results, "Predictions"))
    print(json.dumps(metrics,indent=2))
