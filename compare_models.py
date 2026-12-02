"""Compare fixed flow rules and a learned defensive classifier on held-out flows."""
import argparse
import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupShuffleSplit

from evaluate import RULES, metrics

FEATURES = ["Flow Duration", "Total Fwd Packets", "Total Backward Packets",
            "Total Length of Fwd Packets", "Total Length of Bwd Packets",
            "Flow Packets/s", "Flow Bytes/s", "SYN Flag Count",
            "ACK Flag Count", "RST Flag Count"]


def compare(frame):
    frame = frame.copy()
    frame.columns = frame.columns.str.strip()
    required = set(FEATURES + ["Destination Port", "Label"])
    if required - set(frame.columns):
        raise ValueError(f"Missing columns: {sorted(required - set(frame.columns))}")
    frame["Label"] = frame["Label"].str.strip()
    for column in FEATURES + ["Destination Port"]:
        frame[column] = pd.to_numeric(frame[column], errors="coerce")
    frame[FEATURES] = frame[FEATURES].replace([np.inf, -np.inf], np.nan)
    frame[FEATURES] = frame[FEATURES].where(frame[FEATURES] >= 0)
    report = {}
    for service, (port, label, packets) in RULES.items():
        rows = frame.loc[(frame["Destination Port"] == port) &
                         frame["Label"].isin(["BENIGN", label])].copy()
        clean = rows.dropna(subset=FEATURES).reset_index(drop=True)
        x = clean[FEATURES]
        y = clean["Label"].eq(label)
        # Identical selected feature vectors never cross the train/test boundary.
        groups = pd.util.hash_pandas_object(x, index=False)
        splitter = GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=42)
        train, test = next(splitter.split(x, y, groups))
        if y.iloc[train].nunique() != 2 or y.iloc[test].nunique() != 2:
            raise ValueError(f"{service}: both classes required in train and test")
        model = RandomForestClassifier(n_estimators=100, max_depth=8,
                                       min_samples_leaf=5, class_weight="balanced",
                                       random_state=42, n_jobs=2)
        model.fit(x.iloc[train], y.iloc[train])
        heldout = x.iloc[test]
        truth = y.iloc[test].reset_index(drop=True)
        fixed = ((heldout["Flow Duration"] > 1_000_000) &
                 (heldout["Total Fwd Packets"] >= packets)).reset_index(drop=True)
        learned = pd.Series(model.predict(heldout), dtype=bool)
        report[service] = {
            "train_rows": len(train), "test_rows": len(test),
            "excluded_invalid": len(rows) - len(clean),
            "shared_feature_groups": len(set(groups.iloc[train]) & set(groups.iloc[test])),
            "test_attack_rows": int(truth.sum()),
            "fixed_rule": metrics(truth, fixed),
            "random_forest": metrics(truth, learned),
            "feature_importance": dict(zip(FEATURES, model.feature_importances_.tolist()))
        }
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path)
    parser.add_argument("--output", type=Path, default=Path("comparison.json"))
    args = parser.parse_args()
    frame = pd.read_csv(args.csv, low_memory=False)
    with args.csv.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    report = {"dataset_sha256": digest, "rows": len(frame), "seed": 42,
              "services": compare(frame)}
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
