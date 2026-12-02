"""Evaluate defensive flow-based detection on labeled CICIDS2017 data."""
import argparse
import json
from pathlib import Path
import pandas as pd

RULES = {"FTP": (21, "FTP-Patator", 5), "SSH": (22, "SSH-Patator", 10)}
COLUMNS = ["Destination Port", "Flow Duration", "Total Fwd Packets", "Label"]


def load_flows(path):
    df = pd.read_csv(path, low_memory=False)
    df.columns = df.columns.str.strip()
    missing = set(COLUMNS) - set(df.columns)
    if missing:
        raise ValueError(f"Missing columns: {sorted(missing)}")
    for col in COLUMNS[:-1]:
        df[col] = pd.to_numeric(df[col], errors="coerce")
    df["Label"] = df["Label"].str.strip()
    return df


def metrics(actual, predicted):
    tp = int((actual & predicted).sum())
    fp = int((~actual & predicted).sum())
    fn = int((actual & ~predicted).sum())
    tn = int((~actual & ~predicted).sum())
    def ratio(a, b):
        return a / b if b else None
    return dict(tp=tp, fp=fp, fn=fn, tn=tn,
                precision=ratio(tp, tp+fp), recall=ratio(tp, tp+fn),
                fpr=ratio(fp, fp+tn), f1=ratio(2*tp, 2*tp+fp+fn))


def evaluate(df):
    results = {}
    for service, (port, label, packets) in RULES.items():
        subset = df.loc[(df["Destination Port"] == port) &
                        df["Label"].isin(["BENIGN", label])]
        valid = subset[["Flow Duration", "Total Fwd Packets"]].notna().all(axis=1)
        valid &= (subset["Flow Duration"] >= 0) & (subset["Total Fwd Packets"] >= 0)
        valid &= (subset["Flow Duration"] < float("inf")) & (subset["Total Fwd Packets"] < float("inf"))
        scored = subset.loc[valid]
        actual = scored["Label"].eq(label)
        predicted = scored["Flow Duration"].gt(1_000_000) & scored["Total Fwd Packets"].ge(packets)
        results[service] = {**metrics(actual, predicted),
                            "excluded_invalid": int((~valid).sum()),
                            "evaluated": len(scored)}
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path)
    parser.add_argument("--output", type=Path, default=Path("results.json"))
    args = parser.parse_args()
    results = evaluate(load_flows(args.csv))
    args.output.write_text(json.dumps(results, indent=2) + "\n")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
