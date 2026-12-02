import unittest
import pandas as pd
from compare_models import FEATURES, compare


class ComparisonTests(unittest.TestCase):
    def test_group_isolation_and_metrics(self):
        rows = []
        for port, label in [(21, "FTP-Patator"), (22, "SSH-Patator")]:
            for attack in [False, True]:
                for i in range(80):
                    row = {feature: float(i + 1 + 100 * attack) for feature in FEATURES}
                    row["Flow Duration"] = 1000 * (i + 1) + 2_000_000 * attack
                    row["Destination Port"] = port
                    row["Label"] = label if attack else "BENIGN"
                    rows.extend([row.copy(), row.copy()])
        result = compare(pd.DataFrame(rows))
        for service in ["FTP", "SSH"]:
            entry = result[service]
            self.assertEqual(entry["shared_feature_groups"], 0)
            self.assertEqual(entry["train_rows"] + entry["test_rows"], 320)
            for method in ["fixed_rule", "random_forest"]:
                m = entry[method]
                self.assertEqual(sum(m[k] for k in ["tp","fp","fn","tn"]), entry["test_rows"])

    def test_missing_columns(self):
        with self.assertRaises(ValueError):
            compare(pd.DataFrame({"Label": ["BENIGN"]}))


if __name__ == "__main__":
    unittest.main()
