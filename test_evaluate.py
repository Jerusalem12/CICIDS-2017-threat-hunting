import unittest
import pandas as pd
from evaluate import evaluate, metrics

class DetectionTests(unittest.TestCase):
    def test_confusion_matrix(self):
        actual = pd.Series([True, True, False, False])
        predicted = pd.Series([True, False, True, False])
        result = metrics(actual, predicted)
        self.assertEqual([result[k] for k in ("tp","fp","fn","tn")], [1,1,1,1])
        self.assertEqual(result["f1"], 0.5)

    def test_service_scoping_and_invalid_rows(self):
        data = pd.DataFrame([
            [21, 2_000_000, 5, "FTP-Patator"],
            [21, 1_000_000, 5, "FTP-Patator"],
            [21, 2_000_000, 5, "BENIGN"],
            [21, 100, 1, "BENIGN"],
            [21, float("inf"), 5, "BENIGN"],
            [80, 2_000_000, 5, "FTP-Patator"],
            [22, 2_000_000, 10, "SSH-Patator"],
        ], columns=["Destination Port","Flow Duration","Total Fwd Packets","Label"])
        result = evaluate(data)
        self.assertEqual(result["FTP"]["evaluated"], 4)
        self.assertEqual(result["FTP"]["excluded_invalid"], 1)
        self.assertEqual(result["FTP"]["tp"], 1)
        self.assertEqual(result["FTP"]["fn"], 1)
        self.assertEqual(result["SSH"]["tp"], 1)
        self.assertIsNone(result["SSH"]["fpr"])

if __name__ == "__main__":
    unittest.main()
