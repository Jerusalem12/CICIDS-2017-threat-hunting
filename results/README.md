# Experiment record

Dataset: Tuesday-WorkingHours.pcap_ISCX.csv (445,909 rows).

SHA-256: `52b8692ae8c7d2ed04671fe2b98335693c0a92c7ab157d8c8b534d6523080851`.

Environment: pandas 2.2.3, NumPy 2.3.5, scikit-learn 1.8.0. Seed: 42. Executed locally on the supplied original CSV using the published comparison algorithm. Four invalid rows excluded per service; zero shared selected feature groups. FTP test: 2,854 positive and 260 negative rows; SSH test: 1,726 positive and 599 negative rows.

The CSV records the observed confusion counts and metrics. The benchmark is a single capture day; the test split is grouped by selected feature vectors, not independent attack sessions. The raw dataset is deliberately not redistributed.
