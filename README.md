# SOC Threat Hunting | CICIDS2017

**Network security · Python · Splunk · Detection engineering**

A CodePath CYB102 team capstone investigating FTP and SSH brute-force traffic using labeled network flows. This portfolio documents the investigation and extends it with reproducible defensive analytics.

## Verified follow-up results

![Held-out comparison of recall and F1](assets/detection-comparison.svg)

| Service | Method | Precision | Recall | False-positive rate | F1 |
|---|---|---:|---:|---:|---:|
| FTP | Fixed rule | 99.92% | 41.94% | 0.38% | 59.08% |
| FTP | Random forest | 100.00% | 99.93% | 0.00% | 99.96% |
| SSH | Fixed rule | 75.63% | 51.80% | 48.08% | 61.49% |
| SSH | Random forest | 99.47% | 98.38% | 1.50% | 98.92% |

Both methods were evaluated on identical held-out records: 3,114 FTP flows and 2,325 SSH flows. No identical selected feature vectors were shared across training and test sets. See the [experiment record](results/README.md) and [machine-readable metrics](results/heldout_metrics.csv). These are within-capture benchmark results, not production performance.

## Results at a glance

| Traffic category | Flows |
|---|---:|
| Benign | 432,074 |
| FTP-Patator | 7,938 |
| SSH-Patator | 5,897 |
| **Total** | **445,909** |

The original notebook analyzed 79 columns. One FTP-labeled flow targeted port 80 and was outside the service-specific evaluation.

## Investigation workflow

```mermaid
flowchart LR
 A[Public CICIDS2017 CSV] --> B[Clean flow features]
 B --> C[Compare benign and attack flows]
 C --> D[Evaluate detection heuristics]
 D --> E[Analyze errors]
 E --> F[Recommend layered defenses]
```

## Original capstone findings

| Service | TP | FP | FN | TN | Precision | Recall | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| FTP | 3973 | 2 | 3964 | 1057 | 99.95% | 50.06% | 0.19% |
| SSH | 2960 | 992 | 2937 | 1144 | 74.90% | 50.20% | 46.44% |

These exploratory results were recorded in the original notebook, not independently reproduced here or measured on held-out data. Both rules missed roughly half the labeled service-specific attack flows. SSH also generated substantial false positives.

## Security implications

The investigation relates to MITRE ATT&CK [T1110 — Brute Force](https://attack.mitre.org/techniques/T1110/). Flow features alone cannot establish authentication success or identify an account. This CSV lacks source IP and timestamp fields needed for per-source time-window correlation.

Recommended controls include MFA where supported, SSH key authentication, restricted administrative access, disabling unnecessary FTP services, and correlation with authentication logs. The original team project also included Splunk dashboarding and Catalyst incident documentation; those artifacts are not included here.

## Reproduction

Obtain the Tuesday machine-learning CSV from the [CICIDS2017 dataset](https://www.unb.ca/cic/datasets/ids-2017.html). The dataset is not redistributed here.

### Run the follow-up evaluator

```bash
git clone https://github.com/Jerusalem12/cicids2017-threat-hunting.git
cd cicids2017-threat-hunting
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python evaluate.py /path/to/Tuesday-WorkingHours.pcap_ISCX.csv --output results.json
python -m unittest -v
```

The new evaluator reports precision, recall, false-positive rate and F1 as fractions (0–1), along with confusion counts and invalid-record exclusions. It uses the original two-feature baseline but excludes invalid durations and packet counts explicitly, so results may differ from the notebook. Tests use synthetic records; they do not establish real-world performance.

[![Detection tests](https://github.com/Jerusalem12/cicids2017-threat-hunting/actions/workflows/tests.yml/badge.svg)](https://github.com/Jerusalem12/cicids2017-threat-hunting/actions/workflows/tests.yml)

## Extension: held-out machine learning comparison

The follow-up experiment compares the fixed rules against a balanced random forest using ten flow features, including packet counts, byte counts, rates, duration and TCP flags. Each service is evaluated independently.

- A seeded group split assigns approximately 70% of unique feature groups to training and 30% to testing.
- Identical selected feature vectors cannot appear in both sets.
- Both methods are scored on exactly the same valid held-out rows.
- Labels are targets only, not input features.
- The report includes confusion counts, precision, recall, FPR, F1, feature importance and a SHA-256 dataset fingerprint.

```bash
pip install -r requirements.txt
python compare_models.py /path/to/Tuesday-WorkingHours.pcap_ISCX.csv --output comparison.json
python -m unittest -v
```

**Status:** implementation and full-dataset experiment completed on the supplied Tuesday CSV. Synthetic tests check functionality and split isolation, not real detection effectiveness. The random forest improved recall and F1 on this held-out split; external validation is still needed. Grouping duplicate feature vectors reduces one leakage risk but does not establish independence between attack sessions or capture days. A separate capture or time-based validation would be required for stronger generalization claims.

## Attribution and limitations

Original investigation: CodePath CYB102 team capstone, 2026. Portfolio documentation and follow-up utilities are separate from the original team submission. The original notebook is not redistributed pending confirmation of team and course sharing permissions.

Single-day benchmark traffic is not representative of every production network. Labels are used for retrospective evaluation, not live detection inputs. The follow-up results above were computed on the supplied original dataset.
