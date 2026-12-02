# SOC Threat Hunting | CICIDS2017

**Network security · Python · Splunk · Detection engineering**

A CodePath CYB102 team capstone investigating FTP and SSH brute-force traffic using labeled network flows. This portfolio documents the investigation and extends it with reproducible defensive analytics.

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

## Attribution and limitations

Original investigation: CodePath CYB102 team capstone, 2026. Portfolio documentation and follow-up utilities are separate from the original team submission. The original notebook is not redistributed pending confirmation of team and course sharing permissions.

Single-day benchmark traffic is not representative of every production network. Labels are used for retrospective evaluation, not live detection inputs. No new real-data performance claims are made without rerunning the dataset.
