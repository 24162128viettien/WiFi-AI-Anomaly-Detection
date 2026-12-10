# Wi-Fi AI Anomaly Detection – Data Processing

## 1. Project Information

- Project: AI-Based Anomaly Detection Tool for Wi-Fi Authentication.
- Course: Wireless and Mobile Network Security.
- Member: Nguyễn Việt Tiến.
- Student ID: 24162128.
- Responsibility: Dataset collection, packet parsing, feature extraction, data validation and dataset preparation.

## 2. System Requirements

- Kali Linux or a compatible Linux environment.
- Python 3 with virtual environment support.
- Wireshark and TShark.
- Recommended RAM: 6 GB or more for larger datasets.
- Sufficient storage for PCAP and intermediate CSV files.

## 3. Installation

Create a Python virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install Python dependencies:

```bash
pip install -r requirements-data.txt
```

Install TShark:

```bash
sudo apt update
sudo apt install -y tshark
```

## 4. Data Processing Modules

| Module | Description |
|---|---|
| packet_parser.py | Extract IEEE 802.11 packet fields from PCAP |
| feature_extraction.py | Extract statistical features using 5-second windows |
| validate_dataset.py | Validate dataset structure and consistency |
| build_dataset.py | Automate processing of multiple capture sessions |
| split_dataset.py | Split datasets by independent sessions |
| dataset_statistics.py | Generate statistical reports and figures |
| extract_metadata.py | Extract BSSID metadata |
| label_dataset.py | Assign labels using documented ground truth |
| tests/run_tests.py | Execute automated integration tests |

## 5. Packet Parsing

```bash
python preprocessing/packet_parser.py \
captures/normal/normal_wpa2_sample.pcap \
-o datasets/packets.csv
```

## 6. Feature Extraction

```bash
python preprocessing/feature_extraction.py \
datasets/packets.csv \
--session-id normal_001 \
--label Normal \
-o datasets/wifi_features_sample.csv
```

## 7. Dataset Validation

```bash
python preprocessing/validate_dataset.py \
datasets/wifi_features_sample.csv
```

## 8. BSSID Metadata Extraction

```bash
python preprocessing/extract_metadata.py \
datasets/packets.csv \
--session-id normal_001 \
-o datasets/metadata/window_metadata_sample.csv
```

## 9. Automated Dataset Builder

```bash
python preprocessing/build_dataset.py \
--manifest datasets/session_manifest.csv \
--mode integration \
-o datasets/tests/integration_run
```

The output directory must not already exist.

## 10. Dataset Statistics

```bash
python preprocessing/dataset_statistics.py \
datasets/wifi_features_sample.csv \
-o results/statistics/sample
```

## 11. Automated Testing

```bash
python tests/run_tests.py
```

Test reports are stored in:

`results/testing/`

## 12. Dataset Schema

The feature dataset contains 17 columns:

- session_id
- window_start
- window_end
- packet_count
- auth_count
- auth_failure_count
- assoc_count
- deauth_count
- disassoc_count
- eapol_count
- handshake_incomplete
- retry_rate
- unique_mac_count
- avg_rssi
- avg_frame_length
- packet_rate
- label

The dataset contains 13 statistical features and 4 metadata or label columns.

## 13. Dataset Splitting Policy

- Training contains Normal windows only.
- Validation contains Normal and Anomaly windows.
- Test contains Normal and Anomaly windows.
- Independent capture sessions must not overlap between subsets.
- Unknown labels must be excluded from training and evaluation.
- Synthetic test fixtures must not be used for AI training.

## 14. Dataset Sources

- Wireshark Sample Captures: https://wiki.wireshark.org/SampleCaptures
- AWID Dataset: https://icsdweb.aegean.gr/awid/

## 15. Current Limitations

The Wireshark sample contains 16 packets, 4 feature windows and 1 capture session. It is intended for software integration testing only.

The official AWID3 dataset is pending approval based on the latest available project status.

The software must be evaluated on verified, independent Normal and Anomaly sessions before reporting model performance.

The handshake completeness feature is heuristic-based and cannot independently confirm an authentication attack.

Automated test results must be verified from actual execution.
