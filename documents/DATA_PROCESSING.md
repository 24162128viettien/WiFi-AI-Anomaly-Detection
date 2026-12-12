
# Wi-Fi Authentication Anomaly Detection
## Data Collection and Preprocessing

### 1. Author

- Student: Nguyen Viet Tien
- Student ID: 24162128
- Branch: feature/wifi-data
- Responsibility: Data Collection and Preprocessing

### 2. Environment

- Kali Linux on VMware
- Python virtual environment
- Wireshark / TShark
- Pandas
- NumPy
- Matplotlib
- Seaborn
- KaggleHub

The system supports offline analysis of Wi-Fi
packet captures and AWID3 CSV files.

### 3. Dataset Source

Dataset: AWID3-CSV

Source:
https://www.kaggle.com/datasets/suumia/awid3-dataset

Selected scenarios:

- Deauthentication
- Disassociation
- Association/Reassociation

Total collected files: 111

Original rows: 5,484,123
Invalid rows removed: 3
Remaining packets: 5,484,120

Raw datasets are stored locally and are not
included in the GitHub repository.

### 4. Data Processing Pipeline

AWID3 CSV
    -> Data Collection
    -> Data Quality Inspection
    -> Data Cleaning
    -> Clean Manifest
    -> Streaming Conversion
    -> Feature Extraction
    -> Window Labeling
    -> Dataset Validation
    -> Dataset Splitting

Window size: 5 seconds.

Windows are non-overlapping.

### 5. Main Modules

| Module | Responsibility |
|---|---|
| packet_parser.py | Parse PCAP using TShark |
| feature_extraction.py | Extract window-based features |
| validate_dataset.py | Validate original feature schema |
| build_dataset.py | Build datasets from PCAP sessions |
| label_dataset.py | Ground truth labeling |
| extract_metadata.py | Extract BSSID metadata |
| split_dataset.py | Session-based splitting |
| dataset_statistics.py | Dataset statistics |
| awid_download.py | Download AWID3 files |
| awid_download_all.py | Collect required AWID3 files |
| awid_find_attack.py | Find attack label candidates |
| awid_clean_data.py | Clean invalid source rows |
| awid_prepare_manifest.py | Prepare cleaned manifest |
| awid_session_check.py | Inspect source boundaries |
| awid_session_check_v2.py | Inspect cleaned boundaries |
| awid_stream_converter.py | Stream AWID3 packet conversion |
| awid_csv_converter_v3.py | Individual CSV conversion |
| awid_merge_labels.py | Merge features and window labels |
| awid_finalize_dataset.py | Finalize candidate dataset |
| awid_split_dataset.py | AWID3 recording-based split |
| awid_verify_features.py | Verify selected frame counts |
| awid_verify_extra_features.py | Verify additional features |

### 6. AWID3 Data Quality

Before cleaning:

- PASS: 103 files
- WARNING: 7 files
- ERROR: 1 file

After cleaning:

- PASS: 104 files
- WARNING: 7 files
- ERROR: 0 files

Three invalid rows were removed from
(Re)Assoc_23.csv.

Three valid frames with unavailable labels
were retained as Unknown.

Ten missing frame positions remain recorded
as source dataset limitations.

The original AWID3 files were not modified.

### 7. Packet Label Distribution

| Label | Packets |
|---|---:|
| Normal | 5364542 |
| Anomaly | 119575 |
| Unknown | 3 |
| Total | 5484120 |

Original labels Deauth, Disas and (Re)Assoc
are mapped to Anomaly.

A window containing at least one recognized
attack packet is labeled Anomaly.

A window without attack packets but containing
unknown labels is labeled Unknown.

Otherwise, the window is labeled Normal.

### 8. Window Dataset

Before excluding incomplete end windows:

- Normal: 253
- Anomaly: 111
- Total: 364

After excluding three incomplete end windows:

- Normal: 251
- Anomaly: 110
- Total: 361

### 9. Dataset Schema

Metadata:

- session_id
- window_start
- window_end

Extracted features:

- packet_count
- auth_count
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

Ground truth:

- label

Total columns: 16

The auth_failure_count feature is excluded
because the required authentication sequence
and status code fields are unavailable in
the selected AWID3 CSV source.

### 10. Proposed AI Feature Set

Recommended initial features:

- auth_count
- assoc_count
- deauth_count
- disassoc_count
- eapol_count
- retry_rate
- unique_mac_count
- packet_rate

packet_count and packet_rate are redundant
for fixed five-second windows.

handshake_incomplete is retained for
exploratory analysis but requires additional
algorithm-level validation.

The final model feature set must be agreed
with the AI developer.

### 11. Dataset Splitting

| Split | Recording | Normal | Anomaly |
|---|---|---:|---:|
| Train | awid_deauth | 84 | 0 |
| Validation | awid_disas | 83 | 37 |
| Test | awid_reassoc | 84 | 37 |
| Excluded | awid_deauth | 0 | 36 |

Train contains Normal windows only.

Validation is used for threshold tuning.

Test is reserved for final evaluation.

Source recording identifiers do not overlap
between Train, Validation and Test.

This is a preliminary recording-based
evaluation design with only three recordings.
It does not establish generalization to all
Wi-Fi environments or attack scenarios.

### 12. Automated Testing

Command:

    python tests/run_tests.py

Observed results:

- Total tests: 14
- Passed: 14
- Failed: 0
- Pass rate: 100%
- Execution time: 16.74 seconds

These results measure preprocessing test
success, not AI detection accuracy.

### 13. AWID3 Processing Commands

Run from the project root directory.

    source .venv/bin/activate

    python preprocessing/awid_download_all.py

    python preprocessing/awid_session_check.py

The original session check may report a known
error in (Re)Assoc_23.csv.

    python preprocessing/awid_clean_data.py

    python preprocessing/awid_prepare_manifest.py

    python preprocessing/awid_session_check_v2.py

    python preprocessing/awid_stream_converter.py

    python preprocessing/awid_verify_features.py

Feature extraction and window labeling must
be completed before feature verification
and dataset finalization.

    python preprocessing/awid_verify_extra_features.py

    python preprocessing/awid_finalize_dataset.py

    python preprocessing/awid_split_dataset.py

### 14. Dataset Handover

AI developer:

- train.csv
- validation.csv
- feature_columns.json
- DATASET_README.md

Evaluation member:

- test.csv
- TEST_README.md

The test dataset must not be used for model
training or threshold tuning.

### 15. Limitations

- Offline detection only.
- No real-time wireless capture module.
- Three source recordings.
- Limited attack scenario coverage.
- Authentication failure feature unavailable.
- Handshake detection requires further validation.
- AWID3 and deployment traffic may differ.
- Dataset sharing must comply with source terms.
- AI training and final evaluation are separate
  from preprocessing verification.

### 16. GitHub Data Protection

Do not commit:

- Raw AWID3 datasets
- Large packet CSV files
- PCAP captures
- Local virtual environments
- Intermediate datasets
- Held-out test datasets
- Handover archives
- Temporary files
- Local backups
