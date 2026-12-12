# Dataset Sources and Data Processing

## 1. Wireshark Sample Captures

- Source: https://wiki.wireshark.org/SampleCaptures
- Original file: wpa2linkuppassphraseiswireshark.pcap
- Local file: captures/normal/normal_wpa2_sample.pcap
- Session ID: normal_001
- Security mode: WPA2-Personal
- Label: Normal
- Total packets: 16
- Number of feature windows: 4
- Window duration: 5 seconds
- Purpose: Packet parsing, feature extraction, data validation and system integration testing.

## 2. AWID3 Dataset

- Dataset name: Aegean Wi-Fi Intrusion Dataset 3 (AWID3).
- Organization: University of the Aegean.
- Official website: https://icsdweb.aegean.gr/awid/
- Requested format: PCAP.
- Archive: AWID3_Dataset.zip.
- Download size: approximately 12.01 GB.
- Request date: December 1, 2026.
- Status: Email confirmed, awaiting approval.
- Security mode: WPA2-Enterprise.
- Intended purpose: Training, validation and evaluation of wireless anomaly detection models.

## 3. Data Processing Pipeline

1. Collect publicly available PCAP files.
2. Extract IEEE 802.11 packet information using TShark.
3. Convert packet information into CSV format.
4. Extract statistical features using non-overlapping 5-second windows.
5. Assign labels based on documented ground truth.
6. Validate dataset structure and data consistency.
7. Split datasets by independent capture sessions.
8. Deliver processed data for machine learning and hybrid detection.

## 4. Initial Validation Results

- Total rows: 4.
- Total columns: 17.
- Total sessions: 1.
- Total packets: 16.
- Missing values: 0.
- Duplicate windows: 0.
- Label distribution: 4 Normal windows.
- Validation result: PASS.

## 5. Limitations

The Wireshark sample is intended for integration testing and is insufficient for machine learning training and performance evaluation.

AWID3 has not yet been downloaded. Its original capture structure and ground-truth documentation must be inspected before assigning anomaly labels.

Differences between WPA2-Personal and WPA2-Enterprise environments must be considered during model evaluation.

Raw dataset redistribution must comply with the original dataset's terms of use.
