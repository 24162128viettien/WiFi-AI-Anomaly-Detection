"""Đưa bản ghi Wi-Fi ngoại tuyến vào cùng luồng dự đoán với CSV."""

from pathlib import Path
from shutil import which
from tempfile import TemporaryDirectory

import pandas as pd

from anomaly_detector import FEATURE_COLUMNS, validate_features
from preprocessing.feature_extraction import extract_features
from preprocessing.packet_parser import parse_pcap


def read_capture(contents, filename, feature_columns=FEATURE_COLUMNS):
    if which("tshark") is None:
        raise ValueError("Terminal chưa tìm thấy tshark. Xem phần nhập PCAP trong README.")

    suffix = Path(filename).suffix.lower()
    with TemporaryDirectory(prefix="wifi-demo-") as directory:
        capture = Path(directory) / f"capture{suffix}"
        packets = Path(directory) / "packets.csv"
        capture.write_bytes(contents)
        parse_pcap(capture, packets)
        features = extract_features(pd.read_csv(packets), Path(filename).stem)

    return validate_features(features, feature_columns)
