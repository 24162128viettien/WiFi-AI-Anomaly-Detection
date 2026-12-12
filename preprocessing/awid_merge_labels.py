
import argparse
from pathlib import Path

import pandas as pd


KEY_COLUMNS = [
    "session_id",
    "window_start",
    "window_end"
]

LABEL_COUNT_COLUMNS = [
    "normal_packets",
    "anomaly_packets",
    "unknown_packets"
]

UNAVAILABLE_FEATURES = [
    "auth_failure_count"
]


def merge_labels(features_path, labels_path, output_path):

    features = pd.read_csv(features_path)
    labels = pd.read_csv(labels_path)

    print("===== AWID3 WINDOW LABELING =====")

    print("Feature windows:", len(features))
    print("Label windows:", len(labels))

    required = KEY_COLUMNS + LABEL_COUNT_COLUMNS + [
        "label"
    ]

    missing = [
        col for col in required
        if col not in labels.columns
    ]

    if missing:
        raise ValueError(
            f"Missing label columns: {missing}"
        )

    if features.empty or labels.empty:
        raise ValueError("Empty input dataset")

    if features.duplicated(KEY_COLUMNS).any():
        raise ValueError("Duplicate feature windows")

    if labels.duplicated(KEY_COLUMNS).any():
        raise ValueError("Duplicate label windows")

    features = features.drop(
        columns=["label"],
        errors="ignore"
    )

    merged = features.merge(
        labels[required],
        on=KEY_COLUMNS,
        how="outer",
        validate="one_to_one",
        indicator=True
    )

    unmatched = merged["_merge"].ne("both")

    if unmatched.any():
        raise ValueError(
            f"Unmatched windows: {unmatched.sum()}"
        )

    expected_packets = (
        merged["normal_packets"]
        + merged["anomaly_packets"]
        + merged["unknown_packets"]
    )

    mismatch = (
        merged["packet_count"] != expected_packets
    )

    if mismatch.any():
        raise ValueError(
            f"Packet count mismatch: {mismatch.sum()}"
        )

    print("[PASS] Window matching")
    print("[PASS] Packet count consistency")

    allowed = ["Normal", "Anomaly", "Unknown"]

    if not merged["label"].isin(allowed).all():
        raise ValueError("Invalid window labels")

    merged = merged.drop(
        columns=[
            "_merge",
            *LABEL_COUNT_COLUMNS
        ]
    )

    for col in UNAVAILABLE_FEATURES:

        if col in merged.columns:
            merged = merged.drop(columns=[col])
            print("[EXCLUDED]", col)

    verified = merged[
        merged["label"].isin(["Normal", "Anomaly"])
    ].copy()

    unknown = merged[
        merged["label"] == "Unknown"
    ].copy()

    if verified.empty:
        raise ValueError("No recognized labeled windows")

    output_path = Path(output_path)

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    unknown_path = output_path.with_name(
        output_path.stem + "_unknown.csv"
    )

    verified.to_csv(output_path, index=False)
    unknown.to_csv(unknown_path, index=False)

    print("\n===== LABEL DISTRIBUTION =====")
    print(merged["label"].value_counts())

    print("\n===== FINAL SUMMARY =====")
    print("Total windows:", len(merged))
    print("Recognized windows:", len(verified))
    print("Excluded windows:", len(unknown))
    print("Total packets:", merged["packet_count"].sum())
    print("Output columns:", len(verified.columns))
    print("Output:", output_path)
    print("Unknown output:", unknown_path)

    print("\n[PASS] AWID3 window labeling completed")


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument("features")

    parser.add_argument(
        "--labels",
        required=True
    )

    parser.add_argument(
        "-o", "--output",
        required=True
    )

    args = parser.parse_args()

    merge_labels(
        args.features,
        args.labels,
        args.output
    )
