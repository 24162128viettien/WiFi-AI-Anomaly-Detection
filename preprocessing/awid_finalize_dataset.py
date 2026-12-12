
from pathlib import Path

import numpy as np
import pandas as pd


FEATURE_DIR = Path("datasets/awid/features")

OUTPUT_DIR = Path("datasets/awid/final")

REPORT_DIR = Path("results/awid")

MANIFEST = REPORT_DIR / "awid_clean_manifest.csv"

CATEGORIES = {
    "awid_deauth": "1.Deauth",
    "awid_disas": "2.Disas",
    "awid_reassoc": "3.(Re)Assoc"
}

FEATURE_COLUMNS = [
    "packet_count",
    "auth_count",
    "assoc_count",
    "deauth_count",
    "disassoc_count",
    "eapol_count",
    "handshake_incomplete",
    "retry_rate",
    "unique_mac_count",
    "avg_rssi",
    "avg_frame_length",
    "packet_rate"
]

OUTPUT_COLUMNS = [
    "session_id",
    "window_start",
    "window_end",
    *FEATURE_COLUMNS,
    "label"
]


def main():

    OUTPUT_DIR.mkdir(
        parents=True, exist_ok=True
    )

    REPORT_DIR.mkdir(
        parents=True, exist_ok=True
    )

    manifest = pd.read_csv(MANIFEST)

    manifest["category"] = (
        manifest["source_file"]
        .str.split("/")
        .str[1]
    )

    recordings = manifest.groupby(
        "category"
    )["last_time"].max()

    accepted = []
    excluded = []
    audit = []

    print("===== AWID3 DATASET FINALIZATION =====")

    for session_id, category in CATEGORIES.items():

        path = (
            FEATURE_DIR /
            f"{session_id}_labeled.csv"
        )

        df = pd.read_csv(path)

        if df.empty:
            raise ValueError(f"Empty dataset: {path}")

        missing = [
            col for col in OUTPUT_COLUMNS
            if col not in df.columns
        ]

        if missing:
            raise ValueError(
                f"Missing columns: {missing}"
            )

        if not df["session_id"].eq(session_id).all():
            raise ValueError("Invalid session ID")

        if df.duplicated(
            ["session_id", "window_start"]
        ).any():
            raise ValueError("Duplicate windows")

        df = df[OUTPUT_COLUMNS].copy()

        if not df["label"].isin(
            ["Normal", "Anomaly"]
        ).all():
            raise ValueError("Invalid labels")

        recording_end = float(
            recordings.loc[category]
        )

        partial = (
            df["window_end"] > recording_end
        )

        removed = df.loc[partial].copy()

        removed["exclusion_reason"] = (
            "Incomplete recording end window"
        )

        valid = df.loc[~partial].copy()

        if valid.empty:
            raise ValueError("No complete windows")

        accepted.append(valid)
        excluded.append(removed)

        print("\nSession:", session_id)
        print("Recording end:", recording_end)
        print("Original windows:", len(df))
        print("Excluded windows:", len(removed))
        print("Accepted windows:", len(valid))

        audit.append({
            "session_id": session_id,
            "recording_end": recording_end,
            "original_windows": len(df),
            "excluded_windows": len(removed),
            "accepted_windows": len(valid),
            "excluded_packets": int(
                removed["packet_count"].sum()
            ),
            "normal_windows": int(
                valid["label"].eq("Normal").sum()
            ),
            "anomaly_windows": int(
                valid["label"].eq("Anomaly").sum()
            )
        })

    dataset = pd.concat(
        accepted, ignore_index=True
    )

    rejected = pd.concat(
        excluded, ignore_index=True
    )

    dataset = dataset.sort_values([
        "session_id",
        "window_start"
    ]).reset_index(drop=True)

    if dataset.duplicated(
        ["session_id", "window_start"]
    ).any():
        raise ValueError("Duplicate dataset windows")

    numeric_columns = [
        "window_start",
        "window_end",
        *FEATURE_COLUMNS
    ]

    for col in numeric_columns:

        dataset[col] = pd.to_numeric(
            dataset[col],
            errors="raise"
        )

        values = dataset[col].dropna()

        if not np.isfinite(values).all():
            raise ValueError(
                f"Infinite values: {col}"
            )

    required_numeric = [
        col for col in numeric_columns
        if col != "avg_rssi"
    ]

    if dataset[required_numeric].isna().any().any():
        raise ValueError("Missing required features")

    if not np.allclose(
        dataset["window_end"]
        - dataset["window_start"], 5
    ):
        raise ValueError("Invalid window duration")

    if not np.allclose(
        dataset["packet_rate"],
        dataset["packet_count"] / 5
    ):
        raise ValueError("Invalid packet rate")

    if not dataset["retry_rate"].between(0, 1).all():
        raise ValueError("Invalid retry rate")

    if not dataset["packet_count"].gt(0).all():
        raise ValueError("Invalid packet count")

    if not dataset["avg_frame_length"].gt(0).all():
        raise ValueError("Invalid average frame length")

    for col in FEATURE_COLUMNS:

        if col != "avg_rssi":

            if dataset[col].lt(0).any():
                raise ValueError(
                    f"Negative feature: {col}"
                )

    for col in [
        "auth_count",
        "assoc_count",
        "deauth_count",
        "disassoc_count",
        "eapol_count",
        "unique_mac_count"
    ]:

        if (
            dataset[col] >
            dataset["packet_count"]
        ).any():
            raise ValueError(
                f"Invalid count: {col}"
            )

    dataset_path = (
        OUTPUT_DIR / "wifi_dataset_candidate.csv"
    )

    dataset.to_csv(
        dataset_path,
        index=False
    )

    rejected.to_csv(
        OUTPUT_DIR / "excluded_partial_windows.csv",
        index=False
    )

    pd.DataFrame(audit).to_csv(
        REPORT_DIR / "awid_finalization_report.csv",
        index=False
    )

    print("\n===== FINAL DATASET SUMMARY =====")
    print("Sessions:", dataset["session_id"].nunique())
    print("Rows:", len(dataset))
    print("Columns:", len(dataset.columns))
    print("Features:", len(FEATURE_COLUMNS))
    print("Excluded windows:", len(rejected))
    print("Total packets:", dataset["packet_count"].sum())

    print("\n===== LABEL DISTRIBUTION =====")
    print(dataset["label"].value_counts())

    print("\n===== MISSING VALUES =====")
    print(dataset.isna().sum())

    print("\nOutput:", dataset_path)

    print("[PASS] Dataset structural validation")
    print("[PASS] Candidate dataset created")


if __name__ == "__main__":
    main()
