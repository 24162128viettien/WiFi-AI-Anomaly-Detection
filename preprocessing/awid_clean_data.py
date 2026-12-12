
from pathlib import Path

import numpy as np
import pandas as pd


REPORT = Path(
    "results/awid/awid_download_report.csv"
)

SOURCE = "CSV/3.(Re)Assoc/(Re)Assoc_23.csv"

OUTPUT = Path(
    "datasets/awid/cleaned/reassoc_23_cleaned.csv"
)

AUDIT = Path(
    "results/awid/awid_cleaning_report.csv"
)

REMOVED = Path(
    "results/awid/reassoc_23_removed_rows.csv"
)

UNKNOWN = Path(
    "results/awid/reassoc_23_unknown_frames.csv"
)


def main():

    report = pd.read_csv(REPORT)

    rows = report[
        report["source_file"] == SOURCE
    ]

    if rows.empty:
        raise ValueError("Source file not found")

    path = Path(rows.iloc[-1]["local_path"])

    df = pd.read_csv(path, dtype=str)

    print("===== AWID3 DATA CLEANING V2 =====")
    print("Source:", path)
    print("Original rows:", len(df))

    frames = pd.to_numeric(
        df["frame.number"],
        errors="coerce"
    )

    times = pd.to_numeric(
        df["frame.time_relative"],
        errors="coerce"
    )

    invalid = (
        frames.isna()
        | times.isna()
        | ~np.isfinite(frames)
        | ~np.isfinite(times)
        | frames.le(0)
        | frames.mod(1).ne(0)
        | times.lt(0)
    )

    removed = df.loc[invalid].copy()

    cleaned = df.loc[~invalid].copy()

    print("Invalid rows:", len(removed))
    print("Remaining rows:", len(cleaned))

    expected_fragments = {
        8788: ("mdns", "Normal"),
        10523: ("wlan_radio.phy", "Normal"),
        12346: ("mdns", "Normal")
    }

    if set(removed.index) != set(expected_fragments):
        raise ValueError(
            "Unexpected invalid row indices"
        )

    print("\n===== INVALID ROW AUDIT =====")

    for index, row in removed.iterrows():

        remaining = row.dropna()

        expected_col, expected_value = (
            expected_fragments[index]
        )

        if len(remaining) != 1:
            raise ValueError(
                f"Unexpected content at row {index}"
            )

        if remaining.index[0] != expected_col:
            raise ValueError(
                f"Unexpected column at row {index}"
            )

        if remaining.iloc[0] != expected_value:
            raise ValueError(
                f"Unexpected value at row {index}"
            )

        print(
            f"Row {index}: "
            f"{expected_col}={expected_value!r}"
            " -> EXCLUDED"
        )

    clean_frames = pd.to_numeric(
        cleaned["frame.number"],
        errors="raise"
    )

    clean_times = pd.to_numeric(
        cleaned["frame.time_relative"],
        errors="raise"
    )

    duplicate_frames = int(
        clean_frames.duplicated().sum()
    )

    if duplicate_frames:
        raise ValueError("Duplicate valid frames")

    if not clean_frames.is_monotonic_increasing:
        raise ValueError("Invalid frame order")

    if not clean_times.is_monotonic_increasing:
        raise ValueError("Invalid time order")

    first_frame = int(clean_frames.iloc[0])
    last_frame = int(clean_frames.iloc[-1])

    expected_frames = (
        last_frame - first_frame + 1
    )

    missing_frames = (
        expected_frames - len(cleaned)
    )

    if missing_frames != 0:
        raise ValueError("Unexpected missing frames")

    original_known = (
        df["Label"]
        .dropna()
        .value_counts()
        .sort_index()
    )

    missing_label = (
        cleaned["Label"].isna()
        | cleaned["Label"].fillna("").str.strip().eq("")
    )

    unknown_count = int(missing_label.sum())

    unknown_frames = cleaned.loc[
        missing_label
    ].copy()

    cleaned.loc[
        missing_label, "Label"
    ] = "Unknown"

    cleaned_known = (
        cleaned.loc[
            ~missing_label, "Label"
        ]
        .value_counts()
        .sort_index()
    )

    if not original_known.equals(cleaned_known):
        raise ValueError(
            "Known label distribution changed"
        )

    if len(cleaned) != 50000:
        raise ValueError("Unexpected frame count")

    if unknown_count != 3:
        raise ValueError("Unexpected unknown count")

    OUTPUT.parent.mkdir(
        parents=True, exist_ok=True
    )

    AUDIT.parent.mkdir(
        parents=True, exist_ok=True
    )

    cleaned.to_csv(OUTPUT, index=False)

    removed.to_csv(REMOVED, index=True)

    unknown_frames[[
        "frame.number",
        "frame.time_relative",
        "Label"
    ]].to_csv(UNKNOWN, index=False)

    audit = pd.DataFrame([{
        "source_file": SOURCE,
        "original_path": str(path),
        "cleaned_path": str(OUTPUT.resolve()),
        "original_rows": len(df),
        "removed_rows": len(removed),
        "cleaned_rows": len(cleaned),
        "first_frame": first_frame,
        "last_frame": last_frame,
        "missing_frames": missing_frames,
        "duplicate_frames": duplicate_frames,
        "unknown_labels": unknown_count,
        "restored_labels": 0,
        "status": "PASS"
    }])

    audit.to_csv(AUDIT, index=False)

    print("\n===== UNKNOWN FRAME DETAILS =====")

    print(
        unknown_frames[[
            "frame.number",
            "frame.time_relative",
            "Label"
        ]].to_string(index=False)
    )

    print("\n===== LABEL DISTRIBUTION =====")
    print(cleaned["Label"].value_counts())

    print("\n===== CLEANING RESULT =====")
    print("Original rows:", len(df))
    print("Removed rows:", len(removed))
    print("Cleaned rows:", len(cleaned))
    print("Missing frames:", missing_frames)
    print("Duplicate frames:", duplicate_frames)
    print("Unknown labels:", unknown_count)
    print("Restored labels: 0")

    print("\nCleaned file:", OUTPUT)
    print("Removed rows:", REMOVED)
    print("Unknown frames:", UNKNOWN)
    print("Audit report:", AUDIT)

    print("\n[PASS] Known labels preserved")
    print("[PASS] Original source unchanged")
    print("[PASS] AWID3 data cleaning completed")


if __name__ == "__main__":
    main()
