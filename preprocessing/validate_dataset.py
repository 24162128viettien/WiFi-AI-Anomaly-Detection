
import argparse
import numpy as np
import pandas as pd


REQUIRED_COLUMNS = [
    "session_id",
    "window_start",
    "window_end",
    "packet_count",
    "auth_count",
    "auth_failure_count",
    "assoc_count",
    "deauth_count",
    "disassoc_count",
    "eapol_count",
    "handshake_incomplete",
    "retry_rate",
    "unique_mac_count",
    "avg_rssi",
    "avg_frame_length",
    "packet_rate",
    "label"
]

COUNT_COLUMNS = [
    "packet_count",
    "auth_count",
    "auth_failure_count",
    "assoc_count",
    "deauth_count",
    "disassoc_count",
    "eapol_count",
    "handshake_incomplete",
    "unique_mac_count"
]


def validate_dataset(path):
    df = pd.read_csv(path)

    errors = []
    warnings = []

    # 1. Check required columns
    missing = [
        col for col in REQUIRED_COLUMNS
        if col not in df.columns
    ]

    if missing:
        print("[FAIL] Missing columns:", missing)
        return False

    if df.empty:
        print("[FAIL] Dataset is empty")
        return False

    # 2. Check numeric values
    numeric_columns = [
        col for col in REQUIRED_COLUMNS
        if col not in ["session_id", "label"]
    ]

    for col in numeric_columns:
        original = df[col].copy()

        df[col] = pd.to_numeric(
            df[col], errors="coerce"
        )

        invalid = original.notna() & df[col].isna()

        if invalid.any():
            errors.append(f"Invalid numeric values: {col}")

        if np.isinf(df[col]).any():
            errors.append(f"Infinite values: {col}")

        if df[col].isna().any():
            if col == "avg_rssi":
                warnings.append("Missing RSSI values")
            else:
                errors.append(f"Missing values: {col}")

    # 3. Check session ID
    session_ids = (
        df["session_id"]
        .astype("string")
        .fillna("")
        .str.strip()
    )

    if session_ids.eq("").any():
        errors.append("Missing session_id")

    # 4. Check count features
    for col in COUNT_COLUMNS:
        if (df[col] < 0).any():
            errors.append(f"Negative count: {col}")

        if (df[col].dropna() % 1 != 0).any():
            errors.append(f"Non-integer count: {col}")

    for col in COUNT_COLUMNS[1:]:
        if (df[col] > df["packet_count"]).any():
            errors.append(f"{col} exceeds packet_count")

    if (
        df["auth_failure_count"] > df["auth_count"]
    ).any():
        errors.append("Invalid authentication failure count")

    # 5. Check retry rate
    if not df["retry_rate"].between(0, 1).all():
        errors.append("Invalid retry_rate")

    # 6. Check time windows
    duration = df["window_end"] - df["window_start"]

    if not np.isclose(duration, 5).all():
        errors.append("Window duration must be 5 seconds")

    if (df["window_start"] < 0).any():
        errors.append("Negative window timestamp")

    # 7. Check packet rate
    expected_rate = df["packet_count"] / 5

    if not np.isclose(
        df["packet_rate"],
        expected_rate,
        atol=0.0001
    ).all():
        errors.append("Invalid packet_rate")

    if (df["avg_frame_length"] <= 0).any():
        errors.append("Invalid average frame length")

    # 8. Check duplicate windows
    duplicates = df.duplicated(
        subset=["session_id", "window_start"]
    ).sum()

    if duplicates > 0:
        errors.append(f"Duplicate windows: {duplicates}")

    # 9. Check labels
    if not df["label"].isin(["Normal", "Anomaly"]).all():
        errors.append("Invalid label")

    # 10. Print validation report
    print("===== DATASET VALIDATION =====")
    print("File:", path)
    print("Rows:", len(df))
    print("Columns:", len(df.columns))
    print("Sessions:", df["session_id"].nunique())
    print("Total packets:", df["packet_count"].sum())

    print("\n===== MISSING VALUES =====")
    print(df.isna().sum().to_string())

    print("\n===== LABEL DISTRIBUTION =====")
    print(df["label"].value_counts().to_string())

    print("\n===== DUPLICATE WINDOWS =====")
    print(duplicates)

    if warnings:
        print("\n===== WARNINGS =====")
        for warning in warnings:
            print("-", warning)

    if errors:
        print("\n===== ERRORS =====")
        for error in errors:
            print("-", error)

        print("\n[FAIL] Dataset validation failed")
        return False

    print("\n[PASS] Dataset validation successful")
    return True


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Validate Wi-Fi feature dataset"
    )

    parser.add_argument("dataset")
    args = parser.parse_args()

    success = validate_dataset(args.dataset)

    raise SystemExit(0 if success else 1)
