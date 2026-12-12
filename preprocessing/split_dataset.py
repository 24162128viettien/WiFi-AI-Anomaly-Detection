
import argparse
import random
from pathlib import Path

import pandas as pd


RANDOM_SEED = 42


def split_dataset(input_path, manifest_path, output_dir, seed):

    input_path = Path(input_path)
    output_dir = Path(output_dir)

    df = pd.read_csv(input_path)

    manifest = pd.read_csv(
        manifest_path,
        dtype=str
    ).fillna("")

    required = {"session_id", "label", "window_start"}

    missing = required - set(df.columns)

    if missing:
        raise ValueError(
            f"Missing columns: {sorted(missing)}"
        )

    if df.empty:
        raise ValueError("Dataset is empty")

    if df["session_id"].isna().any():
        raise ValueError("Missing session ID")

    if not df["label"].isin(
        ["Normal", "Anomaly"]
    ).all():
        raise ValueError("Invalid or unknown labels")

    if df.duplicated(
        subset=["session_id", "window_start"]
    ).any():
        raise ValueError("Duplicate windows")

    # Validate session manifest
    manifest_required = {"session_id", "purpose"}

    if not manifest_required.issubset(manifest.columns):
        raise ValueError("Invalid session manifest")

    if manifest["session_id"].duplicated().any():
        raise ValueError("Duplicate manifest sessions")

    manifest = manifest.set_index("session_id")

    all_sessions = set(
        df["session_id"].astype(str)
    )

    missing_sessions = (
        all_sessions - set(manifest.index)
    )

    if missing_sessions:
        raise ValueError(
            f"Unknown sessions: {missing_sessions}"
        )

    for session_id in all_sessions:

        if manifest.loc[session_id, "purpose"] != "experiment":
            raise ValueError(
                f"Non-experiment session: {session_id}"
            )

    # Classify sessions by labels
    normal_sessions = []
    anomaly_sessions = []

    for session_id, group in df.groupby("session_id"):

        labels = set(group["label"])

        if labels == {"Normal"}:
            normal_sessions.append(session_id)

        elif "Anomaly" in labels:
            anomaly_sessions.append(session_id)

    print("===== SESSION ANALYSIS =====")
    print("Total windows:", len(df))
    print("Total sessions:", len(all_sessions))
    print("Normal-only sessions:", len(normal_sessions))
    print("Anomaly-containing sessions:", len(anomaly_sessions))

    # At least 3 normal sessions are required
    # to allocate one to every split.
    if len(normal_sessions) < 3:
        raise ValueError(
            "At least 3 independent Normal sessions required"
        )

    # At least 2 anomaly sessions are required
    # for independent validation and testing.
    if len(anomaly_sessions) < 2:
        raise ValueError(
            "At least 2 independent Anomaly sessions required"
        )

    rng = random.Random(seed)

    normal_sessions.sort()
    anomaly_sessions.sort()

    rng.shuffle(normal_sessions)
    rng.shuffle(anomaly_sessions)

    n_normal = len(normal_sessions)

    n_train = min(
        max(1, int(n_normal * 0.6)),
        n_normal - 2
    )

    remaining = n_normal - n_train

    n_validation = max(
        1, remaining // 2
    )

    normal_train = normal_sessions[:n_train]

    normal_validation = normal_sessions[
        n_train:n_train + n_validation
    ]

    normal_test = normal_sessions[
        n_train + n_validation:
    ]

    # Divide anomaly sessions between
    # validation and test sets.
    anomaly_mid = len(anomaly_sessions) // 2

    anomaly_validation = anomaly_sessions[:anomaly_mid]
    anomaly_test = anomaly_sessions[anomaly_mid:]

    train_ids = set(normal_train)

    validation_ids = set(
        normal_validation + anomaly_validation
    )

    test_ids = set(
        normal_test + anomaly_test
    )

    # Check session-level data leakage
    if train_ids & validation_ids:
        raise ValueError("Train/validation leakage")

    if train_ids & test_ids:
        raise ValueError("Train/test leakage")

    if validation_ids & test_ids:
        raise ValueError("Validation/test leakage")

    assigned = train_ids | validation_ids | test_ids

    if assigned != all_sessions:
        raise ValueError("Missing session assignments")

    # Create datasets
    train = df[
        df["session_id"].isin(train_ids)
    ].copy()

    validation = df[
        df["session_id"].isin(validation_ids)
    ].copy()

    test = df[
        df["session_id"].isin(test_ids)
    ].copy()

    if set(train["label"]) != {"Normal"}:
        raise ValueError(
            "Training set must contain Normal data only"
        )

    for name, subset in [
        ("Validation", validation),
        ("Test", test)
    ]:
        if set(subset["label"]) != {"Normal", "Anomaly"}:
            raise ValueError(
                f"{name} requires both labels"
            )

    if len(train) + len(validation) + len(test) != len(df):
        raise ValueError("Dataset row count mismatch")

    output_dir.mkdir(
        parents=True,
        exist_ok=True
    )

    datasets = {
        "train": train,
        "validation": validation,
        "test": test
    }

    reports = []
    assignments = []

    print("\n===== SPLIT RESULT =====")

    for name, subset in datasets.items():

        output = output_dir / f"{name}.csv"

        subset = subset.sort_values(
            ["session_id", "window_start"]
        )

        subset.to_csv(output, index=False)

        sessions = sorted(
            subset["session_id"].unique()
        )

        normal_count = int(
            (subset["label"] == "Normal").sum()
        )

        anomaly_count = int(
            (subset["label"] == "Anomaly").sum()
        )

        print(f"\n{name.upper()}")
        print("Windows:", len(subset))
        print("Sessions:", len(sessions))
        print("Normal:", normal_count)
        print("Anomaly:", anomaly_count)

        print(
            "Window percentage:",
            round(len(subset) / len(df) * 100, 2)
        )

        print("Output:", output)

        reports.append({
            "split": name,
            "windows": len(subset),
            "sessions": len(sessions),
            "normal_windows": normal_count,
            "anomaly_windows": anomaly_count,
            "window_percentage":
                round(len(subset) / len(df) * 100, 2)
        })

        for session_id in sessions:
            assignments.append({
                "session_id": session_id,
                "split": name
            })

    report_path = output_dir / "split_report.csv"

    pd.DataFrame(reports).to_csv(
        report_path,
        index=False
    )

    assignment_path = (
        output_dir / "session_assignments.csv"
    )

    pd.DataFrame(assignments).to_csv(
        assignment_path,
        index=False
    )

    print("\n===== DATA LEAKAGE CHECK =====")
    print("Train & Validation:", len(train_ids & validation_ids))
    print("Train & Test:", len(train_ids & test_ids))
    print("Validation & Test:", len(validation_ids & test_ids))

    print("[PASS] No overlapping session IDs")
    print("[PASS] Training contains Normal data only")
    print("[PASS] Dataset splitting completed")


if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="Session-based Wi-Fi dataset splitter"
    )

    parser.add_argument("input")

    parser.add_argument(
        "--manifest",
        default="datasets/session_manifest.csv"
    )

    parser.add_argument(
        "-o",
        "--output",
        default="datasets/splits"
    )

    parser.add_argument(
        "--seed",
        type=int,
        default=RANDOM_SEED
    )

    args = parser.parse_args()

    split_dataset(
        args.input,
        args.manifest,
        args.output,
        args.seed
    )
