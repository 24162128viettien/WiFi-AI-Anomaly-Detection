
from pathlib import Path

import pandas as pd


INPUT = Path(
    "datasets/awid/final/wifi_dataset_candidate.csv"
)

OUTPUT = Path("datasets/awid/splits")

REPORT = Path(
    "results/awid/awid_split_report.csv"
)

ASSIGNMENTS = Path(
    "results/awid/awid_session_assignments.csv"
)


def main():

    df = pd.read_csv(INPUT)

    print("===== AWID3 DATASET SPLITTING =====")

    if len(df) != 361:
        raise ValueError("Unexpected dataset size")

    if len(df.columns) != 16:
        raise ValueError("Unexpected dataset columns")

    if df.duplicated(
        ["session_id", "window_start"]
    ).any():
        raise ValueError("Duplicate windows")

    if not df["label"].isin(
        ["Normal", "Anomaly"]
    ).all():
        raise ValueError("Invalid labels")

    expected_sessions = {
        "awid_deauth",
        "awid_disas",
        "awid_reassoc"
    }

    if set(df["session_id"]) != expected_sessions:
        raise ValueError("Invalid session IDs")

    train_source = df[
        df["session_id"].eq("awid_deauth")
    ].copy()

    train = train_source[
        train_source["label"].eq("Normal")
    ].copy()

    excluded = train_source[
        train_source["label"].eq("Anomaly")
    ].copy()

    validation = df[
        df["session_id"].eq("awid_disas")
    ].copy()

    test = df[
        df["session_id"].eq("awid_reassoc")
    ].copy()

    splits = {
        "train": train,
        "validation": validation,
        "test": test
    }

    if any(data.empty for data in splits.values()):
        raise ValueError("Empty split")

    if not train["label"].eq("Normal").all():
        raise ValueError("Train must contain Normal only")

    for name in ["validation", "test"]:

        if set(splits[name]["label"]) != {
            "Normal", "Anomaly"
        }:
            raise ValueError(
                f"Missing class in {name}"
            )

    train_ids = set(train["session_id"])
    validation_ids = set(validation["session_id"])
    test_ids = set(test["session_id"])

    if (
        train_ids & validation_ids
        or train_ids & test_ids
        or validation_ids & test_ids
    ):
        raise ValueError("Session leakage detected")

    total = (
        len(train)
        + len(validation)
        + len(test)
        + len(excluded)
    )

    if total != len(df):
        raise ValueError("Window count mismatch")

    OUTPUT.mkdir(parents=True, exist_ok=True)
    REPORT.parent.mkdir(parents=True, exist_ok=True)

    results = []

    for name, data in splits.items():

        data = data.sort_values([
            "session_id",
            "window_start"
        ])

        path = OUTPUT / f"{name}.csv"

        data.to_csv(path, index=False)

        normal = int(
            data["label"].eq("Normal").sum()
        )

        anomaly = int(
            data["label"].eq("Anomaly").sum()
        )

        results.append({
            "split": name,
            "session_id": ",".join(
                sorted(data["session_id"].unique())
            ),
            "windows": len(data),
            "normal": normal,
            "anomaly": anomaly,
            "columns": len(data.columns),
            "status": "PASS"
        })

        print("\n===== SPLIT:", name, "=====")
        print("Windows:", len(data))
        print("Normal:", normal)
        print("Anomaly:", anomaly)
        print("Output:", path)

    excluded.to_csv(
        OUTPUT / "excluded_train_anomaly.csv",
        index=False
    )

    summary = pd.DataFrame(results)

    summary.to_csv(REPORT, index=False)

    assignments = pd.DataFrame([
        {
            "session_id": "awid_deauth",
            "split": "train",
            "policy": "Normal only"
        },
        {
            "session_id": "awid_disas",
            "split": "validation",
            "policy": "Normal and Anomaly"
        },
        {
            "session_id": "awid_reassoc",
            "split": "test",
            "policy": "Normal and Anomaly"
        }
    ])

    assignments.to_csv(
        ASSIGNMENTS, index=False
    )

    print("\n===== SPLIT SUMMARY =====")
    print(summary.to_string(index=False))

    print("\nOriginal windows:", len(df))
    print("Train windows:", len(train))
    print("Validation windows:", len(validation))
    print("Test windows:", len(test))
    print("Excluded train anomaly:", len(excluded))

    print("\n[PASS] Train contains Normal only")
    print("[PASS] Validation contains both classes")
    print("[PASS] Test contains both classes")
    print("[PASS] No session ID overlap")
    print("[PASS] Window count consistency")
    print("[PASS] AWID3 dataset splitting completed")


if __name__ == "__main__":
    main()
