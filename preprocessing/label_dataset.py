
import argparse
import math
from pathlib import Path

import pandas as pd


def label_dataset(input_path, truth_path, output_path):

    df = pd.read_csv(input_path)
    truth = pd.read_csv(truth_path)

    feature_required = {
        "session_id",
        "window_start",
        "window_end",
        "label"
    }

    truth_required = {
        "session_id",
        "start_time",
        "end_time",
        "label",
        "attack_type",
        "source"
    }

    if not feature_required.issubset(df.columns):
        raise ValueError("Invalid feature dataset")

    if not truth_required.issubset(truth.columns):
        raise ValueError("Invalid ground truth file")

    if df.empty or truth.empty:
        raise ValueError("Empty input dataset")

    if not truth["label"].isin(
        ["Normal", "Anomaly"]
    ).all():
        raise ValueError("Invalid ground truth labels")

    for col in ["session_id", "source"]:
        if truth[col].fillna("").astype(str).str.strip().eq("").any():
            raise ValueError(f"Missing ground truth {col}")

    for col in ["start_time", "end_time"]:
        truth[col] = pd.to_numeric(
            truth[col], errors="raise"
        )

    for row in truth.itertuples(index=False):
        if (
            not math.isfinite(row.start_time)
            or not math.isfinite(row.end_time)
            or row.start_time < 0
            or row.end_time <= row.start_time
        ):
            raise ValueError("Invalid ground truth interval")

    if df.duplicated(
        ["session_id", "window_start"]
    ).any():
        raise ValueError("Duplicate feature windows")

    groups = {
        sid: group
        for sid, group in truth.groupby("session_id")
    }

    labels = []
    audit_rows = []

    print("===== GROUND TRUTH LABELING =====")
    print("Input:", input_path)
    print("Ground truth:", truth_path)
    print("Total windows:", len(df))

    for row in df.itertuples(index=False):

        start = float(row.window_start)
        end = float(row.window_end)

        if (
            not math.isfinite(start)
            or not math.isfinite(end)
            or start < 0
            or end <= start
        ):
            raise ValueError("Invalid feature window")

        session_id = row.session_id

        final_label = "Unknown"
        attack_types = ""
        sources = ""

        intervals = groups.get(session_id)

        if intervals is not None:

            overlapping = intervals[
                (intervals["start_time"] < end)
                & (intervals["end_time"] > start)
            ]

            attacks = overlapping[
                overlapping["label"] == "Anomaly"
            ]

            normals = overlapping[
                overlapping["label"] == "Normal"
            ]

            if not attacks.empty:

                final_label = "Anomaly"

                attack_types = ";".join(sorted(
                    set(
                        attacks["attack_type"]
                        .dropna()
                        .astype(str)
                    )
                ))

                sources = ";".join(sorted(
                    set(attacks["source"].astype(str))
                ))

            else:

                # Check complete Normal coverage,
                # including adjacent Normal intervals.

                covered_until = start

                normals = normals.sort_values(
                    "start_time"
                )

                for interval in normals.itertuples(index=False):

                    if interval.start_time > covered_until:
                        break

                    covered_until = max(
                        covered_until,
                        interval.end_time
                    )

                if covered_until >= end:

                    final_label = "Normal"

                    sources = ";".join(sorted(
                        set(normals["source"].astype(str))
                    ))

        labels.append(final_label)

        audit_rows.append({
            "session_id": session_id,
            "window_start": start,
            "window_end": end,
            "label": final_label,
            "attack_type": attack_types,
            "source": sources
        })

    df["label"] = labels

    verified = df[
        df["label"].isin(["Normal", "Anomaly"])
    ]

    unknown = df[
        df["label"] == "Unknown"
    ]

    output_path = Path(output_path)

    unknown_path = output_path.with_name(
        output_path.stem + "_unknown.csv"
    )

    audit_path = output_path.with_name(
        output_path.stem + "_label_audit.csv"
    )

    paths = [
        Path(input_path).resolve(),
        Path(truth_path).resolve(),
        output_path.resolve(),
        unknown_path.resolve(),
        audit_path.resolve()
    ]

    if len(set(paths)) != len(paths):
        raise ValueError("Input/output path collision")

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    verified.to_csv(output_path, index=False)
    unknown.to_csv(unknown_path, index=False)

    pd.DataFrame(audit_rows).to_csv(
        audit_path,
        index=False
    )

    print("\n===== LABELING RESULT =====")
    print("Total windows:", len(df))
    print("Normal:", (df["label"] == "Normal").sum())
    print("Anomaly:", (df["label"] == "Anomaly").sum())
    print("Unknown:", len(unknown))
    print("Verified windows:", len(verified))

    print("\nVerified dataset:", output_path)
    print("Unknown dataset:", unknown_path)
    print("Label audit:", audit_path)

    print("[PASS] Ground truth labeling completed")


if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="Label Wi-Fi dataset by time intervals"
    )

    parser.add_argument("input")

    parser.add_argument(
        "--ground-truth",
        required=True
    )

    parser.add_argument(
        "-o",
        "--output",
        required=True
    )

    args = parser.parse_args()

    label_dataset(
        args.input,
        args.ground_truth,
        args.output
    )
