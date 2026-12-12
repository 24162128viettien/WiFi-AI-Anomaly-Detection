
from pathlib import Path

import numpy as np
import pandas as pd


REPORT = Path(
    "results/awid/awid_clean_manifest.csv"
)

OUTPUT = Path(
    "results/awid/awid_session_check_v2.csv"
)

CATEGORIES = {
    "1.Deauth": 33,
    "2.Disas": 41,
    "3.(Re)Assoc": 37
}


def main():

    df = pd.read_csv(REPORT)

    df = df.drop_duplicates(
        "source_file",
        keep="last"
    )

    df["category"] = (
        df["source_file"]
        .str.split("/")
        .str[1]
    )

    df["file_index"] = (
        df["source_file"]
        .str.extract(r"_(\d+)\.csv$")
        .astype(int)
    )

    df = df[
        df["category"].isin(CATEGORIES)
    ].copy()

    numeric_columns = [
        "first_frame",
        "last_frame",
        "first_time",
        "last_time",
        "total_packets"
    ]

    for col in numeric_columns:

        df[col] = pd.to_numeric(
            df[col],
            errors="raise"
        )

    if not np.isfinite(
        df[numeric_columns].to_numpy()
    ).all():

        raise ValueError("Invalid numeric metadata")

    df = df.sort_values([
        "category",
        "file_index"
    ])

    results = []

    print("===== AWID3 SESSION CHECK =====")

    for category, expected_count in CATEGORIES.items():

        group = df[
            df["category"] == category
        ]

        expected_indices = set(
            range(expected_count)
        )

        actual_indices = set(
            group["file_index"]
        )

        if actual_indices != expected_indices:

            raise ValueError(
                f"Incomplete files: {category}"
            )

        print("\n===== SESSION:", category, "=====")

        previous = None
        errors = 0
        warnings = 0

        for _, row in group.iterrows():

            if not Path(str(row["local_path"])).is_file():

                raise FileNotFoundError(
                    row["local_path"]
                )

            frame_gap = 0
            time_gap = 0.0
            status = "PASS"

            if (
                row["first_frame"] > row["last_frame"]
                or row["first_time"] > row["last_time"]
                or row["first_time"] < 0
                or row["total_packets"] <= 0
            ):

                raise ValueError(
                    f"Invalid metadata: {row['source_file']}"
                )

            frame_span = (
                row["last_frame"]
                - row["first_frame"] + 1
            )

            missing_inside = int(
                frame_span - row["total_packets"]
            )

            if missing_inside < 0:

                status = "ERROR"

            elif missing_inside > 0:

                status = "WARNING"

            if previous is not None:

                frame_gap = int(
                    row["first_frame"]
                    - previous["last_frame"] - 1
                )

                time_gap = (
                    row["first_time"]
                    - previous["last_time"]
                )

                if frame_gap < 0 or time_gap < 0:

                    status = "ERROR"

                elif frame_gap > 0 and status != "ERROR":

                    status = "WARNING"

            if status == "ERROR":
                errors += 1

            elif status == "WARNING":
                warnings += 1

            print(
                f"[{status}] "
                f"{Path(row['source_file']).name} "
                f"| Frame gap: {frame_gap} "
                f"| Time gap: {time_gap:.6f}s "
                f"| Missing inside: {missing_inside}"
            )

            results.append({
                "category": category,
                "source_file": row["source_file"],
                "file_index": row["file_index"],
                "first_frame": row["first_frame"],
                "last_frame": row["last_frame"],
                "first_time": row["first_time"],
                "last_time": row["last_time"],
                "total_packets": row["total_packets"],
                "frame_gap": frame_gap,
                "time_gap": time_gap,
                "missing_inside": missing_inside,
                "status": status
            })

            previous = row

        print("\nFiles:", len(group))
        print("Packets:", group["total_packets"].sum())
        print("Warnings:", warnings)
        print("Errors:", errors)

    result = pd.DataFrame(results)

    OUTPUT.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    result.to_csv(
        OUTPUT,
        index=False
    )

    print("\n===== FINAL SESSION SUMMARY =====")

    print(
        result.groupby(
            ["category", "status"]
        ).size().to_string()
    )

    print("\nReport:", OUTPUT)

    if result["status"].eq("ERROR").any():

        raise SystemExit(
            "[FAIL] Session continuity errors"
        )

    print("[PASS] Session boundary inspection completed")


if __name__ == "__main__":
    main()
