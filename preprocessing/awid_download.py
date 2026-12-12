
import argparse
from pathlib import Path
from collections import Counter

import kagglehub
import pandas as pd


DATASET = "suumia/awid3-dataset/versions/1"

DATA_ROOT = Path(
    "/mnt/hgfs/WiFi-AI-Data/AWID3"
)

REPORT_PATH = Path(
    "results/awid/awid_download_report.csv"
)


def inspect_file(path):

    counts = Counter()

    first_frame = None
    last_frame = None
    first_time = None
    last_time = None

    reader = pd.read_csv(
        path,
        usecols=[
            "frame.number",
            "frame.time_relative",
            "Label"
        ],
        dtype=str,
        chunksize=10000
    )

    for chunk in reader:

        if chunk.empty:
            continue

        counts.update(
            chunk["Label"]
            .fillna("Missing")
            .str.strip()
        )

        if first_frame is None:

            first_frame = chunk[
                "frame.number"
            ].iloc[0]

            first_time = chunk[
                "frame.time_relative"
            ].iloc[0]

        last_frame = chunk[
            "frame.number"
        ].iloc[-1]

        last_time = chunk[
            "frame.time_relative"
        ].iloc[-1]

    return {
        "counts": counts,
        "total": sum(counts.values()),
        "first_frame": first_frame,
        "last_frame": last_frame,
        "first_time": first_time,
        "last_time": last_time
    }


def save_report(row):

    REPORT_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    df = pd.DataFrame([row])

    if REPORT_PATH.exists():

        old = pd.read_csv(REPORT_PATH)

        df = pd.concat(
            [old, df],
            ignore_index=True
        )

        df = df.drop_duplicates(
            subset=["source_file"],
            keep="last"
        )

    df.to_csv(
        REPORT_PATH,
        index=False
    )


def download_file(source_file):

    if not source_file.startswith("CSV/"):
        raise ValueError(
            "Expected path starting with CSV/"
        )

    relative = Path(source_file)

    if ".." in relative.parts:
        raise ValueError("Invalid source path")

    print("\n===== AWID3 DOWNLOAD =====")
    print("Source:", source_file)

    path = kagglehub.dataset_download(
        DATASET,
        path=source_file,
        output_dir=str(DATA_ROOT / relative.parts[1])
    )

    path = Path(path)

    print("\n===== FILE INSPECTION =====")

    stats = inspect_file(path)

    print("File:", path.name)
    print("Total packets:", stats["total"])
    print("First frame:", stats["first_frame"])
    print("Last frame:", stats["last_frame"])
    print("First time:", stats["first_time"])
    print("Last time:", stats["last_time"])

    print("\n===== ORIGINAL LABELS =====")

    for label, count in stats["counts"].items():

        percentage = (
            count / stats["total"] * 100
            if stats["total"] else 0
        )

        print(
            f"{label}: {count:,} "
            f"({percentage:.2f}%)"
        )

    normal = sum(
        count
        for label, count in stats["counts"].items()
        if label.lower() == "normal"
    )

    row = {
        "source_file": source_file,
        "local_path": str(path),
        "size_mb": round(
            path.stat().st_size / 1024**2, 2
        ),
        "total_packets": stats["total"],
        "normal_packets": normal,
        "other_labels": stats["total"] - normal,
        "first_frame": stats["first_frame"],
        "last_frame": stats["last_frame"],
        "first_time": stats["first_time"],
        "last_time": stats["last_time"],
        "original_labels": "; ".join(
            f"{label}:{count}"
            for label, count
            in stats["counts"].items()
        )
    }

    save_report(row)

    print("\nReport:", REPORT_PATH)

    print("[PASS] Download and inspection")


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "files",
        nargs="+"
    )

    args = parser.parse_args()

    for source_file in args.files:

        download_file(source_file)
