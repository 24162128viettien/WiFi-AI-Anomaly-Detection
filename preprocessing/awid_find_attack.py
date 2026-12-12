
import argparse
from pathlib import Path

import pandas as pd

from awid_download import download_file


REPORT = Path("results/awid/awid_download_report.csv")


def search_attack(category, prefix, max_index):

    print("===== AWID3 ATTACK SEARCH =====")
    print("Category:", category)
    print("Maximum index:", max_index)

    for index in range(max_index, -1, -1):

        source = f"CSV/{category}/{prefix}_{index}.csv"

        print("\nChecking:", source)

        if REPORT.exists():
            report = pd.read_csv(REPORT)
            rows = report[report["source_file"] == source]
        else:
            rows = pd.DataFrame()

        if rows.empty:

            download_file(source)

        else:

            local_path = Path(rows.iloc[-1]["local_path"])

            if not local_path.is_file():
                download_file(source)
            else:
                print("[SKIP DOWNLOAD] Already downloaded")

        report = pd.read_csv(REPORT)

        rows = report[
            report["source_file"] == source
        ]

        if rows.empty:
            raise ValueError(f"Missing report entry: {source}")

        row = rows.iloc[-1]

        print("Original labels:", row["original_labels"])

        if int(row["other_labels"]) > 0:

            print("\n===== CANDIDATE FOUND =====")
            print("File:", source)
            print("Total packets:", row["total_packets"])
            print("Normal packets:", row["normal_packets"])
            print("Non-normal packets:", row["other_labels"])
            print("Original labels:", row["original_labels"])

            print("\n[PASS] Non-normal candidate found")

            return

    print("[WARNING] No non-normal labels found")


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument("--category", required=True)
    parser.add_argument("--prefix", required=True)
    parser.add_argument("--max-index", type=int, required=True)

    args = parser.parse_args()

    if args.max_index < 0:
        parser.error("--max-index must be non-negative")

    search_attack(
        args.category,
        args.prefix,
        args.max_index
    )
