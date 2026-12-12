
from pathlib import Path
import shutil

import pandas as pd

from awid_download import download_file


REPORT = Path(
    "results/awid/awid_download_report.csv"
)

DATA_ROOT = Path(
    "/mnt/hgfs/WiFi-AI-Data/AWID3"
)

MIN_FREE_GB = 10

CATEGORIES = [
    ("1.Deauth", "Deauth", 32),
    ("2.Disas", "Disas", 40),
    ("3.(Re)Assoc", "(Re)Assoc", 36)
]


def existing_files():

    if not REPORT.exists():
        return set()

    df = pd.read_csv(REPORT)

    return {
        row["source_file"]
        for _, row in df.iterrows()
        if Path(str(row["local_path"])).is_file()
    }


def check_disk():

    free_gb = shutil.disk_usage(
        DATA_ROOT
    ).free / 1024**3

    if free_gb < MIN_FREE_GB:

        raise SystemExit(
            f"[STOP] Free disk space: {free_gb:.2f} GB. "
            f"Minimum required: {MIN_FREE_GB} GB."
        )


def main():

    downloaded = existing_files()

    sources = []

    for category, prefix, maximum in CATEGORIES:

        for index in range(maximum + 1):

            sources.append(
                f"CSV/{category}/{prefix}_{index}.csv"
            )

    total = len(sources)

    print("===== AWID3 FULL COLLECTION =====")
    print("Expected files:", total)
    print("Existing files:", len(set(sources) & downloaded))

    for number, source in enumerate(sources, 1):

        print(f"\n[{number}/{total}] {source}")

        if source in downloaded:

            print("[SKIP] Already downloaded")
            continue

        check_disk()

        download_file(source)

        downloaded.add(source)

    print("\n===== COLLECTION RESULT =====")

    downloaded = existing_files()

    missing = set(sources) - downloaded

    print("Expected files:", total)
    print("Available files:", total - len(missing))
    print("Missing files:", len(missing))

    if missing:

        for source in sorted(missing):
            print("[MISSING]", source)

        raise SystemExit(1)

    print("[PASS] All AWID3 files collected")


if __name__ == "__main__":
    main()
