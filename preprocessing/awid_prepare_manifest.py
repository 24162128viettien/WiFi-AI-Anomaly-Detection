
from pathlib import Path
from collections import Counter

import pandas as pd


REPORT = Path(
    "results/awid/awid_download_report.csv"
)

AUDIT = Path(
    "results/awid/awid_cleaning_report.csv"
)

OUTPUT = Path(
    "results/awid/awid_clean_manifest.csv"
)


def main():

    report = pd.read_csv(REPORT)
    audit = pd.read_csv(AUDIT)

    manifest = report.copy()

    manifest["original_path"] = manifest["local_path"]
    manifest["cleaning_status"] = "Unchanged"
    manifest["removed_rows"] = 0

    print("===== AWID3 CLEAN MANIFEST =====")

    if manifest["source_file"].duplicated().any():
        raise ValueError("Duplicate source files")

    if len(manifest) != 111:
        raise ValueError("Expected 111 source files")

    for _, row in audit.iterrows():

        if row["status"] != "PASS":
            raise ValueError("Cleaning audit failed")

        source = row["source_file"]
        path = Path(row["cleaned_path"])

        if not path.is_file():
            raise FileNotFoundError(path)

        mask = manifest["source_file"].eq(source)

        if mask.sum() != 1:
            raise ValueError("Invalid manifest entry")

        df = pd.read_csv(
            path,
            usecols=[
                "frame.number",
                "frame.time_relative",
                "Label"
            ],
            dtype=str
        )

        frames = pd.to_numeric(
            df["frame.number"],
            errors="raise"
        )

        times = pd.to_numeric(
            df["frame.time_relative"],
            errors="raise"
        )

        if frames.isna().any() or times.isna().any():
            raise ValueError("Missing frame metadata")

        if frames.duplicated().any():
            raise ValueError("Duplicate frames")

        if not frames.is_monotonic_increasing:
            raise ValueError("Invalid frame order")

        if not times.is_monotonic_increasing:
            raise ValueError("Invalid time order")

        counts = Counter(
            df["Label"].fillna("Missing")
        )

        normal = counts["Normal"]
        total = len(df)

        if total != int(row["cleaned_rows"]):
            raise ValueError("Cleaned row count mismatch")

        updates = {
            "local_path": str(path.resolve()),
            "total_packets": total,
            "normal_packets": normal,
            "other_labels": total - normal,
            "first_frame": frames.iloc[0],
            "last_frame": frames.iloc[-1],
            "first_time": times.iloc[0],
            "last_time": times.iloc[-1],
            "size_mb": round(
                path.stat().st_size / 1024**2, 2
            ),
            "original_labels": "; ".join(
                f"{label}:{count}"
                for label, count in counts.items()
            ),
            "cleaning_status": "Cleaned",
            "removed_rows": int(row["removed_rows"])
        }

        for column, value in updates.items():
            manifest.loc[mask, column] = value

        print("\n[UPDATED]", source)
        print("Original rows:", row["original_rows"])
        print("Cleaned rows:", total)
        print("Removed rows:", row["removed_rows"])
        print("Unknown labels:", counts["Unknown"])
        print("Cleaned path:", path)

    for path in manifest["local_path"]:

        if not Path(path).is_file():
            raise FileNotFoundError(path)

    original_total = report["total_packets"].sum()
    cleaned_total = manifest["total_packets"].sum()
    removed_total = manifest["removed_rows"].sum()

    assert original_total - cleaned_total == removed_total

    OUTPUT.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    manifest.to_csv(OUTPUT, index=False)

    print("\n===== MANIFEST SUMMARY =====")
    print("Total files:", len(manifest))
    print("Original rows:", original_total)
    print("Removed rows:", removed_total)
    print("Remaining rows:", cleaned_total)

    print(
        "Cleaned files:",
        manifest["cleaning_status"].eq("Cleaned").sum()
    )

    print(
        "Unchanged files:",
        manifest["cleaning_status"].eq("Unchanged").sum()
    )

    print("Output:", OUTPUT)

    print("\n[PASS] All input files available")
    print("[PASS] Row count consistency")
    print("[PASS] Clean manifest created")


if __name__ == "__main__":
    main()
