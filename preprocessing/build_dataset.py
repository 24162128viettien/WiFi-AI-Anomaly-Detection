
import argparse
import re
import subprocess
import sys
import time
from pathlib import Path

import pandas as pd


ROOT = Path(__file__).resolve().parents[1]
PREPROCESSING = ROOT / "preprocessing"

KEYS = [
    "session_id",
    "window_start",
    "window_end"
]

COUNTS = [
    "packet_count",
    "auth_count",
    "deauth_count",
    "disassoc_count"
]


def resolve_path(value):

    path = Path(value)

    if not path.is_absolute():
        path = ROOT / path

    return path.resolve()


def run_module(module, *args):

    command = [
        sys.executable,
        str(PREPROCESSING / module),
        *map(str, args)
    ]

    subprocess.run(command, check=True)


def check_metadata(features, metadata):

    expected = (
        features
        .set_index(KEYS)[COUNTS]
        .sort_index()
    )

    actual = (
        metadata
        .groupby(KEYS)[COUNTS]
        .sum()
        .sort_index()
    )

    pd.testing.assert_frame_equal(
        expected,
        actual,
        check_dtype=False
    )

    print("[PASS] Metadata consistency")


def build_dataset(
    manifest_path,
    output_dir,
    mode
):

    manifest_path = resolve_path(manifest_path)
    output_dir = resolve_path(output_dir)

    manifest = pd.read_csv(
        manifest_path,
        dtype=str
    ).fillna("")

    required = {
        "session_id",
        "pcap_path",
        "source",
        "security_mode",
        "purpose",
        "label_status",
        "label",
        "ground_truth_path"
    }

    missing = required - set(manifest.columns)

    if missing:
        raise ValueError(
            f"Missing manifest columns: {sorted(missing)}"
        )

    if manifest["session_id"].duplicated().any():
        raise ValueError("Duplicate session IDs")

    manifest = manifest[
        manifest["purpose"] == mode
    ]

    if manifest.empty:
        raise ValueError(
            f"No sessions available for mode: {mode}"
        )

    if mode == "experiment":

        allowed = {
            "verified_uniform",
            "verified_intervals"
        }

        if not manifest["label_status"].isin(allowed).all():
            raise ValueError(
                "Unverified experiment sessions"
            )

        if manifest["source"].str.contains(
            "mock|synthetic",
            case=False,
            regex=True
        ).any():
            raise ValueError(
                "Synthetic data cannot be used for experiments"
            )

    capture_paths = [
        resolve_path(p)
        for p in manifest["pcap_path"]
    ]

    if len(capture_paths) != len(set(capture_paths)):
        raise ValueError(
            "Same capture assigned to multiple sessions"
        )

    if output_dir.exists():
        raise FileExistsError(
            "Output directory already exists. "
            "Choose a new output directory."
        )

    raw_dir = output_dir / "raw"
    feature_dir = output_dir / "features"
    metadata_dir = output_dir / "metadata"
    label_dir = output_dir / "labels"

    for directory in [
        raw_dir,
        feature_dir,
        metadata_dir,
        label_dir
    ]:
        directory.mkdir(
            parents=True,
            exist_ok=True
        )

    start_time = time.perf_counter()

    feature_frames = []
    metadata_frames = []
    audit_frames = []
    reports = []

    print("===== DATASET BUILDER V2 =====")
    print("Mode:", mode)
    print("Sessions:", len(manifest))

    for row in manifest.itertuples(index=False):

        session_id = row.session_id

        print("\n" + "=" * 60)
        print("Session:", session_id)

        if not re.fullmatch(
            r"[A-Za-z0-9_-]+",
            session_id
        ):
            raise ValueError("Invalid session ID")

        pcap = resolve_path(row.pcap_path)

        if not pcap.is_file():
            raise FileNotFoundError(pcap)

        interval_mode = row.label_status in {
            "verified_intervals",
            "mock_intervals"
        }

        if interval_mode:

            if not row.ground_truth_path:
                raise ValueError(
                    "Missing ground truth path"
                )

            truth_path = resolve_path(
                row.ground_truth_path
            )

            if not truth_path.is_file():
                raise FileNotFoundError(truth_path)

            if mode == "experiment":

                truth = pd.read_csv(
                    truth_path,
                    dtype=str
                ).fillna("")

                if truth["source"].str.contains(
                    "mock|synthetic",
                    case=False,
                    regex=True
                ).any():
                    raise ValueError(
                        "Synthetic ground truth is forbidden"
                    )

            initial_label = "Unknown"

        else:

            if row.label not in ["Normal", "Anomaly"]:
                raise ValueError("Invalid session label")

            if row.label_status not in {
                "normal_sample",
                "verified_uniform"
            }:
                raise ValueError("Unverified label status")

            initial_label = row.label

        raw_file = raw_dir / f"{session_id}.csv"

        feature_file = (
            feature_dir / f"{session_id}.csv"
        )

        metadata_file = (
            metadata_dir / f"{session_id}.csv"
        )

        # Step 1: Packet parsing
        print("\n[STEP 1] Packet parsing")

        run_module(
            "packet_parser.py",
            pcap,
            "-o", raw_file
        )

        # Step 2: Feature extraction
        print("\n[STEP 2] Feature extraction")

        run_module(
            "feature_extraction.py",
            raw_file,
            "--session-id", session_id,
            "--label", initial_label,
            "-o", feature_file
        )

        # Step 3: Metadata extraction
        print("\n[STEP 3] Metadata extraction")

        run_module(
            "extract_metadata.py",
            raw_file,
            "--session-id", session_id,
            "-o", metadata_file
        )

        features = pd.read_csv(feature_file)
        metadata = pd.read_csv(metadata_file)

        check_metadata(features, metadata)

        original_windows = len(features)

        # Step 4: Ground truth labeling
        print("\n[STEP 4] Labeling")

        if interval_mode:

            labeled_file = (
                label_dir / f"{session_id}_labeled.csv"
            )

            run_module(
                "label_dataset.py",
                feature_file,
                "--ground-truth", truth_path,
                "-o", labeled_file
            )

            audit_file = labeled_file.with_name(
                labeled_file.stem + "_label_audit.csv"
            )

            audit_frames.append(
                pd.read_csv(audit_file)
            )

            features = pd.read_csv(labeled_file)

            final_file = labeled_file

        else:

            final_file = feature_file

            audit = features[KEYS + ["label"]].copy()

            audit["attack_type"] = ""
            audit["source"] = row.source

            audit_frames.append(audit)

        # Step 5: Validate labeled data
        print("\n[STEP 5] Dataset validation")

        if features.empty:
            raise ValueError(
                f"No labeled windows: {session_id}"
            )

        run_module(
            "validate_dataset.py",
            final_file
        )

        # Retain metadata for labeled windows only
        metadata = metadata.merge(
            features[KEYS],
            on=KEYS,
            how="inner",
            validate="many_to_one"
        )

        check_metadata(features, metadata)

        feature_frames.append(features)
        metadata_frames.append(metadata)

        reports.append({
            "session_id": session_id,
            "source": row.source,
            "security_mode": row.security_mode,
            "original_windows": original_windows,
            "labeled_windows": len(features),
            "excluded_windows":
                original_windows - len(features),
            "normal_windows":
                int((features["label"] == "Normal").sum()),
            "anomaly_windows":
                int((features["label"] == "Anomaly").sum()),
            "packets":
                int(features["packet_count"].sum()),
            "status": "PASS"
        })

        print(f"[PASS] Session {session_id}")

    # Step 6: Merge all sessions
    print("\n[STEP 6] Merge sessions")

    dataset = pd.concat(
        feature_frames,
        ignore_index=True
    )

    metadata = pd.concat(
        metadata_frames,
        ignore_index=True
    )

    audit = pd.concat(
        audit_frames,
        ignore_index=True
    )

    report = pd.DataFrame(reports)

    dataset_file = (
        output_dir / "wifi_dataset.csv"
    )

    dataset_temp = (
        output_dir / "wifi_dataset.csv.part"
    )

    dataset.to_csv(
        dataset_temp,
        index=False
    )

    run_module(
        "validate_dataset.py",
        dataset_temp
    )

    check_metadata(dataset, metadata)

    metadata.to_csv(
        output_dir / "window_metadata.csv",
        index=False
    )

    audit.to_csv(
        output_dir / "label_audit.csv",
        index=False
    )

    report.to_csv(
        output_dir / "dataset_build_report.csv",
        index=False
    )

    manifest.to_csv(
        output_dir / "session_manifest.csv",
        index=False
    )

    dataset_temp.replace(dataset_file)

    elapsed = time.perf_counter() - start_time

    print("\n===== BUILD RESULT =====")
    print("Mode:", mode)
    print("Sessions:", len(reports))
    print("Windows:", len(dataset))

    print("Normal:",
          (dataset["label"] == "Normal").sum())

    print("Anomaly:",
          (dataset["label"] == "Anomaly").sum())

    print("Metadata rows:", len(metadata))

    print("Excluded windows:",
          report["excluded_windows"].sum())

    print("Output:", output_dir)
    print(f"Execution time: {elapsed:.2f}s")

    if mode != "experiment":
        print("[WARNING] NOT FOR AI TRAINING")

    print("[PASS] Dataset Builder V2 completed")


if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="Wi-Fi Dataset Builder V2"
    )

    parser.add_argument(
        "--manifest",
        default="datasets/session_manifest.csv"
    )

    parser.add_argument(
        "--mode",
        choices=[
            "integration",
            "experiment"
        ],
        required=True
    )

    parser.add_argument(
        "-o",
        "--output",
        required=True,
        help="New output directory"
    )

    args = parser.parse_args()

    build_dataset(
        args.manifest,
        args.output,
        args.mode
    )
