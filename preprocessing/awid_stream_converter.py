
import argparse
import shutil
from pathlib import Path
from collections import Counter, defaultdict

import numpy as np
import pandas as pd


MANIFEST = Path("results/awid/awid_clean_manifest.csv")

SESSION_CHECK = Path(
    "results/awid/awid_session_check_v2.csv"
)

OUTPUT = Path("datasets/awid/sessions")
LABEL_OUTPUT = Path("datasets/awid/labels")
REPORT = Path("results/awid/awid_stream_report.csv")

CHUNK_SIZE = 10000
WINDOW_SIZE = 5

CATEGORIES = {
    "1.Deauth": ("awid_deauth", 33),
    "2.Disas": ("awid_disas", 41),
    "3.(Re)Assoc": ("awid_reassoc", 37)
}

FIELD_MAP = {
    "frame.number": "frame_number",
    "frame.time_relative": "time",
    "frame.time_epoch": "timestamp",
    "frame.len": "frame_length",
    "wlan.sa": "src_mac",
    "wlan.da": "dst_mac",
    "wlan.bssid": "bssid",
    "wlan.fc.retry": "retry",
    "wlan.fixed.reason_code": "reason_code",
    "eapol.type": "eapol_type",
    "wlan_rsna_eapol.keydes.msgnr": "eapol_message",
    "radiotap.dbm_antsignal": "rssi"
}

PACKET_COLUMNS = [
    "frame_number", "time", "timestamp",
    "frame_length", "src_mac", "dst_mac",
    "bssid", "subtype", "retry", "auth_seq",
    "status_code", "reason_code", "eapol_type",
    "eapol_message", "rssi"
]

REQUIRED = list(FIELD_MAP) + [
    "wlan.fc.type",
    "wlan.fc.subtype",
    "Label"
]


def normalize_label(value):

    value = str(value).strip().lower()

    if value == "normal":
        return "Normal"

    if value in {"deauth", "disas", "(re)assoc"}:
        return "Anomaly"

    return "Unknown"


def check_disk():

    paths = [
        Path("."),
        Path("/mnt/hgfs/WiFi-AI-Data")
    ]

    for path in paths:

        free = shutil.disk_usage(path).free

        if free < 10 * 1024**3:

            raise RuntimeError(
                f"Low disk space: {path}"
            )


def process_session(category, group):

    session_id, expected_files = CATEGORIES[category]

    if len(group) != expected_files:
        raise ValueError("Incomplete recording")

    if set(group["file_index"]) != set(
        range(expected_files)
    ):
        raise ValueError("Missing file indices")

    packet_path = OUTPUT / f"{session_id}_packets.csv"

    label_path = (
        LABEL_OUTPUT /
        f"{session_id}_window_labels.csv"
    )

    packet_temp = packet_path.with_suffix(".csv.part")
    label_temp = label_path.with_suffix(".csv.part")

    previous_frame = None
    previous_time = None

    missing_frames = 0
    total_packets = 0
    first = True

    raw_labels = Counter()
    packet_labels = Counter()
    windows = defaultdict(Counter)
    missing_fields = Counter()

    print("\n===== SESSION:", session_id, "=====")
    print("Expected files:", expected_files)

    try:

        for position, (_, row) in enumerate(
            group.iterrows(), 1
        ):

            check_disk()

            path = Path(row["local_path"])

            if not path.is_file():
                raise FileNotFoundError(path)

            print(
                f"[{position}/{expected_files}] "
                f"{path.name}",
                flush=True
            )

            header = pd.read_csv(path, nrows=0)

            missing = [
                col for col in REQUIRED
                if col not in header.columns
            ]

            if missing:
                raise ValueError(
                    f"Missing fields: {missing}"
                )

            file_packets = 0

            reader = pd.read_csv(
                path,
                usecols=REQUIRED,
                dtype=str,
                chunksize=CHUNK_SIZE
            )

            for chunk in reader:

                if chunk.empty:
                    continue

                packets = chunk[
                    list(FIELD_MAP)
                ].rename(
                    columns=FIELD_MAP
                ).copy()

                frames = pd.to_numeric(
                    packets["frame_number"],
                    errors="coerce"
                )

                times = pd.to_numeric(
                    packets["time"],
                    errors="coerce"
                )

                invalid = (
                    frames.isna()
                    | times.isna()
                    | ~np.isfinite(frames)
                    | ~np.isfinite(times)
                    | frames.le(0)
                    | frames.mod(1).ne(0)
                    | times.lt(0)
                )

                if invalid.any():
                    raise ValueError(
                        f"Invalid frame metadata: {path.name}"
                    )

                frame_values = frames.to_numpy(
                    dtype=np.int64
                )

                time_values = times.to_numpy(
                    dtype=float
                )

                differences = np.diff(frame_values)

                if (differences <= 0).any():
                    raise ValueError(
                        f"Duplicate or unordered frames: {path.name}"
                    )

                if (np.diff(time_values) < 0).any():
                    raise ValueError(
                        f"Unordered timestamps: {path.name}"
                    )

                missing_frames += int(
                    np.maximum(
                        differences - 1, 0
                    ).sum()
                )

                if previous_frame is not None:

                    gap = (
                        int(frame_values[0])
                        - previous_frame
                    )

                    if gap <= 0:
                        raise ValueError(
                            "Frame overlap between chunks"
                        )

                    missing_frames += max(gap - 1, 0)

                if previous_time is not None:

                    if time_values[0] < previous_time:
                        raise ValueError("Timestamp reset")

                previous_frame = int(frame_values[-1])
                previous_time = float(time_values[-1])

                frame_type = pd.to_numeric(
                    chunk["wlan.fc.type"],
                    errors="coerce"
                )

                frame_subtype = pd.to_numeric(
                    chunk["wlan.fc.subtype"],
                    errors="coerce"
                )

                valid_type = (
                    frame_type.between(0, 3)
                    & frame_subtype.between(0, 15)
                    & frame_type.mod(1).eq(0)
                    & frame_subtype.mod(1).eq(0)
                )

                if not valid_type.all():
                    raise ValueError(
                        f"Invalid WLAN type/subtype: {path.name}"
                    )

                combined = (
                    frame_type.astype(int) * 16
                    + frame_subtype.astype(int)
                )

                packets["frame_number"] = frame_values

                packets["subtype"] = combined.map(
                    lambda x: f"0x{x:02x}"
                )

                packets["auth_seq"] = pd.NA
                packets["status_code"] = pd.NA

                packets = packets[PACKET_COLUMNS]

                for col in PACKET_COLUMNS:

                    missing_fields[col] += int(
                        packets[col].isna().sum()
                    )

                original = (
                    chunk["Label"]
                    .fillna("Missing")
                    .str.strip()
                )

                labels = original.map(normalize_label)

                raw_labels.update(original)
                packet_labels.update(labels)

                window_ids = np.floor(
                    time_values / WINDOW_SIZE
                ).astype(np.int64)

                for window_id, label in zip(
                    window_ids, labels
                ):

                    windows[int(window_id)][label] += 1

                packets.to_csv(
                    packet_temp,
                    mode="w" if first else "a",
                    header=first,
                    index=False
                )

                first = False

                total_packets += len(packets)
                file_packets += len(packets)

            if file_packets != int(row["total_packets"]):

                raise ValueError(
                    f"Packet count mismatch: {path.name}"
                )

        expected_packets = int(
            group["total_packets"].sum()
        )

        if total_packets != expected_packets:
            raise ValueError("Session packet count mismatch")

        if total_packets != sum(packet_labels.values()):
            raise ValueError("Label count mismatch")

        rows = []

        for window_id, counts in sorted(windows.items()):

            if counts["Anomaly"] > 0:
                label = "Anomaly"

            elif counts["Unknown"] > 0:
                label = "Unknown"

            else:
                label = "Normal"

            start = window_id * WINDOW_SIZE

            rows.append({
                "session_id": session_id,
                "window_start": start,
                "window_end": start + WINDOW_SIZE,
                "normal_packets": counts["Normal"],
                "anomaly_packets": counts["Anomaly"],
                "unknown_packets": counts["Unknown"],
                "label": label
            })

        labels_df = pd.DataFrame(rows)

        counted_packets = labels_df[[
            "normal_packets",
            "anomaly_packets",
            "unknown_packets"
        ]].to_numpy().sum()

        if counted_packets != total_packets:
            raise ValueError("Window packet count mismatch")

        labels_df.to_csv(label_temp, index=False)

        packet_temp.replace(packet_path)
        label_temp.replace(label_path)

    except BaseException:

        packet_temp.unlink(missing_ok=True)
        label_temp.unlink(missing_ok=True)

        raise

    window_counts = Counter(labels_df["label"])

    print("\n===== ORIGINAL LABELS =====")

    for label, count in raw_labels.items():
        print(label, ":", count)

    print("\n===== SESSION RESULT =====")
    print("Session:", session_id)
    print("Files:", expected_files)
    print("Total packets:", total_packets)
    print("Missing frames:", missing_frames)
    print("Normal packets:", packet_labels["Normal"])
    print("Anomaly packets:", packet_labels["Anomaly"])
    print("Unknown packets:", packet_labels["Unknown"])
    print("Normal windows:", window_counts["Normal"])
    print("Anomaly windows:", window_counts["Anomaly"])
    print("Unknown windows:", window_counts["Unknown"])
    print("Total windows:", len(labels_df))
    print("Packet output:", packet_path)
    print("Label output:", label_path)

    print("\n===== MISSING FIELD COUNTS =====")

    for field, count in missing_fields.items():
        print(field, ":", count)

    print("\n[PASS] Session conversion completed")

    return {
        "session_id": session_id,
        "category": category,
        "files": expected_files,
        "total_packets": total_packets,
        "missing_frames": missing_frames,
        "normal_packets": packet_labels["Normal"],
        "anomaly_packets": packet_labels["Anomaly"],
        "unknown_packets": packet_labels["Unknown"],
        "total_windows": len(labels_df),
        "normal_windows": window_counts["Normal"],
        "anomaly_windows": window_counts["Anomaly"],
        "unknown_windows": window_counts["Unknown"],
        "packet_path": str(packet_path),
        "label_path": str(label_path),
        "status": "PASS"
    }


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--category",
        choices=list(CATEGORIES),
        default=None
    )

    args = parser.parse_args()

    checked = pd.read_csv(SESSION_CHECK)

    if len(checked) != 111:
        raise ValueError("Incomplete session check")

    if checked["status"].eq("ERROR").any():
        raise ValueError("Unresolved session errors")

    manifest = pd.read_csv(MANIFEST)

    if len(manifest) != 111:
        raise ValueError("Expected 111 files")

    if manifest["source_file"].duplicated().any():
        raise ValueError("Duplicate source files")

    if set(checked["source_file"]) != set(
        manifest["source_file"]
    ):
        raise ValueError("Manifest/check mismatch")

    manifest["category"] = (
        manifest["source_file"].str.split("/").str[1]
    )

    manifest["file_index"] = (
        manifest["source_file"]
        .str.extract(r"_(\d+)\.csv$")
        .astype(int)
    )

    manifest = manifest.sort_values([
        "category",
        "file_index"
    ])

    OUTPUT.mkdir(parents=True, exist_ok=True)
    LABEL_OUTPUT.mkdir(parents=True, exist_ok=True)
    REPORT.parent.mkdir(parents=True, exist_ok=True)

    selected = (
        [args.category]
        if args.category
        else list(CATEGORIES)
    )

    for category in selected:

        group = manifest[
            manifest["category"] == category
        ]

        result = process_session(category, group)

        current = pd.DataFrame([result])

        if REPORT.exists():

            old = pd.read_csv(REPORT)

            current = pd.concat(
                [old, current],
                ignore_index=True
            )

            current = current.drop_duplicates(
                "session_id",
                keep="last"
            )

        current.to_csv(REPORT, index=False)

    print("\n===== STREAMING CONVERTER SUMMARY =====")

    report = pd.read_csv(REPORT)

    columns = [
        "session_id",
        "files",
        "total_packets",
        "normal_windows",
        "anomaly_windows",
        "unknown_windows",
        "status"
    ]

    print(report[columns].to_string(index=False))

    print("\n[PASS] Selected sessions converted")


if __name__ == "__main__":
    main()
