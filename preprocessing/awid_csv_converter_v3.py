
import argparse
from pathlib import Path
from collections import Counter, defaultdict

import numpy as np
import pandas as pd


WINDOW_SIZE = 5
CHUNK_SIZE = 10000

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
    "frame_number",
    "time",
    "timestamp",
    "frame_length",
    "src_mac",
    "dst_mac",
    "bssid",
    "subtype",
    "retry",
    "auth_seq",
    "status_code",
    "reason_code",
    "eapol_type",
    "eapol_message",
    "rssi"
]


def normalize_label(value):

    value = str(value).strip().lower()

    if value == "normal":
        return "Normal"

    if value in {
        "deauth",
        "disas",
        "(re)assoc"
    }:
        return "Anomaly"

    return "Unknown"

def convert(input_path, output_path,
            labels_path, session_id):

    input_path = Path(input_path)
    output_path = Path(output_path)
    labels_path = Path(labels_path)

    if len({
        input_path.resolve(),
        output_path.resolve(),
        labels_path.resolve()
    }) != 3:
        raise ValueError("Input/output path collision")

    header = pd.read_csv(input_path, nrows=0)

    required = list(FIELD_MAP) + [
        "wlan.fc.type",
        "wlan.fc.subtype",
        "Label"
    ]

    missing = [
        col for col in required
        if col not in header.columns
    ]

    if missing:
        raise ValueError(
            f"Required fields missing: {missing}"
        )

    output_path.parent.mkdir(
        parents=True, exist_ok=True
    )

    labels_path.parent.mkdir(
        parents=True, exist_ok=True
    )

    packet_temp = output_path.with_suffix(".csv.part")
    label_temp = labels_path.with_suffix(".csv.part")

    raw_labels = Counter()
    packet_labels = Counter()
    windows = defaultdict(Counter)

    total = 0
    first = True
    previous_time = None

    print("===== AWID3 CSV CONVERTER V2 =====")
    print("Input:", input_path)
    print("Columns:", len(header.columns))
    print("Session:", session_id)

    print("\n[FOUND] wlan.fc.type")
    print("[FOUND] wlan.fc.subtype")
    print("[DERIVED] subtype = type * 16 + subtype")
    print("[UNAVAILABLE] auth_seq")
    print("[UNAVAILABLE] status_code")
    print("[WARNING] auth_failure_count is unavailable")

    try:

        reader = pd.read_csv(
            input_path,
            usecols=required,
            chunksize=CHUNK_SIZE,
            dtype=str
        )

        for index, chunk in enumerate(reader, 1):

            packets = chunk[list(FIELD_MAP)].rename(
                columns=FIELD_MAP
            ).copy()

            frame_type = pd.to_numeric(
                chunk["wlan.fc.type"],
                errors="coerce"
            )

            frame_subtype = pd.to_numeric(
                chunk["wlan.fc.subtype"],
                errors="coerce"
            )

            valid = (
                frame_type.between(0, 3)
                & frame_subtype.between(0, 15)
                & frame_type.mod(1).eq(0)
                & frame_subtype.mod(1).eq(0)
            )

            if not valid.all():
                raise ValueError(
                    "Invalid WLAN type/subtype"
                )

            combined = (
                frame_type.astype(int) * 16
                + frame_subtype.astype(int)
            )

            packets["subtype"] = combined.map(
                lambda x: f"0x{x:02x}"
            )

            packets["auth_seq"] = pd.NA
            packets["status_code"] = pd.NA

            packets = packets[PACKET_COLUMNS]

            timestamps = pd.to_numeric(
                packets["time"],
                errors="coerce"
            )

            if (
                timestamps.isna().any()
                or not np.isfinite(timestamps).all()
                or (timestamps < 0).any()
            ):
                raise ValueError(
                    "Invalid relative timestamps"
                )

            if not timestamps.is_monotonic_increasing:
                raise ValueError(
                    "Timestamps are not ordered"
                )

            if (
                previous_time is not None
                and timestamps.iloc[0] < previous_time
            ):
                raise ValueError(
                    "Timestamp reset between chunks"
                )

            previous_time = timestamps.iloc[-1]

            original = (
                chunk["Label"]
                .fillna("Missing")
                .str.strip()
            )

            labels = original.map(normalize_label)

            raw_labels.update(original)
            packet_labels.update(labels)

            window_ids = (
                timestamps // WINDOW_SIZE
            ).astype("int64")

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
            total += len(packets)

            print(
                f"[INFO] Chunk {index}: "
                f"{total:,} packets",
                flush=True
            )

        if total == 0:
            raise ValueError("Empty dataset")

        rows = []

        for window_id, counts in sorted(
            windows.items()
        ):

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

        labels_df.to_csv(
            label_temp,
            index=False
        )

        packet_temp.replace(output_path)
        label_temp.replace(labels_path)

    except BaseException:

        packet_temp.unlink(missing_ok=True)
        label_temp.unlink(missing_ok=True)

        raise

    print("\n===== ORIGINAL LABELS =====")

    for label, count in raw_labels.items():
        print(f"{label}: {count:,}")

    print("\n===== PACKET LABELS =====")

    for label, count in packet_labels.items():
        print(f"{label}: {count:,}")

    print("\n===== WINDOW LABELS =====")

    print(labels_df["label"].value_counts())

    print("\n===== CONVERSION SUMMARY =====")
    print("Total packets:", total)
    print("Total windows:", len(labels_df))
    print("Packet columns:", len(PACKET_COLUMNS))
    print("Packet CSV:", output_path)
    print("Window labels:", labels_path)

    print("\n[WARNING] Authentication fields unavailable")
    print("[PASS] AWID3 CSV conversion completed")


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument("input")

    parser.add_argument(
        "--session-id",
        required=True
    )

    parser.add_argument(
        "-o", "--output",
        required=True
    )

    parser.add_argument(
        "--labels-output",
        required=True
    )

    args = parser.parse_args()

    convert(
        args.input,
        args.output,
        args.labels_output,
        args.session_id
    )
