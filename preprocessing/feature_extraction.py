
import argparse
import math
import time

from pathlib import Path

import pandas as pd


WINDOW_SIZE = 5
CHUNK_SIZE = 100000

FEATURE_COLUMNS = [
    "session_id",
    "window_start",
    "window_end",
    "packet_count",
    "auth_count",
    "auth_failure_count",
    "assoc_count",
    "deauth_count",
    "disassoc_count",
    "eapol_count",
    "handshake_incomplete",
    "retry_rate",
    "unique_mac_count",
    "avg_rssi",
    "avg_frame_length",
    "packet_rate",
    "label"
]


def to_number(value):
    if pd.isna(value):
        return None

    try:
        value = str(value).strip()

        if value.lower().startswith("0x"):
            return int(value, 16)

        number = float(value)

        return number if math.isfinite(number) else None

    except (ValueError, TypeError):
        return None


def is_retry(value):
    if pd.isna(value):
        return False

    return str(value).strip().lower() in {
        "1", "1.0", "true", "yes", "set"
    }


def get_mac(value):
    if pd.isna(value):
        return ""

    return str(value).strip().lower()


def create_window():
    return {
        "packet_count": 0,
        "auth_count": 0,
        "auth_failure_count": 0,
        "assoc_count": 0,
        "deauth_count": 0,
        "disassoc_count": 0,
        "eapol_count": 0,
        "handshake_incomplete": 0,
        "retry_count": 0,
        "mac_addresses": set(),
        "rssi_sum": 0.0,
        "rssi_count": 0,
        "length_sum": 0.0,
        "length_count": 0
    }


def get_handshake_key(row):
    src = get_mac(row.src_mac)
    dst = get_mac(row.dst_mac)
    bssid = get_mac(row.bssid)

    if not src or not dst or not bssid:
        return None

    if src == bssid:
        client = dst

    elif dst == bssid:
        client = src

    else:
        return None

    return (bssid, client)


def extract_features(
    input_path,
    output_path,
    session_id,
    label,
    chunk_size=CHUNK_SIZE
):
    input_path = Path(input_path)
    output_path = Path(output_path)

    if not input_path.is_file():
        raise FileNotFoundError(input_path)

    if input_path.resolve() == output_path.resolve():
        raise ValueError("Input and output must differ")

    if chunk_size <= 0:
        raise ValueError("Chunk size must be positive")

    windows = {}
    handshakes = {}

    total_packets = 0
    skipped_packets = 0
    completed_handshakes = 0

    start_time = time.perf_counter()

    print("===== FEATURE EXTRACTION V2 =====")
    print("Mode: Chunk Processing")
    print("Input:", input_path)
    print("Output:", output_path)
    print("Session:", session_id)
    print("Window size:", WINDOW_SIZE, "seconds")
    print("Chunk size:", chunk_size)
    print("Label:", label)

    reader = pd.read_csv(
        input_path,
        chunksize=chunk_size,
        dtype=str
    )

    required = {
        "time",
        "frame_length",
        "src_mac",
        "dst_mac",
        "bssid",
        "subtype",
        "retry",
        "auth_seq",
        "status_code",
        "eapol_type",
        "eapol_message",
        "rssi"
    }

    last_timestamp = None

    for chunk_index, chunk in enumerate(reader, start=1):

        missing = required - set(chunk.columns)

        if missing:
            raise ValueError(
                f"Missing columns: {sorted(missing)}"
            )

        for row in chunk.itertuples(index=False):

            timestamp = to_number(row.time)

            if timestamp is None or timestamp < 0:
                skipped_packets += 1
                continue

            if (
                last_timestamp is not None
                and timestamp < last_timestamp
            ):
                raise ValueError(
                    "Packets are not in chronological order"
                )

            last_timestamp = timestamp

            window_id = math.floor(
                timestamp / WINDOW_SIZE
            )

            if window_id not in windows:
                windows[window_id] = create_window()

            window = windows[window_id]

            total_packets += 1
            window["packet_count"] += 1

            subtype = to_number(row.subtype)
            auth_seq = to_number(row.auth_seq)
            status = to_number(row.status_code)

            # Authentication
            if subtype == 0x0B:
                window["auth_count"] += 1

                if (
                    auth_seq == 2
                    and status is not None
                    and status != 0
                ):
                    window["auth_failure_count"] += 1

            # Association request
            if subtype == 0x00:
                window["assoc_count"] += 1

            # Deauthentication
            if subtype == 0x0C:
                window["deauth_count"] += 1

            # Disassociation
            if subtype == 0x0A:
                window["disassoc_count"] += 1

            # Retransmission
            if is_retry(row.retry):
                window["retry_count"] += 1

            # Unique source MAC addresses
            src = get_mac(row.src_mac)

            if src:
                window["mac_addresses"].add(src)

            # RSSI
            rssi = to_number(row.rssi)

            if rssi is not None:
                window["rssi_sum"] += rssi
                window["rssi_count"] += 1

            # Frame length
            length = to_number(row.frame_length)

            if length is not None and length > 0:
                window["length_sum"] += length
                window["length_count"] += 1

            # EAPOL packet count
            if to_number(row.eapol_type) is not None:
                window["eapol_count"] += 1

            # Track WPA four-way handshakes
            message = to_number(row.eapol_message)

            if message not in (1, 2, 3, 4):
                continue

            key = get_handshake_key(row)

            if key is None:
                continue

            if message == 1:

                if key in handshakes:
                    previous = handshakes[key]

                    # Treat repeated M1 within 5s
                    # as a possible retransmission
                    if (
                        timestamp - previous["last_m1"]
                        <= 5
                    ):
                        previous["last_m1"] = timestamp
                        continue

                    # Previous handshake incomplete
                    windows[
                        previous["start_window"]
                    ]["handshake_incomplete"] += 1

                handshakes[key] = {
                    "start_window": window_id,
                    "last_m1": timestamp,
                    "messages": {1}
                }

            elif key in handshakes:

                state = handshakes[key]

                state["messages"].add(int(message))

                if state["messages"] == {1, 2, 3, 4}:
                    completed_handshakes += 1
                    del handshakes[key]

        print(
            f"[INFO] Chunk {chunk_index}: "
            f"{total_packets:,} packets processed",
            flush=True
        )

    # Remaining handshakes at capture end
    for state in handshakes.values():
        windows[
            state["start_window"]
        ]["handshake_incomplete"] += 1

    if not windows:
        raise ValueError("No valid packets found")

    rows = []

    for window_id in sorted(windows):

        window = windows[window_id]

        count = window["packet_count"]

        start = window_id * WINDOW_SIZE
        end = start + WINDOW_SIZE

        avg_rssi = (
            round(window["rssi_sum"] / window["rssi_count"],2)
            if window["rssi_count"] > 0
            else float("nan")
        )

        avg_length = (
            window["length_sum"] / window["length_count"]
            if window["length_count"] > 0
            else float("nan")
        )

        rows.append({
            "session_id": session_id,
            "window_start": start,
            "window_end": end,
            "packet_count": count,
            "auth_count": window["auth_count"],
            "auth_failure_count":
                window["auth_failure_count"],
            "assoc_count": window["assoc_count"],
            "deauth_count": window["deauth_count"],
            "disassoc_count": window["disassoc_count"],
            "eapol_count": window["eapol_count"],
            "handshake_incomplete":
                window["handshake_incomplete"],
            "retry_rate": window["retry_count"] / count,
            "unique_mac_count":
                len(window["mac_addresses"]),
            "avg_rssi": avg_rssi,
            "avg_frame_length": avg_length,
            "packet_rate": count / WINDOW_SIZE,
            "label": label
        })

    df = pd.DataFrame(
        rows,
        columns=FEATURE_COLUMNS
    )

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    temp_path = output_path.with_name(
        output_path.name + ".part"
    )

    try:
        df.to_csv(temp_path, index=False)
        temp_path.replace(output_path)

    except BaseException:
        temp_path.unlink(missing_ok=True)
        raise

    elapsed = time.perf_counter() - start_time

    print("\n===== EXTRACTION RESULT =====")
    print("Total windows:", len(df))
    print("Total packets:", total_packets)
    print("Skipped packets:", skipped_packets)

    print("Authentication:",
          df["auth_count"].sum())

    print("Auth Failure:",
          df["auth_failure_count"].sum())

    print("Association:",
          df["assoc_count"].sum())

    print("EAPOL:",
          df["eapol_count"].sum())

    print("Deauthentication:",
          df["deauth_count"].sum())

    print("Disassociation:",
          df["disassoc_count"].sum())

    print("Completed Handshake:",
          completed_handshakes)

    print("Incomplete Handshake:",
          df["handshake_incomplete"].sum())

    print("Missing RSSI:",
          df["avg_rssi"].isna().sum())

    print(f"Execution time: {elapsed:.2f}s")

    print("[PASS] Feature extraction completed")


if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="Chunk-based Wi-Fi feature extraction"
    )

    parser.add_argument("input")

    parser.add_argument(
        "--session-id",
        required=True
    )

    parser.add_argument(
        "--label",
        required=True,
        choices=["Normal", "Anomaly", "Unknown"]
    )

    parser.add_argument(
        "--chunk-size",
        type=int,
        default=CHUNK_SIZE
    )

    parser.add_argument(
        "-o",
        "--output",
        required=True
    )

    args = parser.parse_args()

    extract_features(
        args.input,
        args.output,
        args.session_id,
        args.label,
        args.chunk_size
    )
