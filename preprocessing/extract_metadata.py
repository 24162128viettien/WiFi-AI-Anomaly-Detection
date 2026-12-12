
import argparse
import math
import re
import time
from pathlib import Path

import pandas as pd


WINDOW_SIZE = 5
CHUNK_SIZE = 100000

MAC_PATTERN = re.compile(
    r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$"
)

COLUMNS = [
    "session_id",
    "window_start",
    "window_end",
    "bssid",
    "packet_count",
    "auth_count",
    "deauth_count",
    "disassoc_count"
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


def normalize_bssid(value):

    if pd.isna(value):
        return "Unknown"

    value = str(value).strip().lower()

    if not MAC_PATTERN.fullmatch(value):
        return "Unknown"

    if value in [
        "ff:ff:ff:ff:ff:ff",
        "00:00:00:00:00:00"
    ]:
        return "Unknown"

    if int(value[:2], 16) & 1:
        return "Unknown"

    return value


def extract_metadata(
    input_path,
    output_path,
    session_id,
    chunk_size=CHUNK_SIZE
):

    input_path = Path(input_path)
    output_path = Path(output_path)

    if not input_path.is_file():
        raise FileNotFoundError(input_path)

    if input_path.resolve() == output_path.resolve():
        raise ValueError("Input and output must differ")

    if chunk_size <= 0:
        raise ValueError("Invalid chunk size")

    if not session_id.strip():
        raise ValueError("Empty session ID")

    statistics = {}

    total_packets = 0
    skipped_packets = 0
    unknown_packets = 0

    start_time = time.perf_counter()

    print("===== BSSID METADATA EXTRACTION =====")
    print("Input:", input_path)
    print("Session:", session_id)
    print("Window size:", WINDOW_SIZE)
    print("Chunk size:", chunk_size)

    reader = pd.read_csv(
        input_path,
        chunksize=chunk_size,
        dtype=str
    )

    required = {"time", "bssid", "subtype"}

    for index, chunk in enumerate(reader, start=1):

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

            window_id = math.floor(
                timestamp / WINDOW_SIZE
            )

            bssid = normalize_bssid(row.bssid)

            total_packets += 1

            if bssid == "Unknown":
                unknown_packets += 1

            key = (window_id, bssid)

            if key not in statistics:

                statistics[key] = {
                    "packet_count": 0,
                    "auth_count": 0,
                    "deauth_count": 0,
                    "disassoc_count": 0
                }

            stats = statistics[key]

            stats["packet_count"] += 1

            subtype = to_number(row.subtype)

            if subtype == 0x0B:
                stats["auth_count"] += 1

            elif subtype == 0x0C:
                stats["deauth_count"] += 1

            elif subtype == 0x0A:
                stats["disassoc_count"] += 1

        print(
            f"[INFO] Chunk {index}: "
            f"{total_packets:,} packets processed"
        )

    if not statistics:
        raise ValueError("No valid packets found")

    rows = []

    for key, stats in sorted(statistics.items()):

        window_id, bssid = key

        start = window_id * WINDOW_SIZE

        rows.append({
            "session_id": session_id,
            "window_start": start,
            "window_end": start + WINDOW_SIZE,
            "bssid": bssid,
            **stats
        })

    df = pd.DataFrame(
        rows,
        columns=COLUMNS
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

    known_bssid = df.loc[
        df["bssid"] != "Unknown",
        "bssid"
    ].nunique()

    elapsed = time.perf_counter() - start_time

    print("\n===== METADATA RESULT =====")
    print("Total packets:", total_packets)
    print("Skipped packets:", skipped_packets)
    print("Unknown BSSID packets:", unknown_packets)
    print("Unique BSSIDs:", known_bssid)
    print("Total windows:", df["window_start"].nunique())
    print("Metadata rows:", len(df))
    print("Output:", output_path)
    print(f"Execution time: {elapsed:.2f}s")

    print("[PASS] BSSID metadata extraction completed")


if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="Extract BSSID window metadata"
    )

    parser.add_argument("input")

    parser.add_argument(
        "--session-id",
        required=True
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

    extract_metadata(
        args.input,
        args.output,
        args.session_id,
        args.chunk_size
    )
