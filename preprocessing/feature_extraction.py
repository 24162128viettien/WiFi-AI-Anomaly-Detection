
import argparse
from pathlib import Path

import numpy as np
import pandas as pd


WINDOW_SIZE = 5


def to_int(value):
    if pd.isna(value):
        return None

    try:
        text = str(value).strip()

        if text.lower().startswith("0x"):
            return int(text, 16)

        return int(float(text))

    except (ValueError, TypeError):
        return None


def count_incomplete_handshakes(df):
    events = []
    active = {}

    for _, row in df.sort_values(
        ["time", "frame_number"]
    ).iterrows():

        msg = row["eapol_message"]

        if pd.isna(msg) or msg not in (1, 2, 3, 4):
            continue

        bssid = row["bssid"]

        client = (
            row["dst_mac"] if msg in (1, 3)
            else row["src_mac"]
        )

        if pd.isna(bssid) or pd.isna(client):
            continue

        key = (bssid, client)
        timestamp = float(row["time"])

        if msg == 1:
            if key in active:
                state = active[key]

                if timestamp - state["last"] <= 5:
                    state["last"] = timestamp
                    continue

                events.append(state["start"])

            active[key] = {
                "start": timestamp,
                "last": timestamp,
                "messages": {1}
            }

        elif key in active:
            state = active[key]
            state["messages"].add(int(msg))
            state["last"] = timestamp

            if state["messages"] == {1, 2, 3, 4}:
                del active[key]

    for state in active.values():
        events.append(state["start"])

    return events


def extract_features(df, session_id, label=None):
    df = df.copy()

    df["time"] = pd.to_numeric(
        df["time"], errors="coerce"
    )

    df = df.dropna(subset=["time"])

    if df.empty:
        raise ValueError("No valid packet timestamps")

    for column in [
        "subtype",
        "status_code",
        "auth_seq",
        "eapol_message",
        "eapol_type"
    ]:
        df[column] = df[column].apply(to_int)

    df["retry"] = (
        df["retry"]
        .astype(str)
        .str.lower()
        .isin(["1", "1.0", "true"])
    )

    df["rssi"] = pd.to_numeric(
        df["rssi"], errors="coerce"
    )

    df["frame_length"] = pd.to_numeric(
        df["frame_length"], errors="coerce"
    )

    df["window_id"] = np.floor(
        df["time"] / WINDOW_SIZE
    ).astype(int)

    incomplete_events = count_incomplete_handshakes(df)

    rows = []

    for window_id, group in df.groupby("window_id"):
        start = int(window_id * WINDOW_SIZE)
        end = start + WINDOW_SIZE

        packet_count = len(group)
        subtype = group["subtype"]

        auth_mask = subtype == 0x0B

        auth_failure = (
            auth_mask
            & (group["auth_seq"] == 2)
            & group["status_code"].notna()
            & (group["status_code"] != 0)
        )

        incomplete_count = sum(
            start <= t < end
            for t in incomplete_events
        )

        row = {
            "session_id": session_id,
            "window_start": start,
            "window_end": end,

            "packet_count": packet_count,

            "auth_count": int(auth_mask.sum()),

            "auth_failure_count": int(
                auth_failure.sum()
            ),

            "assoc_count": int(
                (subtype == 0x00).sum()
            ),

            "deauth_count": int(
                (subtype == 0x0C).sum()
            ),

            "disassoc_count": int(
                (subtype == 0x0A).sum()
            ),

            "eapol_count": int(
                group["eapol_type"].notna().sum()
            ),

            "handshake_incomplete": incomplete_count,

            "retry_rate": round(
                float(group["retry"].mean()), 4
            ),

            "unique_mac_count": int(
                group["src_mac"].nunique()
            ),

            "avg_rssi": round(
                group["rssi"].mean(), 2
            ),

            "avg_frame_length": round(
                group["frame_length"].mean(), 2
            ),

            "packet_rate": round(
                packet_count / WINDOW_SIZE, 4
            ),
        }

        if label is not None:
            row["label"] = label

        rows.append(row)

    return pd.DataFrame(rows)


def main():
    parser = argparse.ArgumentParser(
        description="Wi-Fi feature extraction"
    )

    parser.add_argument("input")

    parser.add_argument(
        "--session-id",
        required=True
    )

    parser.add_argument(
        "--label",
        choices=["Normal", "Anomaly"],
        default=None
    )

    parser.add_argument(
        "-o", "--output",
        default="datasets/wifi_features_sample.csv"
    )

    args = parser.parse_args()

    df = pd.read_csv(args.input)

    features = extract_features(
        df,
        args.session_id,
        args.label
    )

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)

    features.to_csv(output, index=False)

    print("[OK] Feature extraction completed")
    print(f"Session: {args.session_id}")
    print(f"Window size: {WINDOW_SIZE} seconds")
    print(f"Total windows: {len(features)}")
    print(f"Output: {output}")
    print(features.to_string(index=False))


if __name__ == "__main__":
    main()
