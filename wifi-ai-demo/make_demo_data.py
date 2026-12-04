"""Tạo dữ liệu CSV giả lập. Mỗi dòng là một cửa sổ 5 giây."""
import csv
from datetime import datetime, timedelta, timezone
from pathlib import Path
from random import Random

DATA_DIR = Path(__file__).resolve().parent / "data"


def make_rows(session_id, length, day, seed):
    rng = Random(seed)
    start = datetime(2026, 12, day, tzinfo=timezone.utc)
    rows = []
    for index in range(length):
        auth = rng.randint(1, 4)
        rows.append({
            "session_id": session_id,
            "window_start": (start + timedelta(seconds=index * 5)).isoformat(),
            "bssid": "02:00:00:00:00:19",
            "auth_count": auth,
            "auth_failure_count": rng.randint(0, 1),
            "assoc_count": max(0, auth - rng.randint(0, 1)),
            "deauth_count": rng.randint(0, 1),
            "disassoc_count": rng.randint(0, 1),
            "eapol_count": auth * 4,
            "handshake_incomplete": rng.randint(0, 1),
            "retry_rate": round(rng.uniform(0.01, 0.12), 3),
            "unique_mac_count": rng.randint(1, 3),
            "avg_rssi": rng.randint(-67, -42),
            "packet_rate": round(rng.uniform(8, 18), 1),
            "label": "Normal",
            "scenario": "synthetic_normal",
        })
    return rows


def save_csv(filename, rows):
    with (DATA_DIR / filename).open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def main():
    DATA_DIR.mkdir(exist_ok=True)
    train = make_rows("train-01", 80, 1, 19) + make_rows("train-02", 80, 2, 20)
    demo = make_rows("demo-01", 8, 3, 21)
    demo[2]["avg_rssi"] = ""
    demo[5].update(
        auth_count=120, auth_failure_count=70, assoc_count=65,
        deauth_count=35, disassoc_count=12, eapol_count=30,
        handshake_incomplete=20, retry_rate=0.82, unique_mac_count=10,
        packet_rate=90, label="Anomaly", scenario="synthetic_count_spike",
    )
    save_csv("train_normal.csv", train)
    save_csv("demo_upload.csv", demo)


if __name__ == "__main__":
    main()
