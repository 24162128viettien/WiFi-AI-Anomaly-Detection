
from pathlib import Path

import numpy as np
import pandas as pd


SESSIONS = [
    "awid_deauth",
    "awid_disas",
    "awid_reassoc"
]

FEATURE_DIR = Path("datasets/awid/features")
PACKET_DIR = Path("datasets/awid/sessions")
REPORT = Path("results/awid/awid_feature_verification.csv")

CHUNK_SIZE = 100000

FRAME_TYPES = {
    "auth_count": "0x0b",
    "assoc_count": "0x00",
    "deauth_count": "0x0c",
    "disassoc_count": "0x0a"
}


def verify_session(session):

    features = pd.read_csv(
        FEATURE_DIR / f"{session}_features_raw.csv"
    )

    packets = (
        PACKET_DIR / f"{session}_packets.csv"
    )

    counts = pd.DataFrame()

    for chunk in pd.read_csv(
        packets,
        usecols=["time", "subtype"],
        dtype=str,
        chunksize=CHUNK_SIZE
    ):

        times = pd.to_numeric(
            chunk["time"],
            errors="raise"
        )

        if not np.isfinite(times).all():
            raise ValueError("Invalid timestamp")

        chunk["window_start"] = (
            np.floor(times / 5) * 5
        ).astype(int)

        chunk["packet_count"] = 1

        subtype = (
            chunk["subtype"]
            .str.strip()
            .str.lower()
        )

        for name, code in FRAME_TYPES.items():

            chunk[name] = (
                subtype.eq(code)
                .astype(int)
            )

        selected = [
            "packet_count",
            *FRAME_TYPES
        ]

        current = chunk.groupby(
            "window_start"
        )[selected].sum()

        if counts.empty:
            counts = current
        else:
            counts = counts.add(
                current,
                fill_value=0
            )

    counts = counts.reset_index()

    merged = features.merge(
        counts,
        on="window_start",
        suffixes=("_feature", "_packet"),
        how="outer",
        validate="one_to_one",
        indicator=True
    )

    if not merged["_merge"].eq("both").all():
        raise ValueError(
            f"Unmatched windows: {session}"
        )

    results = []

    print("\n===== SESSION:", session, "=====")

    for col in ["packet_count", *FRAME_TYPES]:

        mismatch = int(
            (
                merged[f"{col}_feature"]
                != merged[f"{col}_packet"]
            ).sum()
        )

        status = "PASS" if mismatch == 0 else "FAIL"

        print(
            f"[{status}] {col:20s} "
            f"Mismatched windows: {mismatch}"
        )

        results.append({
            "session_id": session,
            "feature": col,
            "windows": len(merged),
            "mismatched_windows": mismatch,
            "status": status
        })

    rate_ok = np.allclose(
        features["packet_rate"],
        features["packet_count"] / 5
    )

    print(
        f"[{'PASS' if rate_ok else 'FAIL'}] "
        "packet_rate"
    )

    results.append({
        "session_id": session,
        "feature": "packet_rate",
        "windows": len(features),
        "mismatched_windows": int(
            (
                ~np.isclose(
                    features["packet_rate"],
                    features["packet_count"] / 5
                )
            ).sum()
        ),
        "status": "PASS" if rate_ok else "FAIL"
    })

    return results


def main():

    results = []

    print("===== AWID3 FEATURE VERIFICATION =====")

    for session in SESSIONS:
        results.extend(verify_session(session))

    report = pd.DataFrame(results)

    REPORT.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    report.to_csv(REPORT, index=False)

    print("\n===== VERIFICATION SUMMARY =====")
    print(report["status"].value_counts())

    print("Total checks:", len(report))
    print("Report:", REPORT)

    if not report["status"].eq("PASS").all():
        raise SystemExit(
            "[FAIL] Feature verification errors"
        )

    print("[PASS] All selected features verified")


if __name__ == "__main__":
    main()
