
from pathlib import Path
from collections import defaultdict

import numpy as np
import pandas as pd


SESSIONS = [
    "awid_deauth",
    "awid_disas",
    "awid_reassoc"
]

PACKET_DIR = Path("datasets/awid/sessions")
FEATURE_DIR = Path("datasets/awid/features")

REPORT = Path(
    "results/awid/awid_extra_feature_verification.csv"
)

CHUNK_SIZE = 100000


def verify_session(session):

    print("\n===== SESSION:", session, "=====")

    features = pd.read_csv(
        FEATURE_DIR / f"{session}_features_raw.csv"
    )

    packet_path = (
        PACKET_DIR / f"{session}_packets.csv"
    )

    windows = defaultdict(
        lambda: {
            "packets": 0,
            "retry": 0,
            "eapol": 0,
            "macs": set()
        }
    )

    retry_unknown = 0
    eapol_invalid = 0

    for chunk in pd.read_csv(
        packet_path,
        usecols=[
            "time",
            "retry",
            "eapol_type",
            "src_mac"
        ],
        dtype=str,
        chunksize=CHUNK_SIZE
    ):

        times = pd.to_numeric(
            chunk["time"], errors="raise"
        )

        chunk["window_start"] = (
            np.floor(times / 5) * 5
        ).astype(int)

        retry = (
            chunk["retry"]
            .fillna("")
            .str.strip()
            .str.lower()
        )

        true_values = {
            "1", "1.0", "true", "0x1", "0x01"
        }

        false_values = {
            "0", "0.0", "false", "0x0", "0x00"
        }

        retry_unknown += int(
            (~retry.isin(
                true_values | false_values
            )).sum()
        )

        chunk["retry_flag"] = retry.isin(
            true_values
        ).astype(int)

        eapol = pd.to_numeric(
            chunk["eapol_type"],
            errors="coerce"
        )

        eapol_invalid += int(
            (
                chunk["eapol_type"].notna()
                & eapol.isna()
            ).sum()
        )

        chunk["eapol_flag"] = (
            eapol.notna().astype(int)
        )

        for start, group in chunk.groupby(
            "window_start"
        ):

            window = windows[int(start)]

            window["packets"] += len(group)

            window["retry"] += int(
                group["retry_flag"].sum()
            )

            window["eapol"] += int(
                group["eapol_flag"].sum()
            )

            window["macs"].update(
                group["src_mac"]
                .dropna()
                .str.strip()
                .loc[lambda x: x.ne("")]
            )

    rows = []

    for start, values in sorted(windows.items()):

        rows.append({
            "window_start": start,
            "retry_rate": (
                values["retry"] / values["packets"]
            ),
            "eapol_count": values["eapol"],
            "unique_mac_count": len(values["macs"])
        })

    independent = pd.DataFrame(rows)

    merged = features.merge(
        independent,
        on="window_start",
        how="outer",
        suffixes=("_feature", "_check"),
        validate="one_to_one",
        indicator=True
    )

    if not merged["_merge"].eq("both").all():
        raise ValueError("Unmatched windows")

    results = []

    print("Windows:", len(merged))
    print("Unrecognized retry values:", retry_unknown)
    print("Invalid EAPOL values:", eapol_invalid)

    for col in [
        "retry_rate",
        "eapol_count",
        "unique_mac_count"
    ]:

        tolerance = (
            0.00005 if col == "retry_rate" else 0
        )

        matched = np.isclose(
            merged[f"{col}_feature"],
            merged[f"{col}_check"],
            atol=tolerance,
            rtol=0
        )

        mismatch = int((~matched).sum())

        status = "PASS" if mismatch == 0 else "REVIEW"

        if col == "retry_rate" and retry_unknown:
            status = "REVIEW"

        if col == "eapol_count" and eapol_invalid:
            status = "REVIEW"

        print(
            f"[{status}] {col}: "
            f"{mismatch} mismatched windows"
        )

        results.append({
            "session_id": session,
            "feature": col,
            "windows": len(merged),
            "mismatched_windows": mismatch,
            "status": status
        })

    return results


def main():

    print("===== EXTRA FEATURE VERIFICATION =====")

    results = []

    for session in SESSIONS:
        results.extend(verify_session(session))

    report = pd.DataFrame(results)

    REPORT.parent.mkdir(
        parents=True, exist_ok=True
    )

    report.to_csv(REPORT, index=False)

    print("\n===== FINAL SUMMARY =====")
    print(report.to_string(index=False))

    print("\nStatus:")
    print(report["status"].value_counts())

    print("\nTotal checks:", len(report))
    print("Report:", REPORT)

    if report["status"].eq("PASS").all():
        print("[PASS] All selected features verified")
    else:
        print("[REVIEW] Feature differences require inspection")


if __name__ == "__main__":
    main()
