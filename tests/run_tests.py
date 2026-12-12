
import subprocess
import sys
import time
import tempfile

from pathlib import Path
from datetime import datetime

import pandas as pd


ROOT = Path(__file__).resolve().parents[1]
MODULES = ROOT / "preprocessing"

PCAP = ROOT / "captures/normal/normal_wpa2_sample.pcap"
SAMPLE = ROOT / "datasets/wifi_features_sample.csv"

RUN_ID = datetime.now().strftime("%Y%m%d_%H%M%S")

REPORT_DIR = ROOT / "results/testing" / RUN_ID
REPORT_DIR.mkdir(parents=True, exist_ok=True)

WORK = Path(tempfile.mkdtemp(prefix="wifi_tests_"))

RESULTS = []

SESSION = "normal_001"

KEYS = [
    "session_id",
    "window_start",
    "window_end"
]


def run_module(module, *args, expected=0):

    command = [
        sys.executable,
        str(MODULES / module),
        *map(str, args)
    ]

    result = subprocess.run(
        command,
        cwd=ROOT,
        capture_output=True,
        text=True
    )

    if result.returncode != expected:
        raise RuntimeError(
            f"{module} returned {result.returncode}\n"
            f"{result.stdout}\n{result.stderr}"
        )

    return result


def compare(left, right):

    pd.testing.assert_frame_equal(
        left,
        right,
        check_dtype=False,
        check_exact=False,
        rtol=1e-6,
        atol=1e-8
    )


def test_case(test_id, name, function):

    start = time.perf_counter()

    print(f"\n[{test_id}] {name}")

    try:

        function()

        status = "PASS"
        error = ""

        print("[PASS]", name)

    except Exception as exc:

        status = "FAIL"
        error = str(exc)

        print("[FAIL]", name)
        print(error)

    elapsed = time.perf_counter() - start

    RESULTS.append({
        "test_id": test_id,
        "test_name": name,
        "status": status,
        "seconds": round(elapsed, 3),
        "error": error
    })


def tc01_parser():

    run_module(
        "packet_parser.py",
        PCAP,
        "-o", WORK / "packets.csv"
    )

    df = pd.read_csv(WORK / "packets.csv")

    assert df.shape == (16, 15)


def tc02_features():

    run_module(
        "feature_extraction.py",
        WORK / "packets.csv",
        "--session-id", SESSION,
        "--label", "Normal",
        "-o", WORK / "features.csv"
    )

    df = pd.read_csv(WORK / "features.csv")

    assert df.shape == (4, 17)
    assert df["packet_count"].sum() == 16
    assert df["auth_count"].sum() == 2
    assert df["eapol_count"].sum() == 4
    assert df["assoc_count"].sum() == 1
    assert df["deauth_count"].sum() == 0
    assert df["disassoc_count"].sum() == 1
    assert df["handshake_incomplete"].sum() == 0


def tc03_chunks():

    run_module(
        "feature_extraction.py",
        WORK / "packets.csv",
        "--session-id", SESSION,
        "--label", "Normal",
        "--chunk-size", 3,
        "-o", WORK / "features_chunk.csv"
    )

    compare(
        pd.read_csv(WORK / "features.csv"),
        pd.read_csv(WORK / "features_chunk.csv")
    )


def tc04_regression():

    compare(
        pd.read_csv(SAMPLE),
        pd.read_csv(WORK / "features.csv")
    )


def tc05_valid_data():

    result = run_module(
        "validate_dataset.py",
        WORK / "features.csv"
    )

    assert "[PASS]" in result.stdout


def tc06_invalid_data():

    df = pd.read_csv(WORK / "features.csv")

    cases = {}

    cases["missing_column"] = df.drop(
        columns=["auth_count"]
    )

    temp = df.copy()
    temp.loc[0, "retry_rate"] = 1.5
    cases["invalid_retry"] = temp

    cases["duplicate"] = pd.concat(
        [df, df.iloc[[0]]],
        ignore_index=True
    )

    temp = df.copy()
    temp.loc[0, "label"] = "Unknown"
    cases["invalid_label"] = temp

    temp = df.copy()
    temp.loc[0, "packet_count"] = -5
    cases["negative_count"] = temp

    for name, data in cases.items():

        path = WORK / f"{name}.csv"

        data.to_csv(path, index=False)

        result = run_module(
            "validate_dataset.py",
            path,
            expected=1
        )

        assert "[FAIL]" in result.stdout

        print("  Rejected:", name)


def tc07_metadata():

    run_module(
        "extract_metadata.py",
        WORK / "packets.csv",
        "--session-id", SESSION,
        "-o", WORK / "metadata.csv"
    )

    features = pd.read_csv(
        WORK / "features.csv"
    )

    metadata = pd.read_csv(
        WORK / "metadata.csv"
    )

    counts = [
        "packet_count",
        "auth_count",
        "deauth_count",
        "disassoc_count"
    ]

    expected = (
        features.set_index(KEYS)[counts]
        .sort_index()
    )

    actual = (
        metadata.groupby(KEYS)[counts]
        .sum()
        .sort_index()
    )

    compare(expected, actual)


def tc08_labeling():

    df = pd.read_csv(
        WORK / "features.csv"
    ).sort_values("window_start")

    df = df.reset_index(drop=True)

    truth = []

    for index, label in enumerate([
        "Normal",
        "Normal",
        "Anomaly"
    ]):

        row = df.iloc[index]

        truth.append({
            "session_id": SESSION,
            "start_time": row["window_start"],
            "end_time": row["window_end"],
            "label": label,
            "attack_type":
                "Mock_attack" if label == "Anomaly"
                else "",
            "source": "Synthetic unit test only"
        })

    truth_path = WORK / "mock_ground_truth.csv"

    pd.DataFrame(truth).to_csv(
        truth_path,
        index=False
    )

    run_module(
        "label_dataset.py",
        WORK / "features.csv",
        "--ground-truth", truth_path,
        "-o", WORK / "mock_labeled.csv"
    )

    labeled = pd.read_csv(
        WORK / "mock_labeled.csv"
    )

    unknown = pd.read_csv(
        WORK / "mock_labeled_unknown.csv"
    )

    audit = pd.read_csv(
        WORK / "mock_labeled_label_audit.csv"
    )

    assert len(labeled) == 3
    assert len(unknown) == 1

    assert (
        labeled["label"] == "Normal"
    ).sum() == 2

    assert (
        labeled["label"] == "Anomaly"
    ).sum() == 1

    assert set(unknown["label"]) == {"Unknown"}

    assert audit.sort_values(
        "window_start"
    )["label"].tolist() == [
        "Normal",
        "Normal",
        "Anomaly",
        "Unknown"
    ]


def create_manifest(mock=False):

    manifest = pd.DataFrame([{
        "session_id": SESSION,
        "pcap_path": str(PCAP),
        "source":
            "Synthetic unit test" if mock
            else "Wireshark",
        "security_mode": "WPA2-Personal",
        "purpose": "integration",
        "label_status":
            "mock_intervals" if mock
            else "normal_sample",
        "label": "Unknown" if mock else "Normal",
        "ground_truth_path":
            str(WORK / "mock_ground_truth.csv")
            if mock else ""
    }])

    path = WORK / (
        "mock_manifest.csv"
        if mock else "integration_manifest.csv"
    )

    manifest.to_csv(path, index=False)

    return path


def tc09_builder():

    manifest = create_manifest()

    output = WORK / "build_integration"

    run_module(
        "build_dataset.py",
        "--manifest", manifest,
        "--mode", "integration",
        "-o", output
    )

    df = pd.read_csv(
        output / "wifi_dataset.csv"
    )

    compare(
        pd.read_csv(WORK / "features.csv"),
        df
    )

    assert (
        output / "window_metadata.csv"
    ).is_file()

    assert (
        output / "dataset_build_report.csv"
    ).is_file()


def tc10_builder_labeling():

    manifest = create_manifest(mock=True)

    output = WORK / "build_labeling"

    run_module(
        "build_dataset.py",
        "--manifest", manifest,
        "--mode", "integration",
        "-o", output
    )

    df = pd.read_csv(
        output / "wifi_dataset.csv"
    )

    audit = pd.read_csv(
        output / "label_audit.csv"
    )

    assert df.shape == (3, 17)
    assert len(audit) == 4

    assert (
        df["label"] == "Normal"
    ).sum() == 2

    assert (
        df["label"] == "Anomaly"
    ).sum() == 1

    assert (
        audit["label"] == "Unknown"
    ).sum() == 1


def tc11_splitter():

    sample = pd.read_csv(SAMPLE)

    frames = []
    manifest = []

    for label, count in [
        ("Normal", 10),
        ("Anomaly", 6)
    ]:

        for i in range(count):

            session = f"mock_{label}_{i:03d}"

            df = sample.copy()

            df["session_id"] = session
            df["label"] = label

            frames.append(df)

            manifest.append({
                "session_id": session,
                "purpose": "experiment",
                "source": "Synthetic unit test only"
            })

    dataset_path = WORK / "mock_split.csv"

    manifest_path = WORK / "mock_split_manifest.csv"

    pd.concat(
        frames,
        ignore_index=True
    ).to_csv(dataset_path, index=False)

    pd.DataFrame(manifest).to_csv(
        manifest_path,
        index=False
    )

    run_module(
        "split_dataset.py",
        dataset_path,
        "--manifest", manifest_path,
        "-o", WORK / "mock_splits"
    )

    for name, count in [
        ("train", 24),
        ("validation", 20),
        ("test", 20)
    ]:

        df = pd.read_csv(
            WORK / "mock_splits" / f"{name}.csv"
        )

        assert len(df) == count


def tc12_leakage():

    base = WORK / "mock_splits"

    train = pd.read_csv(base / "train.csv")
    val = pd.read_csv(base / "validation.csv")
    test = pd.read_csv(base / "test.csv")

    a = set(train["session_id"])
    b = set(val["session_id"])
    c = set(test["session_id"])

    assert not (a & b)
    assert not (a & c)
    assert not (b & c)

    assert set(train["label"]) == {"Normal"}

    assert set(val["label"]) == {
        "Normal", "Anomaly"
    }

    assert set(test["label"]) == {
        "Normal", "Anomaly"
    }

    assert len(train) + len(val) + len(test) == 64


def tc13_statistics():

    output = WORK / "statistics"

    run_module(
        "dataset_statistics.py",
        WORK / "features.csv",
        "-o", output
    )

    required = [
        "tables/dataset_overview.csv",
        "tables/label_distribution.csv",
        "tables/session_statistics.csv",
        "tables/feature_statistics.csv",
        "figures/label_distribution.png",
        "figures/session_distribution.png"
    ]

    for file in required:

        assert (output / file).is_file(), file

    overview = pd.read_csv(
        output / "tables/dataset_overview.csv"
    )

    assert overview.loc[0, "total_windows"] == 4
    assert overview.loc[0, "total_packets"] == 16


def tc14_protection():

    manifest = create_manifest()

    result = run_module(
        "split_dataset.py",
        WORK / "features.csv",
        "--manifest", manifest,
        "-o", WORK / "forbidden_splits",
        expected=1
    )

    assert "Non-experiment session" in (
        result.stdout + result.stderr
    )


def main():

    print("=" * 65)
    print("WIFI AI ANOMALY DETECTION - AUTOMATED TEST SUITE")
    print("=" * 65)

    print("Project:", ROOT)
    print("Working directory:", WORK)
    print("Test data: integration and synthetic fixtures only")
    print("NOT FOR AI TRAINING")

    tests = [
        ("TC01", "Packet Parser", tc01_parser),
        ("TC02", "Feature Extraction", tc02_features),
        ("TC03", "Chunk Processing", tc03_chunks),
        ("TC04", "Feature Regression", tc04_regression),
        ("TC05", "Valid Dataset", tc05_valid_data),
        ("TC06", "Invalid Datasets", tc06_invalid_data),
        ("TC07", "BSSID Metadata", tc07_metadata),
        ("TC08", "Ground Truth Labeling", tc08_labeling),
        ("TC09", "Dataset Builder", tc09_builder),
        ("TC10", "Builder with Labeling", tc10_builder_labeling),
        ("TC11", "Dataset Splitter", tc11_splitter),
        ("TC12", "Session Leakage Check", tc12_leakage),
        ("TC13", "Dataset Statistics", tc13_statistics),
        ("TC14", "Dataset Protection", tc14_protection)
    ]

    start = time.perf_counter()

    for test_id, name, function in tests:

        test_case(test_id, name, function)

    report = pd.DataFrame(RESULTS)

    report.to_csv(
        REPORT_DIR / "test_report.csv",
        index=False
    )

    total = len(report)

    passed = int(
        (report["status"] == "PASS").sum()
    )

    failed = total - passed

    elapsed = time.perf_counter() - start

    summary = (
        "\n===== AUTOMATED TEST SUMMARY =====\n"
        f"Total tests: {total}\n"
        f"Passed: {passed}\n"
        f"Failed: {failed}\n"
        f"Pass rate: {passed / total * 100:.2f}%\n"
        f"Execution time: {elapsed:.2f}s\n"
        f"Temporary test files: {WORK}\n"
        f"Report directory: {REPORT_DIR}\n"
    )

    print(summary)

    (REPORT_DIR / "test_summary.txt").write_text(
        summary,
        encoding="utf-8"
    )

    print(
        report[
            ["test_id", "test_name", "status"]
        ].to_string(index=False)
    )

    if failed:

        print("\n[FAIL] Some tests failed")
        return 1

    print("\n[PASS] All automated tests completed")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
