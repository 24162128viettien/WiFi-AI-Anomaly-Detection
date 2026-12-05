
import argparse
from pathlib import Path

import pandas as pd

import matplotlib
matplotlib.use("Agg")

import matplotlib.pyplot as plt
import seaborn as sns


FEATURES = [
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
    "packet_rate"
]

LABEL_COLORS = {
    "Normal": "#16a34a",
    "Anomaly": "#dc2626"
}


def save_figure(path):

    plt.tight_layout()

    plt.savefig(
        path,
        dpi=300,
        bbox_inches="tight"
    )

    plt.close()


def dataset_statistics(input_path, output_dir):

    input_path = Path(input_path)
    output_dir = Path(output_dir)

    if not input_path.is_file():
        raise FileNotFoundError(input_path)

    tables = output_dir / "tables"
    figures = output_dir / "figures"

    tables.mkdir(parents=True, exist_ok=True)
    figures.mkdir(parents=True, exist_ok=True)

    df = pd.read_csv(input_path)

    required = set(FEATURES + [
        "session_id",
        "window_start",
        "window_end",
        "label"
    ])

    missing = required - set(df.columns)

    if missing:
        raise ValueError(
            f"Missing columns: {sorted(missing)}"
        )

    if df.empty:
        raise ValueError("Dataset is empty")

    if not df["label"].isin(
        ["Normal", "Anomaly"]
    ).all():
        raise ValueError("Invalid or unknown labels")

    # 1. Dataset overview

    total_windows = len(df)

    total_sessions = df["session_id"].nunique()

    total_packets = df["packet_count"].sum()

    normal_count = (
        df["label"] == "Normal"
    ).sum()

    anomaly_count = (
        df["label"] == "Anomaly"
    ).sum()

    duplicate_count = df.duplicated(
        subset=["session_id", "window_start"]
    ).sum()

    overview = {
        "dataset": input_path.name,
        "total_windows": total_windows,
        "total_columns": len(df.columns),
        "total_features": len(FEATURES),
        "total_sessions": total_sessions,
        "total_packets": total_packets,
        "normal_windows": normal_count,
        "anomaly_windows": anomaly_count,
        "missing_values": df.isna().sum().sum(),
        "duplicate_windows": duplicate_count
    }

    pd.DataFrame([overview]).to_csv(
        tables / "dataset_overview.csv",
        index=False
    )

    print("===== DATASET OVERVIEW =====")

    for key, value in overview.items():
        print(f"{key}: {value}")

    # 2. Label distribution

    label_counts = df["label"].value_counts().reindex(
        ["Normal", "Anomaly"],
        fill_value=0
    )

    label_report = pd.DataFrame({
        "label": label_counts.index,
        "windows": label_counts.values,
        "percentage": (
            label_counts.values /
            total_windows * 100
        ).round(2)
    })

    label_report.to_csv(
        tables / "label_distribution.csv",
        index=False
    )

    print("\n===== LABEL DISTRIBUTION =====")
    print(label_report.to_string(index=False))

    plt.figure(figsize=(7, 5))

    bars = plt.bar(
        label_counts.index,
        label_counts.values,
        color=[
            LABEL_COLORS[label]
            for label in label_counts.index
        ]
    )

    plt.bar_label(bars)

    plt.title("Wi-Fi Dataset Label Distribution")
    plt.xlabel("Label")
    plt.ylabel("Number of Windows")

    save_figure(
        figures / "label_distribution.png"
    )

    # 3. Session statistics

    session_stats = df.groupby(
        "session_id"
    ).agg(
        windows=("packet_count", "size"),
        packets=("packet_count", "sum"),
        start_time=("window_start", "min"),
        end_time=("window_end", "max")
    )

    session_labels = pd.crosstab(
        df["session_id"], df["label"]
    ).reindex(
        columns=["Normal", "Anomaly"],
        fill_value=0
    )

    session_stats = session_stats.join(
        session_labels
    )

    session_stats.to_csv(
        tables / "session_statistics.csv"
    )

    # Show at most 30 largest sessions

    plot_sessions = session_stats.nlargest(
        30, "windows"
    )

    plt.figure(
        figsize=(10, max(4, len(plot_sessions) * 0.3))
    )

    plt.barh(
        plot_sessions.index,
        plot_sessions["windows"]
    )

    plt.title("Window Distribution by Session")
    plt.xlabel("Number of Windows")
    plt.ylabel("Session ID")
    plt.gca().invert_yaxis()

    save_figure(
        figures / "session_distribution.png"
    )

    # 4. Missing values

    missing_report = pd.DataFrame({
        "column": df.columns,
        "missing_count": df.isna().sum().values,
        "missing_percentage": (
            df.isna().sum().values /
            total_windows * 100
        ).round(2)
    })

    missing_report.to_csv(
        tables / "missing_values.csv",
        index=False
    )

    # 5. Descriptive statistics

    feature_stats = df[FEATURES].describe().T

    feature_stats["median"] = (
        df[FEATURES].median()
    )

    feature_stats["missing_count"] = (
        df[FEATURES].isna().sum()
    )

    feature_stats.to_csv(
        tables / "feature_statistics.csv"
    )

    print("\n===== FEATURE STATISTICS =====")
    print(feature_stats.round(4).to_string())

    # 6. Statistics by label

    grouped = df.groupby("label")[FEATURES].agg(
        ["count", "mean", "median", "std", "min", "max"]
    )

    grouped.to_csv(
        tables / "feature_statistics_by_label.csv"
    )

    # 7. Feature distributions

    selected_features = [
        "packet_count",
        "auth_count",
        "deauth_count",
        "disassoc_count",
        "eapol_count",
        "handshake_incomplete",
        "retry_rate",
        "avg_rssi"
    ]

    for feature in selected_features:

        valid = df.dropna(subset=[feature])

        if valid.empty:
            continue

        plt.figure(figsize=(8, 5))

        for label in ["Normal", "Anomaly"]:

            values = valid.loc[
                valid["label"] == label,
                feature
            ]

            if values.empty:
                continue

            plt.hist(
                values,
                bins=20,
                alpha=0.6,
                label=label,
                color=LABEL_COLORS[label]
            )

        plt.title(f"Distribution of {feature}")
        plt.xlabel(feature)
        plt.ylabel("Number of Windows")
        plt.legend()

        save_figure(
            figures / f"distribution_{feature}.png"
        )

    # 8. Correlation matrix

    correlation = df[FEATURES].corr()

    correlation.to_csv(
        tables / "correlation_matrix.csv"
    )

    # Exclude constant or insufficient features
    # from the heatmap only.

    usable_features = [
        feature for feature in FEATURES
        if df[feature].nunique(dropna=True) > 1
    ]

    if len(usable_features) >= 2:

        plt.figure(figsize=(12, 10))

        sns.heatmap(
            correlation.loc[
                usable_features,
                usable_features
            ],
            annot=True,
            fmt=".2f",
            cmap="coolwarm",
            vmin=-1,
            vmax=1,
            center=0
        )

        plt.title("Wi-Fi Feature Correlation Matrix")

        save_figure(
            figures / "correlation_heatmap.png"
        )

    # 9. Dataset limitations

    print("\n===== DATASET WARNINGS =====")

    if total_sessions < 5:
        print(
            "[WARNING] Limited number of sessions"
        )

    if anomaly_count == 0:
        print(
            "[WARNING] No Anomaly windows"
        )

    if normal_count == 0:
        print(
            "[WARNING] No Normal windows"
        )

    if duplicate_count > 0:
        print(
            "[WARNING] Duplicate windows detected"
        )

    print("\n===== STATISTICS RESULT =====")
    print("Tables:", tables)
    print("Figures:", figures)

    print("[PASS] Dataset statistics completed")


if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="Wi-Fi dataset statistics"
    )

    parser.add_argument("input")

    parser.add_argument(
        "-o",
        "--output",
        default="results/statistics"
    )

    args = parser.parse_args()

    dataset_statistics(
        args.input,
        args.output
    )
