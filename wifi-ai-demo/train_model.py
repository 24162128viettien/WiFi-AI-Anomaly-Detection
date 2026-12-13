"""Huấn luyện Isolation Forest bản thử trên CSV gồm các cửa sổ Normal."""

import argparse
from pathlib import Path

from sklearn.ensemble import IsolationForest

from anomaly_detector import FEATURE_COLUMNS, read_features

TRAIN_FILE = Path(__file__).resolve().parent / "data" / "train_normal.csv"


def train_model(source=TRAIN_FILE):
    train = read_features(source)
    if "label" not in train or not train["label"].eq("Normal").all():
        raise ValueError("CSV huấn luyện phải có nhãn Normal cho mọi dòng.")
    model = IsolationForest(n_estimators=150, contamination=0.05, random_state=19)
    model.fit(train[FEATURE_COLUMNS])
    return model


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", nargs="?", type=Path, default=TRAIN_FILE)
    args = parser.parse_args()
    try:
        model = train_model(args.csv)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Huấn luyện thất bại. {error}\n")
    print(f"Huấn luyện thành công từ {args.csv.name}.")
    print(f"Ngưỡng điểm bất thường dùng cho bản thử: {-model.offset_:.4f}")


if __name__ == "__main__":
    main()
