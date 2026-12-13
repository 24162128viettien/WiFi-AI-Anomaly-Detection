"""Train and calibrate the AWID3 Isolation Forest using Jung's handover ZIP."""
import argparse
from io import BytesIO
import json
from pathlib import Path
from zipfile import ZipFile

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support

FEATURES = [
    "auth_count", "assoc_count", "deauth_count", "disassoc_count",
    "eapol_count", "retry_rate", "unique_mac_count", "packet_rate",
]
METADATA = ["session_id", "window_start", "window_end"]


def metrics(truth, predicted):
    tn, fp, fn, tp = confusion_matrix(truth, predicted, labels=[False, True]).ravel()
    precision, recall, f1, _ = precision_recall_fscore_support(
        truth, predicted, average="binary", zero_division=0,
    )
    return dict(tn=int(tn), fp=int(fp), fn=int(fn), tp=int(tp),
                precision=float(precision), recall=float(recall), f1=float(f1),
                fpr=float(fp / (fp + tn)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("handover", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    with ZipFile(args.handover) as archive:
        root = "E15_Handover/Jung/"
        schema = json.loads(archive.read(root + "feature_columns.json"))
        train = pd.read_csv(BytesIO(archive.read(root + "train.csv")))
        validation = pd.read_csv(BytesIO(archive.read(root + "validation.csv")))
    if schema["window_size_seconds"] != 5 or not set(FEATURES).issubset(
        schema["recommended_model_features"]
    ):
        raise ValueError("Schema bàn giao không khớp với đặc trưng AWID3.")
    if set(train.label) != {"Normal"} or set(validation.label) != {"Normal", "Anomaly"}:
        raise ValueError("Train cần Normal; validation cần cả Normal và Anomaly.")
    if set(train.session_id) & set(validation.session_id):
        raise ValueError("Train và validation chứa phiên trùng nhau.")
    for frame in (train, validation):
        if frame[METADATA].isna().any().any() or frame.duplicated(METADATA).any():
            raise ValueError("Có metadata rỗng hoặc cửa sổ trùng.")
        if not frame.window_end.sub(frame.window_start).eq(5).all():
            raise ValueError("Mỗi cửa sổ cần dài 5 giây.")
        if not np.isfinite(frame[FEATURES].to_numpy(dtype=float)).all():
            raise ValueError("Có đặc trưng thiếu hoặc vô hạn.")
    model = IsolationForest(n_estimators=150, random_state=19)
    model.fit(train[FEATURES])
    scores = -model.score_samples(validation[FEATURES])
    truth = validation.label.eq("Anomaly")
    candidates = np.r_[np.nextafter(scores.min(), -np.inf), np.unique(scores)]
    # Maximize validation F1, then prefer fewer false alerts and a higher threshold.
    threshold, summary = max(
        ((float(t), metrics(truth, scores > t)) for t in candidates),
        key=lambda item: (item[1]["f1"], -item[1]["fp"], item[0]),
    )
    output = args.output
    output.mkdir(parents=True, exist_ok=True)
    metadata = dict(feature_columns=FEATURES, threshold=threshold,
                    score="-score_samples", decision="score > threshold",
                    train_sessions=sorted(set(train.session_id)),
                    validation_sessions=sorted(set(validation.session_id)),
                    validation_ai=summary)
    joblib.dump(model, output / "isolation_forest.joblib")
    (output / "model_config.json").write_text(
        json.dumps(metadata, indent=2) + "\n", encoding="utf-8"
    )
    results = validation[METADATA + ["label"]].copy()
    results["anomaly_score"] = scores
    results["prediction"] = np.where(scores > threshold, "Anomaly", "Normal")
    results.to_csv(output / "validation_ai.csv", index=False)
    loaded = joblib.load(output / "isolation_forest.joblib")
    np.testing.assert_array_equal(-loaded.score_samples(validation[FEATURES]), scores)
    print(json.dumps(metadata, indent=2))


if __name__ == "__main__":
    main()
