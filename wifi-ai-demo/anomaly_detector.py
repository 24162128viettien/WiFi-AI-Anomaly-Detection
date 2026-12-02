"""Kiểm tra CSV và tính điểm bất thường cho từng cửa sổ."""
import numpy as np
import pandas as pd

from rule_engine import evaluate_rules

KEY_COLUMNS = ["session_id", "window_start", "bssid"]
UNKNOWN_BSSID = "Chưa có BSSID"
FEATURE_COLUMNS = [
    "auth_count", "auth_failure_count", "assoc_count", "deauth_count",
    "disassoc_count", "eapol_count", "handshake_incomplete", "retry_rate",
    "unique_mac_count", "packet_rate",
]


def read_features(source):
    data = pd.read_csv(source, encoding="utf-8-sig", dtype={
        "session_id": "string", "bssid": "string",
    })
    return validate_features(data)


def validate_features(data):
    data = data.copy()
    required = ["session_id", "window_start", *FEATURE_COLUMNS]
    missing = sorted(set(required) - set(data.columns))
    if missing:
        raise ValueError("Thiếu cột " + ", ".join(missing))
    if data.empty:
        raise ValueError("CSV chưa có dòng dữ liệu.")
    if data[["session_id", "window_start"]].isna().any().any():
        raise ValueError("Một số dòng thiếu session_id hoặc window_start.")
    seconds = pd.to_numeric(data["window_start"], errors="coerce")
    if seconds.notna().all():
        if not np.isfinite(seconds).all() or (seconds < 0).any():
            raise ValueError("window_start tính theo giây phải hữu hạn và không âm.")
        data["window_start"] = seconds
    else:
        if seconds.notna().any():
            raise ValueError("Dùng cùng một định dạng window_start trong toàn bộ CSV.")
        data["window_start"] = pd.to_datetime(
            data["window_start"], utc=True, errors="coerce",
        )
        if data["window_start"].isna().any():
            raise ValueError("window_start phải là thời gian UTC hoặc số giây hợp lệ.")
    if "bssid" not in data:
        data["bssid"] = UNKNOWN_BSSID
    else:
        data["bssid"] = data["bssid"].fillna(UNKNOWN_BSSID)
    if data.duplicated(KEY_COLUMNS).any():
        raise ValueError("Có cửa sổ trùng session_id, window_start và bssid.")
    for field in FEATURE_COLUMNS:
        values = pd.to_numeric(data[field], errors="coerce")
        if not np.isfinite(values).all() or (values < 0).any():
            raise ValueError(f"Cột {field} cần chứa số hữu hạn và không âm.")
        data[field] = values
    if (data["retry_rate"] > 1).any():
        raise ValueError("retry_rate phải nằm trong khoảng 0–1.")
    return data


def predict(model, features):
    result = features[KEY_COLUMNS].copy()
    # Đảo dấu để điểm cao hơn biểu thị bất thường hơn.
    result["anomaly_score"] = -model.score_samples(features[FEATURE_COLUMNS])
    threshold = -model.offset_
    is_anomaly = result["anomaly_score"] > threshold
    result["prediction"] = np.where(is_anomaly, "Anomaly", "Normal")
    result["suspected_reason"] = np.where(
        is_anomaly, "Điểm AI vượt ngưỡng", ""
    )
    return result


def compare_modes(model, features):
    ai = predict(model, features)
    rule_reasons = evaluate_rules(features)
    rule_alert = rule_reasons.ne("")
    ai_alert = ai["prediction"].eq("Anomaly")

    rules = ai.copy()
    rules["prediction"] = np.where(rule_alert, "Anomaly", "Normal")
    rules["suspected_reason"] = rule_reasons

    hybrid = ai.copy()
    hybrid["prediction"] = np.where(ai_alert | rule_alert, "Anomaly", "Normal")
    hybrid.loc[rule_alert, "suspected_reason"] = rule_reasons[rule_alert]
    both = ai_alert & rule_alert
    hybrid.loc[both, "suspected_reason"] = (
        ai.loc[both, "suspected_reason"] + " · " + rule_reasons[both]
    )
    return {"AI": ai, "Rule-based": rules, "Hybrid": hybrid}
