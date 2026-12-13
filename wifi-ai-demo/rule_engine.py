"""Luật minh họa, áp dụng cho từng cửa sổ 5 giây."""

import pandas as pd

# Các ngưỡng dùng để chạy demo với CSV giả lập.
# Hiệu chỉnh trên tập validation khi có dữ liệu của nhóm.
RULES = (
    ("auth_count", 20, "Nhiều frame xác thực"),
    ("assoc_count", 15, "Nhiều yêu cầu liên kết"),
    ("deauth_count", 10, "Nhiều frame ngắt xác thực"),
    ("auth_failure_count", 5, "Nhiều phản hồi xác thực thất bại"),
    ("handshake_incomplete", 5, "Nhiều lần bắt tay quan sát chưa hoàn tất"),
)


def rule_fields(features):
    return [field for field, _, _ in RULES if field in features]


def evaluate_rules(features):
    """Mỗi dòng trả về các lý do nghi ngờ, hoặc chuỗi rỗng."""
    fields = rule_fields(features)
    active_rules = [rule for rule in RULES if rule[0] in fields]
    if not fields:
        return pd.Series("", index=features.index, dtype="string")
    reasons = []
    for values in features[fields].itertuples(index=False, name=None):
        matches = [
            f"{message} ({field}: {value:g} ≥ {threshold})"
            for value, (field, threshold, message) in zip(values, active_rules)
            if value >= threshold
        ]
        reasons.append(" · ".join(matches))
    return pd.Series(reasons, index=features.index, dtype="string")
