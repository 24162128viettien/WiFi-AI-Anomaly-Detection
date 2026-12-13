import json
import math
from pathlib import Path

import joblib

from pandas.api.types import is_numeric_dtype
import streamlit as st

from anomaly_detector import UNKNOWN_BSSID, compare_modes, read_features
from pcap_input import read_capture
from rule_engine import RULES

ROOT = Path(__file__).resolve().parent
DEMO_FILE = ROOT / "data" / "demo_upload.csv"
MODEL_DIR = ROOT / "model"


@st.cache_resource
def get_model():
    config = json.loads((MODEL_DIR / "model_config.json").read_text(encoding="utf-8"))
    model = joblib.load(MODEL_DIR / "isolation_forest.joblib")
    columns = config["feature_columns"]
    threshold = float(config["threshold"])
    if list(model.feature_names_in_) != columns or not math.isfinite(threshold):
        raise ValueError("Mô hình E15 và cấu hình ngưỡng không khớp.")
    return model, columns, threshold


st.set_page_config(page_title="Giám sát xác thực Wi-Fi", layout="wide")
st.title("Giám sát xác thực Wi-Fi")
st.caption("Đề tài 19 · Mô hình E15 huấn luyện trên AWID3")
uploaded = st.file_uploader("Tải CSV, PCAP hoặc PCAPNG lên", type=["csv", "pcap", "pcapng"])
if uploaded is None:
    st.caption("Đang hiển thị demo_upload.csv. Tải CSV lên để thay dữ liệu.")
mode = st.radio("Chế độ phát hiện", ["AI", "Rule-based", "Hybrid"], horizontal=True)
st.caption("Hybrid cảnh báo khi AI vượt ngưỡng hoặc có ít nhất một luật kích hoạt.")
with st.expander("Xem ngưỡng luật demo"):
    st.table([
        {"Đặc trưng": field, "Cảnh báo từ": threshold, "Dấu hiệu": message}
        for field, threshold, message in RULES
    ])

try:
    model, columns, threshold = get_model()
    if uploaded is None:
        features = read_features(DEMO_FILE, columns)
    elif Path(uploaded.name).suffix.lower() == ".csv":
        features = read_features(uploaded, columns)
    else:
        with st.spinner("Đang trích xuất đặc trưng Wi-Fi từ bản ghi…"):
            features = read_capture(uploaded.getvalue(), uploaded.name, columns)
    comparisons = compare_modes(model, features, columns, threshold)
except (ValueError, OSError, RuntimeError, KeyError) as error:
    st.error(f"Không thể phân tích file. {error}")
    st.stop()

if "auth_failure_count" not in features:
    st.caption("Bỏ qua luật phản hồi xác thực thất bại vì file thiếu auth_failure_count.")
results = comparisons[mode]
relative_time = is_numeric_dtype(results["window_start"])
if relative_time:
    st.caption("Thời gian tính theo giây từ đầu bản ghi.")
if results["bssid"].eq(UNKNOWN_BSSID).any():
    st.warning("Một số cửa sổ chưa có BSSID. Kết quả của các cửa sổ này chỉ xác định được theo phiên.")
alerts = results[results["prediction"].eq("Anomaly")]
total, normal, anomaly = st.columns(3)
total.metric("Tổng cửa sổ", len(results))
normal.metric("Bình thường", len(results) - len(alerts))
anomaly.metric("Bất thường", len(alerts))
counts = [
    f"{name}: {frame['prediction'].eq('Anomaly').sum()}"
    for name, frame in comparisons.items()
]
st.caption("Số cửa sổ cảnh báo trên cùng dữ liệu · " + " · ".join(counts))

st.subheader("Điểm AI theo thời gian")
st.caption("Đường ngưỡng trên biểu đồ áp dụng cho điểm AI.")
series = results[["session_id", "bssid", "window_start", "anomaly_score"]].copy()
series["Ngưỡng E15"] = threshold
selected = st.selectbox(
    "Phiên và BSSID",
    list(series.groupby(["session_id", "bssid"], sort=False).groups),
    format_func=lambda key: " / ".join(key),
)
view = series[series["session_id"].eq(selected[0]) & series["bssid"].eq(selected[1])]
st.line_chart(view.sort_values("window_start"), x="window_start",
              x_label="Giây từ đầu bản ghi" if relative_time else "Thời điểm bắt đầu", y=[
    "anomaly_score", "Ngưỡng E15"
])

st.subheader("Cảnh báo")
if alerts.empty:
    st.info("Chế độ đang chọn chưa phát hiện cửa sổ bất thường.")
else:
    st.dataframe(alerts.sort_values("anomaly_score", ascending=False), hide_index=True)
with st.expander("Xem tất cả cửa sổ"):
    st.dataframe(results, hide_index=True)
st.download_button(
    "Tải CSV kết quả", results.to_csv(index=False).encode("utf-8-sig"),
    file_name=f"predictions_{mode.lower()}.csv", mime="text/csv",
)
