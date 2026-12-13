# Dashboard phát hiện bất thường xác thực Wi-Fi

Đề tài 19. Dashboard ngoại tuyến dùng Isolation Forest E15 và luật cảnh báo. Hybrid cảnh báo khi AI vượt ngưỡng hoặc ít nhất một luật kích hoạt.

## Chạy dashboard

Mở Terminal trong thư mục `wifi-ai-demo`. Dùng Python 3.12:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m streamlit run app.py --server.address 127.0.0.1
```

Mở [localhost:8501](http://localhost:8501). Dashboard nạp model và cấu hình ngưỡng từ `model/`. Chọn **Hybrid**, tải CSV đặc trưng, rồi xem mục **Cảnh báo** và bấm **Tải CSV kết quả**.

Nếu đã nhận `validation.csv` từ nhóm, tải file đó để đối chiếu. Trên 120 cửa sổ validation, AI cảnh báo 25, luật cảnh báo 18 và Hybrid cảnh báo 31. Đây là lượt kiểm tra tích hợp trên validation. Quỳnh giữ tập test độc lập.

## Nhập PCAP hoặc PCAPNG

Trên Mac có Wireshark trong Applications, chạy dòng sau trước khi mở dashboard:

```bash
export PATH="/Applications/Wireshark.app/Contents/MacOS:$PATH"
tshark --version
```

Tải [PCAP mẫu Wireshark](https://wiki.wireshark.org/uploads/0ad8934c433f71607d8dc9c3b7a14718/wpa2linkuppassphraseiswireshark.pcap) lên dashboard. File mẫu có 16 gói Wi-Fi, tạo 4 cửa sổ 5 giây. Module trích xuất gom theo phiên, nên kết quả có thể hiển thị **Chưa có BSSID**. App bỏ qua luật phản hồi xác thực thất bại khi file thiếu `auth_failure_count`. Các luật còn lại dùng ngưỡng demo.

## Huấn luyện lại E15

Khi có gói bàn giao riêng của nhóm, chạy:

```bash
python train_awid.py /duong/dan/E15_Jung.zip --output e15-local-results
```

Script học từ 84 cửa sổ Normal thuộc phiên `awid_deauth`, chọn ngưỡng theo F1 trên phiên validation `awid_disas`, rồi lưu model, cấu hình và CSV dự đoán. Model trên nhánh này dùng ngưỡng `0.6256343342086762` và được lưu bằng scikit-learn 1.10.0. Dữ liệu bàn giao và tập test được giữ riêng.
