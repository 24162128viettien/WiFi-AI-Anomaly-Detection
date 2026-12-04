# Chạy demo Hybrid phát hiện bất thường xác thực Wi-Fi

Đề tài 19 · Phần AI và dashboard của Jung

Demo dùng CSV giả lập. Mỗi dòng là dữ liệu của một điểm truy cập trong 5 giây. Chế độ **Hybrid** cảnh báo khi **AI báo bất thường hoặc có ít nhất một luật kích hoạt**.

## 1. Mở thư mục dự án trong Terminal

Chuẩn bị **Python 3.12** và trình duyệt **Chrome hoặc Safari**. Trên Mac, mở **Terminal**, gõ `cd ` (có dấu cách sau `cd`), kéo thư mục `wifi-ai-demo` từ Finder vào Terminal rồi nhấn **Enter**.

Kiểm tra bạn đã vào đúng thư mục:

```bash
ls
```

Bạn sẽ thấy `app.py`, `train_model.py` và `requirements.txt`.

## 2. Cài thư viện lần đầu

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Lần sau, mở Terminal trong thư mục dự án và chạy lại `source .venv/bin/activate`.

## 3. Tạo CSV mẫu và mở dashboard

```bash
python make_demo_data.py
python -m streamlit run app.py --server.address 127.0.0.1
```

Giữ Terminal mở. Nếu trình duyệt chưa tự mở, vào [localhost:8501](http://localhost:8501) hoặc dùng địa chỉ Terminal hiển thị.

File `data/train_normal.csv` chứa mẫu để AI học. Dashboard tự huấn luyện mô hình từ file này khi khởi chạy. Nếu muốn kiểm tra riêng bước huấn luyện, chạy `python train_model.py` trước khi mở dashboard. Terminal sẽ báo huấn luyện thành công và in ngưỡng demo khoảng `0.5879`.

## 4. Chọn Hybrid và tải kết quả

1. Ở ô **Tải CSV, PCAP hoặc PCAPNG lên**, bấm **Browse files** và chọn `data/demo_upload.csv`. Khi chưa chọn file, dashboard cũng tự hiển thị dữ liệu mẫu này.
2. Ở mục **Chế độ phát hiện**, bấm **Hybrid**.
3. Kiểm tra số liệu **8 cửa sổ, 7 bình thường, 1 bất thường**. Kéo xuống bảng **Cảnh báo** để xem cửa sổ bắt đầu lúc `00:00:25 UTC` (tức `07:00:25` giờ Việt Nam).
4. Bấm **Tải CSV kết quả**. File tải về là `predictions_hybrid.csv`. Mở bằng Excel hoặc Numbers, tìm dòng `Anomaly` và xem cột `suspected_reason`. Nếu chữ dài, chọn ô để đọc nội dung trên thanh công thức.
5. Khi xem xong, quay lại Terminal và nhấn **Control + C** để dừng dashboard.

## Kết quả để đối chiếu

- Điểm AI của dòng cảnh báo khoảng **0,6129**, cao hơn ngưỡng demo **0,5879**.
- Một luật kích hoạt vì có **120 frame xác thực trong 5 giây**, vượt mốc **20**. Cột `suspected_reason` ghi cả lý do từ AI và các luật đã kích hoạt.
- Trên CSV này, **AI**, **Rule-based** và **Hybrid** đều báo một cửa sổ vì cùng phát hiện một đoạn 5 giây. Số liệu dùng để minh họa luồng demo trên dữ liệu giả lập.

## 5. Thử nhập PCAP hoặc PCAPNG

Dashboard dùng **TShark** để đọc bản ghi Wi-Fi ngoại tuyến. Trên Mac đã cài Wireshark trong Applications, chạy các lệnh sau trong Terminal, tại thư mục `wifi-ai-demo`:

```bash
export PATH="/Applications/Wireshark.app/Contents/MacOS:$PATH"
tshark --version
.venv/bin/python -m streamlit run app.py --server.address 127.0.0.1
```

Nếu chưa cài Wireshark, tải từ [trang tải chính thức](https://www.wireshark.org/download.html), rồi chạy lại các lệnh. Nếu cài TShark ở vị trí khác, dùng thư mục chứa TShark trong dòng `export`.

1. Mở dashboard, chọn **Browse files** và tải [PCAP mẫu Wireshark mà Tiến dùng](https://wiki.wireshark.org/uploads/0ad8934c433f71607d8dc9c3b7a14718/wpa2linkuppassphraseiswireshark.pcap).
2. Chọn **Hybrid**. File mẫu có **16 gói tin Wi-Fi và 4 cửa sổ 5 giây**, bắt đầu tại giây **0, 35, 50, 90** tính từ đầu bản ghi.
3. Kéo xuống bảng **Cảnh báo** và bấm **Tải CSV kết quả**. Trên mẫu có nhãn bình thường của Tiến, mô hình demo báo nhầm 4 cửa sổ, còn luật báo 0. Kết quả này dùng để kiểm tra tích hợp.

Module của Tiến gom theo phiên nên bảng kết quả hiển thị **Chưa có BSSID**. Trường `session_id` lấy từ tên file tải lên. Hai file trong `preprocessing/` được lấy từ [commit module của Tiến](https://github.com/24162128viettien/WiFi-AI-Anomaly-Detection/tree/6eeabc449c092ea527031b29adefdea79e022664/preprocessing).
