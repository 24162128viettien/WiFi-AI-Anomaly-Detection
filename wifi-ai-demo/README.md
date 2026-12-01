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

1. Ở ô **Tải CSV đặc trưng lên**, bấm **Browse files** và chọn `data/demo_upload.csv`. Khi chưa chọn file, dashboard cũng tự hiển thị dữ liệu mẫu này.
2. Ở mục **Chế độ phát hiện**, bấm **Hybrid**.
3. Kiểm tra số liệu **8 cửa sổ, 7 bình thường, 1 bất thường**. Kéo xuống bảng **Cảnh báo** để xem cửa sổ bắt đầu lúc `00:00:25 UTC` (tức `07:00:25` giờ Việt Nam).
4. Bấm **Tải CSV kết quả**. File tải về là `predictions_hybrid.csv`. Mở bằng Excel hoặc Numbers, tìm dòng `Anomaly` và xem cột `suspected_reason`. Nếu chữ dài, chọn ô để đọc nội dung trên thanh công thức.
5. Khi xem xong, quay lại Terminal và nhấn **Control + C** để dừng dashboard.

## Kết quả để đối chiếu

- Điểm AI của dòng cảnh báo khoảng **0,6129**, cao hơn ngưỡng demo **0,5879**.
- Một luật kích hoạt vì có **120 frame xác thực trong 5 giây**, vượt mốc **20**. Cột `suspected_reason` ghi cả lý do từ AI và các luật đã kích hoạt.
- Trên CSV này, **AI**, **Rule-based** và **Hybrid** đều báo một cửa sổ vì cùng phát hiện một đoạn 5 giây. Số liệu dùng để minh họa luồng demo trên dữ liệu giả lập.

Khi gửi cho Quỳnh, gửi kèm mã nguồn, `requirements.txt` và README này để Quỳnh chạy lại trên máy. Có thể gửi thêm `predictions_hybrid.csv` và ảnh dashboard đang chọn Hybrid làm minh chứng.
