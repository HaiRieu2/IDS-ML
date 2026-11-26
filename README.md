<<<<<<< HEAD
Hệ thống NIDS tích hợp ML (Random Forest + Logistic Regression)

Hệ thống hỗ trợ phát hiện real-time và pcap offline

Hệ thống NIDS dùng thư viện scapy để bắt các gói tin trên card mạng và sau đó đẩy vào 1 hàng đợi
Các Worker lấy packet từ hàng đợi và sau đó ghép các gói tin lại thành packet hoàn chỉnh
Sau đó các packet được đẩy vào SessionBuilder để tạo dựng lại flow để đưa vào detect
Bộ detect gồm 3 thành phần chính dựa vào Signature, Behavior và Machine Learning
Sau khi detect nếu phát hiện bất thường sẽ đưa ra alert dưới dạng json và lưu trữ lại
Phần Dashboard sẽ lấy log lên và trực quan hóa.

Cài các requirement:

python -m pip install -r requirements.txt

Chạy dashboard:

python -m dashboard.app

Mở http://127.0.0.1:5000, nhập tên card mạng nếu cần, giữ filter mặc định hoặc đổi BPF filter.
Capture cần Npcap và quyền truy cập card mạng. **Dừng capture** đóng các flow còn lại và hoàn tất pipeline.

Chạy web victim:

python -m web.app

=======
# IDS-ML
NIDS Ứng dụng ML phát hiện tấn công (XSS,SQLi,BruteForce,DoS)
>>>>>>> a1163517e2150ba51f331e1ee0d02ee6b0e531f4
