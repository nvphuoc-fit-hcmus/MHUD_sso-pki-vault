# Hệ thống chia sẻ tài liệu nội bộ an toàn với SSO ticket-based, Mini PKI và xác thực hai chiều

Đây là **prototype hoàn chỉnh bằng Python** cho đề tài:
- SSO ticket-based kiểu Kerberos-like
- Mini CA/RA, certificate repository, CRL
- Mutual authentication giữa client và Document Server
- Document Server có RBAC, mã hóa tài liệu, audit log
- Luồng phân phối khóa rõ ràng: AS cấp TGT, TGS cấp service ticket và session key

## 1. Kiến trúc đã triển khai

Ứng dụng được xây dưới dạng **một web app Flask** nhưng tách logic thành các mô-đun đúng theo đề tài:

- **AS (Authentication Server)**: xác thực user/password, cấp TGT
- **TGS (Ticket Granting Server)**: nhận TGT, cấp service ticket cho Document Server và sinh `service_session_key`
- **Mini CA/RA**: cấp, gia hạn, thu hồi certificate cho user và server
- **Certificate Repository / CRL**: lưu certificate và trạng thái thu hồi
- **Document Server**: upload, download, chia sẻ tài liệu theo vai trò
- **Audit Log**: lưu sự kiện đăng nhập, cấp ticket, mutual auth, truy cập tài liệu, revoke cert

## 2. Tính năng chính

- Đăng nhập một lần và nhận **TGT**
- Xin **service ticket** cho Document Server từ **TGS**
- TGS sinh và phân phối **service session key**
- **Mutual authentication** bằng certificate và chữ ký số
- **RBAC** cho tài liệu theo 4 vai trò: `admin`, `giangvien`, `nhanvien`, `sinhvien`
- Mã hóa file lưu trữ bằng **Fernet/AES-based token encryption**
- Quản trị **issue / renew / revoke** certificate
- Danh sách **CRL**
- **Audit log** toàn bộ thao tác quan trọng

## 3. Stack công nghệ

- Python 3.11+
- Flask
- SQLite
- cryptography
- Jinja2 + CSS thuần

## 4. Tài khoản demo

| Username | Password | Role |
|---|---|---|
| admin | admin123 | admin |
| giangvien | gv123 | giangvien |
| nhanvien | nv123 | nhanvien |
| sinhvien | sv123 | sinhvien |

## 5. Cách chạy

```bash
cd secure_doc_platform
python -m pip install -r requirements.txt
python app.py
```

Mở trình duyệt tại:

```text
http://127.0.0.1:5000
```

## 6. Luồng demo đề xuất khi bảo vệ

1. Đăng nhập bằng `admin/admin123`
2. Trên Dashboard, bấm **Yêu cầu service ticket**
3. Hệ thống chuyển sang màn hình **Xác thực hai chiều**
4. Vào **Document Server** để xem tài liệu theo role
5. Tải lên một tài liệu mới
6. Vào **Mini CA/RA** để revoke certificate của một user
7. Kiểm tra **CRL**
8. Vào **Audit Log** để xem toàn bộ sự kiện
9. Đăng nhập lại bằng user bị revoke để demo truy cập bị chặn

## 7. Các endpoint quan trọng

- `/login`
- `/dashboard`
- `/sso/request-document-ticket`
- `/sso/handshake`
- `/documents`
- `/documents/upload`
- `/documents/download/<id>`
- `/documents/share/<id>`
- `/admin/pki`
- `/admin/crl`
- `/admin/logs`
- `/health`

## 8. Cấu trúc thư mục

```text
secure_doc_platform/
├── app.py
├── crypto_layer.py
├── requirements.txt
├── README.md
├── tests/
│   └── test_system.py
├── templates/
├── static/
├── uploads/
└── instance/
```

## 9. Ghi chú học thuật

Đây là **prototype demo phục vụ đồ án**, không phải hệ thống production. Một số phần được đơn giản hóa có chủ đích để phù hợp phạm vi môn học:
- Dùng một ứng dụng hợp nhất để dễ demo, nhưng vẫn tách mô-đun logic thành AS/TGS/PKI/Document Server
- Mô phỏng mutual authentication trong luồng web thay vì client certificate của trình duyệt
- Dùng SQLite và lưu private key trong môi trường demo nội bộ

## 10. Kiểm thử nhanh

```bash
cd secure_doc_platform
python -m unittest tests/test_system.py
```

Các test hiện có:
- đăng nhập + cấp TGT + cấp service ticket + mutual auth
- hiển thị tài liệu theo role
- tải lên tài liệu
