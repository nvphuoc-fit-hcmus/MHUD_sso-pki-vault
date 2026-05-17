# Đối chiếu yêu cầu đề tài với sản phẩm đã triển khai

## 1. SSO ticket-based
- **Yêu cầu**: đăng nhập một lần, dùng ticket để truy cập dịch vụ.
- **Đã triển khai**:
  - `/login`: AS xác thực và cấp **TGT**
  - `/sso/request-document-ticket`: TGS nhận TGT và cấp **service ticket** cho Document Server

## 2. Hệ thống phân phối khóa
- **Yêu cầu**: sinh và phân phối khóa phiên rõ ràng.
- **Đã triển khai**:
  - TGS sinh `service_session_key`
  - session key được gắn trong service ticket và lưu trong phiên client để demo
  - hiển thị trên Dashboard để minh họa phân phối khóa

## 3. Mini PKI
- **Yêu cầu**: CA/RA thu nhỏ, cấp phát và quản lý chứng thư số.
- **Đã triển khai**:
  - `crypto_layer.py` + `/admin/pki`
  - Root CA tự sinh
  - issue certificate cho user và server
  - renew / revoke certificate

## 4. Xác thực hai chiều
- **Yêu cầu**: client và server đều chứng minh danh tính.
- **Đã triển khai**:
  - `/sso/handshake`
  - client tạo authenticator, ký bằng private key của user
  - server xác minh qua certificate user
  - server ký server proof bằng private key của Document Server
  - client-side flow xác minh lại bằng certificate server

## 5. Kiểm tra certificate / CRL
- **Yêu cầu**: xác minh certificate chain, thời hạn và trạng thái thu hồi.
- **Đã triển khai**:
  - `PKI.validate_certificate(...)`
  - đối chiếu issuer với CA
  - kiểm tra chữ ký certificate
  - kiểm tra validity period
  - CRL nội bộ qua bảng `certificates` và trang `/admin/crl`

## 6. Document Server
- **Yêu cầu**: chia sẻ tài liệu an toàn.
- **Đã triển khai**:
  - `/documents`
  - `/documents/upload`
  - `/documents/download/<id>`
  - `/documents/share/<id>`

## 7. RBAC / Authorization
- **Yêu cầu**: phân quyền theo vai trò.
- **Đã triển khai**:
  - role: `admin`, `giangvien`, `nhanvien`, `sinhvien`
  - tài liệu có `allowed_roles`
  - middleware kiểm tra quyền trước khi cho tải tài liệu

## 8. Mã hóa dữ liệu / file
- **Yêu cầu**: bảo vệ file bằng khóa phù hợp.
- **Đã triển khai**:
  - mỗi tài liệu được sinh `file_key`
  - nội dung file lưu dưới dạng mã hóa bằng Fernet
  - `file_key` được bọc bằng master key của hệ thống

## 9. Audit log
- **Yêu cầu**: ghi log đăng nhập, cấp ticket, truy cập file, revoke certificate.
- **Đã triển khai**:
  - bảng `audit_logs`
  - giao diện `/admin/logs`
  - log cho login, ticket issue, handshake, upload, download, denied access, revoke

## 10. Replay protection
- **Yêu cầu**: dùng nonce/timestamp để chống phát lại.
- **Đã triển khai**:
  - ticket có `ticket_nonce`
  - authenticator có `authenticator_nonce` và `timestamp`
  - bảng `replay_cache` chặn reuse authenticator
