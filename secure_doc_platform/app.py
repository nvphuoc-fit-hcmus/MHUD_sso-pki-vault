from __future__ import annotations

import io
import json
import os
import secrets
import sqlite3
from datetime import timedelta
from functools import wraps
from pathlib import Path
from typing import Any, Dict, Iterable, List

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from flask import (
    Flask,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from crypto_layer import PKIManager, TicketManager, iso, new_nonce, parse_iso, random_key, utcnow

BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"
DB_PATH = INSTANCE_DIR / "secure_docs.db"
CONFIG_PATH = INSTANCE_DIR / "app_config.json"
PKI_DIR = INSTANCE_DIR / "pki"
UPLOAD_DIR = BASE_DIR / "uploads"

INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

ROLE_OPTIONS = ["admin", "giangvien", "nhanvien", "sinhvien"]
CLASSIFICATIONS = {
    "internal": ["admin", "giangvien", "nhanvien", "sinhvien"],
    "restricted": ["admin", "giangvien", "nhanvien"],
    "admin": ["admin"],
}


def load_or_create_config() -> Dict[str, str]:
    if CONFIG_PATH.exists():
        return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    config = {
        "app_secret": secrets.token_hex(32),
        "kdc_key": random_key(),
        "document_service_key": random_key(),
        "master_file_key": random_key(),
    }
    CONFIG_PATH.write_text(json.dumps(config, indent=2), encoding="utf-8")
    return config


APP_CONFIG = load_or_create_config()
TICKET_MANAGER = TicketManager(APP_CONFIG["kdc_key"], APP_CONFIG["document_service_key"])
PKI = PKIManager(PKI_DIR)
FILE_FERNET = Fernet(APP_CONFIG["master_file_key"].encode("utf-8"))

app = Flask(__name__)
app.config.update(
    SECRET_KEY=APP_CONFIG["app_secret"],
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    MAX_CONTENT_LENGTH=8 * 1024 * 1024,
)


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(_error):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def execute(query: str, params: Iterable[Any] = ()) -> sqlite3.Cursor:
    db = get_db()
    cur = db.execute(query, tuple(params))
    db.commit()
    return cur


def query_all(query: str, params: Iterable[Any] = ()) -> List[sqlite3.Row]:
    return get_db().execute(query, tuple(params)).fetchall()


def query_one(query: str, params: Iterable[Any] = ()):
    return get_db().execute(query, tuple(params)).fetchone()


def log_event(actor: str, event_type: str, detail: str) -> None:
    execute(
        "INSERT INTO audit_logs(actor, event_type, detail, created_at) VALUES (?, ?, ?, ?)",
        (actor, event_type, detail, iso(utcnow())),
    )


def init_db() -> None:
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            display_name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL,
            cert_serial TEXT,
            cert_pem TEXT,
            cert_status TEXT DEFAULT 'active',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS certificates (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            serial TEXT UNIQUE NOT NULL,
            username TEXT,
            common_name TEXT NOT NULL,
            cert_pem TEXT NOT NULL,
            kind TEXT NOT NULL,
            issued_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active'
        );

        CREATE TABLE IF NOT EXISTS documents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            filename TEXT NOT NULL,
            stored_name TEXT NOT NULL,
            classification TEXT NOT NULL,
            owner_username TEXT NOT NULL,
            allowed_roles TEXT NOT NULL,
            encrypted_key TEXT NOT NULL,
            uploaded_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor TEXT NOT NULL,
            event_type TEXT NOT NULL,
            detail TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS replay_cache (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ticket_nonce TEXT NOT NULL,
            authenticator_nonce TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(ticket_nonce, authenticator_nonce)
        );

        CREATE TABLE IF NOT EXISTS server_identities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            service_name TEXT UNIQUE NOT NULL,
            cert_serial TEXT NOT NULL,
            cert_pem TEXT NOT NULL,
            private_key_pem TEXT NOT NULL
        );
        """
    )
    db.commit()
    db.close()
    with app.app_context():
        bootstrap_data()


DEFAULT_USERS = [
    ("admin", "Quản trị hệ thống", "admin123", "admin"),
    ("giangvien", "Giảng viên demo", "gv123", "giangvien"),
    ("nhanvien", "Nhân viên demo", "nv123", "nhanvien"),
    ("sinhvien", "Sinh viên demo", "sv123", "sinhvien"),
]


SERVER_NAMES = ["auth_server", "tgs_server", "document_server"]


def ensure_server_identity(service_name: str) -> None:
    existing = query_one("SELECT id FROM server_identities WHERE service_name=?", (service_name,))
    if existing:
        return
    cert_pem, key_pem, serial = PKI.issue_certificate(service_name, kind="server", validity_days=365)
    cert = PKI.load_certificate(cert_pem)
    execute(
        "INSERT INTO certificates(serial, username, common_name, cert_pem, kind, issued_at, expires_at, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            serial,
            None,
            service_name,
            cert_pem,
            "server",
            iso(cert.not_valid_before_utc),
            iso(cert.not_valid_after_utc),
            "active",
        ),
    )
    execute(
        "INSERT INTO server_identities(service_name, cert_serial, cert_pem, private_key_pem) VALUES (?, ?, ?, ?)",
        (service_name, serial, cert_pem, key_pem),
    )


def issue_user_certificate(username: str) -> str:
    cert_pem, _key_pem, serial = PKI.issue_certificate(username, kind="user", validity_days=365)
    cert = PKI.load_certificate(cert_pem)
    execute(
        "UPDATE users SET cert_serial=?, cert_pem=?, cert_status='active' WHERE username=?",
        (serial, cert_pem, username),
    )
    existing = query_one("SELECT id FROM certificates WHERE serial=?", (serial,))
    if not existing:
        execute(
            "INSERT INTO certificates(serial, username, common_name, cert_pem, kind, issued_at, expires_at, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                serial,
                username,
                username,
                cert_pem,
                "user",
                iso(cert.not_valid_before_utc),
                iso(cert.not_valid_after_utc),
                "active",
            ),
        )
    return serial


def bootstrap_data() -> None:
    for service_name in SERVER_NAMES:
        ensure_server_identity(service_name)
    for username, display_name, password, role in DEFAULT_USERS:
        user = query_one("SELECT username, cert_serial FROM users WHERE username=?", (username,))
        if not user:
            execute(
                "INSERT INTO users(username, display_name, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)",
                (username, display_name, generate_password_hash(password), role, iso(utcnow())),
            )
            issue_user_certificate(username)
        elif not user["cert_serial"]:
            issue_user_certificate(username)
    if not query_one("SELECT id FROM documents LIMIT 1"):
        create_sample_documents()



def create_sample_documents() -> None:
    samples = [
        ("Huong dan noi bo", "internal", "giangvien", b"Tai lieu noi bo chia se cho tat ca vai tro."),
        ("Ke hoach phong dao tao", "restricted", "nhanvien", b"Tai lieu danh cho giang vien va nhan vien."),
        ("Bao cao quan tri", "admin", "admin", b"Tai lieu mat danh cho quan tri he thong."),
    ]
    for title, classification, owner, payload in samples:
        allowed_roles = ",".join(CLASSIFICATIONS[classification])
        file_key = Fernet.generate_key()
        encrypted_payload = Fernet(file_key).encrypt(payload)
        stored_name = f"seed_{new_nonce(8)}.bin"
        (UPLOAD_DIR / stored_name).write_bytes(encrypted_payload)
        wrapped_key = FILE_FERNET.encrypt(file_key).decode("utf-8")
        execute(
            "INSERT INTO documents(title, filename, stored_name, classification, owner_username, allowed_roles, encrypted_key, uploaded_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                title,
                f"{secure_filename(title)}.txt",
                stored_name,
                classification,
                owner,
                allowed_roles,
                wrapped_key,
                iso(utcnow()),
            ),
        )


@app.context_processor
def inject_globals():
    current_user = None
    if session.get("username"):
        current_user = query_one(
            "SELECT username, display_name, role, cert_serial, cert_status FROM users WHERE username=?",
            (session.get("username"),),
        )
    ticket_summary = None
    if session.get("service_ticket"):
        try:
            payload = TICKET_MANAGER.read_service_ticket(session["service_ticket"])
            ticket_summary = payload
        except Exception:
            ticket_summary = None
    return {
        "current_user": current_user,
        "ticket_summary": ticket_summary,
        "role_options": ROLE_OPTIONS,
        "now": utcnow(),
    }


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("username"):
            flash("Vui lòng đăng nhập trước.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped



def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = query_one("SELECT role FROM users WHERE username=?", (session.get("username"),))
        if not user or user["role"] != "admin":
            flash("Chỉ quản trị viên mới được truy cập khu vực này.", "danger")
            return redirect(url_for("dashboard"))
        return view(*args, **kwargs)

    return login_required(wrapped)



def current_user_row():
    return query_one("SELECT * FROM users WHERE username=?", (session.get("username"),))



def get_server_identity(service_name: str):
    return query_one("SELECT * FROM server_identities WHERE service_name=?", (service_name,))



def validate_user_certificate(user_row) -> tuple[bool, str]:
    if not user_row or not user_row["cert_pem"]:
        return False, "Người dùng chưa có certificate"
    cert_record = query_one("SELECT status FROM certificates WHERE serial=?", (user_row["cert_serial"],))
    if not cert_record or cert_record["status"] != "active" or user_row["cert_status"] != "active":
        return False, "Certificate của người dùng đã bị thu hồi"
    valid, message = PKI.validate_certificate(user_row["cert_pem"])
    if not valid:
        return False, message
    return True, "Certificate hợp lệ"



def ensure_document_ticket() -> Dict[str, Any]:
    token = session.get("service_ticket")
    if not token:
        raise ValueError("Chưa có service ticket. Hãy yêu cầu ticket từ TGS.")
    ticket = TICKET_MANAGER.read_service_ticket(token)
    if ticket.get("service") != "document_server":
        raise ValueError("Service ticket không dành cho Document Server")
    if ticket.get("username") != session.get("username"):
        raise ValueError("Ticket không thuộc về người dùng hiện tại")
    valid, message = validate_user_certificate(current_user_row())
    if not valid:
        raise ValueError(message)
    return ticket



def require_document_service(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        try:
            ticket = ensure_document_ticket()
        except Exception as exc:
            flash(str(exc), "danger")
            return redirect(url_for("dashboard"))
        session["validated_service_ticket" ] = ticket["ticket_nonce"]
        return view(ticket, *args, **kwargs)

    return login_required(wrapped)



def require_mutual_auth(view):
    @wraps(view)
    def wrapped(ticket, *args, **kwargs):
        if not session.get("mutual_auth_ok"):
            flash("Cần hoàn tất xác thực hai chiều với Document Server trước khi truy cập tài liệu.", "warning")
            return redirect(url_for("handshake"))
        return view(ticket, *args, **kwargs)

    return require_document_service(wrapped)


@app.route("/")
def index():
    if session.get("username"):
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = query_one("SELECT * FROM users WHERE username=?", (username,))
        if not user or not check_password_hash(user["password_hash"], password):
            flash("Sai tài khoản hoặc mật khẩu.", "danger")
            log_event(username or "anonymous", "LOGIN_FAILED", "Sai thông tin đăng nhập")
            return render_template("login.html")
        valid, message = validate_user_certificate(user)
        if not valid:
            flash(f"Không thể đăng nhập vì certificate không hợp lệ: {message}", "danger")
            log_event(username, "LOGIN_BLOCKED", f"Certificate không hợp lệ: {message}")
            return render_template("login.html")
        tgt_payload = {
            "username": user["username"],
            "role": user["role"],
            "user_cert_serial": user["cert_serial"],
            "tgt_nonce": new_nonce(12),
            "client_session_key": random_key(),
        }
        session.clear()
        session.permanent = True
        session["username"] = user["username"]
        session["tgt"] = TICKET_MANAGER.issue_tgt(tgt_payload, lifetime_minutes=15)
        session["mutual_auth_ok"] = False
        log_event(username, "LOGIN_SUCCESS", "Đăng nhập thành công và nhận TGT")
        flash("Đăng nhập thành công. Hệ thống đã cấp TGT cho phiên SSO.", "success")
        return redirect(url_for("dashboard"))
    return render_template("login.html")


@app.route("/logout")
@login_required
def logout():
    username = session.get("username", "unknown")
    session.clear()
    log_event(username, "LOGOUT", "Đăng xuất khỏi hệ thống")
    flash("Đã đăng xuất.", "info")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    user = current_user_row()
    certs = query_all("SELECT * FROM certificates ORDER BY issued_at DESC")
    server_identity = get_server_identity("document_server")
    server_cert_valid = PKI.validate_certificate(server_identity["cert_pem"])
    return render_template(
        "dashboard.html",
        user=user,
        certs=certs[:6],
        server_cert_valid=server_cert_valid,
    )


@app.route("/sso/request-document-ticket", methods=["POST"])
@login_required
def request_document_ticket():
    try:
        tgt = TICKET_MANAGER.read_tgt(session.get("tgt", ""))
    except Exception as exc:
        flash(f"Không thể đọc TGT: {exc}", "danger")
        return redirect(url_for("dashboard"))

    user = current_user_row()
    valid, message = validate_user_certificate(user)
    if not valid:
        flash(f"Certificate người dùng không hợp lệ: {message}", "danger")
        return redirect(url_for("dashboard"))

    service_session_key = random_key()
    service_ticket = TICKET_MANAGER.issue_service_ticket(
        {
            "username": tgt["username"],
            "role": tgt["role"],
            "service": "document_server",
            "ticket_nonce": new_nonce(12),
            "service_session_key": service_session_key,
            "user_cert_serial": user["cert_serial"],
            "issued_from_tgt": tgt["tgt_nonce"],
        },
        lifetime_minutes=5,
    )
    session["service_ticket"] = service_ticket
    session["service_session_key"] = service_session_key
    session["mutual_auth_ok"] = False
    log_event(
        user["username"],
        "SERVICE_TICKET_ISSUED",
        "TGS đã cấp service ticket và session key cho Document Server",
    )
    flash("Đã cấp service ticket cho Document Server. Hãy thực hiện xác thực hai chiều.", "success")
    return redirect(url_for("handshake"))


@app.route("/sso/handshake")
@require_document_service
def handshake(ticket):
    user = current_user_row()
    server_identity = get_server_identity("document_server")
    valid, message = PKI.validate_certificate(server_identity["cert_pem"])
    if not valid:
        flash(f"Server certificate không hợp lệ: {message}", "danger")
        log_event(user["username"], "MUTUAL_AUTH_FAILED", f"Server cert lỗi: {message}")
        return redirect(url_for("dashboard"))

    authenticator = {
        "username": user["username"],
        "ticket_nonce": ticket["ticket_nonce"],
        "authenticator_nonce": new_nonce(12),
        "timestamp": iso(utcnow()),
    }
    user_key_path = PKI.paths.user_keys / f"{user['username']}.pem"
    user_key_pem = user_key_path.read_text(encoding="utf-8")
    user_signature = PKI.sign_payload(user_key_pem, authenticator)

    try:
        PKI.verify_signature(user["cert_pem"], authenticator, user_signature)
        execute(
            "INSERT INTO replay_cache(ticket_nonce, authenticator_nonce, created_at) VALUES (?, ?, ?)",
            (ticket["ticket_nonce"], authenticator["authenticator_nonce"], iso(utcnow())),
        )
    except sqlite3.IntegrityError:
        flash("Authenticator đã bị phát lại. Truy cập bị từ chối.", "danger")
        log_event(user["username"], "REPLAY_BLOCKED", "Phát hiện replay authenticator")
        session["mutual_auth_ok"] = False
        return redirect(url_for("dashboard"))
    except Exception as exc:
        flash(f"Xác thực phía client thất bại: {exc}", "danger")
        log_event(user["username"], "MUTUAL_AUTH_FAILED", f"Client verify thất bại: {exc}")
        return redirect(url_for("dashboard"))

    server_proof = {
        "client_nonce": authenticator["authenticator_nonce"],
        "server_nonce": new_nonce(12),
        "timestamp": iso(utcnow()),
    }
    server_signature = PKI.sign_payload(server_identity["private_key_pem"], server_proof)
    try:
        PKI.verify_signature(server_identity["cert_pem"], server_proof, server_signature)
    except Exception as exc:
        flash(f"Không thể xác minh server proof: {exc}", "danger")
        log_event(user["username"], "MUTUAL_AUTH_FAILED", f"Server verify thất bại: {exc}")
        return redirect(url_for("dashboard"))

    session["mutual_auth_ok"] = True
    session["server_proof"] = server_proof
    log_event(user["username"], "MUTUAL_AUTH_SUCCESS", "Hoàn tất xác thực hai chiều với Document Server")
    flash("Xác thực hai chiều thành công. Có thể truy cập tài liệu an toàn.", "success")
    return render_template(
        "handshake.html",
        ticket=ticket,
        authenticator=authenticator,
        server_proof=server_proof,
        server_fingerprint=PKI.fingerprint(server_identity["cert_pem"]),
    )



def user_can_access_document(user_role: str, document_row) -> bool:
    allowed_roles = [part.strip() for part in document_row["allowed_roles"].split(",") if part.strip()]
    return user_role in allowed_roles


@app.route("/documents")
@require_mutual_auth
def documents(ticket):
    docs = query_all("SELECT * FROM documents ORDER BY uploaded_at DESC")
    user = current_user_row()
    visible_docs = [doc for doc in docs if user_can_access_document(user["role"], doc)]
    return render_template("documents.html", docs=visible_docs, user=user, ticket=ticket)


@app.route("/documents/upload", methods=["GET", "POST"])
@require_mutual_auth
def upload_document(ticket):
    user = current_user_row()
    if user["role"] not in {"admin", "giangvien", "nhanvien"}:
        flash("Vai trò hiện tại không được phép tải lên tài liệu.", "danger")
        log_event(user["username"], "UPLOAD_DENIED", "Không có quyền tải lên")
        return redirect(url_for("documents"))
    if request.method == "POST":
        file = request.files.get("file")
        title = request.form.get("title", "").strip()
        classification = request.form.get("classification", "internal")
        if not file or not file.filename or not title:
            flash("Cần nhập tiêu đề và chọn tệp.", "warning")
            return render_template("upload.html", ticket=ticket)
        filename = secure_filename(file.filename)
        payload = file.read()
        if not payload:
            flash("Tệp rỗng không hợp lệ.", "warning")
            return render_template("upload.html", ticket=ticket)
        file_key = Fernet.generate_key()
        encrypted_payload = Fernet(file_key).encrypt(payload)
        stored_name = f"up_{new_nonce(8)}.bin"
        (UPLOAD_DIR / stored_name).write_bytes(encrypted_payload)
        allowed_roles = ",".join(CLASSIFICATIONS.get(classification, ROLE_OPTIONS))
        wrapped_key = FILE_FERNET.encrypt(file_key).decode("utf-8")
        execute(
            "INSERT INTO documents(title, filename, stored_name, classification, owner_username, allowed_roles, encrypted_key, uploaded_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                title,
                filename,
                stored_name,
                classification,
                user["username"],
                allowed_roles,
                wrapped_key,
                iso(utcnow()),
            ),
        )
        log_event(user["username"], "DOCUMENT_UPLOAD", f"Tải lên tài liệu '{title}'")
        flash("Tài liệu đã được mã hóa và lưu vào Document Server.", "success")
        return redirect(url_for("documents"))
    return render_template("upload.html", ticket=ticket)


@app.route("/documents/download/<int:doc_id>")
@require_mutual_auth
def download_document(ticket, doc_id: int):
    user = current_user_row()
    doc = query_one("SELECT * FROM documents WHERE id=?", (doc_id,))
    if not doc:
        flash("Không tìm thấy tài liệu.", "danger")
        return redirect(url_for("documents"))
    if not user_can_access_document(user["role"], doc):
        log_event(user["username"], "ACCESS_DENIED", f"Từ chối tải tài liệu '{doc['title']}'")
        flash("Bạn không có quyền truy cập tài liệu này.", "danger")
        return redirect(url_for("documents"))
    encrypted_blob = (UPLOAD_DIR / doc["stored_name"]).read_bytes()
    file_key = FILE_FERNET.decrypt(doc["encrypted_key"].encode("utf-8"))
    payload = Fernet(file_key).decrypt(encrypted_blob)
    log_event(user["username"], "DOCUMENT_DOWNLOAD", f"Tải tài liệu '{doc['title']}'")
    return send_file(
        io.BytesIO(payload),
        as_attachment=True,
        download_name=doc["filename"],
        mimetype="application/octet-stream",
    )


@app.route("/documents/share/<int:doc_id>", methods=["POST"])
@require_mutual_auth
def share_document(ticket, doc_id: int):
    user = current_user_row()
    doc = query_one("SELECT * FROM documents WHERE id=?", (doc_id,))
    if not doc:
        flash("Không tìm thấy tài liệu.", "danger")
        return redirect(url_for("documents"))
    if user["username"] != doc["owner_username"] and user["role"] != "admin":
        flash("Chỉ chủ sở hữu hoặc admin mới thay đổi được quyền chia sẻ.", "danger")
        log_event(user["username"], "SHARE_DENIED", f"Từ chối sửa quyền tài liệu '{doc['title']}'")
        return redirect(url_for("documents"))
    selected_roles = request.form.getlist("allowed_roles")
    if not selected_roles:
        flash("Phải chọn ít nhất một vai trò được phép.", "warning")
        return redirect(url_for("documents"))
    execute("UPDATE documents SET allowed_roles=? WHERE id=?", (
        ",".join(selected_roles),
        doc_id,
    ))
    log_event(user["username"], "DOCUMENT_SHARE", f"Cập nhật quyền truy cập cho '{doc['title']}' -> {','.join(selected_roles)}")
    flash("Đã cập nhật quyền chia sẻ tài liệu.", "success")
    return redirect(url_for("documents"))


@app.route("/admin/pki")
@admin_required
def pki_dashboard():
    certs = query_all("SELECT * FROM certificates ORDER BY issued_at DESC")
    ca_cert = PKI.load_ca_certificate().public_bytes(serialization.Encoding.PEM).decode('utf-8')
    return render_template("pki.html", certs=certs, ca_cert=ca_cert)


@app.route("/admin/pki/revoke/<serial>", methods=["POST"])
@admin_required
def revoke_certificate(serial: str):
    cert = query_one("SELECT * FROM certificates WHERE serial=?", (serial,))
    if not cert:
        flash("Không tìm thấy certificate.", "danger")
        return redirect(url_for("pki_dashboard"))
    execute("UPDATE certificates SET status='revoked' WHERE serial=?", (serial,))
    if cert["username"]:
        execute("UPDATE users SET cert_status='revoked' WHERE username=?", (cert["username"],))
    log_event(session["username"], "CERT_REVOKE", f"Thu hồi certificate serial={serial}")
    flash("Đã thu hồi certificate và cập nhật CRL nội bộ.", "success")
    return redirect(url_for("pki_dashboard"))


@app.route("/admin/pki/renew/<username>", methods=["POST"])
@admin_required
def renew_certificate(username: str):
    user = query_one("SELECT * FROM users WHERE username=?", (username,))
    if not user:
        flash("Không tìm thấy người dùng.", "danger")
        return redirect(url_for("pki_dashboard"))
    if user["cert_serial"]:
        execute("UPDATE certificates SET status='revoked' WHERE serial=?", (user["cert_serial"],))
    new_serial = issue_user_certificate(username)
    log_event(session["username"], "CERT_RENEW", f"Gia hạn certificate cho {username}, serial mới={new_serial}")
    flash(f"Đã cấp certificate mới cho {username}.", "success")
    return redirect(url_for("pki_dashboard"))


@app.route("/admin/crl")
@admin_required
def crl_view():
    revoked = query_all("SELECT * FROM certificates WHERE status='revoked' ORDER BY issued_at DESC")
    return render_template("crl.html", revoked=revoked)


@app.route("/admin/logs")
@admin_required
def logs_view():
    logs = query_all("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 200")
    return render_template("logs.html", logs=logs)


@app.route("/health")
def health():
    return {
        "status": "ok",
        "time": iso(utcnow()),
        "components": {
            "as": True,
            "tgs": True,
            "document_server": True,
            "mini_pki": True,
        },
    }


@app.errorhandler(413)
def too_large(_error):
    flash("Tệp vượt quá dung lượng cho phép 8 MB.", "danger")
    return redirect(request.referrer or url_for("documents"))


init_db()


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
