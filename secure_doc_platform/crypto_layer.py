from __future__ import annotations

import base64
import json
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Tuple

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

UTC = timezone.utc


def utcnow() -> datetime:
    return datetime.now(UTC)


def iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat()


def parse_iso(value: str) -> datetime:
    return datetime.fromisoformat(value)


def stable_json(data: Dict[str, Any]) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


def random_key() -> str:
    return Fernet.generate_key().decode("utf-8")


class TicketManager:
    def __init__(self, kdc_key: str, document_service_key: str):
        self.kdc = Fernet(kdc_key.encode("utf-8") if isinstance(kdc_key, str) else kdc_key)
        self.document = Fernet(
            document_service_key.encode("utf-8") if isinstance(document_service_key, str) else document_service_key
        )

    def issue_tgt(self, payload: Dict[str, Any], lifetime_minutes: int = 15) -> str:
        ticket = dict(payload)
        ticket["exp"] = iso(utcnow() + timedelta(minutes=lifetime_minutes))
        ticket["ticket_type"] = "TGT"
        return self.kdc.encrypt(stable_json(ticket)).decode("utf-8")

    def read_tgt(self, token: str) -> Dict[str, Any]:
        data = json.loads(self.kdc.decrypt(token.encode("utf-8")).decode("utf-8"))
        if parse_iso(data["exp"]) < utcnow():
            raise ValueError("TGT đã hết hạn")
        return data

    def issue_service_ticket(self, payload: Dict[str, Any], lifetime_minutes: int = 5) -> str:
        ticket = dict(payload)
        ticket["exp"] = iso(utcnow() + timedelta(minutes=lifetime_minutes))
        ticket["ticket_type"] = "SERVICE"
        return self.document.encrypt(stable_json(ticket)).decode("utf-8")

    def read_service_ticket(self, token: str) -> Dict[str, Any]:
        data = json.loads(self.document.decrypt(token.encode("utf-8")).decode("utf-8"))
        if parse_iso(data["exp"]) < utcnow():
            raise ValueError("Service ticket đã hết hạn")
        return data


@dataclass
class PKIPaths:
    root: Path
    ca_cert: Path
    ca_key: Path
    server_certs: Path
    server_keys: Path
    user_certs: Path
    user_keys: Path


class PKIManager:
    def __init__(self, root_dir: Path):
        self.paths = PKIPaths(
            root=root_dir,
            ca_cert=root_dir / "ca_cert.pem",
            ca_key=root_dir / "ca_key.pem",
            server_certs=root_dir / "server_certs",
            server_keys=root_dir / "server_keys",
            user_certs=root_dir / "user_certs",
            user_keys=root_dir / "user_keys",
        )
        self.paths.root.mkdir(parents=True, exist_ok=True)
        self.paths.server_certs.mkdir(parents=True, exist_ok=True)
        self.paths.server_keys.mkdir(parents=True, exist_ok=True)
        self.paths.user_certs.mkdir(parents=True, exist_ok=True)
        self.paths.user_keys.mkdir(parents=True, exist_ok=True)
        if not self.paths.ca_cert.exists() or not self.paths.ca_key.exists():
            self._create_ca()

    def _create_ca(self) -> None:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, "VN"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Mini PKI Demo"),
                x509.NameAttribute(NameOID.COMMON_NAME, "Mini PKI Root CA"),
            ]
        )
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(utcnow() - timedelta(days=1))
            .not_valid_after(utcnow() + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(private_key, hashes.SHA256())
        )
        self.paths.ca_key.write_bytes(
            private_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        self.paths.ca_cert.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    def load_ca_private_key(self):
        return serialization.load_pem_private_key(self.paths.ca_key.read_bytes(), password=None)

    def load_ca_certificate(self) -> x509.Certificate:
        return x509.load_pem_x509_certificate(self.paths.ca_cert.read_bytes())

    def issue_certificate(self, common_name: str, kind: str, validity_days: int = 365) -> Tuple[str, str, str]:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ca_key = self.load_ca_private_key()
        ca_cert = self.load_ca_certificate()
        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, "VN"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SSO PKI Ticket Demo"),
                x509.NameAttribute(NameOID.COMMON_NAME, common_name),
            ]
        )
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_cert.subject)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(utcnow() - timedelta(minutes=5))
            .not_valid_after(utcnow() + timedelta(days=validity_days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        )
        if kind == "server":
            builder = builder.add_extension(
                x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),
                critical=False,
            )
        else:
            builder = builder.add_extension(
                x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]),
                critical=False,
            )
        cert = builder.sign(private_key=ca_key, algorithm=hashes.SHA256())
        cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
        key_pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode("utf-8")

        if kind == "server":
            cert_path = self.paths.server_certs / f"{common_name}.pem"
            key_path = self.paths.server_keys / f"{common_name}.pem"
        else:
            cert_path = self.paths.user_certs / f"{common_name}.pem"
            key_path = self.paths.user_keys / f"{common_name}.pem"
        cert_path.write_text(cert_pem, encoding="utf-8")
        key_path.write_text(key_pem, encoding="utf-8")
        return cert_pem, key_pem, str(cert.serial_number)

    def load_certificate(self, pem_text: str) -> x509.Certificate:
        return x509.load_pem_x509_certificate(pem_text.encode("utf-8"))

    def load_private_key_from_pem(self, pem_text: str):
        return serialization.load_pem_private_key(pem_text.encode("utf-8"), password=None)

    def validate_certificate(self, cert_pem: str) -> Tuple[bool, str]:
        cert = self.load_certificate(cert_pem)
        ca_cert = self.load_ca_certificate()
        now = utcnow()
        if cert.issuer != ca_cert.subject:
            return False, "Issuer của certificate không khớp CA"
        if cert.not_valid_before_utc > now or cert.not_valid_after_utc < now:
            return False, "Certificate đã hết hạn hoặc chưa có hiệu lực"
        try:
            ca_cert.public_key().verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                padding.PKCS1v15(),
                cert.signature_hash_algorithm,
            )
        except InvalidSignature:
            return False, "Chữ ký certificate không hợp lệ"
        return True, "Hợp lệ"

    def sign_payload(self, private_key_pem: str, payload: Dict[str, Any]) -> str:
        private_key = self.load_private_key_from_pem(private_key_pem)
        signature = private_key.sign(
            stable_json(payload),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
        return base64.b64encode(signature).decode("utf-8")

    def verify_signature(self, cert_pem: str, payload: Dict[str, Any], signature_b64: str) -> None:
        cert = self.load_certificate(cert_pem)
        cert.public_key().verify(
            base64.b64decode(signature_b64.encode("utf-8")),
            stable_json(payload),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )

    def fingerprint(self, cert_pem: str) -> str:
        cert = self.load_certificate(cert_pem)
        return cert.fingerprint(hashes.SHA256()).hex()


def new_nonce(length: int = 16) -> str:
    return secrets.token_hex(length)
