"""HTTPS for the office network: a certificate made on the server PC itself (no outside authority).

Passwords and client data then travel encrypted over the office Wi-Fi/LAN. Each staff PC trusts the
certificate once (open https://<server>:8000/office-cert.crt and install it under "Trusted Root
Certification Authorities"); setup.bat does this on the server PC itself.
"""
from __future__ import annotations

import ipaddress
import socket
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from caoffice.core.config import settings


def cert_paths() -> tuple[Path, Path]:
    folder = settings.key_file.parent / "tls"
    return folder / "office-cert.pem", folder / "office-key.pem"


def _names() -> tuple[list[str], list[ipaddress._BaseAddress]]:
    host = socket.gethostname()
    names = sorted({host, host.lower(), "localhost"})
    ips = {ipaddress.ip_address("127.0.0.1")}
    try:
        for addr in socket.gethostbyname_ex(host)[2]:
            ip = ipaddress.ip_address(addr)
            if ip.is_private:
                ips.add(ip)
    except OSError:
        pass
    return names, sorted(ips, key=str)


def ensure_certificate(days: int = 3650) -> tuple[Path, Path]:
    """Create the certificate once (or again if the PC's name/addresses changed or it is near expiry)."""
    cert_file, key_file = cert_paths()
    names, ips = _names()
    if cert_file.exists() and key_file.exists():
        cert = x509.load_pem_x509_certificate(cert_file.read_bytes())
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        have = set(san.get_values_for_type(x509.DNSName)) | {str(i) for i in san.get_values_for_type(x509.IPAddress)}
        fresh = cert.not_valid_after_utc > datetime.now(timezone.utc) + timedelta(days=30)
        if fresh and set(names) | {str(i) for i in ips} <= have:
            return cert_file, key_file
    cert_file.parent.mkdir(parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"CA Office ({names[0]})"),
                         x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CA Office server")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names] +
                                                       [x509.IPAddress(i) for i in ips]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(key, hashes.SHA256()))
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    try:
        key_file.chmod(0o600)
    except OSError:
        pass
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert_file, key_file
