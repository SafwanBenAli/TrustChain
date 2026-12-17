"""Vérification de Signed Certificate Timestamps (Certificate Transparency / RFC 6962)."""

from __future__ import annotations

import datetime as dt
import hashlib
import struct
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


@dataclass(frozen=True)
class CTLog:
    name: str
    public_key: ec.EllipticCurvePublicKey
    retired_at: dt.datetime | None = None

    @property
    def log_id(self) -> bytes:
        der_pub = self.public_key.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return hashlib.sha256(der_pub).digest()


@dataclass(frozen=True)
class SCTEntry:
    version: int
    log_id: bytes
    timestamp_ms: int
    extensions: bytes
    signature: bytes


@dataclass(frozen=True)
class CtCheckResult:
    valid: bool
    valid_sct_count: int
    reason: str


def _build_sct_signed_data(
    sct: SCTEntry,
    cert: x509.Certificate,
    issuer_cert: x509.Certificate,
    *,
    is_precert: bool = False,
) -> bytes:
    """Reconstruit la structure signée RFC 6962 section 3.2."""
    header = struct.pack(">BBQ", sct.version, 0, sct.timestamp_ms)
    if not is_precert:
        entry_type = struct.pack(">H", 0)
        cert_der = cert.public_bytes(serialization.Encoding.DER)
        signed_entry = struct.pack(">I", len(cert_der)) + cert_der
    else:
        entry_type = struct.pack(">H", 1)
        issuer_key_hash = hashlib.sha256(
            issuer_cert.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        ).digest()
        tbs_der = cert.tbs_certificate_bytes
        signed_entry = issuer_key_hash + struct.pack(">I", len(tbs_der)) + tbs_der

    ext_bytes = struct.pack(">H", len(sct.extensions)) + sct.extensions
    return header + entry_type + signed_entry + ext_bytes


def sign_sct(
    ct_log: CTLog,
    log_private_key: ec.EllipticCurvePrivateKey,
    cert: x509.Certificate,
    issuer_cert: x509.Certificate,
    *,
    timestamp: dt.datetime | None = None,
    extensions: bytes = b"",
    is_precert: bool = False,
) -> SCTEntry:
    """Émet un SCT v1 signé par un log CT."""
    ts_dt = timestamp or dt.datetime.now(dt.timezone.utc)
    ts_ms = int(ts_dt.timestamp() * 1000)
    draft = SCTEntry(
        version=0,
        log_id=ct_log.log_id,
        timestamp_ms=ts_ms,
        extensions=extensions,
        signature=b"",
    )
    payload = _build_sct_signed_data(draft, cert, issuer_cert, is_precert=is_precert)
    sig = log_private_key.sign(payload, ec.ECDSA(hashes.SHA256()))
    return SCTEntry(
        version=draft.version,
        log_id=draft.log_id,
        timestamp_ms=draft.timestamp_ms,
        extensions=draft.extensions,
        signature=sig,
    )


def verify_sct_list(
    scts: list[SCTEntry],
    cert: x509.Certificate,
    issuer_cert: x509.Certificate,
    trusted_logs: list[CTLog],
    *,
    min_scts: int = 1,
    is_precert: bool = False,
    now: dt.datetime | None = None,
) -> CtCheckResult:
    """Vérifie une liste de SCT contre un ensemble de logs CT de confiance."""
    ref_time = now or dt.datetime.now(dt.timezone.utc)
    if ref_time.tzinfo is None:
        ref_time = ref_time.replace(tzinfo=dt.timezone.utc)

    logs_by_id = {log.log_id: log for log in trusted_logs}
    valid_count = 0
    seen_logs: set[bytes] = set()
    errors: list[str] = []

    for sct in scts:
        if sct.version != 0:
            errors.append(f"Version SCT non supportée : {sct.version}")
            continue
        ct_log = logs_by_id.get(sct.log_id)
        if ct_log is None:
            errors.append("Log CT inconnu")
            continue
        if sct.log_id in seen_logs:
            errors.append("SCT dupliqué pour le même log CT")
            continue

        sct_time = dt.datetime.fromtimestamp(sct.timestamp_ms / 1000.0, tz=dt.timezone.utc)
        if sct_time > ref_time:
            errors.append("Horodatage SCT dans le futur")
            continue
        if ct_log.retired_at is not None and sct_time > ct_log.retired_at:
            errors.append(f"Log CT '{ct_log.name}' retiré avant l'émission du SCT")
            continue

        payload = _build_sct_signed_data(sct, cert, issuer_cert, is_precert=is_precert)
        try:
            ct_log.public_key.verify(sct.signature, payload, ec.ECDSA(hashes.SHA256()))
        except Exception:
            errors.append(f"Signature SCT invalide pour le log '{ct_log.name}'")
            continue

        seen_logs.add(sct.log_id)
        valid_count += 1

    if valid_count < min_scts:
        detail = "; ".join(errors) if errors else "aucun SCT valide"
        return CtCheckResult(
            False,
            valid_count,
            f"CT insuffisante ({valid_count}/{min_scts} SCT valides) : {detail}",
        )

    return CtCheckResult(True, valid_count, f"CT valide ({valid_count} SCT)")
