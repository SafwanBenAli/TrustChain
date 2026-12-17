"""Émission et vérification de réponses OCSP (RFC 6960)."""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID

from trustchain import pki


@dataclass(frozen=True)
class OcspCheckResult:
    ok: bool
    status: ocsp.OCSPCertStatus | None
    reason: str


def build_ocsp_response(
    cert: x509.Certificate,
    issuer: pki.Identity,
    *,
    cert_status: ocsp.OCSPCertStatus = ocsp.OCSPCertStatus.GOOD,
    revocation_time: dt.datetime | None = None,
    revocation_reason: x509.ReasonFlags | None = None,
    next_update: dt.datetime | None = None,
    responder: pki.Identity | None = None,
) -> ocsp.OCSPResponse:
    """Construit et signe une réponse OCSP pour `cert`."""
    signer = responder or issuer
    now = dt.datetime.now(dt.timezone.utc)
    nu = next_update or (now + dt.timedelta(hours=24))

    builder = ocsp.OCSPResponseBuilder().add_response(
        cert=cert,
        issuer=issuer.cert,
        algorithm=hashes.SHA256(),
        cert_status=cert_status,
        this_update=now,
        next_update=nu,
        revocation_time=revocation_time,
        revocation_reason=revocation_reason,
    )

    if responder is not None:
        builder = builder.responder_id(
            ocsp.OCSPResponderEncoding.HASH, responder.cert
        ).certificates([responder.cert])
    else:
        builder = builder.responder_id(ocsp.OCSPResponderEncoding.HASH, issuer.cert)

    return builder.sign(signer.key, hashes.SHA256())


def verify_ocsp_response(
    response: ocsp.OCSPResponse,
    cert: x509.Certificate,
    issuer_cert: x509.Certificate,
    *,
    now: dt.datetime | None = None,
) -> OcspCheckResult:
    """Vérifie la validité cryptographique, temporelle et le statut d'une réponse OCSP."""
    if response.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
        return OcspCheckResult(
            False, None, f"Statut OCSP non réussi : {response.response_status.name}"
        )

    ref_time = now or dt.datetime.now(dt.timezone.utc)
    if ref_time.tzinfo is None:
        ref_time = ref_time.replace(tzinfo=dt.timezone.utc)

    if response.serial_number != cert.serial_number:
        return OcspCheckResult(False, None, "Numéro de série OCSP non concordant")

    if response.this_update_utc is not None and ref_time < response.this_update_utc:
        return OcspCheckResult(False, None, "Réponse OCSP pas encore valide")

    if response.next_update_utc is not None and ref_time > response.next_update_utc:
        return OcspCheckResult(False, None, "Réponse OCSP expirée")

    signer_cert = issuer_cert
    if response.certificates:
        delegate = response.certificates[0]
        try:
            eku = delegate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        except x509.ExtensionNotFound:
            return OcspCheckResult(False, None, "Certificat OCSP délégué sans EKU")
        if ExtendedKeyUsageOID.OCSP_SIGNING not in eku:
            return OcspCheckResult(
                False, None, "Certificat OCSP délégué sans id-kp-OCSPSigning"
            )
        try:
            issuer_cert.public_key().verify(
                delegate.signature,
                delegate.tbs_certificate_bytes,
                ec.ECDSA(delegate.signature_hash_algorithm),
            )
        except Exception:
            return OcspCheckResult(
                False, None, "Signature du répondeur OCSP délégué invalide"
            )
        signer_cert = delegate

    try:
        signer_cert.public_key().verify(
            response.signature,
            response.tbs_response_bytes,
            ec.ECDSA(response.signature_hash_algorithm),
        )
    except Exception:
        return OcspCheckResult(False, None, "Signature de la réponse OCSP invalide")

    if response.certificate_status == ocsp.OCSPCertStatus.REVOKED:
        return OcspCheckResult(
            False,
            ocsp.OCSPCertStatus.REVOKED,
            f"Certificat révoqué via OCSP (série {cert.serial_number})",
        )

    if response.certificate_status == ocsp.OCSPCertStatus.UNKNOWN:
        return OcspCheckResult(
            False,
            ocsp.OCSPCertStatus.UNKNOWN,
            f"Statut OCSP inconnu pour la série {cert.serial_number}",
        )

    return OcspCheckResult(True, ocsp.OCSPCertStatus.GOOD, "Statut OCSP GOOD")
