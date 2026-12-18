"""OCSP (RFC 6960) : émission et vérification de réponses, répondeur HTTP minimal."""

from __future__ import annotations

import base64
import datetime as dt
import os
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote
from urllib.request import Request, urlopen

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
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
        if delegate.issuer != issuer_cert.subject:
            return OcspCheckResult(
                False, None, "Certificat OCSP délégué émis par une autre autorité"
            )
        if not delegate.not_valid_before_utc <= ref_time <= delegate.not_valid_after_utc:
            return OcspCheckResult(
                False, None, "Certificat OCSP délégué hors de sa période de validité"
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


# --- Répondeur OCSP minimal (RFC 6960) ----------------------------------------------
#
# Le répondeur tient, pour l'autorité dont il dépend, la liste des certificats
# émis et celle des certificats révoqués. À chaque requête (DER, une seule
# CertID) il répond :
#   - good    : le certificat a été émis par l'autorité et n'est pas révoqué ;
#   - revoked : il figure dans la liste de révocation (date et motif) ;
#   - unknown : numéro de série jamais émis par l'autorité ;
#   - « unauthorized » (réponse non signée) si la requête vise une autre
#     autorité, « malformedRequest » si elle n'est pas décodable.
# Le nonce de la requête (RFC 8954) est recopié dans la réponse : le client
# vérifie ainsi que la réponse a été produite pour lui, pas rejouée.

OCSP_REQUEST_TYPE = "application/ocsp-request"
OCSP_RESPONSE_TYPE = "application/ocsp-response"
MAX_REQUEST_SIZE = 16 * 1024


def _hash(algorithm: hashes.HashAlgorithm, data: bytes) -> bytes:
    digest = hashes.Hash(type(algorithm)())
    digest.update(data)
    return digest.finalize()


def _issuer_key_bits(cert: x509.Certificate) -> bytes:
    """Contenu du BIT STRING subjectPublicKey (ce que hache issuerKeyHash)."""
    return cert.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


class OcspResponder:
    """Répondeur OCSP d'une autorité, éventuellement délégué (id-kp-OCSPSigning)."""

    def __init__(
        self,
        issuer: pki.Identity,
        *,
        responder: pki.Identity | None = None,
        validity: dt.timedelta = dt.timedelta(hours=1),
    ) -> None:
        self.issuer = issuer
        self.responder = responder
        self.validity = validity
        self._issued: set[int] = set()
        self._revoked: dict[int, tuple[dt.datetime, x509.ReasonFlags | None]] = {}

    # Base de données de l'autorité

    def register(self, cert: x509.Certificate) -> None:
        """Déclare un certificat émis par l'autorité (sinon : statut unknown)."""
        if cert.issuer != self.issuer.cert.subject:
            raise ValueError("Certificat émis par une autre autorité")
        cert.verify_directly_issued_by(self.issuer.cert)
        self._issued.add(cert.serial_number)

    def revoke(
        self,
        cert: x509.Certificate | int,
        reason: x509.ReasonFlags | None = x509.ReasonFlags.key_compromise,
        when: dt.datetime | None = None,
    ) -> None:
        serial = cert.serial_number if isinstance(cert, x509.Certificate) else int(cert)
        self._revoked[serial] = (when or dt.datetime.now(dt.timezone.utc), reason)

    def load_crl(self, crl: x509.CertificateRevocationList) -> None:
        """Reprend les révocations d'une CRL de l'autorité : OCSP et CRL concordent."""
        if crl.issuer != self.issuer.cert.subject or not crl.is_signature_valid(
            self.issuer.cert.public_key()
        ):
            raise ValueError("CRL non émise par l'autorité du répondeur")
        for entry in crl:
            try:
                reason = entry.extensions.get_extension_for_class(x509.CRLReason).value.reason
            except x509.ExtensionNotFound:
                reason = None
            self._revoked[entry.serial_number] = (entry.revocation_date_utc, reason)

    def status(self, serial: int):
        if serial in self._revoked:
            return (ocsp.OCSPCertStatus.REVOKED, *self._revoked[serial])
        if serial in self._issued:
            return ocsp.OCSPCertStatus.GOOD, None, None
        return ocsp.OCSPCertStatus.UNKNOWN, None, None

    # Protocole

    def respond(self, request_der: bytes) -> bytes:
        """Traite une requête OCSP DER et renvoie la réponse DER."""
        try:
            req = ocsp.load_der_ocsp_request(request_der)
            algorithm = req.hash_algorithm
        except Exception:  # DER invalide, plusieurs CertID, condensat inconnu
            return self._unsuccessful(ocsp.OCSPResponseStatus.MALFORMED_REQUEST)

        issuer = self.issuer.cert
        if (
            req.issuer_name_hash != _hash(algorithm, issuer.subject.public_bytes())
            or req.issuer_key_hash != _hash(algorithm, _issuer_key_bits(issuer))
        ):
            return self._unsuccessful(ocsp.OCSPResponseStatus.UNAUTHORIZED)

        cert_status, revoked_at, reason = self.status(req.serial_number)
        now = dt.datetime.now(dt.timezone.utc)
        signer = self.responder or self.issuer
        builder = ocsp.OCSPResponseBuilder().add_response_by_hash(
            issuer_name_hash=req.issuer_name_hash,
            issuer_key_hash=req.issuer_key_hash,
            serial_number=req.serial_number,
            algorithm=algorithm,
            cert_status=cert_status,
            this_update=now,
            next_update=now + self.validity,
            revocation_time=revoked_at,
            revocation_reason=reason,
        ).responder_id(ocsp.OCSPResponderEncoding.HASH, signer.cert)
        if self.responder is not None:
            builder = builder.certificates([self.responder.cert])
        try:
            nonce = req.extensions.get_extension_for_class(x509.OCSPNonce).value
            builder = builder.add_extension(nonce, critical=False)
        except x509.ExtensionNotFound:
            pass
        response = builder.sign(signer.key, hashes.SHA256())
        return response.public_bytes(serialization.Encoding.DER)

    @staticmethod
    def _unsuccessful(status: ocsp.OCSPResponseStatus) -> bytes:
        return ocsp.OCSPResponseBuilder.build_unsuccessful(status).public_bytes(
            serialization.Encoding.DER
        )


class _OcspHandler(BaseHTTPRequestHandler):
    """POST (corps DER) ou GET /<base64 de la requête>, RFC 6960 annexe A."""

    responder: OcspResponder

    def do_POST(self) -> None:  # noqa: N802 (nom imposé par http.server)
        length = int(self.headers.get("Content-Length") or 0)
        if self.headers.get("Content-Type") != OCSP_REQUEST_TYPE or not (
            0 < length <= MAX_REQUEST_SIZE
        ):
            self.send_error(400, "Requête OCSP attendue")
            return
        self._answer(self.rfile.read(length))

    def do_GET(self) -> None:  # noqa: N802
        try:
            der = base64.b64decode(unquote(self.path.lstrip("/")), validate=True)
        except ValueError:
            der = b""
        self._answer(der)

    def _answer(self, request_der: bytes) -> None:
        body = self.server.responder.respond(request_der)
        self.send_response(200)
        self.send_header("Content-Type", OCSP_RESPONSE_TYPE)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args) -> None:  # silence dans les tests
        pass


def make_ocsp_server(
    responder: OcspResponder, host: str = "127.0.0.1", port: int = 0
) -> ThreadingHTTPServer:
    """Serveur HTTP du répondeur ; à lancer avec `tls.running_server`."""
    server = ThreadingHTTPServer((host, port), _OcspHandler)
    server.responder = responder
    return server


# --- Client OCSP ----------------------------------------------------------------------


def query_ocsp(
    url: str,
    cert: x509.Certificate,
    issuer_cert: x509.Certificate,
    *,
    timeout: float = 5,
) -> OcspCheckResult:
    """Interroge un répondeur OCSP et vérifie sa réponse (signature, dates, nonce)."""
    nonce = os.urandom(16)
    request = (
        ocsp.OCSPRequestBuilder()
        .add_certificate(cert, issuer_cert, hashes.SHA256())
        .add_extension(x509.OCSPNonce(nonce), critical=False)
        .build()
    )
    http_req = Request(
        url,
        data=request.public_bytes(serialization.Encoding.DER),
        headers={"Content-Type": OCSP_REQUEST_TYPE},
    )
    try:
        with urlopen(http_req, timeout=timeout) as resp:
            response = ocsp.load_der_ocsp_response(resp.read())
    except (OSError, ValueError) as exc:
        return OcspCheckResult(False, None, f"Répondeur OCSP injoignable : {exc}")

    if response.response_status == ocsp.OCSPResponseStatus.SUCCESSFUL:
        try:
            echoed = response.extensions.get_extension_for_class(x509.OCSPNonce).value.nonce
        except x509.ExtensionNotFound:
            echoed = None
        if echoed != nonce:
            return OcspCheckResult(False, None, "Nonce OCSP absent ou différent (rejeu ?)")
    return verify_ocsp_response(response, cert, issuer_cert)
