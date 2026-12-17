"""Journal de transparence des certificats : arbre de Merkle et preuves d'inclusion.

Un journal CT (RFC 6962, algorithmes de la RFC 9162 §2.1) est une liste de
certificats où l'on ne peut qu'ajouter. Les entrées sont les feuilles d'un
arbre de Merkle :

    hash feuille = SHA-256(0x00 || entrée)
    hash nœud    = SHA-256(0x01 || gauche || droite)

Les préfixes 0x00 / 0x01 empêchent de faire passer un nœud interne pour une
feuille (attaque par seconde préimage). Pour n feuilles, le sous-arbre gauche
contient k feuilles, k étant la plus grande puissance de 2 strictement
inférieure à n.

Le journal publie régulièrement une « tête d'arbre signée » (STH) : taille et
racine de l'arbre, signées par sa clé. Pour prouver qu'un certificat y figure,
il fournit une preuve d'inclusion : les hachés des sous-arbres frères le long
du chemin feuille -> racine, soit log2(n) hachés de 32 octets. Le client
recalcule la racine et la compare à celle de la STH : sans connaître le reste
du journal, il sait que son certificat est public et que n'importe quel
auditeur (le vrai titulaire du domaine compris) peut le voir.

Le journal émet aussi, à l'ajout, le SCT (promesse d'inclusion) vérifié par
`trustchain.ct` ; ici l'inclusion est immédiate.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import struct
from dataclasses import dataclass

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from trustchain import ct, pki

HASH_SIZE = 32


# --- Arbre de Merkle (RFC 9162 §2.1) -----------------------------------------------


def leaf_hash(entry: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + entry).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n: int) -> int:
    """Plus grande puissance de 2 strictement inférieure à n (n >= 2)."""
    return 1 << ((n - 1).bit_length() - 1)


def merkle_root(leaves: list[bytes]) -> bytes:
    """MTH(D[n]) calculé à partir des hachés de feuilles."""
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaves[0]
    k = _split(n)
    return node_hash(merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def inclusion_path(index: int, leaves: list[bytes]) -> list[bytes]:
    """PATH(m, D[n]) : hachés frères, de la feuille vers la racine."""
    n = len(leaves)
    if not 0 <= index < n:
        raise IndexError(f"Feuille {index} hors d'un arbre de taille {n}")
    if n == 1:
        return []
    k = _split(n)
    if index < k:
        return inclusion_path(index, leaves[:k]) + [merkle_root(leaves[k:])]
    return inclusion_path(index - k, leaves[k:]) + [merkle_root(leaves[:k])]


def verify_inclusion(
    leaf: bytes, index: int, tree_size: int, path: list[bytes], root: bytes
) -> bool:
    """Vérifie une preuve d'inclusion (RFC 9162 §2.1.3.2)."""
    if not 0 <= index < tree_size or any(len(p) != HASH_SIZE for p in path):
        return False
    fn, sn, r = index, tree_size - 1, leaf
    for p in path:
        if sn == 0:
            return False  # preuve trop longue
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


# --- Entrées du journal (RFC 6962 §3.4) ---------------------------------------------


def _uint(value: int, size: int) -> bytes:
    return value.to_bytes(size, "big")


def merkle_tree_leaf(cert: x509.Certificate, timestamp_ms: int, extensions: bytes = b"") -> bytes:
    """MerkleTreeLeaf v1, type timestamped_entry, entrée x509_entry."""
    der = cert.public_bytes(serialization.Encoding.DER)
    return (
        b"\x00\x00"                          # version v1, leaf_type timestamped_entry
        + struct.pack(">QH", timestamp_ms, 0)  # horodatage, entry_type x509_entry
        + _uint(len(der), 3) + der           # ASN.1Cert<1..2^24-1>
        + _uint(len(extensions), 2) + extensions
    )


def certificate_leaf_hash(cert: x509.Certificate, sct: ct.SCTEntry) -> bytes:
    """Haché de feuille qu'un client recalcule à partir du certificat et du SCT."""
    return leaf_hash(merkle_tree_leaf(cert, sct.timestamp_ms, sct.extensions))


@dataclass(frozen=True)
class SignedTreeHead:
    tree_size: int
    timestamp_ms: int
    root_hash: bytes
    signature: bytes

    def signed_data(self) -> bytes:
        """TreeHeadSignature (RFC 6962 §3.5) : version v1, signature_type tree_hash."""
        return struct.pack(">BBQQ", 0, 1, self.timestamp_ms, self.tree_size) + self.root_hash


@dataclass(frozen=True)
class InclusionProof:
    leaf_index: int
    tree_size: int
    audit_path: list[bytes]


# --- Le journal ---------------------------------------------------------------------


class CTLogServer:
    """Journal CT en mémoire : ajout de certificats, STH, preuves d'inclusion."""

    def __init__(self, name: str, key: ec.EllipticCurvePrivateKey | None = None) -> None:
        self._key = key or pki.generate_key()
        self.info = ct.CTLog(name, self._key.public_key())
        self._leaves: list[bytes] = []
        self._index: dict[bytes, int] = {}

    def __len__(self) -> int:
        return len(self._leaves)

    def add_chain(
        self,
        cert: x509.Certificate,
        issuer_cert: x509.Certificate,
        *,
        timestamp: dt.datetime | None = None,
    ) -> ct.SCTEntry:
        """Ajoute un certificat (add-chain) et renvoie son SCT."""
        try:
            cert.verify_directly_issued_by(issuer_cert)
        except (ValueError, TypeError, InvalidSignature) as exc:
            raise ValueError("Certificat non signé par l'émetteur fourni") from exc
        sct = ct.sign_sct(self.info, self._key, cert, issuer_cert, timestamp=timestamp)
        h = certificate_leaf_hash(cert, sct)
        self._index.setdefault(h, len(self._leaves))
        self._leaves.append(h)
        return sct

    def get_sth(self, tree_size: int | None = None) -> SignedTreeHead:
        size = len(self._leaves) if tree_size is None else tree_size
        if not 0 <= size <= len(self._leaves):
            raise ValueError(f"Taille d'arbre {size} inconnue du journal")
        draft = SignedTreeHead(
            tree_size=size,
            timestamp_ms=int(dt.datetime.now(dt.timezone.utc).timestamp() * 1000),
            root_hash=merkle_root(self._leaves[:size]),
            signature=b"",
        )
        sig = self._key.sign(draft.signed_data(), ec.ECDSA(hashes.SHA256()))
        return SignedTreeHead(draft.tree_size, draft.timestamp_ms, draft.root_hash, sig)

    def get_proof_by_hash(self, leaf: bytes, tree_size: int) -> InclusionProof:
        index = self._index.get(leaf)
        if index is None or index >= tree_size or tree_size > len(self._leaves):
            raise KeyError("Certificat absent de cet arbre")
        return InclusionProof(index, tree_size, inclusion_path(index, self._leaves[:tree_size]))


# --- Côté client / auditeur -----------------------------------------------------------


@dataclass(frozen=True)
class AuditResult:
    valid: bool
    reason: str


def verify_sth(sth: SignedTreeHead, log: ct.CTLog) -> bool:
    try:
        log.public_key.verify(sth.signature, sth.signed_data(), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True


def audit_inclusion(
    cert: x509.Certificate,
    sct: ct.SCTEntry,
    sth: SignedTreeHead,
    proof: InclusionProof,
    log: ct.CTLog,
) -> AuditResult:
    """Vérifie que `cert` figure dans l'arbre de la STH, au vu du SCT présenté."""
    if sct.log_id != log.log_id:
        return AuditResult(False, "SCT émis par un autre journal")
    if not verify_sth(sth, log):
        return AuditResult(False, "Signature de la tête d'arbre (STH) invalide")
    if proof.tree_size != sth.tree_size:
        return AuditResult(False, "Preuve calculée pour une autre taille d'arbre")
    if not verify_inclusion(
        certificate_leaf_hash(cert, sct), proof.leaf_index, proof.tree_size,
        proof.audit_path, sth.root_hash,
    ):
        return AuditResult(False, "Preuve d'inclusion invalide : certificat absent du journal")
    return AuditResult(
        True,
        f"Inclus dans le journal '{log.name}' (feuille {proof.leaf_index}/{sth.tree_size}, "
        f"preuve de {len(proof.audit_path)} hachés)",
    )
