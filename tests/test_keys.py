"""
test_keys.py — Pruebas de crypto/keys.py.

Criterio de la rúbrica: "Generación, almacenamiento y gestión de
claves/IVs/nonces" (2 puntos).
"""

from __future__ import annotations

import sqlite3

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, rsa, x25519

from securemail import config
from securemail.crypto import keys
from securemail.crypto.exceptions import KeyProtectionError

PASSWORD = "Contrasena-Claves-2026!"
PASSPHRASE = "Copia-Seguridad-2026!"


def _public_pem(private_key) -> bytes:  # type: ignore[no-untyped-def]
    return private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


# ------------------------------------------------------------------- positivas
def test_encryption_keypair_has_expected_size(enc_keys) -> None:  # type: ignore[no-untyped-def]
    """El par de cifrado se genera con el algoritmo y tamaño elegidos."""
    private = serialization.load_pem_private_key(enc_keys[0], password=None)
    public = serialization.load_pem_public_key(enc_keys[1])
    assert isinstance(private, rsa.RSAPrivateKey)
    assert private.key_size == public.key_size == config.RSA_KEY_BITS == 3072
    assert private.private_numbers().public_numbers.e == config.RSA_PUBLIC_EXPONENT == 65537


def test_signing_keypair_is_ed25519(sig_keys) -> None:  # type: ignore[no-untyped-def]
    """El par de firma es del tipo elegido."""
    assert isinstance(serialization.load_pem_private_key(sig_keys[0], password=None), ed25519.Ed25519PrivateKey)
    assert isinstance(serialization.load_pem_public_key(sig_keys[1]), ed25519.Ed25519PublicKey)


def test_pem_formats(enc_keys, sig_keys) -> None:  # type: ignore[no-untyped-def]
    """La privada está en PKCS#8 y la pública en SubjectPublicKeyInfo."""
    for private, public in (enc_keys, sig_keys):
        assert private.startswith(b"-----BEGIN PRIVATE KEY-----")  # PKCS#8 sin cifrar
        assert public.startswith(b"-----BEGIN PUBLIC KEY-----")  # SubjectPublicKeyInfo


def test_each_generation_gives_a_new_key() -> None:
    """Las claves salen de un CSPRNG: dos generaciones nunca coinciden."""
    assert keys.generate_signing_keypair()[0] != keys.generate_signing_keypair()[0]


def test_protect_unprotect_roundtrip(sig_keys) -> None:  # type: ignore[no-untyped-def]
    """Proteger y desproteger con la misma contraseña devuelve la clave original."""
    protected = keys.protect_private_key(sig_keys[0], PASSWORD)
    restored = keys.unprotect_private_key(protected, PASSWORD)
    assert isinstance(restored, bytearray)  # para poder borrarla con zeroize
    assert bytes(restored) == sig_keys[0]


def test_protecting_twice_gives_different_blobs(sig_keys) -> None:  # type: ignore[no-untyped-def]
    """Sal y nonce nuevos en cada protección: nunca salen dos bloques iguales."""
    assert keys.protect_private_key(sig_keys[0], PASSWORD) != keys.protect_private_key(sig_keys[0], PASSWORD)


def test_fingerprint_is_stable_and_formatted(enc_keys, sig_keys) -> None:  # type: ignore[no-untyped-def]
    """La huella SHA-256 es estable, de 32 bytes con formato AB:CD:... y distinta por clave."""
    fingerprint = keys.public_key_fingerprint(enc_keys[1])
    assert fingerprint == keys.public_key_fingerprint(enc_keys[1])
    assert len(fingerprint.split(":")) == 32
    assert fingerprint == fingerprint.upper()
    assert fingerprint != keys.public_key_fingerprint(sig_keys[1])


def test_validate_accepts_own_key_types(enc_keys, sig_keys) -> None:  # type: ignore[no-untyped-def]
    """Las claves públicas que genera la aplicación (RSA-3072 y Ed25519) se aceptan."""
    assert keys.validate_public_key_pem(enc_keys[1]) == f"RSA {config.RSA_KEY_BITS} bits"
    assert "ED25519" in keys.validate_public_key_pem(sig_keys[1]).upper()


def test_export_produces_encrypted_pkcs8(enc_keys, sig_keys) -> None:  # type: ignore[no-untyped-def]
    """La exportación da un PEM PKCS#8 CIFRADO que, con la passphrase, vuelve a
    ser exactamente la misma clave privada."""
    for private_pem in (sig_keys[0], enc_keys[0]):
        exported = keys.export_private_key_pem(bytearray(private_pem), PASSPHRASE)
        assert exported.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
        assert private_pem not in exported
        restored = serialization.load_pem_private_key(exported, password=PASSPHRASE.encode())
        assert restored.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ) == private_pem


# ------------------------------------------------------------------- negativas
def test_exported_key_needs_the_passphrase(sig_keys) -> None:  # type: ignore[no-untyped-def]
    """El PEM exportado no se abre sin passphrase ni con una passphrase distinta."""
    exported = keys.export_private_key_pem(sig_keys[0], PASSPHRASE)
    with pytest.raises(TypeError):  # cifrado y no se dio contraseña
        serialization.load_pem_private_key(exported, password=None)
    with pytest.raises(ValueError):
        serialization.load_pem_private_key(exported, password=b"otra-passphrase")


def test_export_rejects_empty_passphrase(sig_keys) -> None:  # type: ignore[no-untyped-def]
    """Nunca se exporta una clave privada con passphrase vacía o solo espacios."""
    for passphrase in ("", "   "):
        with pytest.raises(ValueError):
            keys.export_private_key_pem(sig_keys[0], passphrase)


def test_fingerprint_rejects_invalid_pem(unsupported_curve_pem) -> None:  # type: ignore[no-untyped-def]
    """Un PEM inválido o de un algoritmo no soportado da ``ValueError`` (la
    web lo muestra como clave rechazada, no como error 500)."""
    for pem in (b"no es un PEM", b"", unsupported_curve_pem):
        with pytest.raises(ValueError):
            keys.public_key_fingerprint(pem)


def test_protected_key_is_not_plaintext(enc_keys) -> None:  # type: ignore[no-untyped-def]
    """Los bytes protegidos NO contienen el PEM en claro ni la cabecera
    ``PRIVATE KEY`` sin cifrar."""
    protected = keys.protect_private_key(enc_keys[0], PASSWORD)
    assert b"PRIVATE KEY" not in protected
    assert enc_keys[0] not in protected
    assert PASSWORD.encode() not in protected


def test_unprotect_with_wrong_password_fails(sig_keys) -> None:  # type: ignore[no-untyped-def]
    """Desproteger con otra contraseña lanza ``KeyProtectionError``."""
    protected = keys.protect_private_key(sig_keys[0], PASSWORD)
    with pytest.raises(KeyProtectionError):
        keys.unprotect_private_key(protected, PASSWORD + "x")
    with pytest.raises(KeyProtectionError):
        keys.unprotect_private_key(protected, "")


def test_unprotect_tampered_blob_fails(sig_keys) -> None:  # type: ignore[no-untyped-def]
    """Cambiar un bit de la clave protegida lanza ``KeyProtectionError`` (en la
    versión, la sal, el nonce, el cifrado y el tag: todo está autenticado)."""
    protected = keys.protect_private_key(sig_keys[0], PASSWORD)
    for position in (0, 10, 30, 50, len(protected) - 1):
        changed = bytearray(protected)
        changed[position] ^= 0x01
        with pytest.raises(KeyProtectionError):
            keys.unprotect_private_key(bytes(changed), PASSWORD)


def test_unprotect_rejects_garbage_and_unprotected_pem(sig_keys) -> None:  # type: ignore[no-untyped-def]
    """Datos basura, vacíos o un PEM sin proteger -> ``KeyProtectionError``, nunca otra excepción."""
    for blob in (b"", b"basura", b"x" * 100, sig_keys[0]):
        with pytest.raises(KeyProtectionError):
            keys.unprotect_private_key(blob, PASSWORD)


def test_protect_rejects_non_pem() -> None:
    """No se protege algo que no es una clave privada PEM."""
    with pytest.raises(KeyProtectionError):
        keys.protect_private_key(b"no soy una clave", PASSWORD)


def test_weak_public_key_rejected() -> None:
    """``validate_public_key_pem`` rechaza una clave RSA de 1024 bits."""
    weak = _public_pem(rsa.generate_private_key(65537, 1024))
    with pytest.raises(ValueError):
        keys.validate_public_key_pem(weak)


@pytest.mark.parametrize(
    "make_pem",
    [
        lambda: _public_pem(ec.generate_private_key(ec.SECP256R1())),   # algoritmo no aceptado
        lambda: _public_pem(dsa.generate_private_key(2048)),             # algoritmo no aceptado
        lambda: _public_pem(x25519.X25519PrivateKey.generate()),         # sirve para acuerdo, no para esto
        lambda: b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",  # PEM corrupto
        lambda: b"texto cualquiera",
    ],
    ids=["ec-p256", "dsa", "x25519", "pem-corrupto", "basura"],
)
def test_validate_rejects_other_keys(make_pem) -> None:  # type: ignore[no-untyped-def]
    """Solo se aceptan RSA >= 2048 y Ed25519; cualquier otra cosa -> ``ValueError``."""
    with pytest.raises(ValueError):
        keys.validate_public_key_pem(make_pem())


def test_validate_rejects_unsupported_algorithm(unsupported_curve_pem) -> None:  # type: ignore[no-untyped-def]
    """Una clave que la librería no sabe cargar (``UnsupportedAlgorithm``)
    también acaba en ``ValueError``, no en una excepción inesperada."""
    with pytest.raises(ValueError):
        keys.validate_public_key_pem(unsupported_curve_pem)


def test_database_contains_no_plaintext_private_keys(client, storage) -> None:  # type: ignore[no-untyped-def]
    """Tras registrar un usuario por la web, ninguna columna de la BD contiene
    una clave privada en claro ni la contraseña."""
    response = client.post(
        "/register",
        data={"username": "ana", "password": PASSWORD, "password_confirm": PASSWORD},
    )
    assert response.status_code in (200, 302)
    record = storage.get_user("ana")
    assert record is not None, "el registro no creó el usuario"

    with sqlite3.connect(storage._db_path) as conn:  # type: ignore[attr-defined]
        rows = conn.execute("SELECT * FROM users").fetchall()
    stored = b"".join(v if isinstance(v, bytes) else str(v).encode() for row in rows for v in row)
    assert b"PRIVATE KEY" not in stored
    assert PASSWORD.encode() not in stored
    # Las claves públicas sí están (son públicas) y las privadas solo protegidas
    assert b"BEGIN PUBLIC KEY" in stored
    assert record.enc_private_protected.startswith(b"SMKEY")
