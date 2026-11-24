"""
test_hybrid.py — Pruebas del cifrado híbrido y la integridad AEAD.

Criterios de la rúbrica: "Cifrado y descifrado" (1,5) e
"Integridad/autenticación de mensajes" (1,0).

El enunciado pide explícitamente pruebas negativas de "modificación del
ciphertext/tag/MAC" y, cuando aplica, "reutilización o repetición de
mensajes". Todas usan claves y paquetes REALES (ver conftest.py).
"""

from __future__ import annotations

import dataclasses
import sqlite3
import time

import pytest

from securemail import config
from securemail.core.models import EncryptedPackage
from securemail.crypto import service as service_module
from securemail.crypto.exceptions import IntegrityError, MalformedPackageError


def flip_bit(data: bytes) -> bytes:
    """Devuelve una copia de ``data`` con UN bit cambiado (el primero)."""
    changed = bytearray(data)
    changed[0] ^= 0x01
    return bytes(changed)


# ------------------------------------------------------------------- positivas
def test_encrypt_decrypt_roundtrip(crypto, enc_keys, build_package, sample_message) -> None:  # type: ignore[no-untyped-def]
    """Cifrar y descifrar devuelve exactamente el texto original."""
    package, aad = build_package(sample_message)
    assert crypto.decrypt_hybrid_message(package, bytearray(enc_keys[0]), aad) == sample_message


def test_ciphertext_does_not_contain_plaintext(build_package, sample_message) -> None:  # type: ignore[no-untyped-def]
    """El ciphertext no contiene el texto claro."""
    package, _ = build_package(sample_message)
    assert sample_message.encode("utf-8") not in package.ciphertext
    assert b"balances" not in package.ciphertext


def test_field_sizes(crypto, enc_keys, sample_message) -> None:  # type: ignore[no-untyped-def]
    """IV de 12 bytes, tag de 16 bytes y clave envuelta del tamaño del módulo RSA."""
    parts = crypto.encrypt_hybrid_message(sample_message, enc_keys[1], b"meta")
    assert len(parts["iv"]) == config.GCM_NONCE_BYTES == 12
    assert len(parts["aead_tag"]) == config.GCM_TAG_BYTES == 16
    assert len(parts["encrypted_session_key"]) == config.RSA_KEY_BITS // 8
    # GCM no añade relleno: el ciphertext mide lo mismo que el texto en UTF-8
    assert len(parts["ciphertext"]) == len(sample_message.encode("utf-8"))


def test_nonce_never_repeats(crypto, enc_keys) -> None:  # type: ignore[no-untyped-def]
    """Cifrando muchas veces (1 000) nunca se repite el IV/nonce.

    Por qué importa: en AES-GCM, repetir un nonce con la misma clave permite
    obtener el XOR de dos textos y falsificar etiquetas. Aquí, además, la
    clave de sesión es nueva en cada mensaje."""
    nonces = {crypto.encrypt_hybrid_message("hola", enc_keys[1], b"m")["iv"] for _ in range(1000)}
    assert len(nonces) == 1000


def test_same_message_twice_gives_different_ciphertexts(crypto, enc_keys, sample_message) -> None:  # type: ignore[no-untyped-def]
    """Cifrar dos veces el mismo texto produce ciphertexts distintos
    (clave de sesión y nonce nuevos cada vez)."""
    first = crypto.encrypt_hybrid_message(sample_message, enc_keys[1], b"meta")
    second = crypto.encrypt_hybrid_message(sample_message, enc_keys[1], b"meta")
    assert first["ciphertext"] != second["ciphertext"]
    assert first["iv"] != second["iv"]
    assert first["encrypted_session_key"] != second["encrypted_session_key"]


def test_performance_5mb_under_150ms(crypto, enc_keys) -> None:  # type: ignore[no-untyped-def]
    """RNF de rendimiento: cifrar+descifrar un mensaje de ~5 MB en < 150 ms.

    Se toma la MEJOR de varias medidas para no depender de un pico puntual
    del equipo (la prueba mide el algoritmo, no la carga de la máquina)."""
    body = "a" * (5 * 1000 * 1000)
    package = EncryptedPackage("id", "ana", "luis", "Asunto", "2026-11-22T10:00:00+00:00")
    aad = package.canonical_metadata()
    best = float("inf")
    for _ in range(3):
        start = time.perf_counter()
        parts = crypto.encrypt_hybrid_message(body, enc_keys[1], aad)
        package.ciphertext, package.iv = parts["ciphertext"], parts["iv"]
        package.aead_tag, package.encrypted_session_key = parts["aead_tag"], parts["encrypted_session_key"]
        assert crypto.decrypt_hybrid_message(package, bytearray(enc_keys[0]), aad) == body
        best = min(best, (time.perf_counter() - start) * 1000)
    assert best < 150, f"cifrar+descifrar 5 MB tardó {best:.0f} ms"


# ------------------------------------------------------------------- negativas
@pytest.mark.parametrize("field", ["ciphertext", "aead_tag", "iv", "encrypted_session_key"])
def test_tampered_field_raises_integrity_error(crypto, enc_keys, build_package, sample_message, field) -> None:  # type: ignore[no-untyped-def]
    """Cambiar UN bit de cualquiera de estos campos -> ``IntegrityError`` y
    NUNCA se devuelve texto claro."""
    package, aad = build_package(sample_message)
    tampered = dataclasses.replace(package, **{field: flip_bit(getattr(package, field))})
    with pytest.raises(IntegrityError):
        crypto.decrypt_hybrid_message(tampered, bytearray(enc_keys[0]), aad)


def test_tampered_metadata_raises_integrity_error(crypto, enc_keys, build_package, sample_message) -> None:  # type: ignore[no-untyped-def]
    """Si los metadatos (AAD) usados al descifrar no son los mismos que al
    cifrar (otro remitente o asunto) -> ``IntegrityError``."""
    package, _ = build_package(sample_message)
    for changes in ({"sender": "mallory"}, {"subject": "Otro asunto"}, {"recipient": "eva"}):
        forged_aad = dataclasses.replace(package, **changes).canonical_metadata()
        with pytest.raises(IntegrityError):
            crypto.decrypt_hybrid_message(package, bytearray(enc_keys[0]), forged_aad)


def test_integrity_errors_share_one_message(crypto, enc_keys, build_package, sample_message) -> None:  # type: ignore[no-untyped-def]
    """Sin oráculo: etiqueta, nonce, clave envuelta o metadatos alterados dan
    el MISMO mensaje de error, así un atacante no aprende qué falló."""
    package, aad = build_package(sample_message)
    messages = set()
    for field in ("ciphertext", "aead_tag", "iv", "encrypted_session_key"):
        tampered = dataclasses.replace(package, **{field: flip_bit(getattr(package, field))})
        with pytest.raises(IntegrityError) as info:
            crypto.decrypt_hybrid_message(tampered, bytearray(enc_keys[0]), aad)
        messages.add(str(info.value))
    with pytest.raises(IntegrityError) as info:
        crypto.decrypt_hybrid_message(package, bytearray(enc_keys[0]), b"otros metadatos")
    messages.add(str(info.value))
    assert len(messages) == 1


def test_wrong_recipient_key_fails(crypto, other_enc_keys, build_package, sample_message) -> None:  # type: ignore[no-untyped-def]
    """Descifrar con la clave privada de OTRO usuario falla de forma controlada."""
    package, aad = build_package(sample_message)
    with pytest.raises(IntegrityError):
        crypto.decrypt_hybrid_message(package, bytearray(other_enc_keys[0]), aad)


def test_signing_key_cannot_decrypt(crypto, sig_keys, build_package, sample_message) -> None:  # type: ignore[no-untyped-def]
    """Separación de usos: la clave Ed25519 no sirve para descifrar."""
    package, aad = build_package(sample_message)
    with pytest.raises(IntegrityError):
        crypto.decrypt_hybrid_message(package, bytearray(sig_keys[0]), aad)


def test_cannot_encrypt_for_a_signing_key(crypto, sig_keys, sample_message) -> None:  # type: ignore[no-untyped-def]
    """No se puede cifrar para una clave pública que no es RSA."""
    with pytest.raises(ValueError):
        crypto.encrypt_hybrid_message(sample_message, sig_keys[1], b"meta")


def test_cannot_encrypt_for_weak_or_invalid_key(crypto, sample_message, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """RSA < 2048 bits o un PEM inválido -> ``ValueError`` ANTES de generar
    ninguna clave de sesión (no queda material secreto sin borrar)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    weak = rsa.generate_private_key(65537, 1024).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )

    def must_not_be_called(*args, **kwargs):  # type: ignore[no-untyped-def]
        raise AssertionError("se generó una clave de sesión para una clave de destino no válida")

    monkeypatch.setattr(service_module.secrets, "token_bytes", must_not_be_called)
    for pem in (weak, b"no es un PEM"):
        with pytest.raises(ValueError):
            crypto.encrypt_hybrid_message(sample_message, pem, b"meta")


def test_garbage_private_key_fails_safely(crypto, build_package, sample_message) -> None:  # type: ignore[no-untyped-def]
    """Una clave privada corrupta al descifrar -> ``IntegrityError`` genérico,
    nunca una excepción de la librería."""
    package, aad = build_package(sample_message)
    for private_pem in (bytearray(b"basura"), bytearray()):
        with pytest.raises(IntegrityError):
            crypto.decrypt_hybrid_message(package, private_pem, aad)


def test_malformed_lengths_rejected(crypto, enc_keys, build_package, sample_message, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """Un IV de longitud incorrecta o un tag truncado -> ``MalformedPackageError``
    ANTES de usar la clave privada (se prueba haciendo que usar OAEP falle)."""
    package, aad = build_package(sample_message)

    def must_not_be_reached(*args, **kwargs):  # type: ignore[no-untyped-def]
        raise AssertionError("se usó la clave privada antes de validar las longitudes")

    monkeypatch.setattr(service_module.padding, "OAEP", must_not_be_reached)
    broken = [
        {"iv": package.iv[:-1]},
        {"aead_tag": package.aead_tag[:-1]},
        {"encrypted_session_key": package.encrypted_session_key[:-1]},
        {"ciphertext": b"x" * (config.MAX_BODY_BYTES + 1)},
    ]
    for changes in broken:
        with pytest.raises(MalformedPackageError):
            crypto.decrypt_hybrid_message(dataclasses.replace(package, **changes), bytearray(enc_keys[0]), aad)


def test_replayed_message_rejected(storage, crypto, enc_keys, sig_keys, sample_message) -> None:  # type: ignore[no-untyped-def]
    """Repetición: volver a guardar un paquete ya recibido se rechaza (el
    ``msg_id`` es único). Se prueba de extremo a extremo con un paquete REAL."""
    from securemail.core.message_processor import MessageProcessor

    storage.add_user("ana", "$phc$x", enc_keys[1], sig_keys[1], b"p1", b"p2")
    storage.add_user("luis", "$phc$x", enc_keys[1], sig_keys[1], b"p1", b"p2")
    package = MessageProcessor(crypto, storage).send_secure_email(
        "ana", "luis", "Asunto", sample_message, bytearray(sig_keys[0])
    )
    with pytest.raises(sqlite3.IntegrityError):
        storage.add_message(package)
