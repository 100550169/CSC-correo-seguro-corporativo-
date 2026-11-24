"""
test_memory.py — Pruebas del borrado de material sensible (crypto/memory.py).

Requisito RNF-3 de la especificación: las variables con material
criptográfico sensible se sobrescriben explícitamente tras usarse. Se prueba
la función ``zeroize`` y que de verdad se llama donde debe: claves de sesión
AES (al cifrar y al descifrar) y claves privadas desbloqueadas (al cerrar sesión).
"""

from __future__ import annotations

import pytest

from securemail import config
from securemail.core.session_keys import KeyVault, UnlockedKeys
from securemail.crypto import service as service_module
from securemail.crypto.memory import zeroize


# ------------------------------------------------------------------- positivas
def test_zeroize_overwrites_with_zeros() -> None:
    """Todo el contenido pasa a ceros y el tamaño no cambia (mismo objeto)."""
    secret = bytearray(b"clave-super-secreta-123")
    original_id, original_len = id(secret), len(secret)
    zeroize(secret)
    assert id(secret) == original_id
    assert len(secret) == original_len
    assert secret == bytearray(original_len)


def test_zeroize_empty_buffer() -> None:
    """Un buffer vacío no da error."""
    empty = bytearray()
    zeroize(empty)
    assert empty == bytearray()


def test_session_key_wiped_after_encrypt_and_decrypt(crypto, enc_keys, sample_message, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """La clave AES de sesión se borra tras cifrar y tras descifrar."""
    wiped: list[bytearray] = []

    def spy(buffer: bytearray) -> None:
        zeroize(buffer)
        wiped.append(buffer)

    monkeypatch.setattr(service_module, "zeroize", spy)
    from securemail.core.models import EncryptedPackage

    package = EncryptedPackage("id", "ana", "luis", "Asunto", "2026-11-24T10:00:00+00:00")
    aad = package.canonical_metadata()
    parts = crypto.encrypt_hybrid_message(sample_message, enc_keys[1], aad)
    package.ciphertext, package.iv = parts["ciphertext"], parts["iv"]
    package.aead_tag, package.encrypted_session_key = parts["aead_tag"], parts["encrypted_session_key"]
    assert crypto.decrypt_hybrid_message(package, bytearray(enc_keys[0]), aad) == sample_message

    assert len(wiped) == 2  # una vez al cifrar y otra al descifrar
    for buffer in wiped:
        assert len(buffer) == config.AES_KEY_BYTES and buffer == bytearray(config.AES_KEY_BYTES)


def test_session_key_wiped_even_if_decryption_fails(crypto, enc_keys, build_package, sample_message, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """Aunque el tag no cuadre, la clave de sesión desenvuelta se borra."""
    from securemail.crypto.exceptions import IntegrityError

    package, _ = build_package(sample_message)
    wiped: list[bytearray] = []
    monkeypatch.setattr(service_module, "zeroize", lambda b: (zeroize(b), wiped.append(b)))
    with pytest.raises(IntegrityError):
        crypto.decrypt_hybrid_message(package, bytearray(enc_keys[0]), b"metadatos falsos")
    assert len(wiped) == 1 and wiped[0] == bytearray(len(wiped[0]))


def test_vault_discard_wipes_private_keys() -> None:
    """Al cerrar sesión, las claves privadas desbloqueadas quedan a cero."""
    enc, sig = bytearray(b"PEM-cifrado-privado"), bytearray(b"PEM-firma-privado")
    vault = KeyVault()
    vault_id = vault.store(UnlockedKeys("ana", enc, sig))
    vault.discard(vault_id)
    assert vault.get(vault_id) is None
    assert enc == bytearray(len(enc)) and sig == bytearray(len(sig))


def test_logout_wipes_keys_of_real_session(app, client) -> None:  # type: ignore[no-untyped-def]
    """Flujo web real: registro + login + logout -> las claves de la sesión a cero."""
    password = "Correcta-Larga-123"
    client.post("/register", data={"username": "ana", "password": password, "password_confirm": password})
    client.post("/login", data={"username": "ana", "password": password})
    with client.session_transaction() as sess:
        vault_id = sess["vault_id"]
    unlocked = app.extensions["securemail"]["vault"].get(vault_id)
    assert unlocked is not None and b"PRIVATE KEY" in unlocked.enc_private_pem

    client.post("/logout")
    for buffer in (unlocked.enc_private_pem, unlocked.sig_private_pem):
        assert buffer == bytearray(len(buffer))


# ------------------------------------------------------------------- negativas
@pytest.mark.parametrize("value", [b"bytes inmutables", "texto", None, memoryview(bytearray(4))])
def test_zeroize_rejects_non_bytearray(value) -> None:  # type: ignore[no-untyped-def]
    """Solo se acepta ``bytearray``: con ``bytes``/``str`` el borrado sería
    imposible (inmutables) y fallar en silencio daría una falsa sensación de
    seguridad."""
    with pytest.raises(TypeError):
        zeroize(value)
