"""
test_storage.py — Pruebas de la carcasa (persistencia y modelos).

Este fichero está COMPLETO y sirve de EJEMPLO de cómo escribir pruebas:
    * Una prueba = una función que empieza por ``test_``.
    * Patrón "Preparar / Actuar / Comprobar" (Arrange / Act / Assert).
    * Las pruebas NEGATIVAS usan ``pytest.raises(...)`` para comprobar que
      algo falla de la forma esperada.

Ninguna de estas pruebas usa criptografía; las de criptografía las
escribís vosotros en test_passwords.py, test_keys.py, test_hybrid.py y
test_signatures.py siguiendo este mismo estilo.
"""

from __future__ import annotations

import sqlite3

import pytest

from securemail.core.models import EncryptedPackage
from securemail.core.storage import Storage
from securemail.crypto.exceptions import MalformedPackageError


def _add_user(storage: Storage, name: str) -> None:
    """Inserta un usuario con datos de relleno (no son claves reales)."""
    storage.add_user(name, "$phc$relleno", b"pub-enc", b"pub-sig", b"priv-enc-protegida", b"priv-sig-protegida")


def _package(msg_id: str = "id-1") -> EncryptedPackage:
    return EncryptedPackage(
        msg_id=msg_id,
        sender="ana",
        recipient="luis",
        subject="Asunto",
        timestamp="2026-10-30T10:00:00+00:00",
        algorithm_info="prueba",
        ciphertext=b"\x00\x01\x02",
        encrypted_session_key=b"\x03",
        iv=b"\x04" * 12,
        aead_tag=b"\x05" * 16,
        signature=b"\x06",
    )


# ------------------------------------------------------------------- positivas
def test_add_and_get_user(storage: Storage) -> None:
    _add_user(storage, "ana")
    record = storage.get_user("ana")
    assert record is not None
    assert record.username == "ana"
    assert record.enc_public_pem == b"pub-enc"


def test_message_roundtrip(storage: Storage) -> None:
    """Un paquete guardado se recupera idéntico (bytes incluidos)."""
    _add_user(storage, "ana")
    _add_user(storage, "luis")
    original = _package()
    storage.add_message(original)

    raw = storage.get_message_json("id-1")
    assert raw is not None
    assert EncryptedPackage.from_json(raw) == original
    assert [m.msg_id for m in storage.list_inbox("luis")] == ["id-1"]
    assert storage.list_inbox("ana") == []


def test_canonical_metadata_is_deterministic() -> None:
    """Mismos metadatos -> mismos bytes (requisito para usarlos como AAD o firmarlos)."""
    assert _package().canonical_metadata() == _package().canonical_metadata()


def test_canonical_metadata_changes_with_any_field() -> None:
    a = _package()
    b = _package()
    b.subject = "Otro asunto"
    assert a.canonical_metadata() != b.canonical_metadata()


# ------------------------------------------------------------------- negativas
def test_duplicate_user_rejected(storage: Storage) -> None:
    _add_user(storage, "ana")
    with pytest.raises(sqlite3.IntegrityError):
        _add_user(storage, "ana")


def test_replayed_message_id_rejected(storage: Storage) -> None:
    """Repetición: guardar dos veces el mismo msg_id debe fallar."""
    _add_user(storage, "ana")
    _add_user(storage, "luis")
    storage.add_message(_package())
    with pytest.raises(sqlite3.IntegrityError):
        storage.add_message(_package())


def test_sql_injection_in_username_is_harmless(storage: Storage) -> None:
    """Las consultas parametrizadas tratan la entrada como dato, no como SQL."""
    _add_user(storage, "ana")
    assert storage.get_user("ana' OR '1'='1") is None
    assert storage.user_exists("ana")


@pytest.mark.parametrize(
    "raw",
    [
        "esto no es json",
        "[]",
        '{"msg_id": "x"}',  # faltan campos
    ],
)
def test_malformed_package_rejected(raw: str) -> None:
    with pytest.raises(MalformedPackageError):
        EncryptedPackage.from_json(raw)


def test_invalid_base64_rejected() -> None:
    data = _package().to_json().replace('"aead_tag": "', '"aead_tag": "@@@')
    with pytest.raises(MalformedPackageError):
        EncryptedPackage.from_json(data)
