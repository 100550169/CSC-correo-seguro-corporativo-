"""
test_carcasa_seguridad.py — Pruebas de las correcciones de la revisión de código.

Cada prueba reproduce un fallo encontrado en la revisión de la iteración 1
y comprueba que ya no ocurre. Este fichero está COMPLETO (no es criptografía).
"""

from __future__ import annotations

import pytest

from securemail import config
from securemail.core.session_keys import KeyVault, UnlockedKeys
from securemail.core.storage import Storage
from securemail.core.user_manager import GENERIC_LOGIN_ERROR, UserManager
from securemail.crypto import passwords
from securemail.crypto.exceptions import AuthenticationError


def _fake_keys(name: str = "ana") -> UnlockedKeys:
    """Claves de relleno (no son claves reales) para probar la custodia."""
    return UnlockedKeys(name, bytearray(b"relleno-enc"), bytearray(b"relleno-sig"))


# ---------------------------------------------------------------- tamaño (413)
def test_large_message_body_is_not_rejected_by_form_limit(client) -> None:  # type: ignore[no-untyped-def]
    """Un cuerpo de 1 MB (mayor que el límite por defecto de Flask, 500 KB)
    llega a la aplicación en lugar de provocar un error 413."""
    client.post("/preview")
    res = client.post("/compose", data={"recipient": "x", "subject": "s", "body": "a" * 1_000_000})
    assert res.status_code == 200


def test_oversized_request_gets_friendly_message(client) -> None:  # type: ignore[no-untyped-def]
    client.post("/preview")
    res = client.post(
        "/compose",
        data={"recipient": "x", "subject": "s", "body": "a" * (config.MAX_REQUEST_BYTES + 1)},
        follow_redirects=True,
    )
    assert "tamaño máximo".encode() in res.data


# --------------------------------------------------- caducidad de la custodia
def test_vault_entry_expires_when_idle(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """Una sesión abandonada pierde sus claves tras el tiempo de inactividad."""
    clock = [1000.0]
    monkeypatch.setattr("securemail.core.session_keys.time.monotonic", lambda: clock[0])
    vault = KeyVault(idle_seconds=60, max_seconds=3600)
    vault_id = vault.store(_fake_keys())

    clock[0] += 30
    assert vault.get(vault_id) is not None   # uso dentro del plazo: renueva
    clock[0] += 61
    assert vault.get(vault_id) is None       # 61 s sin uso: caducada


def test_vault_entry_expires_after_max_lifetime(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    clock = [0.0]
    monkeypatch.setattr("securemail.core.session_keys.time.monotonic", lambda: clock[0])
    vault = KeyVault(idle_seconds=60, max_seconds=100)
    vault_id = vault.store(_fake_keys())
    for _ in range(4):           # actividad continua cada 30 s...
        clock[0] += 30
        vault.get(vault_id)
    assert vault.get(vault_id) is None  # ...pero a los 120 s supera el máximo


# ------------------------------------------------------- bloqueo por intentos
@pytest.fixture
def users(storage: Storage, monkeypatch) -> UserManager:  # type: ignore[no-untyped-def]
    """UserManager con la verificación de contraseña simulada (siempre falla)."""
    monkeypatch.setattr(passwords, "dummy_phc", lambda: "$simulado")
    monkeypatch.setattr(passwords, "verify_password", lambda password, phc: False)
    return UserManager(storage)


def test_lockout_is_per_client(users: UserManager) -> None:
    """El atacante se bloquea a sí mismo, pero la víctima puede seguir intentándolo."""
    for _ in range(config.MAX_LOGIN_ATTEMPTS):
        with pytest.raises(AuthenticationError):
            users.authenticate_user("ana", "mala", client_id="atacante")

    with pytest.raises(AuthenticationError, match="Demasiados intentos"):
        users.authenticate_user("ana", "mala", client_id="atacante")
    # Desde otro cliente NO hay bloqueo: solo el error genérico.
    with pytest.raises(AuthenticationError, match=GENERIC_LOGIN_ERROR):
        users.authenticate_user("ana", "mala", client_id="victima")


def test_failure_table_is_bounded(users: UserManager, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """Probar muchos nombres distintos no hace crecer la tabla sin límite."""
    monkeypatch.setattr(config, "MAX_TRACKED_LOGIN_FAILURES", 50)
    for i in range(200):
        with pytest.raises(AuthenticationError):
            users.authenticate_user(f"user{i:04d}", "mala", client_id="atacante")
    assert len(users._failures) <= 50


# ---------------------------------------------------------- pantalla de claves
def _login_with_fake_keys(app, client) -> None:  # type: ignore[no-untyped-def]
    """Simula una sesión iniciada sin pasar por la criptografía."""
    vault_id = app.extensions["securemail"]["vault"].store(_fake_keys())
    with client.session_transaction() as sess:
        sess["username"] = "ana"
        sess["vault_id"] = vault_id


def test_export_rejects_unknown_key_kind(app, client) -> None:  # type: ignore[no-untyped-def]
    _login_with_fake_keys(app, client)
    res = client.post("/keys/export", data={"kind": "foo", "passphrase": "Correcta-Larga-123"})
    assert res.status_code == 400


def test_storage_directory_single_query(storage: Storage) -> None:
    for name in ("ana", "luis", "marta"):
        storage.add_user(name, "$phc", f"pub-{name}".encode(), b"s", b"e", b"s")
    assert storage.list_encryption_keys(exclude="ana") == {"luis": b"pub-luis", "marta": b"pub-marta"}
