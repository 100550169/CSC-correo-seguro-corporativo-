"""
test_web_shell.py — Pruebas de la carcasa web.

Comprueban que la interfaz funciona y falla de forma segura mientras la
criptografía no está implementada, y algunas defensas de la propia web.
Este fichero está COMPLETO.

Nota: cuando implementéis passwords.py, la prueba
``test_register_reports_pending_crypto`` dejará de ver "Pendiente de
implementar" para el hash; es lo esperado. Podéis borrarla o adaptarla.
"""

from __future__ import annotations

from securemail.core.audit import log_crypto

import pytest


def test_login_page_renders(client) -> None:  # type: ignore[no-untyped-def]
    res = client.get("/login")
    assert res.status_code == 200
    assert "Iniciar sesión".encode() in res.data


def test_protected_pages_require_login(client) -> None:  # type: ignore[no-untyped-def]
    for path in ("/inbox", "/sent", "/compose", "/keys"):
        res = client.get(path)
        assert res.status_code == 302
        assert "/login" in res.headers["Location"]


def test_security_headers_present(client) -> None:  # type: ignore[no-untyped-def]
    res = client.get("/login")
    assert "default-src 'self'" in res.headers["Content-Security-Policy"]
    assert res.headers["X-Content-Type-Options"] == "nosniff"
    assert res.headers["Cache-Control"] == "no-store"


def test_register_creates_user(client, app) -> None:  # type: ignore[no-untyped-def]
    """Con hash_password, la generación de pares y protect_private_key ya
    implementados (fases 2-3), el registro completa y redirige al login.
    (Antes esta prueba esperaba "Pendiente de implementar".)"""
    res = client.post(
        "/register",
        data={"username": "ana", "password": "Correcta-Larga-123", "password_confirm": "Correcta-Larga-123"},
    )
    assert res.status_code == 302
    assert "/login" in res.headers["Location"]


def test_weak_password_rejected_before_crypto(client) -> None:  # type: ignore[no-untyped-def]
    res = client.post("/register", data={"username": "ana", "password": "corta", "password_confirm": "corta"})
    assert "al menos".encode() in res.data


def test_preview_mode_shows_all_states(client) -> None:  # type: ignore[no-untyped-def]
    client.post("/preview")
    assert client.get("/inbox").status_code == 200
    assert "Mensaje íntegro".encode() in client.get("/message/demo-ok").data
    alert = client.get("/message/demo-alert").data
    assert "Violación de Integridad".encode() in alert
    assert "Pendiente de implementar".encode() in client.get("/message/demo-pending").data


def test_logs_api_only_shows_own_entries(app) -> None:  # type: ignore[no-untyped-def]
    """La consola de un navegador no ve la actividad de otro (antes sí la veía)."""
    victim, guest = app.test_client(), app.test_client()
    victim.post("/register", data={"username": "ana", "password": "Correcta-Larga-123",
                                   "password_confirm": "Correcta-Larga-123"})
    guest.post("/preview")

    victim_lines = [e["line"] for e in victim.get("/api/logs").get_json()]
    guest_lines = [e["line"] for e in guest.get("/api/logs").get_json()]
    # La línea de registro de "ana" solo la ve el navegador que se registró.
    assert any("Usuario registrado" in line for line in victim_lines)
    assert not any("Usuario registrado" in line for line in guest_lines)
    # El identificador interno del actor nunca se envía al navegador.
    assert all("_actor" not in e for e in victim.get("/api/logs").get_json())


def test_audit_log_blocks_secret_fields() -> None:
    """La lista blanca impide registrar por error campos secretos."""
    with pytest.raises(ValueError):
        log_crypto("AUTH", "no debería registrarse", password="secreto")
    with pytest.raises(ValueError):
        log_crypto("CLAVES", "no debería registrarse", reason="-----BEGIN PRIVATE KEY-----")
