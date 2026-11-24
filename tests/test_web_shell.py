"""
test_web_shell.py — Pruebas de la carcasa web.

Comprueban que la interfaz funciona y falla de forma segura, algunas
defensas de la propia web y el flujo completo de un correo a través de la web.
"""

from __future__ import annotations

import io
import re

from securemail.core.audit import log_crypto

import pytest

PASSWORD = "Correcta-Larga-123"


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


# =============================================================================
# Flujo completo a través de la web (registro, envío, lectura, ataques)
# =============================================================================
@pytest.fixture
def two_browsers(app):  # type: ignore[no-untyped-def]
    """Dos navegadores con sesión iniciada: ``ana`` (remitente) y ``luis``."""
    ana, luis = app.test_client(), app.test_client()
    for browser, name in ((ana, "ana"), (luis, "luis")):
        browser.post("/register", data={"username": name, "password": PASSWORD, "password_confirm": PASSWORD})
        assert browser.post("/login", data={"username": name, "password": PASSWORD}).status_code == 302
    return ana, luis


def _send_and_get_id(ana, luis, body: str) -> str:  # type: ignore[no-untyped-def]
    res = ana.post("/compose", data={"recipient": "luis", "subject": "Balances Q3", "body": body})
    assert res.status_code == 302 and "/sent" in res.headers["Location"]
    # set(): la bandeja puede enlazar el mismo correo más de una vez
    ids = set(re.findall(r"/message/([0-9a-f-]{36})", luis.get("/inbox").get_data(as_text=True)))
    assert len(ids) == 1
    return ids.pop()


def test_web_send_and_read(two_browsers) -> None:  # type: ignore[no-untyped-def]
    """Ana envía un correo por la web y Luis lo lee descifrado y verificado."""
    ana, luis = two_browsers
    body = "Cuerpo confidencial con acentos — ñ €"
    msg_id = _send_and_get_id(ana, luis, body)
    page = luis.get(f"/message/{msg_id}").get_data(as_text=True)
    assert body in page
    assert "Violación de Integridad" not in page


def test_web_tampered_message_is_blocked(two_browsers) -> None:  # type: ignore[no-untyped-def]
    """Simulación MITM de CADA campo: el visor bloquea y el texto NUNCA aparece.
    (Un solo correo para todos los campos: la alteración se hace sobre una
    copia en memoria y la BD no cambia.)"""
    from securemail.core.message_processor import TAMPER_TARGETS

    ana, luis = two_browsers
    body = "Texto que no debe filtrarse"
    msg_id = _send_and_get_id(ana, luis, body)
    for field in TAMPER_TARGETS:
        res = luis.get(f"/message/{msg_id}?tamper={field}")
        assert res.status_code == 200, field
        page = res.get_data(as_text=True)
        assert body not in page, field
        assert "Error Criptográfico" in page, field
    # Sin manipulación, el mismo correo sigue abriéndose bien
    assert body in luis.get(f"/message/{msg_id}").get_data(as_text=True)


def test_web_only_recipient_can_open(two_browsers) -> None:  # type: ignore[no-untyped-def]
    """El remitente (ni nadie que no sea el destinatario) puede abrir el correo."""
    ana, luis = two_browsers
    msg_id = _send_and_get_id(ana, luis, "solo para luis")
    assert ana.get(f"/message/{msg_id}").status_code == 403
    assert luis.get("/message/no-existe").status_code == 404
    assert luis.get(f"/message/{msg_id}?tamper=otro").status_code == 400


def test_web_export_private_key_is_encrypted(two_browsers) -> None:  # type: ignore[no-untyped-def]
    """La descarga de la clave privada siempre sale cifrada (PKCS#8 cifrado)."""
    ana, _ = two_browsers
    for kind in ("firma", "cifrado"):
        res = ana.post("/keys/export", data={"kind": kind, "passphrase": "Passphrase-Larga-1"})
        assert res.status_code == 200
        assert res.data.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
        assert b"BEGIN PRIVATE KEY" not in res.data


def test_web_verify_public_key(two_browsers) -> None:  # type: ignore[no-untyped-def]
    """Verificar la clave de un compañero: coincide con el directorio si es la suya."""
    ana, luis = two_browsers
    luis_sig = luis.get("/keys/public/firma.pem").data
    res = ana.post("/keys/verify", data={"owner": "luis", "pem_text": luis_sig.decode()})
    assert res.status_code == 200
    assert "Ed25519".upper() in res.get_data(as_text=True).upper()


def test_web_verify_rejects_bad_keys_without_crashing(two_browsers, unsupported_curve_pem) -> None:  # type: ignore[no-untyped-def]
    """Claves corruptas o de algoritmos no soportados se rechazan con un
    aviso; nunca dan un error 500 (antes una curva EC no soportada lo daba)."""
    ana, _ = two_browsers
    for pem in (unsupported_curve_pem, b"no es un PEM", b"\xff\xfe\x00"):
        res = ana.post(
            "/keys/verify",
            data={"owner": "luis", "pem_file": (io.BytesIO(pem), "clave.pem")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        assert res.status_code == 200
        assert "Clave rechazada" in res.get_data(as_text=True)
