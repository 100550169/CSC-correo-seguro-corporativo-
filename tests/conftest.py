"""
conftest.py — Utilidades compartidas por todas las pruebas (fixtures de pytest).

Una "fixture" es una función que prepara algo que las pruebas necesitan.
pytest la ejecuta automáticamente cuando una prueba pide un parámetro con
su mismo nombre. Ejemplo::

    def test_algo(storage):      # <- pytest crea un Storage temporal
        ...

Cada prueba recibe una base de datos NUEVA en una carpeta temporal, de modo
que las pruebas son independientes y reproducibles (lo pide el enunciado).

Este fichero es CARCASA: ya está completo.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from securemail import create_app
from securemail.core.storage import Storage
from securemail.crypto.service import CryptoService


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    """Ruta a una base de datos SQLite temporal (se borra al acabar)."""
    return tmp_path / "test.db"


@pytest.fixture
def storage(db_path: Path) -> Storage:
    """Almacenamiento vacío sobre la BD temporal."""
    return Storage(db_path)


@pytest.fixture
def crypto() -> CryptoService:
    """Instancia del servicio criptográfico (``CryptoService``)."""
    return CryptoService()


@pytest.fixture
def app(db_path: Path):  # type: ignore[no-untyped-def]
    """Aplicación Flask de pruebas (CSRF desactivado para poder enviar formularios)."""
    return create_app({"TESTING": True, "WTF_CSRF_ENABLED": False, "DATABASE_PATH": db_path})


@pytest.fixture
def client(app):  # type: ignore[no-untyped-def]
    """Navegador simulado para hacer peticiones HTTP a la app."""
    return app.test_client()


@pytest.fixture
def sample_message() -> str:
    """Cuerpo de correo de ejemplo (con acentos para probar UTF-8)."""
    return "Estimado equipo, adjunto los balances auditados del trimestre. Saludos — Dirección."


# =============================================================================
# Claves y paquetes reales para las pruebas de criptografía
# =============================================================================
# Generar un par RSA-3072 tarda cerca de un segundo, así que se crean UNA vez
# por sesión de pruebas ("scope=session") y se reutilizan. Son claves de
# usar y tirar: nunca salen de la memoria del proceso de pruebas.
from securemail.core.models import EncryptedPackage  # noqa: E402
from securemail.crypto import keys as _keys  # noqa: E402


@pytest.fixture(scope="session")
def enc_keys() -> tuple[bytes, bytes]:
    """Par de cifrado (privada, pública) del destinatario de las pruebas."""
    return _keys.generate_encryption_keypair()


@pytest.fixture(scope="session")
def other_enc_keys() -> tuple[bytes, bytes]:
    """Par de cifrado de OTRO usuario (para probar claves equivocadas)."""
    return _keys.generate_encryption_keypair()


@pytest.fixture(scope="session")
def sig_keys() -> tuple[bytes, bytes]:
    """Par de firma (privada, pública) del remitente de las pruebas."""
    return _keys.generate_signing_keypair()


@pytest.fixture(scope="session")
def other_sig_keys() -> tuple[bytes, bytes]:
    """Par de firma de OTRO usuario (suplantación)."""
    return _keys.generate_signing_keypair()


@pytest.fixture
def unsupported_curve_pem() -> bytes:
    """PEM de una clave pública EC en la curva secp112r1, que la librería NO
    soporta: al cargarla lanza ``UnsupportedAlgorithm`` (que no es un
    ``ValueError``). Sirve para probar que eso no rompe la aplicación."""
    import base64

    algorithm = bytes.fromhex("301006072a8648ce3d020106052b81040006")  # id-ecPublicKey + secp112r1
    point = b"\x04" + b"\x01" * 28
    body = algorithm + b"\x03" + bytes([len(point) + 1]) + b"\x00" + point
    der = b"\x30" + bytes([len(body)]) + body
    return b"-----BEGIN PUBLIC KEY-----\n" + base64.encodebytes(der) + b"-----END PUBLIC KEY-----\n"


@pytest.fixture
def build_package(crypto, enc_keys, sig_keys):  # type: ignore[no-untyped-def]
    """Fábrica de paquetes REALES: firma y cifra un texto como haría el
    ``MessageProcessor``. Devuelve ``(paquete, datos_asociados)``."""

    def _build(message: str, recipient: str = "luis", subject: str = "Asunto") -> tuple[EncryptedPackage, bytes]:
        package = EncryptedPackage(
            msg_id="msg-prueba-1",
            sender="ana",
            recipient=recipient,
            subject=subject,
            timestamp="2026-11-22T10:00:00+00:00",
            algorithm_info=crypto.algorithm_info,
        )
        aad = package.canonical_metadata()
        package.signature = crypto.sign_message(message, aad, bytearray(sig_keys[0]))
        parts = crypto.encrypt_hybrid_message(message, enc_keys[1], aad)
        package.ciphertext = parts["ciphertext"]
        package.encrypted_session_key = parts["encrypted_session_key"]
        package.iv = parts["iv"]
        package.aead_tag = parts["aead_tag"]
        return package, aad

    return _build
