"""
securemail — Plataforma de Mensajería y Correo Seguro Corporativo.

Estructura del paquete (separación entre aplicación y criptografía):

    securemail/
      config.py      parámetros (los criptográficos, elegidos por los alumnos)
      crypto/        ZONA DEL ALUMNO: todas las operaciones criptográficas
      core/          CARCASA: lógica de aplicación, BD, logs, orquestación
      web/           CARCASA: interfaz web Flask

``create_app()`` construye la aplicación Flask y conecta las piezas.
"""

from __future__ import annotations

import secrets

from flask import Flask
from flask_wtf.csrf import CSRFProtect

from securemail import config
from securemail.core.message_processor import MessageProcessor
from securemail.core.session_keys import KeyVault
from securemail.core.storage import Storage
from securemail.core.user_manager import UserManager
from securemail.crypto.service import CryptoService


def create_app(test_config: dict | None = None) -> Flask:
    """Crea y configura la aplicación web.

    Args:
        test_config: Valores que sobrescriben la configuración (lo usan los tests,
            por ejemplo para usar una base de datos temporal).
    """
    app = Flask(__name__, template_folder="web/templates", static_folder="web/static")

    app.config.update(
        # Clave para FIRMAR la cookie de sesión de Flask. Se genera aleatoria
        # en cada arranque con un CSPRNG y no se guarda en ningún fichero, así
        # que no puede filtrarse por el repositorio. Efecto secundario
        # deseado: al reiniciar el servidor todas las sesiones caducan (igual
        # que las claves privadas desbloqueadas, que solo viven en memoria).
        SECRET_KEY=secrets.token_bytes(32),
        SESSION_COOKIE_HTTPONLY=True,      # JavaScript no puede leer la cookie
        SESSION_COOKIE_SAMESITE="Strict",  # no se envía desde otros sitios (CSRF)
        # Límites de tamaño de la petición y de cada campo del formulario
        # (ver config.MAX_FORM_FIELD_BYTES).
        MAX_CONTENT_LENGTH=config.MAX_REQUEST_BYTES,
        MAX_FORM_MEMORY_SIZE=config.MAX_FORM_FIELD_BYTES,
        DATABASE_PATH=config.DATABASE_PATH,
        PREVIEW_MODE_ENABLED=config.PREVIEW_MODE_ENABLED,
    )
    if test_config:
        app.config.update(test_config)

    # Protección CSRF para todos los formularios POST.
    CSRFProtect(app)

    # Servicios compartidos por toda la aplicación.
    storage = Storage(app.config["DATABASE_PATH"])
    crypto_service = CryptoService()
    app.extensions["securemail"] = {
        "storage": storage,
        "users": UserManager(storage),
        "processor": MessageProcessor(crypto_service, storage),
        "vault": KeyVault(),
    }

    from securemail.web.routes import bp  # import tardío para evitar ciclos

    app.register_blueprint(bp)

    @app.after_request
    def security_headers(response):  # type: ignore[no-untyped-def]
        """Cabeceras HTTP de seguridad para todas las respuestas.

        * CSP: solo se ejecutan scripts/estilos servidos por la propia app
          (mitiga XSS: un script inyectado en un correo no se ejecutaría).
        * nosniff / frame-ancestors: evitan interpretaciones de tipo MIME
          y que la app se cargue dentro de un iframe ajeno (clickjacking).
        * no-store: el navegador no guarda en caché páginas con correos descifrados.
        """
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; frame-ancestors 'none'; form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    return app
