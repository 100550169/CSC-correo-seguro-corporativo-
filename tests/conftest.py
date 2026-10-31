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
    """Instancia del servicio criptográfico que implementáis vosotros."""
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
