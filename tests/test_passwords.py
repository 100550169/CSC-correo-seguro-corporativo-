"""
test_passwords.py — Pruebas de crypto/passwords.py.          [ESQUELETO: ALUMNOS]

Cada prueba tiene ya su NOMBRE y una DESCRIPCIÓN de lo que debe demostrar.
Vosotros escribís el cuerpo (Preparar / Actuar / Comprobar) y borráis la
línea ``pytest.skip(...)``. Mirad tests/test_storage.py como ejemplo.

Relación con el enunciado: "pruebas negativas ... clave o contraseña
incorrecta" y "se valorarán especialmente las pruebas que demuestren que la
aplicación falla de forma segura ante ... credenciales incorrectas".
"""

from __future__ import annotations

import pytest

TODO = "TODO (alumnos): implementar esta prueba"


# ------------------------------------------------------------------- positivas
def test_hash_has_phc_format() -> None:
    """``hash_password`` devuelve una cadena PHC con algoritmo, versión,
    parámetros, sal y hash (comprobad cada parte, no solo el prefijo)."""
    pytest.skip(TODO)


def test_correct_password_verifies() -> None:
    """La contraseña con la que se generó el hash se verifica como ``True``."""
    pytest.skip(TODO)


def test_salt_is_unique_per_user() -> None:
    """La MISMA contraseña hasheada dos veces produce cadenas PHC distintas
    (sales distintas). Comprobad además el TAMAÑO de la sal."""
    pytest.skip(TODO)


# ------------------------------------------------------------------- negativas
def test_wrong_password_rejected() -> None:
    """Una contraseña distinta (aunque solo cambie un carácter) devuelve ``False``."""
    pytest.skip(TODO)


def test_tampered_phc_rejected() -> None:
    """Si se altera la cadena PHC guardada (sal, hash o parámetros), la
    verificación falla de forma controlada (False o excepción propia), nunca
    con un error inesperado."""
    pytest.skip(TODO)


def test_parameters_cannot_be_downgraded() -> None:
    """Una cadena PHC con parámetros MÁS DÉBILES que los configurados (p. ej.
    t=1, m=8) no se acepta. ¿Por qué esto importa si roban y modifican la BD?"""
    pytest.skip(TODO)


def test_login_fails_safely_for_unknown_user(app) -> None:  # type: ignore[no-untyped-def]
    """``UserManager.authenticate_user`` con un usuario inexistente lanza
    ``AuthenticationError`` con el MISMO mensaje que con contraseña errónea."""
    pytest.skip(TODO)
