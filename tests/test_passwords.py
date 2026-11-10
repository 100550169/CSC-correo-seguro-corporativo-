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

import base64
import re

import pytest
from argon2.low_level import Type, hash_secret_raw

from securemail import config
from securemail.crypto.passwords import hash_password

TODO = "TODO (alumnos): implementar esta prueba"

#: Contraseña de prueba (cumple la política de la carcasa, aunque aquí se
#: llama directamente a ``hash_password`` y esa política no interviene).
PASSWORD = "Contrasena-de-prueba-2026!"

#: Forma de una cadena PHC de Argon2id, con un grupo por cada parte:
#: memoria, iteraciones, hilos, sal y hash (base64 SIN relleno "=").
PHC_PATTERN = re.compile(
    r"^\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)$"
)


def _b64_decode_unpadded(text: str) -> bytes:
    """Decodifica base64 sin relleno: restituye los '=' que PHC omite."""
    return base64.b64decode(text + "=" * (-len(text) % 4))


# ------------------------------------------------------------------- positivas
def test_hash_has_phc_format() -> None:
    """``hash_password`` devuelve una cadena PHC con algoritmo, versión,
    parámetros, sal y hash (comprobad cada parte, no solo el prefijo)."""
    # Actuar
    phc = hash_password(PASSWORD)

    # Comprobar la estructura completa (algoritmo, versión, parámetros, sal, hash)
    match = PHC_PATTERN.match(phc)
    assert match is not None, f"La cadena no tiene formato PHC de Argon2id: {phc!r}"
    memory, time_cost, parallelism, salt_b64, hash_b64 = match.groups()

    # Los parámetros de la cadena son EXACTAMENTE los de config.py
    assert int(memory) == config.ARGON2_MEMORY_COST_KIB
    assert int(time_cost) == config.ARGON2_TIME_COST
    assert int(parallelism) == config.ARGON2_PARALLELISM

    # Sal y hash: sin relleno "=" y con el tamaño configurado
    assert "=" not in salt_b64 and "=" not in hash_b64
    salt = _b64_decode_unpadded(salt_b64)
    stored_hash = _b64_decode_unpadded(hash_b64)
    assert len(salt) == config.PASSWORD_SALT_BYTES
    assert len(stored_hash) == config.ARGON2_HASH_LENGTH

    # El hash guardado es de verdad Argon2id(contraseña, sal, parámetros):
    # lo recalculamos de forma independiente con la librería.
    expected = hash_secret_raw(
        PASSWORD.encode("utf-8"), salt,
        time_cost=config.ARGON2_TIME_COST,
        memory_cost=config.ARGON2_MEMORY_COST_KIB,
        parallelism=config.ARGON2_PARALLELISM,
        hash_len=config.ARGON2_HASH_LENGTH,
        type=Type.ID,
    )
    assert stored_hash == expected

    # La contraseña nunca aparece en claro dentro de la cadena guardada
    assert PASSWORD not in phc


def test_correct_password_verifies() -> None:
    """La contraseña con la que se generó el hash se verifica como ``True``."""
    pytest.skip(TODO)


def test_salt_is_unique_per_user() -> None:
    """La MISMA contraseña hasheada dos veces produce cadenas PHC distintas
    (sales distintas). Comprobad además el TAMAÑO de la sal."""
    # Actuar: misma contraseña, dos veces (equivale a dos usuarios que la repiten)
    phc_1 = hash_password(PASSWORD)
    phc_2 = hash_password(PASSWORD)

    # Las cadenas completas son distintas...
    assert phc_1 != phc_2

    # ...porque las sales son distintas, y por tanto también los hashes.
    m1, m2 = PHC_PATTERN.match(phc_1), PHC_PATTERN.match(phc_2)
    assert m1 is not None and m2 is not None
    salt_1, hash_1 = m1.group(4), m1.group(5)
    salt_2, hash_2 = m2.group(4), m2.group(5)
    assert salt_1 != salt_2
    assert hash_1 != hash_2

    # Tamaño de la sal: lo configurado y, como mínimo, los 16 bytes del enunciado
    for salt_b64 in (salt_1, salt_2):
        assert len(_b64_decode_unpadded(salt_b64)) == config.PASSWORD_SALT_BYTES
    assert config.PASSWORD_SALT_BYTES >= 16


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
