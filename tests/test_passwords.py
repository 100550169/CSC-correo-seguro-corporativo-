"""
test_passwords.py — Pruebas de crypto/passwords.py.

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
from securemail.crypto.passwords import dummy_phc, hash_password, verify_password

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
    parámetros, sal y hash (se comprueba cada parte, no solo el prefijo)."""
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
    phc = hash_password(PASSWORD)
    assert verify_password(PASSWORD, phc) is True


def test_salt_is_unique_per_user() -> None:
    """La MISMA contraseña hasheada dos veces produce cadenas PHC distintas
    (sales distintas), y la sal tiene el TAMAÑO configurado."""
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
    phc = hash_password(PASSWORD)
    assert verify_password(PASSWORD[:-1] + "?", phc) is False  # cambia un solo carácter
    assert verify_password(PASSWORD.lower(), phc) is False
    assert verify_password("", phc) is False


def test_tampered_phc_rejected() -> None:
    """Si se altera la cadena PHC guardada (sal, hash o parámetros), la
    verificación falla de forma controlada (False o excepción propia), nunca
    con un error inesperado."""
    phc = hash_password(PASSWORD)
    _, algorithm, version, params, salt, digest = phc.split("$")

    def flip(text: str) -> str:
        return ("B" if text[0] == "A" else "A") + text[1:]

    tampered = [
        f"$argon2id${version}${params}${flip(salt)}${digest}",   # sal alterada
        f"$argon2id${version}${params}${salt}${flip(digest)}",   # hash alterado
        phc.replace("argon2id", "argon2i"),                      # otro algoritmo
        phc.replace("v=19", "v=16"),                             # otra versión
        phc.replace(f"t={config.ARGON2_TIME_COST}", "t=x"),      # parámetro no numérico
        phc.replace(f",p={config.ARGON2_PARALLELISM}", ""),      # falta un parámetro
        f"$argon2id${version}${params}${salt}",                  # faltan partes
        f"$argon2id${version}${params}${salt}${digest[:-4]}",    # hash truncado
        f"$argon2id${version}${params}$@@@@${digest}",           # base64 inválido
        "", "basura", "$", "$$$$$",
    ]
    for candidate in tampered:
        assert verify_password(PASSWORD, candidate) is False, candidate


def test_parameters_cannot_be_downgraded() -> None:
    """Una cadena PHC con parámetros MÁS DÉBILES que los configurados (p. ej.
    t=1, m=8) no se acepta (ataque de degradación de parámetros)."""
    # Un atacante con acceso a la BD sustituye la PHC por otra con parámetros
    # BARATOS pero con el hash CORRECTO de la contraseña: si se aceptara, los
    # intentos de fuerza bruta contra ese usuario costarían una fracción.
    salt = _b64_decode_unpadded(PHC_PATTERN.match(hash_password(PASSWORD)).group(4))
    for memory, time_cost in ((8, 1), (8192, 1), (config.ARGON2_MEMORY_COST_KIB // 2, config.ARGON2_TIME_COST),
                              (config.ARGON2_MEMORY_COST_KIB, config.ARGON2_TIME_COST - 1)):
        digest = hash_secret_raw(PASSWORD.encode(), salt, time_cost, memory, 1,
                                 config.ARGON2_HASH_LENGTH, Type.ID)
        weak = (f"$argon2id$v=19$m={memory},t={time_cost},p=1$"
                f"{base64.b64encode(salt).decode().rstrip('=')}${base64.b64encode(digest).decode().rstrip('=')}")
        assert verify_password(PASSWORD, weak) is False, weak


def test_excessive_parameters_rejected_without_hashing(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """Anti-DoS: una PHC con coste enorme (memoria, iteraciones o hilos por
    encima del techo) se rechaza SIN llegar a ejecutar Argon2."""
    from securemail.crypto import passwords as passwords_module

    salt, digest = PHC_PATTERN.match(hash_password(PASSWORD)).groups()[3:]

    def must_not_run(*args, **kwargs):  # type: ignore[no-untyped-def]
        raise AssertionError("se ejecutó Argon2 con parámetros fuera de rango")

    monkeypatch.setattr(passwords_module, "hash_secret_raw", must_not_run)
    m, t, p = config.ARGON2_MEMORY_COST_KIB, config.ARGON2_TIME_COST, config.ARGON2_PARALLELISM
    for memory, time_cost, parallelism in ((m * 64, t, p), (m, t * 100, p), (m, t, 64), (m, t, 0)):
        expensive = f"$argon2id$v=19$m={memory},t={time_cost},p={parallelism}${salt}${digest}"
        assert verify_password(PASSWORD, expensive) is False, expensive


def test_phc_with_prefix_rejected() -> None:
    """Texto antes del primer ``$`` hace la cadena inválida, aunque el resto sea correcto."""
    phc = hash_password(PASSWORD)
    assert verify_password(PASSWORD, "basura" + phc) is False


def test_dummy_phc_is_stable_and_never_verifies() -> None:
    """La PHC señuelo (usuarios inexistentes) es válida, siempre la MISMA (un
    solo Argon2 por login, sin diferencia de tiempo) y no verifica ninguna
    contraseña."""
    first = dummy_phc()
    assert dummy_phc() is first
    match = PHC_PATTERN.match(first)
    assert match is not None
    assert int(match.group(1)) == config.ARGON2_MEMORY_COST_KIB
    assert int(match.group(2)) == config.ARGON2_TIME_COST
    for candidate in (PASSWORD, "", "password"):
        assert verify_password(candidate, first) is False


def test_login_fails_safely_for_unknown_user(app) -> None:  # type: ignore[no-untyped-def]
    """``UserManager.authenticate_user`` con un usuario inexistente lanza
    ``AuthenticationError`` con el MISMO mensaje que con contraseña errónea."""
    from securemail.core.storage import Storage
    from securemail.core.user_manager import UserManager
    from securemail.crypto.exceptions import AuthenticationError

    manager = UserManager(Storage(app.config["DATABASE_PATH"]))
    manager.register_user("ana", PASSWORD)
    with pytest.raises(AuthenticationError) as wrong_password:
        manager.authenticate_user("ana", PASSWORD + "x", client_id="a")
    with pytest.raises(AuthenticationError) as unknown_user:
        manager.authenticate_user("noexiste", PASSWORD, client_id="b")
    # Mismo mensaje: no se revela si el usuario existe
    assert str(wrong_password.value) == str(unknown_user.value)
