"""
audit.py — Canal de logs de auditoría criptográfica.

El enunciado recomienda "mostrar el resultado en un log o en un mensaje de
depuración, junto con el tipo de algoritmo y la longitud de clave utilizada",
pero "nunca claves, contraseñas u otros secretos".

Este módulo ofrece una única función pública que debéis usar desde
vuestro código criptográfico::

    from securemail.core.audit import log_crypto

    log_crypto("CIFRADO", "Mensaje cifrado",
               algorithm="AES-256-GCM", key_bits=256,
               iv_hex=nonce.hex(), tag_hex=tag.hex()[:16] + "...")

Cada entrada va a dos sitios:
    1. El fichero ``logs/audit.log`` (persistente, para la memoria/defensa).
    2. Un buffer en memoria que la consola de la interfaz web consulta cada
       segundo (``/api/logs``).

AISLAMIENTO ENTRE USUARIOS (corrección de la revisión de código)
    Cada entrada se etiqueta con el "actor": el identificador aleatorio de la
    consola del navegador que hizo la petición (lo fija ``web/routes.py`` al
    empezar cada petición con ``set_actor``). La consola web SOLO recibe las
    entradas de su propio actor, de modo que un empleado (o un invitado del
    modo maqueta) no puede ver la actividad de los demás: quién escribe a
    quién, qué cuentas existen, intentos de login fallidos... El fichero
    ``audit.log`` sí contiene todo, porque es el registro del administrador.

PROTECCIÓN CONTRA FUGAS
    ``log_crypto`` solo acepta campos de una LISTA BLANCA (``ALLOWED_FIELDS``).
    Si intentáis registrar un campo que no está en la lista (por ejemplo
    ``password=...`` o ``private_key=...``) se lanza ``ValueError``: así un
    despiste no acaba escribiendo un secreto en disco. Si necesitáis un campo
    nuevo y NO es secreto, añadidlo a la lista blanca de forma consciente.

Este fichero es CARCASA: ya está completo.
"""

from __future__ import annotations

import itertools
import logging
import threading
from collections import deque
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime
from typing import Any

from securemail import config

# -----------------------------------------------------------------------------
# Campos que SÍ se pueden registrar (información pública o de depuración).
# -----------------------------------------------------------------------------
ALLOWED_FIELDS: frozenset[str] = frozenset(
    {
        "user",            # nombre de usuario (no es secreto)
        "peer",            # el otro extremo (destinatario o remitente)
        "msg_id",          # identificador del mensaje
        "algorithm",       # p. ej. "AES-256-GCM", "RSA-OAEP-SHA256", "Ed25519"
        "mode",            # modo de operación
        "key_bits",        # tamaño de clave en bits
        "hash",            # función hash usada (SHA-256, ...)
        "kdf",             # KDF usada y sus parámetros públicos
        "kdf_params",      # p. ej. "m=65536,t=3,p=4"
        "salt_bytes",      # TAMAÑO de la sal (la sal en sí no es secreta, pero no hace falta)
        "iv_hex",          # el IV/nonce NO es secreto: se puede mostrar en hex
        "tag_hex",         # la etiqueta AEAD tampoco es secreta (mejor truncada)
        "fingerprint",     # huella SHA-256 de una clave PÚBLICA
        "signature_hex",   # la firma es pública (mejor truncada)
        "size_bytes",      # tamaño de datos procesados
        "elapsed_ms",      # tiempo de la operación (requisito de rendimiento)
        "result",          # resultado booleano o texto ("OK", "FALLO")
        "reason",          # motivo de un fallo (sin secretos)
        "function",        # función pendiente de implementar
    }
)

# Palabras que delatan un posible secreto. Aunque un campo esté permitido,
# si su VALOR parece contener una clave PEM privada, se bloquea.
_FORBIDDEN_VALUE_MARKERS: tuple[str, ...] = ("PRIVATE KEY",)

# Nivel por categoría, para colorear la consola web.
_LEVEL_BY_CATEGORY: dict[str, str] = {
    "ALERTA": "error",
    "PENDIENTE": "warning",
}

_lock = threading.Lock()
_sequence = itertools.count(1)
_buffer: deque[dict[str, Any]] = deque(maxlen=config.AUDIT_BUFFER_SIZE)
_file_logger: logging.Logger | None = None

#: Actor de la petición en curso. Un ContextVar es como una variable global
#: pero independiente para cada petición/hilo: dos usuarios a la vez no se
#: pisan el valor.
_current_actor: ContextVar[str | None] = ContextVar("audit_actor", default=None)


def set_actor(actor: str | None) -> None:
    """Fija a quién pertenecen las entradas que se registren en esta petición."""
    _current_actor.set(actor)


@contextmanager
def as_system() -> Iterator[None]:
    """Registra las entradas del bloque SIN actor (solo van al fichero).

    Se usa para tareas internas que ocurren "de paso" durante la petición de
    otro usuario (p. ej. borrar sesiones caducadas de terceros): sin esto,
    ese usuario vería en su consola actividad ajena.
    """
    token = _current_actor.set(None)
    try:
        yield
    finally:
        _current_actor.reset(token)


def _get_file_logger() -> logging.Logger:
    """Crea (una sola vez) el logger que escribe en ``logs/audit.log``."""
    global _file_logger
    if _file_logger is None:
        config.LOG_DIR.mkdir(parents=True, exist_ok=True)
        logger = logging.getLogger("securemail.audit")
        logger.setLevel(logging.INFO)
        logger.propagate = False  # no duplicar en la consola de Flask
        handler = logging.FileHandler(config.AUDIT_LOG_PATH, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
        _file_logger = logger
    return _file_logger


def _validate_fields(fields: dict[str, Any]) -> None:
    """Comprueba la lista blanca y bloquea valores con aspecto de secreto."""
    unknown = set(fields) - ALLOWED_FIELDS
    if unknown:
        raise ValueError(
            f"Campo(s) de log no permitido(s): {sorted(unknown)}. "
            "Si NO son secretos, añadidlos a ALLOWED_FIELDS en core/audit.py."
        )
    for name, value in fields.items():
        text = str(value)
        if any(marker in text for marker in _FORBIDDEN_VALUE_MARKERS):
            raise ValueError(f"El campo de log '{name}' parece contener una clave privada.")


def log_crypto(category: str, message: str, **fields: Any) -> None:
    """Registra una operación de seguridad en el fichero y en la consola web.

    Args:
        category: Etiqueta corta en mayúsculas: "AUTH", "CLAVES", "CIFRADO",
            "DESCIFRADO", "FIRMA", "VERIFICACION", "ALERTA", "PENDIENTE"...
        message: Descripción legible de lo ocurrido (sin secretos).
        **fields: Parámetros técnicos; solo los de ``ALLOWED_FIELDS``.

    Raises:
        ValueError: si se intenta registrar un campo no permitido.
    """
    _validate_fields(fields)
    now = datetime.now()
    details = " ".join(f"{k}={v}" for k, v in fields.items())
    line = f"[LOG {now:%H:%M:%S}] [{category}] {message}" + (f" | {details}" if details else "")

    entry = {
        "seq": next(_sequence),
        "time": now.strftime("%H:%M:%S"),
        "category": category,
        "level": _LEVEL_BY_CATEGORY.get(category, "info"),
        "message": message,
        "fields": {k: str(v) for k, v in fields.items()},
        "line": line,
    }
    with _lock:
        # El actor se guarda aparte y NO se envía al navegador (ver get_entries_after).
        _buffer.append({**entry, "_actor": _current_actor.get()})
    _get_file_logger().info(line)


def log_pending(function_name: str) -> None:
    """Atajo para registrar que una función criptográfica aún no existe."""
    log_crypto(
        "PENDIENTE",
        "Función criptográfica pendiente de implementar",
        function=function_name,
    )


def get_entries_after(seq: int, actor: str | None) -> list[dict[str, Any]]:
    """Entradas de ``actor`` con número de secuencia mayor que ``seq``.

    La consola web llama a esto periódicamente pasando la última ``seq`` que
    ya mostró, para recibir solo las líneas nuevas. Si ``actor`` es ``None``
    no se devuelve nada (nunca se mezclan entradas de distintos usuarios).
    """
    if actor is None:
        return []
    with _lock:
        return [
            {k: v for k, v in entry.items() if k != "_actor"}
            for entry in _buffer
            if entry["seq"] > seq and entry["_actor"] == actor
        ]
