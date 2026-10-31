"""
session_keys.py — Custodia en memoria de las claves privadas desbloqueadas.

Problema que resuelve:
    Las claves privadas están cifradas en la base de datos y solo se pueden
    descifrar con la contraseña del usuario, que solo conocemos en el momento
    del login. Para no pedir la contraseña en cada correo, al hacer login se
    desbloquean las claves UNA vez y se guardan aquí, en la memoria del
    servidor, asociadas a la sesión. Se BORRAN al cerrar sesión o al caducar.

Por qué no se guardan en la cookie de sesión de Flask:
    La cookie de Flask está FIRMADA pero NO CIFRADA: su contenido viaja al
    navegador y se puede leer. Meter ahí una clave privada sería una fuga.
    La cookie solo contiene un identificador aleatorio (``vault_id``) que
    apunta a la entrada de este almacén.

Caducidad (corrección de la revisión de código):
    Si un empleado cierra el navegador sin pulsar "Salir", su sesión queda
    abandonada. Antes sus claves seguían descifradas en memoria hasta reiniciar
    el servidor. Ahora cada entrada caduca:
      * por INACTIVIDAD: ``config.SESSION_IDLE_SECONDS`` sin usarse;
      * por DURACIÓN MÁXIMA: ``config.SESSION_MAX_SECONDS`` desde el login.
    Las entradas caducadas se borran (y se sobrescriben con ``zeroize``) cada
    vez que se usa el almacén, sin necesidad de un hilo aparte.

Limitaciones (comentadlas en la memoria):
    * Si el servidor se reinicia, las claves se pierden y hay que volver a
      hacer login (es lo deseable).
    * Mientras la sesión está activa, las claves están en RAM.

Este fichero es CARCASA: ya está completo.
"""

from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass, field

from securemail import config
from securemail.core.audit import as_system, log_crypto, log_pending
from securemail.crypto import memory


@dataclass
class UnlockedKeys:
    """Claves privadas de un usuario, ya descifradas (en PEM, como bytearray)."""

    username: str
    enc_private_pem: bytearray   # para desenvolver claves de sesión (RSA-OAEP)
    sig_private_pem: bytearray   # para firmar (Ed25519)


@dataclass
class _VaultEntry:
    """Entrada interna: las claves y sus marcas de tiempo (reloj monotónico)."""

    keys: UnlockedKeys
    # lambda: se consulta el reloj al crear cada entrada (y las pruebas pueden
    # sustituir time.monotonic para simular el paso del tiempo).
    created: float = field(default_factory=lambda: time.monotonic())
    last_used: float = field(default_factory=lambda: time.monotonic())

    def expired(self, now: float, idle_seconds: float, max_seconds: float) -> bool:
        return now - self.last_used > idle_seconds or now - self.created > max_seconds


class KeyVault:
    """Almacén en memoria: ``vault_id`` (aleatorio) -> claves desbloqueadas."""

    def __init__(
        self,
        idle_seconds: float = config.SESSION_IDLE_SECONDS,
        max_seconds: float = config.SESSION_MAX_SECONDS,
    ) -> None:
        self._entries: dict[str, _VaultEntry] = {}
        self._lock = threading.Lock()
        self._idle_seconds = idle_seconds
        self._max_seconds = max_seconds

    def store(self, keys: UnlockedKeys) -> str:
        """Guarda las claves y devuelve un identificador impredecible.

        El identificador se genera con ``secrets`` (CSPRNG): si fuera
        predecible, otro usuario podría adivinarlo y usar estas claves.
        """
        self._purge_expired()
        vault_id = secrets.token_urlsafe(32)
        with self._lock:
            self._entries[vault_id] = _VaultEntry(keys)
        return vault_id

    def get(self, vault_id: str | None) -> UnlockedKeys | None:
        """Devuelve las claves si la entrada existe y no ha caducado.

        Cada uso renueva el plazo de inactividad.
        """
        self._purge_expired()
        if not vault_id:
            return None
        with self._lock:
            entry = self._entries.get(vault_id)
            if entry is None:
                return None
            entry.last_used = time.monotonic()
            return entry.keys

    def discard(self, vault_id: str | None) -> None:
        """Elimina las claves de la sesión y sobrescribe su contenido."""
        if not vault_id:
            return
        with self._lock:
            entry = self._entries.pop(vault_id, None)
        if entry is not None:
            self._wipe(entry.keys, reason="Claves privadas de la sesión borradas de memoria")

    def _purge_expired(self) -> None:
        """Borra (y sobrescribe) todas las entradas caducadas."""
        now = time.monotonic()
        with self._lock:
            expired_ids = [
                vid for vid, entry in self._entries.items()
                if entry.expired(now, self._idle_seconds, self._max_seconds)
            ]
            expired = [self._entries.pop(vid) for vid in expired_ids]
        # as_system(): estas sesiones son de OTROS usuarios; su borrado va al
        # fichero de auditoría pero no a la consola de quien hace la petición.
        with as_system():
            for entry in expired:
                self._wipe(entry.keys, reason="Sesión caducada: claves privadas borradas de memoria")

    @staticmethod
    def _wipe(keys: UnlockedKeys, reason: str) -> None:
        """Sobrescribe las claves con la función ``zeroize`` de los alumnos."""
        for buffer in (keys.enc_private_pem, keys.sig_private_pem):
            try:
                memory.zeroize(buffer)  # <- función que implementáis vosotros
            except NotImplementedError:
                log_pending("memory.zeroize")
                return
        log_crypto("CLAVES", reason, user=keys.username)
