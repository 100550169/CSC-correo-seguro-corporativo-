"""
storage.py — Persistencia en SQLite.

Guarda tres cosas:
    * users:    nombre, hash de contraseña (cadena PHC), claves PÚBLICAS y
                claves PRIVADAS **ya protegidas** (cifradas) por vuestro código.
    * messages: correos cifrados (``EncryptedPackage`` en JSON).

Principio importante: este módulo NUNCA recibe secretos en claro. Si alguna
vez os veis pasando aquí una contraseña o una clave privada sin proteger,
algo está mal en el diseño.

Seguridad básica que ya aplica la carcasa:
    * Consultas PARAMETRIZADAS (``?``) en todas las sentencias: evita la
      inyección SQL. Nunca concatenéis texto del usuario en una consulta.
    * ``msg_id`` es PRIMARY KEY: guardar dos veces el mismo mensaje falla, lo
      que sirve como primera defensa contra la repetición de mensajes.

Este fichero es CARCASA: ya está completo.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from securemail.core.models import EncryptedPackage

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username              TEXT PRIMARY KEY,
    password_phc          TEXT NOT NULL,   -- hash de contraseña en formato PHC
    enc_public_pem        BLOB NOT NULL,   -- clave pública para CIFRAR hacia este usuario
    sig_public_pem        BLOB NOT NULL,   -- clave pública para VERIFICAR sus firmas
    enc_private_protected BLOB NOT NULL,   -- clave privada de descifrado, PROTEGIDA
    sig_private_protected BLOB NOT NULL,   -- clave privada de firma, PROTEGIDA
    created_at            TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS messages (
    msg_id       TEXT PRIMARY KEY,         -- evita guardar dos veces el mismo mensaje
    sender       TEXT NOT NULL,
    recipient    TEXT NOT NULL,
    subject      TEXT NOT NULL,
    timestamp    TEXT NOT NULL,
    package_json TEXT NOT NULL,            -- EncryptedPackage serializado
    FOREIGN KEY (sender) REFERENCES users(username),
    FOREIGN KEY (recipient) REFERENCES users(username)
);

CREATE INDEX IF NOT EXISTS idx_messages_recipient ON messages(recipient);
"""

#: Columnas que forman un ``MessageSummary``. Definidas UNA vez para que las
#: tres consultas que listan correos no puedan desincronizarse.
_SUMMARY_SELECT = "SELECT msg_id, sender, recipient, subject, timestamp FROM messages "


@dataclass(frozen=True)
class UserRecord:
    """Fila de la tabla ``users``."""

    username: str
    password_phc: str
    enc_public_pem: bytes
    sig_public_pem: bytes
    enc_private_protected: bytes
    sig_private_protected: bytes
    created_at: str


@dataclass(frozen=True)
class MessageSummary:
    """Datos mínimos para listar un correo en la bandeja (sin descifrar)."""

    msg_id: str
    sender: str
    recipient: str
    subject: str
    timestamp: str


class Storage:
    """Acceso a la base de datos SQLite."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path
        db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.executescript(_SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        """Abre una conexión nueva (una por operación: simple y segura con hilos)."""
        conn = sqlite3.connect(self._db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    # ------------------------------------------------------------------ usuarios
    def user_exists(self, username: str) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone()
        return row is not None

    def add_user(
        self,
        username: str,
        password_phc: str,
        enc_public_pem: bytes,
        sig_public_pem: bytes,
        enc_private_protected: bytes,
        sig_private_protected: bytes,
    ) -> None:
        """Inserta un usuario nuevo.

        Raises:
            sqlite3.IntegrityError: si el usuario ya existe.
        """
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO users (username, password_phc, enc_public_pem, sig_public_pem, "
                "enc_private_protected, sig_private_protected, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    username,
                    password_phc,
                    enc_public_pem,
                    sig_public_pem,
                    enc_private_protected,
                    sig_private_protected,
                    datetime.now(timezone.utc).isoformat(timespec="seconds"),
                ),
            )

    def get_user(self, username: str) -> UserRecord | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if row is None:
            return None
        return UserRecord(**{key: row[key] for key in row.keys()})

    def list_usernames(self, exclude: str | None = None) -> list[str]:
        """Lista de empleados (directorio), opcionalmente sin incluir a uno."""
        with self._connect() as conn:
            rows = conn.execute("SELECT username FROM users ORDER BY username").fetchall()
        return [r["username"] for r in rows if r["username"] != exclude]

    def list_encryption_keys(self, exclude: str | None = None) -> dict[str, bytes]:
        """Directorio ``{usuario: clave pública de cifrado}`` en UNA consulta.

        Lo usa el redactor para listar destinatarios con su huella sin hacer
        una consulta por empleado.
        """
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT username, enc_public_pem FROM users ORDER BY username"
            ).fetchall()
        return {r["username"]: r["enc_public_pem"] for r in rows if r["username"] != exclude}

    # ------------------------------------------------------------------ mensajes
    def add_message(self, package: EncryptedPackage) -> None:
        """Guarda un correo cifrado.

        Raises:
            sqlite3.IntegrityError: si ya existe un mensaje con ese ``msg_id``
                (posible repetición) o si remitente/destinatario no existen.
        """
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO messages (msg_id, sender, recipient, subject, timestamp, package_json) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    package.msg_id,
                    package.sender,
                    package.recipient,
                    package.subject,
                    package.timestamp,
                    package.to_json(),
                ),
            )

    def _summaries(self, where: str, params: tuple[str, ...]) -> list[MessageSummary]:
        """Ejecuta ``_SUMMARY_SELECT + where`` y convierte las filas en resúmenes.

        ``where`` es SIEMPRE texto fijo del propio código (nunca del usuario);
        los valores van en ``params`` como parámetros ``?``.
        """
        with self._connect() as conn:
            rows = conn.execute(_SUMMARY_SELECT + where, params).fetchall()
        return [MessageSummary(**dict(r)) for r in rows]

    def list_inbox(self, username: str) -> list[MessageSummary]:
        """Correos recibidos por ``username``, del más reciente al más antiguo."""
        return self._summaries("WHERE recipient = ? ORDER BY timestamp DESC", (username,))

    def list_sent(self, username: str) -> list[MessageSummary]:
        """Correos enviados por ``username``."""
        return self._summaries("WHERE sender = ? ORDER BY timestamp DESC", (username,))

    def get_message_json(self, msg_id: str) -> str | None:
        """JSON del paquete cifrado, tal y como está en la BD."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT package_json FROM messages WHERE msg_id = ?", (msg_id,)
            ).fetchone()
        return None if row is None else str(row["package_json"])

    def get_message_summary(self, msg_id: str) -> MessageSummary | None:
        found = self._summaries("WHERE msg_id = ?", (msg_id,))
        return found[0] if found else None
