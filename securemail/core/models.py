"""
models.py — Estructuras de datos que viajan entre capas.

Aquí NO hay criptografía: solo se define QUÉ campos tiene un correo cifrado
y cómo se convierte a/desde JSON para guardarlo en la base de datos.

``EncryptedPackage`` reproduce los campos del esqueleto de la especificación
(ciphertext, encrypted_session_key, iv, aead_tag, signature, algorithm_info,
sender, recipient) y añade identificador, fecha y asunto.

Decisión de diseño a justificar en la memoria:
    El ASUNTO va en los metadatos (no cifrado) para poder listarlo en la
    bandeja sin descifrar. Eso implica que es VISIBLE para quien acceda a la
    base de datos, aunque si lo usáis como datos asociados (AAD) del AES-GCM
    no se podrá MODIFICAR sin que se detecte. Si queréis confidencialidad
    también del asunto, tendríais que moverlo dentro del contenido cifrado.

Este fichero es CARCASA: ya está completo.
"""

from __future__ import annotations

import base64
import binascii
import json
from dataclasses import dataclass, field
from typing import Any

from securemail.crypto.exceptions import MalformedPackageError

# Campos binarios (bytes) que se codifican en base64 al pasar a JSON.
_BINARY_FIELDS: tuple[str, ...] = (
    "ciphertext",
    "encrypted_session_key",
    "iv",
    "aead_tag",
    "signature",
)

# Campos de texto que forman los METADATOS del mensaje.
_METADATA_FIELDS: tuple[str, ...] = (
    "msg_id",
    "sender",
    "recipient",
    "subject",
    "timestamp",
    "algorithm_info",
)


@dataclass
class EncryptedPackage:
    """Un correo tal y como se guarda y se "transmite": todo cifrado/firmado.

    Atributos de metadatos (texto, no secretos):
        msg_id: Identificador único (lo genera la carcasa). Sirve también para
            detectar repeticiones (la BD no admite dos mensajes con el mismo id).
        sender / recipient: Nombres de usuario de remitente y destinatario.
        subject: Asunto (ver la nota de diseño del módulo).
        timestamp: Fecha ISO 8601 en UTC.
        algorithm_info: Texto descriptivo de los algoritmos usados, lo rellena
            vuestro CryptoService (p. ej. "AES-256-GCM / RSA-OAEP-4096 / Ed25519").

    Atributos binarios (los rellena vuestro CryptoService):
        ciphertext: Cuerpo cifrado.
        encrypted_session_key: Clave simétrica de sesión, cifrada ("envuelta")
            con la clave pública del destinatario.
        iv: Nonce/IV usado en el cifrado simétrico.
        aead_tag: Etiqueta de autenticación del modo AEAD.
        signature: Firma digital del remitente.
    """

    msg_id: str
    sender: str
    recipient: str
    subject: str
    timestamp: str
    algorithm_info: str = ""
    ciphertext: bytes = b""
    encrypted_session_key: bytes = b""
    iv: bytes = b""
    aead_tag: bytes = b""
    signature: bytes = b""

    # ------------------------------------------------------------------ helpers
    def metadata(self) -> dict[str, str]:
        """Devuelve solo los metadatos (sin los campos binarios)."""
        return {name: getattr(self, name) for name in _METADATA_FIELDS}

    def canonical_metadata(self) -> bytes:
        """Codificación DETERMINISTA de los metadatos, en bytes.

        "Determinista" significa que los mismos metadatos producen SIEMPRE los
        mismos bytes (claves ordenadas, sin espacios, UTF-8). Es lo que
        necesitáis si queréis autenticar los metadatos, por ejemplo usándolos
        como datos asociados (AAD) de AES-GCM o incluyéndolos en lo que se
        firma: emisor y receptor deben calcular exactamente los mismos bytes.

        Ojo: ``algorithm_info`` forma parte de los metadatos, así que debe
        estar ya rellenado ANTES de calcular esto si lo vais a autenticar.
        """
        return json.dumps(self.metadata(), sort_keys=True, separators=(",", ":")).encode("utf-8")

    # ------------------------------------------------------------- (de)serializar
    def to_json(self) -> str:
        """Convierte el paquete a JSON (bytes -> base64) para guardarlo."""
        data: dict[str, Any] = self.metadata()
        for name in _BINARY_FIELDS:
            data[name] = base64.b64encode(getattr(self, name)).decode("ascii")
        return json.dumps(data, sort_keys=True)

    @classmethod
    def from_json(cls, raw: str) -> "EncryptedPackage":
        """Reconstruye un paquete desde JSON, validando su ESTRUCTURA.

        Solo comprueba que estén todos los campos y que el base64 sea válido.
        Las comprobaciones de LONGITUD (p. ej. que el nonce mida lo que debe)
        dependen de vuestros parámetros y os corresponden a vosotros en
        ``CryptoService.decrypt_hybrid_message``.

        Raises:
            MalformedPackageError: si el JSON no tiene la forma esperada.
        """
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise MalformedPackageError("El paquete no es JSON válido.") from exc
        if not isinstance(data, dict):
            raise MalformedPackageError("El paquete debe ser un objeto JSON.")

        missing = [n for n in (*_METADATA_FIELDS, *_BINARY_FIELDS) if n not in data]
        if missing:
            raise MalformedPackageError(f"Faltan campos en el paquete: {missing}")

        kwargs: dict[str, Any] = {}
        for name in _METADATA_FIELDS:
            if not isinstance(data[name], str):
                raise MalformedPackageError(f"El campo '{name}' debe ser texto.")
            kwargs[name] = data[name]
        for name in _BINARY_FIELDS:
            try:
                kwargs[name] = base64.b64decode(data[name], validate=True)
            except (binascii.Error, TypeError, ValueError) as exc:
                raise MalformedPackageError(f"El campo '{name}' no es base64 válido.") from exc
        return cls(**kwargs)


@dataclass
class SecurityStatus:
    """Resultado de procesar un correo recibido, para pintar el visor.

    ``state`` puede ser:
        * "ok"       -> etiqueta y firma verificadas: insignia VERDE.
        * "alert"    -> fallo de integridad/firma: insignia ROJA y bloqueo.
        * "pending"  -> falta implementar alguna función: insignia GRIS.
    """

    state: str
    integrity_label: str
    signature_label: str
    body: str | None = None
    error_title: str | None = None
    error_detail: str | None = None
    pending_function: str | None = None
    details: dict[str, str] = field(default_factory=dict)
