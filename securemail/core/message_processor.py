"""
message_processor.py — Orquestador del envío y la recepción de correos.

Es la clase ``MessageProcessor`` del esqueleto de vuestra especificación.
NO hace criptografía: decide el ORDEN de las operaciones, valida entradas,
comprueba permisos y traduce las excepciones criptográficas a un estado que
la interfaz sabe pintar (insignia verde / roja / gris).

ORDEN DE ENVÍO (send_secure_email)
    1. Validar destinatario, asunto y tamaño del cuerpo.
    2. Construir los metadatos (id único, remitente, destinatario, asunto,
       fecha, algoritmos) y su codificación canónica (AAD).
    3. crypto.sign_message(cuerpo, AAD, clave_privada_firma)          [alumnos]
    4. crypto.encrypt_hybrid_message(cuerpo, clave_pública_dest, AAD) [alumnos]
    5. Guardar el paquete cifrado en la BD.

ORDEN DE RECEPCIÓN (receive_secure_email)
    1. Parsear y validar la ESTRUCTURA del paquete.
    2. crypto.decrypt_hybrid_message(...) -> verifica el TAG AEAD antes de
       entregar ningún texto claro (Cryptographic Doom Principle) [alumnos]
    3. crypto.verify_signature(...) sobre el texto recuperado     [alumnos]
    4. Solo si TODO es correcto se devuelve el cuerpo.

Es el orden del esqueleto de vuestra especificación. En GUIA_IMPLEMENTACION.md
se propone una MEJORA (firma externa sobre el paquete cifrado, verificada
ANTES de usar la clave privada) que podéis implementar y defender.

Este fichero es CARCASA: ya está completo.
"""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone

from securemail import config
from securemail.core.audit import log_crypto, log_pending
from securemail.core.models import EncryptedPackage, SecurityStatus
from securemail.core.storage import Storage
from securemail.crypto.exceptions import (
    IntegrityError,
    MalformedPackageError,
    SignatureError,
)
from securemail.crypto.service import CryptoService

#: Campos que la simulación MITM puede alterar, con su descripción para la UI.
TAMPER_TARGETS: dict[str, str] = {
    "ciphertext": "Cambiar 1 bit del texto cifrado",
    "aead_tag": "Cambiar 1 bit de la etiqueta AEAD",
    "iv": "Cambiar 1 bit del IV/nonce",
    "encrypted_session_key": "Cambiar 1 bit de la clave de sesión envuelta",
    "signature": "Cambiar 1 bit de la firma digital",
    "subject": "Modificar el asunto (metadato no cifrado)",
    "sender": "Suplantar al remitente (metadato no cifrado)",
}


class MessageProcessor:
    """Orquestador del flujo de mensajería seguro entre empleados."""

    def __init__(self, crypto_service: CryptoService, storage: Storage) -> None:
        self.crypto_service = crypto_service
        self._storage = storage

    # =========================================================================
    # ENVÍO
    # =========================================================================
    def send_secure_email(
        self,
        sender: str,
        recipient: str,
        subject: str,
        body: str,
        sender_sig_private_pem: bytearray,
    ) -> EncryptedPackage:
        """Firma, cifra y guarda un correo.

        Raises:
            ValueError: entradas no válidas (destinatario, asunto, tamaño).
            NotImplementedError: falta alguna función criptográfica.
        """
        # --- 1. Validación de entradas (antes de cualquier operación costosa) ---
        subject = subject.strip()
        if not subject or len(subject) > config.MAX_SUBJECT_CHARS:
            raise ValueError(f"El asunto es obligatorio y como máximo de {config.MAX_SUBJECT_CHARS} caracteres.")
        if not body:
            raise ValueError("El cuerpo del mensaje no puede estar vacío.")
        if len(body.encode("utf-8")) > config.MAX_BODY_BYTES:
            raise ValueError("El mensaje supera el tamaño máximo permitido (5 MB).")
        recipient_record = self._storage.get_user(recipient)
        if recipient_record is None:
            raise ValueError("El destinatario no existe.")

        log_crypto("CIFRADO", "Iniciando empaquetado seguro", user=sender, peer=recipient)

        # --- 2. Metadatos y su forma canónica (AAD) ---
        # uuid4 sale del generador aleatorio del sistema operativo: dos
        # mensajes no tendrán el mismo id (útil para detectar repeticiones).
        package = EncryptedPackage(
            msg_id=str(uuid.uuid4()),
            sender=sender,
            recipient=recipient,
            subject=subject,
            timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            algorithm_info=self.crypto_service.algorithm_info,
        )
        associated_data = package.canonical_metadata()

        started = time.perf_counter()
        # --- 3. Firma digital del remitente (ALUMNOS) ---
        signature = self.crypto_service.sign_message(body, associated_data, sender_sig_private_pem)

        # --- 4. Cifrado híbrido para el destinatario (ALUMNOS) ---
        parts = self.crypto_service.encrypt_hybrid_message(
            body, recipient_record.enc_public_pem, associated_data
        )
        elapsed_ms = (time.perf_counter() - started) * 1000

        expected = {"ciphertext", "encrypted_session_key", "iv", "aead_tag"}
        if set(parts) != expected:
            raise ValueError(f"encrypt_hybrid_message debe devolver exactamente las claves {sorted(expected)}")
        package.ciphertext = parts["ciphertext"]
        package.encrypted_session_key = parts["encrypted_session_key"]
        package.iv = parts["iv"]
        package.aead_tag = parts["aead_tag"]
        package.signature = signature

        # --- 5. Persistencia ---
        self._storage.add_message(package)
        log_crypto(
            "CIFRADO",
            "Correo firmado, cifrado y guardado",
            msg_id=package.msg_id,
            algorithm=package.algorithm_info,
            size_bytes=len(package.ciphertext),
            elapsed_ms=f"{elapsed_ms:.1f}",
        )
        return package

    # =========================================================================
    # RECEPCIÓN
    # =========================================================================
    def receive_secure_email(
        self,
        package: EncryptedPackage,
        recipient_enc_private_pem: bytearray,
        sender_sig_public_pem: bytes,
    ) -> str:
        """Descifra y verifica un paquete. Lanza excepción ante CUALQUIER fallo.

        Raises:
            MalformedPackageError, IntegrityError, SignatureError,
            NotImplementedError.
        """
        log_crypto("DESCIFRADO", "Procesando correo recibido", msg_id=package.msg_id, peer=package.sender)
        associated_data = package.canonical_metadata()
        started = time.perf_counter()

        # --- 1+2. Integridad AEAD y descifrado (ALUMNOS) ---
        plain_body = self.crypto_service.decrypt_hybrid_message(
            package, recipient_enc_private_pem, associated_data
        )

        # --- 3. Firma digital del remitente (ALUMNOS) ---
        is_valid = self.crypto_service.verify_signature(
            plain_body, associated_data, package.signature, sender_sig_public_pem
        )
        elapsed_ms = (time.perf_counter() - started) * 1000
        if not is_valid:
            # Importante: aunque el texto ya esté descifrado, NO se devuelve.
            raise SignatureError("Firma digital no válida. Posible suplantación de identidad.")

        log_crypto("VERIFICACION", "Correo íntegro y firma válida", msg_id=package.msg_id,
                   result="OK", elapsed_ms=f"{elapsed_ms:.1f}")
        return plain_body

    def open_secure_email(
        self,
        msg_id: str,
        username: str,
        recipient_enc_private_pem: bytearray,
        tamper_field: str | None = None,
    ) -> SecurityStatus:
        """Abre un correo para el visor y devuelve su estado de seguridad.

        Nunca lanza excepciones criptográficas: las convierte en un
        ``SecurityStatus`` (verde / rojo / gris).

        Args:
            msg_id: Identificador del correo.
            username: Usuario que intenta abrirlo (debe ser el destinatario).
            recipient_enc_private_pem: Su clave privada de cifrado.
            tamper_field: Si se indica, se ALTERA una COPIA en memoria del
                paquete antes de procesarla (simulación de ataque MITM para la
                demostración). La copia guardada en la BD no se modifica.

        Raises:
            PermissionError: si el usuario no es el destinatario.
            LookupError: si el correo no existe.
        """
        raw = self._storage.get_message_json(msg_id)
        if raw is None:
            raise LookupError("El correo no existe.")

        # Autorización: solo el destinatario puede abrirlo.
        summary = self._storage.get_message_summary(msg_id)
        if summary is None or summary.recipient != username:
            raise PermissionError("No tienes permiso para abrir este correo.")

        try:
            package = EncryptedPackage.from_json(raw)
            if tamper_field:
                _tamper(package, tamper_field)
                log_crypto("ALERTA", "SIMULACIÓN: paquete alterado en tránsito",
                           msg_id=msg_id, reason=TAMPER_TARGETS.get(tamper_field, tamper_field))

            sender_record = self._storage.get_user(package.sender)
            if sender_record is None:
                raise SignatureError("El remitente no existe en el directorio: no se puede verificar la firma.")

            body = self.receive_secure_email(package, recipient_enc_private_pem, sender_record.sig_public_pem)
            return SecurityStatus(
                state="ok",
                integrity_label="VERIFICADA",
                signature_label="VÁLIDA. Remitente confirmado",
                body=body,
                details={"Algoritmos": package.algorithm_info},
            )

        except NotImplementedError as exc:
            log_pending(str(exc))
            return SecurityStatus(
                state="pending",
                integrity_label="SIN VERIFICAR",
                signature_label="SIN VERIFICAR",
                pending_function=str(exc),
            )
        except (MalformedPackageError, IntegrityError) as exc:
            return self._alert("Violación de Integridad Detectada", exc, msg_id,
                               integrity="FALLO", signature="NO EVALUADA")
        except SignatureError as exc:
            return self._alert("Firma Digital Inválida", exc, msg_id,
                               integrity="NO EVALUADA", signature="INVÁLIDA")

    @staticmethod
    def _alert(title: str, exc: Exception, msg_id: str, integrity: str, signature: str) -> SecurityStatus:
        """Registra la alerta (RF-05) y construye el estado de BLOQUEO."""
        log_crypto("ALERTA", f"Mensaje rechazado: {title}", msg_id=msg_id,
                   reason=type(exc).__name__, result="BLOQUEADO")
        return SecurityStatus(
            state="alert",
            integrity_label=integrity,
            signature_label=signature,
            error_title=f"Error Criptográfico: {title}",
            error_detail=str(exc) or type(exc).__name__,
        )


def _tamper(package: EncryptedPackage, field_name: str) -> None:
    """Altera un campo del paquete en memoria (solo para la demostración MITM).

    * Campos binarios: invierte el bit menos significativo del primer byte.
    * Campos de texto: añade un sufijo visible.
    """
    if field_name not in TAMPER_TARGETS:
        raise ValueError("Campo de manipulación no válido.")
    value = getattr(package, field_name)
    if isinstance(value, bytes):
        if not value:
            return  # nada que alterar (p. ej. función aún no implementada)
        altered = bytearray(value)
        altered[0] ^= 0x01
        setattr(package, field_name, bytes(altered))
    else:
        setattr(package, field_name, value + " [ALTERADO]")
