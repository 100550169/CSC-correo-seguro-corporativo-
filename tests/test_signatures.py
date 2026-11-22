"""
test_signatures.py — Pruebas de la firma digital.

Criterio de la rúbrica: "Firma digital: generación, verificación y
tratamiento de errores" (1,5). La memoria pide literalmente: "Muestre una
prueba en la que una firma modificada o inválida sea correctamente rechazada".
"""

from __future__ import annotations

import pytest

from securemail.core.message_processor import MessageProcessor
from securemail.core.user_manager import UserManager

PASSWORD = "Contrasena-Firma-2026!"
AAD = b'{"recipient":"luis","sender":"ana"}'


@pytest.fixture
def two_users(storage):  # type: ignore[no-untyped-def]
    """Registra a ``ana`` y ``luis`` y devuelve sus claves ya desbloqueadas."""
    manager = UserManager(storage)
    manager.register_user("ana", PASSWORD)
    manager.register_user("luis", PASSWORD)
    return manager.authenticate_user("ana", PASSWORD), manager.authenticate_user("luis", PASSWORD)


# ------------------------------------------------------------------- positivas
def test_valid_signature_verifies(crypto, sig_keys, sample_message) -> None:  # type: ignore[no-untyped-def]
    """Firmar y verificar con el par correcto devuelve ``True``."""
    signature = crypto.sign_message(sample_message, AAD, bytearray(sig_keys[0]))
    assert len(signature) == 64  # Ed25519
    assert crypto.verify_signature(sample_message, AAD, signature, sig_keys[1]) is True


def test_end_to_end_send_and_open(storage, crypto, two_users, sample_message) -> None:  # type: ignore[no-untyped-def]
    """Flujo completo con MessageProcessor: registrar dos usuarios, enviar un
    correo y abrirlo -> estado "ok" y el cuerpo coincide."""
    ana, luis = two_users
    processor = MessageProcessor(crypto, storage)
    package = processor.send_secure_email("ana", "luis", "Balances", sample_message, ana.sig_private_pem)
    status = processor.open_secure_email(package.msg_id, "luis", luis.enc_private_pem)
    assert status.state == "ok"
    assert status.body == sample_message


# ------------------------------------------------------------------- negativas
def test_modified_signature_rejected(crypto, sig_keys, sample_message) -> None:  # type: ignore[no-untyped-def]
    """Cambiar un bit de la firma -> verificación fallida (en cada posición probada)."""
    signature = crypto.sign_message(sample_message, AAD, bytearray(sig_keys[0]))
    for position in (0, 31, 63):
        changed = bytearray(signature)
        changed[position] ^= 0x01
        assert crypto.verify_signature(sample_message, AAD, bytes(changed), sig_keys[1]) is False
    # Una firma truncada o vacía tampoco se acepta (y no lanza excepciones)
    assert crypto.verify_signature(sample_message, AAD, signature[:-1], sig_keys[1]) is False
    assert crypto.verify_signature(sample_message, AAD, b"", sig_keys[1]) is False


def test_modified_message_rejected(crypto, sig_keys, sample_message) -> None:  # type: ignore[no-untyped-def]
    """Verificar la firma contra un texto distinto del firmado -> fallida."""
    signature = crypto.sign_message(sample_message, AAD, bytearray(sig_keys[0]))
    assert crypto.verify_signature(sample_message + "!", AAD, signature, sig_keys[1]) is False


def test_wrong_public_key_rejected(crypto, sig_keys, other_sig_keys, sample_message) -> None:  # type: ignore[no-untyped-def]
    """Verificar con la clave pública de OTRO usuario (suplantación) -> fallida."""
    signature = crypto.sign_message(sample_message, AAD, bytearray(sig_keys[0]))
    assert crypto.verify_signature(sample_message, AAD, signature, other_sig_keys[1]) is False


def test_signature_bound_to_recipient(crypto, sig_keys, sample_message) -> None:  # type: ignore[no-untyped-def]
    """Una firma hecha para el destinatario A no es válida si los metadatos
    dicen que el destinatario es B (reenvío subrepticio)."""
    for_luis = b'{"recipient":"luis","sender":"ana"}'
    for_eva = b'{"recipient":"eva","sender":"ana"}'
    signature = crypto.sign_message(sample_message, for_luis, bytearray(sig_keys[0]))
    assert crypto.verify_signature(sample_message, for_luis, signature, sig_keys[1]) is True
    assert crypto.verify_signature(sample_message, for_eva, signature, sig_keys[1]) is False


def test_encryption_key_cannot_sign_or_verify(crypto, enc_keys, sig_keys, sample_message) -> None:  # type: ignore[no-untyped-def]
    """Separación de usos: la clave RSA de cifrado no firma ni verifica."""
    with pytest.raises(ValueError):
        crypto.sign_message(sample_message, AAD, bytearray(enc_keys[0]))
    signature = crypto.sign_message(sample_message, AAD, bytearray(sig_keys[0]))
    assert crypto.verify_signature(sample_message, AAD, signature, enc_keys[1]) is False
    assert crypto.verify_signature(sample_message, AAD, signature, b"no es un PEM") is False


def test_processor_blocks_invalid_signature(storage, crypto, two_users, sample_message) -> None:  # type: ignore[no-untyped-def]
    """Con ``open_secure_email(..., tamper_field="signature")`` el estado es
    "alert" y ``body`` es ``None`` (el texto NUNCA llega a la interfaz)."""
    ana, luis = two_users
    processor = MessageProcessor(crypto, storage)
    package = processor.send_secure_email("ana", "luis", "Balances", sample_message, ana.sig_private_pem)
    status = processor.open_secure_email(package.msg_id, "luis", luis.enc_private_pem, tamper_field="signature")
    assert status.state == "alert"
    assert status.body is None
    assert status.signature_label == "INVÁLIDA"
