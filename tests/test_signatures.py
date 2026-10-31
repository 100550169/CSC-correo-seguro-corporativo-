"""
test_signatures.py — Pruebas de la firma digital.            [ESQUELETO: ALUMNOS]

Criterio de la rúbrica: "Firma digital: generación, verificación y
tratamiento de errores" (1,5). La memoria pide literalmente: "Muestre una
prueba en la que una firma modificada o inválida sea correctamente rechazada".
Escribid el cuerpo de cada prueba y borrad ``pytest.skip(...)``.
"""

from __future__ import annotations

import pytest

TODO = "TODO (alumnos): implementar esta prueba"


# ------------------------------------------------------------------- positivas
def test_valid_signature_verifies(crypto, sample_message) -> None:  # type: ignore[no-untyped-def]
    """Firmar y verificar con el par correcto devuelve ``True``."""
    pytest.skip(TODO)


def test_end_to_end_send_and_open(app) -> None:  # type: ignore[no-untyped-def]
    """Flujo completo con MessageProcessor: registrar dos usuarios, enviar un
    correo y abrirlo -> estado "ok" y el cuerpo coincide."""
    pytest.skip(TODO)


# ------------------------------------------------------------------- negativas
def test_modified_signature_rejected(crypto, sample_message) -> None:  # type: ignore[no-untyped-def]
    """Cambiar un bit de la firma -> verificación fallida."""
    pytest.skip(TODO)


def test_modified_message_rejected(crypto, sample_message) -> None:  # type: ignore[no-untyped-def]
    """Verificar la firma contra un texto distinto del firmado -> fallida."""
    pytest.skip(TODO)


def test_wrong_public_key_rejected(crypto, sample_message) -> None:  # type: ignore[no-untyped-def]
    """Verificar con la clave pública de OTRO usuario (suplantación) -> fallida."""
    pytest.skip(TODO)


def test_signature_bound_to_recipient(crypto, sample_message) -> None:  # type: ignore[no-untyped-def]
    """Una firma hecha para el destinatario A no es válida si los metadatos
    dicen que el destinatario es B (reenvío subrepticio)."""
    pytest.skip(TODO)


def test_processor_blocks_invalid_signature(app) -> None:  # type: ignore[no-untyped-def]
    """Con ``open_secure_email(..., tamper_field="signature")`` el estado es
    "alert" y ``body`` es ``None`` (el texto NUNCA llega a la interfaz)."""
    pytest.skip(TODO)
