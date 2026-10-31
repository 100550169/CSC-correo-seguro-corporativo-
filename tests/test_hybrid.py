"""
test_hybrid.py — Pruebas del cifrado híbrido y la integridad AEAD. [ESQUELETO: ALUMNOS]

Criterios de la rúbrica: "Cifrado y descifrado" (1,5) e
"Integridad/autenticación de mensajes" (1,0).

El enunciado pide explícitamente pruebas negativas de "modificación del
ciphertext/tag/MAC" y, cuando aplique, "reutilización o repetición de
mensajes". Escribid el cuerpo de cada prueba y borrad ``pytest.skip(...)``.

Pista: para alterar un bit de un campo ``bytes``::

    alterado = bytearray(original); alterado[0] ^= 0x01; bytes(alterado)
"""

from __future__ import annotations

import pytest

TODO = "TODO (alumnos): implementar esta prueba"


# ------------------------------------------------------------------- positivas
def test_encrypt_decrypt_roundtrip(crypto, sample_message) -> None:  # type: ignore[no-untyped-def]
    """Cifrar y descifrar devuelve exactamente el texto original."""
    pytest.skip(TODO)


def test_ciphertext_does_not_contain_plaintext(crypto, sample_message) -> None:  # type: ignore[no-untyped-def]
    """El ciphertext no contiene el texto claro."""
    pytest.skip(TODO)


def test_field_sizes(crypto, sample_message) -> None:  # type: ignore[no-untyped-def]
    """IV de 12 bytes, tag de 16 bytes y clave envuelta del tamaño del módulo RSA."""
    pytest.skip(TODO)


def test_nonce_never_repeats(crypto) -> None:  # type: ignore[no-untyped-def]
    """Cifrando muchas veces (p. ej. 1 000) nunca se repite el IV/nonce.
    Explicad en la memoria por qué la repetición es catastrófica en GCM."""
    pytest.skip(TODO)


def test_same_message_twice_gives_different_ciphertexts(crypto, sample_message) -> None:  # type: ignore[no-untyped-def]
    """Cifrar dos veces el mismo texto produce ciphertexts distintos
    (clave de sesión y nonce nuevos cada vez)."""
    pytest.skip(TODO)


def test_performance_5mb_under_150ms(crypto) -> None:  # type: ignore[no-untyped-def]
    """RNF de rendimiento: cifrar+descifrar un mensaje de ~5 MB en < 150 ms
    (medid con time.perf_counter; puede variar según el equipo)."""
    pytest.skip(TODO)


# ------------------------------------------------------------------- negativas
@pytest.mark.parametrize("field", ["ciphertext", "aead_tag", "iv", "encrypted_session_key"])
def test_tampered_field_raises_integrity_error(crypto, sample_message, field) -> None:  # type: ignore[no-untyped-def]
    """Cambiar UN bit de cualquiera de estos campos -> ``IntegrityError`` y
    NUNCA se devuelve texto claro."""
    pytest.skip(TODO)


def test_tampered_metadata_raises_integrity_error(crypto, sample_message) -> None:  # type: ignore[no-untyped-def]
    """Si los metadatos (AAD) usados al descifrar no son los mismos que al
    cifrar (p. ej. otro remitente o asunto) -> ``IntegrityError``."""
    pytest.skip(TODO)


def test_wrong_recipient_key_fails(crypto, sample_message) -> None:  # type: ignore[no-untyped-def]
    """Descifrar con la clave privada de OTRO usuario falla de forma controlada."""
    pytest.skip(TODO)


def test_malformed_lengths_rejected(crypto, sample_message) -> None:  # type: ignore[no-untyped-def]
    """Un IV de longitud incorrecta o un tag truncado -> ``MalformedPackageError``
    ANTES de usar la clave privada."""
    pytest.skip(TODO)


def test_replayed_message_rejected(storage) -> None:  # type: ignore[no-untyped-def]
    """Repetición: reenviar (volver a guardar) un paquete ya recibido se
    rechaza. Pista: ya hay una prueba parecida en test_storage.py; aquí podéis
    probarlo de extremo a extremo con un paquete REAL."""
    pytest.skip(TODO)
