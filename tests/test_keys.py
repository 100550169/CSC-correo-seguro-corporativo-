"""
test_keys.py — Pruebas de crypto/keys.py.                    [ESQUELETO: ALUMNOS]

Criterio de la rúbrica: "Generación, almacenamiento y gestión de
claves/IVs/nonces" (2 puntos). Escribid el cuerpo de cada prueba y borrad
``pytest.skip(...)``.
"""

from __future__ import annotations

import pytest

TODO = "TODO (alumnos): implementar esta prueba"


# ------------------------------------------------------------------- positivas
def test_encryption_keypair_has_expected_size() -> None:
    """El par de cifrado se genera con el algoritmo y tamaño elegidos (cargad
    el PEM y comprobad el tamaño del módulo)."""
    pytest.skip(TODO)


def test_signing_keypair_is_ed25519() -> None:
    """El par de firma es del tipo elegido."""
    pytest.skip(TODO)


def test_pem_formats() -> None:
    """La privada está en PKCS#8 y la pública en SubjectPublicKeyInfo
    (pista: revisad las cabeceras ``-----BEGIN ...-----``)."""
    pytest.skip(TODO)


def test_protect_unprotect_roundtrip() -> None:
    """Proteger y desproteger con la misma contraseña devuelve la clave original."""
    pytest.skip(TODO)


# ------------------------------------------------------------------- negativas
def test_protected_key_is_not_plaintext() -> None:
    """Los bytes protegidos NO contienen el PEM en claro ni la cabecera
    ``PRIVATE KEY`` sin cifrar."""
    pytest.skip(TODO)


def test_unprotect_with_wrong_password_fails() -> None:
    """Desproteger con otra contraseña lanza ``KeyProtectionError``."""
    pytest.skip(TODO)


def test_unprotect_tampered_blob_fails() -> None:
    """Cambiar un bit de la clave protegida lanza ``KeyProtectionError``."""
    pytest.skip(TODO)


def test_weak_public_key_rejected() -> None:
    """``validate_public_key_pem`` rechaza una clave RSA de 1024 bits."""
    pytest.skip(TODO)


def test_database_contains_no_plaintext_private_keys(client, storage) -> None:  # type: ignore[no-untyped-def]
    """Tras registrar un usuario por la web, ninguna columna de la BD contiene
    una clave privada en claro ni la contraseña."""
    pytest.skip(TODO)
