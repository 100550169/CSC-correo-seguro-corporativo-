"""
exceptions.py — Excepciones criptográficas propias de la aplicación.

¿Por qué excepciones propias en vez de ``ValueError`` genéricos?
    El enunciado exige que "un MAC, tag o firma inválidos deben provocar el
    rechazo de los datos y no continuar el procesamiento". Con excepciones
    específicas, la capa de aplicación (MessageProcessor) puede distinguir
    QUÉ ha fallado y mostrar la pantalla de bloqueo adecuada, sin tener que
    adivinar a partir de un texto de error.

Regla para vuestras implementaciones en securemail/crypto/:
    * Capturad las excepciones de la librería (p. ej.
      ``cryptography.exceptions.InvalidTag`` o ``InvalidSignature``) y
      relanzadlas como una de estas clases con ``raise ... from exc``.
    * El MENSAJE de la excepción no debe contener secretos (claves, contraseñas,
      texto claro), porque acaba en la interfaz y en los logs.

Este fichero es CARCASA: ya está completo.
"""

from __future__ import annotations


class SecureMailCryptoError(Exception):
    """Clase base de todos los errores criptográficos de la aplicación.

    Capturar esta clase permite tratar "cualquier fallo de seguridad" de forma
    uniforme cuando no importa el detalle.
    """


class AuthenticationError(SecureMailCryptoError):
    """Credenciales incorrectas o imposibles de verificar.

    Se usa en el login. El mensaje debe ser GENÉRICO ("usuario o contraseña
    incorrectos") para no revelar si el usuario existe (enumeración de usuarios).
    """


class IntegrityError(SecureMailCryptoError):
    """La etiqueta de autenticación (tag AEAD o HMAC) no coincide.

    Significa que el texto cifrado, el nonce, la etiqueta o los datos asociados
    (metadatos) han sido modificados, o que se usó una clave incorrecta.
    Ante este error NUNCA se debe mostrar ni usar el contenido.
    """


class SignatureError(SecureMailCryptoError):
    """La firma digital no es válida para los datos y la clave pública dadas.

    Indica posible suplantación de identidad o alteración del contenido firmado.
    """


class KeyProtectionError(SecureMailCryptoError):
    """No se pudo proteger o desproteger una clave privada en reposo.

    Típicamente: contraseña/passphrase incorrecta o fichero de clave alterado.
    """


class MalformedPackageError(SecureMailCryptoError):
    """El paquete recibido no tiene la estructura esperada.

    Ejemplos: faltan campos, longitudes imposibles (nonce que no mide lo que
    debe), base64 inválido... Se debe comprobar ANTES de hacer operaciones
    costosas o de usar claves privadas.
    """


class ReplayError(SecureMailCryptoError):
    """El mensaje ya se había recibido antes (ataque de repetición).

    El enunciado pide probar la "reutilización o repetición de mensajes" cuando
    sea aplicable. La carcasa ya impide guardar dos veces el mismo msg_id;
    podéis usar esta excepción si añadís más comprobaciones.
    """
