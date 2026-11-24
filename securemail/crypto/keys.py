"""
keys.py — Generación, serialización y protección de claves asimétricas.
                                                            [ZONA DEL ALUMNO]

Cubre el punto 5 del enunciado ("Generación y almacenamiento de claves") y el
criterio de la rúbrica con más peso técnico: "Generación, almacenamiento y
gestión de claves/IVs/nonces" (2 puntos). Requisito RF-06.

Cada empleado tiene DOS pares de claves, con funciones distintas:

    ┌────────────────────┬──────────────────────────────┬───────────────────────────┐
    │ Par                │ Clave pública sirve para...   │ Clave privada sirve para...│
    ├────────────────────┼──────────────────────────────┼───────────────────────────┤
    │ Cifrado (RSA-OAEP) │ que otros le envíen claves AES│ desenvolver esas claves    │
    │ Firma (Ed25519)    │ que otros verifiquen su firma │ firmar sus mensajes        │
    └────────────────────┴──────────────────────────────┴───────────────────────────┘

    Pregunta típica de defensa: ¿por qué no usar el mismo par para cifrar y
    firmar? (Separación de usos: un fallo en un esquema no compromete el otro.)

Formato de intercambio: PEM.
    * Pública  -> SubjectPublicKeyInfo.
    * Privada  -> PKCS#8.

Las claves privadas se guardan en la BD PROTEGIDAS (cifradas). El enunciado:
"La clave privada deberá mantenerse confidencial y almacenarse protegida".
La carcasa os pasa la contraseña del usuario en el registro y en el login para
que derivéis de ella la protección; nunca se guarda la contraseña.

Quién llama a estas funciones: ``core/user_manager.py`` (registro/login) y
``web/routes.py`` (pantalla de claves).
"""

from __future__ import annotations
import secrets
from securemail.config import (
    RSA_KEY_BITS, RSA_PUBLIC_EXPONENT,
    AES_KEY_BYTES, GCM_NONCE_BYTES, GCM_TAG_BYTES, PRIVATE_KEY_SALT_BYTES,
    ARGON2_TIME_COST, ARGON2_MEMORY_COST_KIB, ARGON2_PARALLELISM,
)
from securemail.core.audit import log_crypto
from securemail.crypto.exceptions import KeyProtectionError
from securemail.crypto.memory import zeroize

from argon2.low_level import hash_secret_raw, Type
from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import load_pem_private_key,load_pem_public_key
from cryptography.hazmat.primitives import hashes

# =============================================================================
# 1. Generación de pares de claves
# =============================================================================
def generate_encryption_keypair() -> tuple[bytes, bytes]:
    """Genera el par de claves para CIFRADO (envoltura de la clave de sesión)."""

    #Se crean las claves y se serializan.
    #exponente y tamaño salen de config (sin números mágicos)
    private_key = rsa.generate_private_key(RSA_PUBLIC_EXPONENT, RSA_KEY_BITS)
    public_key= private_key.public_key()

    private_pem= private_key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption())
    public_pem=public_key.public_bytes(serialization.Encoding.PEM,
                                       serialization.PublicFormat.SubjectPublicKeyInfo)    

    log_crypto(
        "CLAVES",
        "Par de claves RSA generado",
        algorithm="RSA",
        key_bits=RSA_KEY_BITS
        )

    return (private_pem,public_pem)

def generate_signing_keypair() -> tuple[bytes, bytes]:
    """Genera el par de claves para FIRMA DIGITAL."""
    # elijo Ed25519 en vez de P-256 porque
    # la seguridad de ambas es muy similar
    # (no se conocen ataques usando computadores cla´sicos contra ninguna de las dos)
    # sin embargo Ed25519 es más rápida
    # generamos claves
    private_key = Ed25519PrivateKey.generate()

    public_key = private_key.public_key()
    # generamos los PEMs de las claves
    # con los formatos especificados
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption())

    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
)
    # guardamos todo en el log
    # (log_crypto solo admite campos con nombre de ALLOWED_FIELDS)
    log_crypto("CLAVES",
               "Claves de firma Ed25519 generadas",
                algorithm="Ed25519",
                key_bits=256)

    return private_bytes, public_bytes


# =============================================================================
# 2. Protección de la clave privada en reposo (en la base de datos)
# =============================================================================
#Opción B (mecanismo propio). Se descartó la opción A (PKCS#8 cifrado de la
#librería) porque con cryptography 50 usa PBKDF2-HMAC-SHA256 con solo 2048
#iteraciones (la especificación exige >= 600 000) y AES-256-CBC sin MAC, que
#está en nuestra lista de PROHIBIDOS. Con la opción B la clave privada queda
#protegida con lo mismo que la contraseña (Argon2id) y con cifrado autenticado.
#
#Formato de los bytes guardados en la BD (todo lo necesario salvo la contraseña):
#    MAGIC (8) || sal (16) || nonce (12) || ciphertext || tag (16)
#MAGIC identifica el formato y su versión: si algún día se cambian algoritmos
#o parámetros, se sabe con qué se cifró cada clave.
_KEY_MAGIC = b"SMKEYv1\x00"
_KEY_HEADER_LEN = len(_KEY_MAGIC) + PRIVATE_KEY_SALT_BYTES + GCM_NONCE_BYTES


def _derive_kek(password: str, salt: bytes) -> bytearray:
    """Deriva la KEK (Key Encryption Key) de la contraseña con Argon2id.

    Mismos parámetros que el hash de login (config.py), pero con una sal
    DISTINTA y propia de cada clave: así la KEK no tiene nada que ver con el
    hash guardado en la BD (quien lo lea no obtiene la KEK).
    Se devuelve en bytearray para poder borrarla con zeroize.
    """
    kek = hash_secret_raw(password.encode("utf-8"), salt,
                          ARGON2_TIME_COST, ARGON2_MEMORY_COST_KIB,
                          ARGON2_PARALLELISM, AES_KEY_BYTES, Type.ID)
    #hash_secret_raw devuelve bytes inmutables: esa copia no se puede borrar
    #(limitación de "mejor esfuerzo" de Python, igual que en service.py)
    return bytearray(kek)


def protect_private_key(private_pem: bytes, password: str) -> bytes:
    """Cifra una clave privada para guardarla en la base de datos.

    Argon2id (contraseña -> KEK de 256 bits) + AES-256-GCM (cifra el PEM)."""
    #comprobamos que lo que nos pasan es de verdad una clave privada PEM sin
    #cifrar antes de protegerla (si no, se guardaría basura en la BD)
    try:
        load_pem_private_key(bytes(private_pem), password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise KeyProtectionError("La clave privada no es un PEM válido.") from exc

    #sal y nonce NUEVOS con CSPRNG en cada llamada: dos claves (o la misma
    #clave protegida dos veces) nunca comparten KEK ni nonce
    salt = secrets.token_bytes(PRIVATE_KEY_SALT_BYTES)
    nonce = secrets.token_bytes(GCM_NONCE_BYTES)

    kek = _derive_kek(password, salt)
    try:
        #AAD = cabecera completa: si alguien cambia la sal, el nonce o la
        #versión en la BD, el tag deja de cuadrar y se detecta
        header = _KEY_MAGIC + salt + nonce
        ciphertext_and_tag = AESGCM(kek).encrypt(nonce, bytes(private_pem), header)
    finally:
        #la KEK se borra pase lo que pase
        zeroize(kek)

    #log: mecanismo y parámetros públicos, nunca la clave ni la contraseña
    log_crypto("CLAVES",
               "Clave privada protegida",
               algorithm=f"AES-{AES_KEY_BYTES*8}-GCM",
               kdf="Argon2id",
               kdf_params=f"m={ARGON2_MEMORY_COST_KIB},t={ARGON2_TIME_COST},p={ARGON2_PARALLELISM}",
               salt_bytes=PRIVATE_KEY_SALT_BYTES)
    return header + ciphertext_and_tag


def unprotect_private_key(protected: bytes, password: str) -> bytearray:
    """Descifra una clave privada protegida y la devuelve en PEM."""
    #mensaje ÚNICO para cualquier fallo: no se distingue "contraseña mala" de
    #"datos alterados" (no damos pistas a un atacante)
    failure = "No se pudo descifrar la clave privada."

    #1. Validar la estructura ANTES de hacer nada costoso
    if len(protected) < _KEY_HEADER_LEN + GCM_TAG_BYTES or not protected.startswith(_KEY_MAGIC):
        raise KeyProtectionError(failure)
    header = protected[:_KEY_HEADER_LEN]
    salt = protected[len(_KEY_MAGIC):len(_KEY_MAGIC) + PRIVATE_KEY_SALT_BYTES]
    nonce = protected[len(_KEY_MAGIC) + PRIVATE_KEY_SALT_BYTES:_KEY_HEADER_LEN]
    ciphertext_and_tag = protected[_KEY_HEADER_LEN:]

    #2. Derivar la KEK con la sal guardada y descifrar. AES-GCM verifica el
    #tag ANTES de devolver nada: contraseña errónea o datos alterados -> InvalidTag
    kek = _derive_kek(password, salt)
    try:
        private_pem = bytearray(AESGCM(kek).decrypt(nonce, ciphertext_and_tag, header))
    except InvalidTag:
        log_crypto("CLAVES", "Clave privada no descifrada", result="FALLO",
                   reason="contraseña incorrecta o datos alterados")
        raise KeyProtectionError(failure) from None
    finally:
        zeroize(kek)

    log_crypto("CLAVES", "Clave privada descifrada", algorithm=f"AES-{AES_KEY_BYTES*8}-GCM",
               kdf="Argon2id", result="OK")
    #bytearray: la carcasa la borra con zeroize al cerrar sesión
    return private_pem



# =============================================================================
# 3. Utilidades sobre claves públicas (directorio de empleados)
# =============================================================================
def public_key_fingerprint(public_pem: bytes) -> str:
    """Huella (fingerprint) de una clave pública, para mostrarla en la UI.

    Raises:
        ValueError: si el PEM no es una clave pública que la librería pueda leer.
    """
    # Obtenemos la clave pública del PEM
    #(UnsupportedAlgorithm no hereda de ValueError: se convierte para que la
    #web lo trate como "clave no válida" y no como un error 500)
    try:
        public_key = load_pem_public_key(public_pem)
    except UnsupportedAlgorithm as exc:
        raise ValueError("Tipo de clave no soportado.") from exc
    # Obtenemos los bytes del objeto de la clave en formato DEr
    public_der = public_key.public_bytes(serialization.Encoding.DER,
    # Creamos instancia de hash y calculamos hash de
    # los bytes en formato DER
                                       serialization.PublicFormat.SubjectPublicKeyInfo)    

    digest = hashes.Hash(hashes.SHA256())
    digest.update(public_der)
    # finalmente obtenemos los bytes
    hash_bytes = digest.finalize()
    # formateamos bytes (dos caracteres==1 byte separado por :)
    hash_bytes_2 = hash_bytes.hex(":",-1).upper()

    log_crypto("HASHES",
               hash_bytes_2,
               algorithm="SHA-256")
    return hash_bytes_2

def validate_public_key_pem(public_pem: bytes) -> str:
    """Valida un PEM de clave pública importado por el usuario.

    Returns:
        Descripción del tipo de clave, p. ej. "RSA 4096 bits" o "Ed25519".

    Raises:
        ValueError: si no es una clave pública válida o es de un tipo/tamaño
            no aceptado (solo RSA >= 2048 bits y Ed25519).
    """
    # Si hubiese un error al decodificar devolvería valueerror
    # No hay que hacer nada adicional.
    #(salvo UnsupportedAlgorithm, p. ej. una curva EC que la librería no
    #conoce: no hereda de ValueError y se convierte aquí)
    try:
        key = load_pem_public_key(public_pem)
    except UnsupportedAlgorithm as exc:
        raise ValueError("Algoritmo criptográfico no soportado.") from exc
    if isinstance(key, rsa.RSAPublicKey):
        if key.key_size<2048:
            raise ValueError("Longitud de clave RSA demasiado baja.")
        return f"RSA {key.key_size} bits"
    elif isinstance(key, Ed25519PublicKey):
        return "Clave pública ED25519."
    else:
        raise ValueError("Algoritmo criptográfico no soportado.")
        


def export_private_key_pem(private_pem: bytes | bytearray, passphrase: str) -> bytes:
    """Exporta una clave privada como PEM PKCS#8 CIFRADO con una passphrase.

    Lo usa la pantalla "Claves" para que el empleado haga una copia de
    seguridad. Nunca produce un PEM sin cifrar.

    Raises:
        ValueError: passphrase vacía o PEM de entrada no válido.
    """
    if not passphrase or not passphrase.strip():
        raise ValueError("Contraseña vacía.")
    
    # recuperamos la clave privada
    # Cargamos la clave a partir del Pem proporcionado
    # aquí password es None, ya que el pem
    # no está encriptado
    # incluir la clave haría que la función tratara de descrifrarlo
    key = load_pem_private_key(bytes(private_pem), password=None)

    # generamos el Pem a partir de la clave, encriptado con la contraseña
    protected_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(password=passphrase.encode('utf-8')))

    # hago log de los datos
    log_crypto("CLAVES",
               "Clave privada exportada correctamente",
                #(comprobado con cryptography 50: PBES2 con PBKDF2-HMAC-SHA256,
                #2048 iteraciones, y AES-256-CBC; no usa scrypt)
                algorithm="PKCS#8 cifrado con BestAvailableEncryption (PBES2: PBKDF2-HMAC-SHA256 + AES-256-CBC)")
    return protected_pem

