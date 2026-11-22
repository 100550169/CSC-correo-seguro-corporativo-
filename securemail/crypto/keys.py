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
from securemail.config import RSA_KEY_BITS,RSA_PUBLIC_EXPONENT
from securemail.core.audit import log_crypto
from exceptions import *

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import load_pem_private_key,load_pem_public_key
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import load_der_public_key
from cryptography.hazmat.primitives import hashes

# =============================================================================
# 1. Generación de pares de claves
# =============================================================================
def generate_encryption_keypair() -> tuple[bytes, bytes]:
    """Genera el par de claves para CIFRADO (envoltura de la clave de sesión)."""

    #Se crean las claves y se serializan.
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
    """Genera el par de claves para FIRMA DIGITAL.

    Returns:
        ``(private_pem, public_pem)`` con los mismos formatos que la función anterior.

    """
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
    log_crypto("CLAVES",
               "Claves de firma Ed25519 generadas",
                algorithm="Ed25519",
                key_bits=256)

    return private_bytes, public_bytes


# =============================================================================
# 2. Protección de la clave privada en reposo (en la base de datos)
# =============================================================================
def protect_private_key(private_pem: bytes, password: str) -> bytes:
    """Cifra una clave privada para guardarla en la base de datos.

    Args:
        private_pem: Clave privada en PEM PKCS#8 sin cifrar.
        password: Contraseña del usuario (la carcasa la tiene en el registro).

    Returns:
        Bytes opacos que se guardan en la BD (``enc_private_protected`` /
        ``sig_private_protected``). Deben contener TODO lo necesario para
        desprotegerla después salvo la contraseña (p. ej. sal, nonce...).

    QUÉ HAY QUE HACER (dos opciones; elegid y justificad)
        Opción A — Mecanismo estándar de la librería: serializar la clave a
            PKCS#8 cifrado con la contraseña.
            Investigad QUÉ algoritmo usa por debajo y si cumple vuestra tabla
            de algoritmos permitidos.
        Opción B — Mecanismo propio:
            1. Derivar una clave de cifrado (KEK) de la contraseña con una KDF
               lenta y una sal NUEVA (distinta de la del login).
            2. Cifrar el PEM con AES-256-GCM y un nonce nuevo.
            3. Empaquetar sal + nonce + ciphertext + tag en los bytes devueltos.
        En ambos casos: registrad en el log el mecanismo, no la clave.

    POR QUÉ
        Si roban la base de datos, las claves privadas deben seguir siendo
        inútiles sin la contraseña de cada empleado.

    PREGUNTAS DEFENSA
        * ¿Por qué la sal de la KEK debe ser distinta de la del hash de login?
        * ¿Qué pasa con las claves privadas si el usuario olvida la contraseña?
        * ¿Y si el usuario cambia la contraseña?
    """
    # recuperamos la clave privada
    # Cargamos la clave a partir del Pem proporcionado
    # aquí password es None, ya que el pem
    # no está encriptado
    # incluir la clave haría que la función tratara de descrifrarlo

    key = load_pem_private_key(private_pem,password=None)
    # generamos el Pem a partir de la clave, encriptado con la contraseña

    protected_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(password=password.encode('utf-8')))
    # hago log de los datos
    log_crypto("CLAVES",
               "Clave privada protegida",
                algorithm="PKCS#8 cifrado con BestAvailableEncryption (actualmente AES-CBC-256 con SCRYPT como KDF).")
    return protected_pem


def unprotect_private_key(protected: bytes, password: str) -> bytearray:
    """Descifra una clave privada protegida y la devuelve en PEM.

    Args:
        protected: Bytes devueltos antes por ``protect_private_key``.
        password: Contraseña del usuario (la carcasa la tiene en el login).

    Returns:
        PEM de la clave privada en un ``bytearray`` (para poder borrarla
        después con ``memory.zeroize``; la carcasa lo hace al cerrar sesión).

    Raises:
        KeyProtectionError: contraseña incorrecta o datos alterados.

    QUÉ HAY QUE HACER
        La operación inversa de ``protect_private_key``. Si la verificación
        (tag GCM o descifrado PKCS#8) falla, lanzad ``KeyProtectionError``
        sin dar más detalles.
    """
    # el flujo el siguiente es:
    # primero se obtiene la clave a partir del pem, desencriptada
    # con la contraseña
    # si hubiese value error lanzas excepción personalizada

    try: 
        key = load_pem_private_key(protected,password=password.encode('utf-8'))
    except (ValueError,TypeError):
        raise KeyProtectionError("error de descifrado.")
    
    unprotected_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption())
    log_crypto("CLAVES",
               "Clave descifrada correctamente.")
    return bytearray(unprotected_pem)



# =============================================================================
# 3. Utilidades sobre claves públicas (directorio de empleados)
# =============================================================================
def public_key_print(public_pem: bytes) -> str:
    """Huella (fingerprint) de una clave pública, para mostrarla en la UI.

    Returns:
        Texto hexadecimal (p. ej. en grupos "AB:CD:...") del hash de la clave.

    QUÉ HAY QUE HACER
        1. Cargar la clave pública desde PEM.
        2. Obtener su codificación DER canónica.
        3. Calcular SHA-256 sobre ella y formatearlo para mostrarlo.

    POR QUÉ
        Dos empleados pueden comparar la huella por otro canal (en persona,
        por teléfono) para comprobar que la clave pública del directorio es
        realmente la del compañero. Es un sustituto sencillo de una PKI.

    PREGUNTAS DEFENSA
        * ¿Qué ataque permite un directorio de claves no autenticado?
        * ¿Qué aportarían certificados X.509 y una PKI (lo menciona el enunciado)?
    """
    # Obtenemos la clave pública del PEM
    public_key = load_pem_public_key(public_pem)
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
            que no aceptáis (p. ej. RSA < 2048 bits).

    QUÉ HAY QUE HACER
        Cargar el PEM con la librería y comprobar tipo y tamaño. Nunca
        aceptéis claves débiles aunque el PEM sea sintácticamente correcto.
    """
    # Si hubiese un error al decodificar devolvería valueerror
    # No hay que hacer nada adicional. 
    key = load_pem_public_key(public_pem)
    if isinstance(key, rsa.RSAPublicKey):
        if key.key_size<2048:
            raise ValueError("Longitud de cla ve RSA demasiado baja.")
        return f"RSA {key.key_size} bits"
    elif isinstance(key, Ed25519PublicKey):
        return "Clave pública ED25519."
    else:
        raise ValueError("Algoritmo criptográfico no soportado.")
        


def export_private_key_pem(private_pem: bytes | bytearray, passphrase: str) -> bytes:
    """Exporta una clave privada como PEM PKCS#8 CIFRADO con una passphrase.

    Lo usa la pantalla "Claves" para que el empleado haga una copia de
    seguridad. La exportación nunca debe producir un PEM sin cifrar.

    QUÉ HAY QUE HACER
        Cargar la clave privada y volver a serializarla a PKCS#8 cifrado con la
        passphrase indicada. Registrad en el log que se exportó (no el PEM).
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
                algorithm="PKCS#8 cifrado con BestAvailableEncryption (actualmente AES-CBC-256 con SCRYPT como KDF).")
    return protected_pem

