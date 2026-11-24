"""
service.py — CryptoService: cifrado híbrido, integridad y firma digital.
                                                            [ZONA DEL ALUMNO]

Es la clase ``CryptoService`` del esqueleto de vuestra especificación
(sección 6), adaptada para recibir los METADATOS del mensaje como "datos
asociados" (associated data, AAD).

Cubre los puntos 2, 3 y 4 del enunciado y los criterios de la rúbrica:
    * Cifrado y descifrado: algoritmos, modos y parámetros ........ 1,5 p
    * Integridad/autenticación de mensajes ......................... 1,0 p
    * Firma digital: generación, verificación y errores ............ 1,5 p

ESQUEMA HÍBRIDO (para cada correo)
    ┌─────────────── EMISOR ───────────────┐          ┌──────────── RECEPTOR ────────────┐
    │ clave AES-256 nueva  (CSPRNG)        │          │ validar estructura del paquete   │
    │ nonce 96 bits nuevo  (CSPRNG)        │          │ desenvolver clave AES (RSA-OAEP) │
    │ AES-256-GCM(cuerpo, AAD=metadatos)   │ ───────▶ │ AES-GCM: verificar TAG y, solo   │
    │   -> ciphertext + tag                │ paquete  │   si es correcto, descifrar      │
    │ envolver clave AES con RSA-OAEP      │          │ verificar firma del remitente    │
    │ firmar con Ed25519                   │          │ mostrar cuerpo                   │
    └──────────────────────────────────────┘          └──────────────────────────────────┘

¿Qué son los "datos asociados" (AAD)?
    Datos que NO se cifran pero que SÍ quedan protegidos por la etiqueta GCM.
    La carcasa pasa ``associated_data`` = metadatos canónicos del correo
    (id, remitente, destinatario, asunto, fecha, algoritmos). Se usan como
    AAD de AES-GCM y también dentro de lo firmado: si un atacante cambia,
    p. ej., el remitente en la base de datos, la verificación del tag falla.

Quién llama a esta clase: ``securemail/core/message_processor.py``, que es
quien decide el ORDEN de las operaciones y convierte vuestras excepciones en
la pantalla roja de alerta.
"""

from __future__ import annotations

import time
import secrets
from securemail.core.models import EncryptedPackage
from securemail.config import AES_KEY_BYTES,GCM_NONCE_BYTES,GCM_TAG_BYTES,MAX_BODY_BYTES,RSA_KEY_BITS
from securemail.crypto.memory import zeroize
from securemail.core.audit import log_crypto
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import padding,rsa
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature, InvalidTag, UnsupportedAlgorithm
from securemail.crypto.exceptions import IntegrityError, MalformedPackageError


# Etiqueta fija delante de los datos firmados ("separación de dominio"):
# una firma de esta aplicación no puede reutilizarse como firma válida de
# otro protocolo que firme bytes con la misma clave, y viceversa.
SIGNATURE_CONTEXT = b"SECUREMAIL-FIRMA-v1"


def _signed_payload(message: str, associated_data: bytes) -> bytes:
    """Construye los bytes EXACTOS que se firman (y que se verifican).

    Formato (no ambiguo):
        SIGNATURE_CONTEXT
        || longitud(AAD) en 8 bytes big-endian || AAD
        || longitud(cuerpo) en 8 bytes big-endian || cuerpo en UTF-8

    Por qué la longitud delante de cada parte: sin ella, "AAD=ab, cuerpo=c"
    y "AAD=a, cuerpo=bc" darían los mismos bytes y la misma firma, y un
    atacante podría mover bytes de los metadatos al cuerpo sin invalidarla.

    ``sign_message`` y ``verify_signature`` usan ambas esta función, así que
    firman y verifican exactamente los mismos bytes.
    """
    body = message.encode("utf-8")
    return (
        SIGNATURE_CONTEXT
        + len(associated_data).to_bytes(8, "big") + associated_data
        + len(body).to_bytes(8, "big") + body
    )


class CryptoService:
    """Operaciones criptográficas sobre correos."""

    #: Texto que describe los algoritmos usados. Se guarda en los metadatos
    #: del paquete (y por tanto queda autenticado, porque los metadatos son
    #: el AAD de AES-GCM y forman parte de lo firmado) y se muestra en la UI.
   
    #Se construye desde config para que nunca quede desfasado respecto a los
    #parámetros reales (antes decía AES-128 con AES_KEY_BYTES = 32)
    algorithm_info: str = f"AES-{AES_KEY_BYTES*8}-GCM / RSA-OAEP-{RSA_KEY_BITS}-SHA256 / Ed25519"

    # -------------------------------------------------------------------------
    # CIFRADO HÍBRIDO
    # -------------------------------------------------------------------------
    def encrypt_hybrid_message(
        self,
        message: str,
        recipient_public_pem: bytes,
        associated_data: bytes,
    ) -> dict[str, bytes]:
        """Cifra el cuerpo de un correo para un destinatario concreto."""
        start_time = time.perf_counter()

        #se comprueba la clave del destinatario ANTES de cifrar nada:
        #debe ser RSA (la de cifrado, no la de firma) y de al menos 2048 bits
        try:
            recipient_public_key = serialization.load_pem_public_key(recipient_public_pem)
        except UnsupportedAlgorithm as exc:
            raise ValueError("La clave pública del destinatario no es válida") from exc
        if not isinstance(recipient_public_key, rsa.RSAPublicKey):
            raise ValueError("La clave pública del destinatario no es RSA")
        if recipient_public_key.key_size <2048:
            raise ValueError("La clave RSA es demasiado pequeña")

        #Se generan session key y iv.
        #(después de validar la clave: si la validación falla no queda ninguna
        #clave de sesión en memoria sin borrar)
        session_key=bytearray(secrets.token_bytes(AES_KEY_BYTES))
        iv=secrets.token_bytes(GCM_NONCE_BYTES)

        try:
            #AESGCM acepta el bytearray directamente (no hace falta copiarlo)
            aesgcm=AESGCM(session_key)
            encrypted_data=aesgcm.encrypt(iv,message.encode("utf-8"),associated_data)
            #la librería devuelve ciphertext || tag: separamos el tag del final
            aead_tag=encrypted_data[-GCM_TAG_BYTES:]
            ciphertext = encrypted_data[:-GCM_TAG_BYTES]

            #padding
            mgf=padding.MGF1(hashes.SHA256())
            oaep=padding.OAEP(mgf,hashes.SHA256(),None)
            #RSA exige bytes (no bytearray): esta copia inmutable no se puede
            #borrar con zeroize (limitación de "mejor esfuerzo" de Python)
            encrypted_session_key=recipient_public_key.encrypt(bytes(session_key),oaep)
        finally:
            #Llamada a zeroize
            zeroize(session_key)
        elapsed_ms = (time.perf_counter() - start_time) * 1000

        #log (el tamaño se calcula desde config para que nunca mienta)
        log_crypto(
            "CIFRADO",
            f"Mensaje cifrado con AES-{AES_KEY_BYTES*8}-GCM y RSA-OAEP",
            algorithm=f"AES-{AES_KEY_BYTES*8}-GCM / RSA-OAEP-SHA256",
            key_bits=AES_KEY_BYTES*8,
            iv_hex=iv.hex(),
            tag_hex=aead_tag.hex()[:16],
            elapsed_ms=f"{elapsed_ms:.1f}"
            )
       
        
        return {
                "ciphertext": ciphertext,
                "encrypted_session_key":encrypted_session_key,
                "iv": iv,
                "aead_tag": aead_tag
                }

        

    def decrypt_hybrid_message(
        self,
        package: EncryptedPackage,
        recipient_private_pem: bytes | bytearray,
        associated_data: bytes,
    ) -> str:
        """Descifra un correo aplicando el Cryptographic Doom Principle."""
        start_time = time.perf_counter()

        #mensaje de error ÚNICO para cualquier fallo criptográfico: si cada
        #fallo diera un mensaje distinto, el atacante tendría un "oráculo"
        integrity_failure = "No se pudo verificar la integridad del mensaje."

        #Clave privada de cifrado del destinatario (RSA). Si no se puede usar
        #se falla de forma segura, sin detalles
        try:
            recipient_private_key = serialization.load_pem_private_key(
                                                                         recipient_private_pem,
                                                                         password=None
                                                                       )
        except (ValueError, TypeError, UnsupportedAlgorithm):
            raise IntegrityError(integrity_failure) from None
        if not isinstance(recipient_private_key, rsa.RSAPrivateKey):
            raise IntegrityError(integrity_failure)
        expected_length=recipient_private_key.key_size//8

        #Validar Longitudes del mensaje ANTES de cualquier operación criptográfica.
        #Errores de malformacion
        if len(package.iv)!=GCM_NONCE_BYTES:
            raise MalformedPackageError("El IV no tiene el tamaño esperado.")
        if len(package.aead_tag)!=GCM_TAG_BYTES:
            raise MalformedPackageError("La etiqueta AEAD no tiene el tamaño esperado.")
        if len(package.encrypted_session_key)!=expected_length:
            raise MalformedPackageError("La clave de sesión envuelta no tiene el tamaño del módulo RSA.")
        if len(package.ciphertext)>MAX_BODY_BYTES:
            raise MalformedPackageError("El texto cifrado supera el tamaño máximo.")

        #Desenvolver la clave de sesión con RSA-OAEP (mismo padding que al cifrar)
        mgf=padding.MGF1(hashes.SHA256())
        oaep=padding.OAEP(mgf,hashes.SHA256(),None)
        try:
            #bytearray para poder borrarla después con zeroize
            session_key=bytearray(recipient_private_key.decrypt(package.encrypted_session_key,oaep))
        except ValueError:
            log_crypto("DESCIFRADO", "Descifrado rechazado", msg_id=package.msg_id,
                       algorithm="RSA-OAEP-SHA256", result="FALLO")
            raise IntegrityError(integrity_failure) from None

        #AES-GCM: la librería verifica el TAG ANTES de devolver texto claro
        #(Cryptographic Doom Principle). Si no coincide lanza InvalidTag y no
        #se obtiene NINGÚN resultado parcial
        try:
            if len(session_key)!=AES_KEY_BYTES:
                raise IntegrityError(integrity_failure)
            aesgcm=AESGCM(session_key)
            plaintext=aesgcm.decrypt(package.iv,package.ciphertext+package.aead_tag,associated_data)
        except InvalidTag:
            log_crypto("DESCIFRADO", "Descifrado rechazado", msg_id=package.msg_id,
                       algorithm=f"AES-{AES_KEY_BYTES*8}-GCM", iv_hex=package.iv.hex(),
                       tag_hex=package.aead_tag.hex()[:16], result="FALLO",
                       reason="etiqueta AEAD no válida (mensaje o metadatos alterados)")
            raise IntegrityError(integrity_failure) from None
        finally:
            #Llamada a zeroize: se borra la clave de sesión pase lo que pase
            zeroize(session_key)

        #el texto ya está autenticado; si no es UTF-8 el paquete es inválido
        try:
            message=plaintext.decode("utf-8")
        except UnicodeDecodeError:
            raise MalformedPackageError("El cuerpo descifrado no es texto UTF-8.") from None

        elapsed_ms=(time.perf_counter()-start_time)*1000
        #log
        log_crypto("DESCIFRADO", "Mensaje descifrado: etiqueta AEAD válida",
                   msg_id=package.msg_id,
                   algorithm=f"AES-{AES_KEY_BYTES*8}-GCM / RSA-OAEP-SHA256",
                   iv_hex=package.iv.hex(),
                   tag_hex=package.aead_tag.hex()[:16],
                   result="OK",
                   elapsed_ms=f"{elapsed_ms:.1f}")
        return message

    # -------------------------------------------------------------------------
    # FIRMA DIGITAL
    # -------------------------------------------------------------------------
    def sign_message(
        self,
        message: str,
        associated_data: bytes,
        sender_private_pem: bytes | bytearray,
    ) -> bytes:
        """Firma digitalmente un correo con la clave privada del remitente."""
        #construimos los bytes a firmar: los MISMOS que reconstruirá
        #verify_signature (contexto + longitud y AAD + longitud y cuerpo)
        signed_data = _signed_payload(message, associated_data)

        #cargamos la clave privada de FIRMA del remitente (PEM PKCS#8 sin
        #cifrar: la carcasa la tiene desbloqueada en memoria tras el login)
        sender_private_key = serialization.load_pem_private_key(bytes(sender_private_pem), password=None)

        #solo firmamos con Ed25519: si nos pasan otra clave (p. ej. la RSA de
        #cifrado por error) se para aquí en vez de firmar con un algoritmo
        #distinto del anunciado en algorithm_info (separación de usos)
        if not isinstance(sender_private_key, Ed25519PrivateKey):
            raise ValueError("La clave privada de firma no es Ed25519.")

        #firmamos. Ed25519 es determinista (no necesita un número aleatorio
        #por firma) y aplica SHA-512 internamente: no se indica ningún hash
        signature = sender_private_key.sign(signed_data)

        #log: algoritmo y firma truncada (la firma es pública); nunca la clave
        log_crypto("FIRMA",
                   "Mensaje firmado",
                   algorithm="Ed25519",
                   signature_hex=signature.hex()[:16],
                   size_bytes=len(signed_data))
        return signature



    def verify_signature(
        self,
        message: str,
        associated_data: bytes,
        signature: bytes,
        sender_public_pem: bytes,
    ) -> bool:
        """Verifica la firma de un correo con la clave pública del remitente."""
        #reconstruimos los mismos bytes que se firmaron en sign_message
        signed_data = _signed_payload(message, associated_data)

        #cargamos la clave pública de FIRMA del remitente.
        #Si el PEM está corrupto o no es una clave, se rechaza (no se sigue).
        try:
            sender_public_key = serialization.load_pem_public_key(sender_public_pem)
        except (ValueError, UnsupportedAlgorithm):
            log_crypto("FIRMA", "Firma rechazada", algorithm="Ed25519",
                       result="FALLO", reason="clave pública del remitente no válida")
            return False

        #solo aceptamos Ed25519: una clave de otro tipo (p. ej. la RSA de
        #cifrado) no debe servir para verificar firmas (separación de usos)
        if not isinstance(sender_public_key, Ed25519PublicKey):
            log_crypto("FIRMA", "Firma rechazada", algorithm="Ed25519",
                       result="FALLO", reason="la clave del remitente no es Ed25519")
            return False

        #verificamos. La librería NO devuelve False: lanza InvalidSignature
        #si la firma no corresponde a esos bytes y esa clave (también si la
        #firma tiene una longitud incorrecta). La capturamos y RECHAZAMOS.
        try:
            sender_public_key.verify(signature, signed_data)
        except InvalidSignature:
            log_crypto("FIRMA", "Firma rechazada", 
                       algorithm="Ed25519",
                       signature_hex=signature.hex()[:16],
                       result="FALLO",
                       reason="firma inválida o mensaje/metadatos alterados")
            return False

        #firma válida: solo aquí se devuelve True
        log_crypto("FIRMA", 
                   "Firma verificada", 
                   algorithm="Ed25519",
                   signature_hex=signature.hex()[:16], 
                   result="OK")
        return True
