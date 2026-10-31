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
    La carcasa os pasa ``associated_data`` = metadatos canónicos del correo
    (id, remitente, destinatario, asunto, fecha, algoritmos). Si un atacante
    cambia, p. ej., el remitente en la base de datos, la verificación del tag
    fallará. Decidid si los usáis y explicadlo en la memoria.

Quién llama a esta clase: ``securemail/core/message_processor.py``, que es
quien decide el ORDEN de las operaciones y convierte vuestras excepciones en
la pantalla roja de alerta.
"""

from __future__ import annotations

from securemail.core.models import EncryptedPackage


class CryptoService:
    """Operaciones criptográficas sobre correos."""

    #: Texto que describe los algoritmos usados. Se guarda en los metadatos
    #: del paquete (y por tanto queda autenticado si usáis los metadatos como
    #: AAD) y se muestra en la UI y en el log.
    #: TODO (alumnos): poned aquí vuestra elección real,
    #: p. ej. "AES-256-GCM / RSA-OAEP-4096-SHA256 / Ed25519".
    algorithm_info: str = "PENDIENTE"

    # -------------------------------------------------------------------------
    # CIFRADO HÍBRIDO
    # -------------------------------------------------------------------------
    def encrypt_hybrid_message(
        self,
        message: str,
        recipient_public_pem: bytes,
        associated_data: bytes,
    ) -> dict[str, bytes]:
        """Cifra el cuerpo de un correo para un destinatario concreto.

        Args:
            message: Cuerpo del correo en claro.
            recipient_public_pem: Clave pública de CIFRADO del destinatario (PEM).
            associated_data: Metadatos canónicos a autenticar (no se cifran).

        Returns:
            Diccionario con EXACTAMENTE estas claves (todas ``bytes``):
            ``ciphertext``, ``encrypted_session_key``, ``iv``, ``aead_tag``.

        QUÉ HAY QUE HACER
            1. Generar una clave simétrica NUEVA de 256 bits con un CSPRNG.
               (Nueva para CADA mensaje: es una clave de sesión efímera.)
            2. Generar un nonce/IV NUEVO de 96 bits con un CSPRNG.
            3. Cifrar ``message`` (codificado en UTF-8) con AES-256-GCM, usando
               ``associated_data`` como AAD. Ojo: la librería devuelve el
               ciphertext con el tag de 16 bytes PEGADO al final; separadlo si
               queréis guardarlo en ``aead_tag`` (es lo que espera el paquete).
            4. Cifrar ("envolver") la clave simétrica con la clave pública del
               destinatario usando RSA-OAEP con MGF1(SHA-256) y SHA-256.
            5. Borrar la clave simétrica de memoria en cuanto ya no haga falta.
            6. Registrar en el log: algoritmo, tamaño de clave, IV en hex, tag
               (truncado) y tiempo empleado. NUNCA la clave ni el texto claro.

        POR QUÉ
            * Cifrado HÍBRIDO: RSA solo puede cifrar unos cientos de bytes y es
              lento; AES cifra megas en milisegundos. Se usa RSA solo para la
              clave AES.
            * GCM es cifrado AUTENTICADO (AEAD): da confidencialidad e
              integridad a la vez, por eso no hace falta un HMAC aparte.
            * REUTILIZAR un nonce con la misma clave en GCM es catastrófico:
              revela el XOR de los textos claros y permite falsificar tags.
              Al generar clave y nonce nuevos por mensaje, la reutilización es
              imposible en la práctica.
            * OAEP añade aleatoriedad y relleno seguro; RSA "a pelo" o con
              PKCS#1 v1.5 es vulnerable (ataque de Bleichenbacher).

        PREGUNTAS DEFENSA
            * ¿Por qué el nonce de GCM es de 96 bits?
            * ¿Qué pasaría si usarais siempre el mismo nonce?
            * ¿Es secreto el IV? ¿Por qué se puede guardar junto al ciphertext?
            * ¿Hay Perfect Forward Secrecy si la clave RSA del destinatario es
              fija? (Pista: ¿qué pasa con los correos antiguos si roban esa clave?)

        DOCUMENTACIÓN
            cryptography: "Authenticated encryption > AESGCM",
            "Asymmetric algorithms > RSA > Encryption (OAEP)", módulo ``secrets``.
        """
        raise NotImplementedError("CryptoService.encrypt_hybrid_message")

    def decrypt_hybrid_message(
        self,
        package: EncryptedPackage,
        recipient_private_pem: bytes | bytearray,
        associated_data: bytes,
    ) -> str:
        """Descifra un correo aplicando el Cryptographic Doom Principle.

        Args:
            package: Paquete recibido (ya parseado desde JSON por la carcasa).
            recipient_private_pem: Clave privada de CIFRADO del destinatario (PEM).
            associated_data: Los mismos metadatos canónicos usados al cifrar.

        Returns:
            Cuerpo del correo en claro.

        Raises:
            MalformedPackageError: longitudes o campos imposibles.
            IntegrityError: el tag AEAD no es válido (mensaje alterado) o la
                clave de sesión no se pudo desenvolver.

        QUÉ HAY QUE HACER
            1. Validar la ESTRUCTURA antes de nada: que el IV mida lo que debe,
               que el tag mida 16 bytes, que la clave envuelta tenga el tamaño
               del módulo RSA, que el ciphertext no supere el máximo...
               Si algo no cuadra -> ``MalformedPackageError``.
            2. Desenvolver la clave de sesión con RSA-OAEP y la clave privada.
               Si falla -> ``IntegrityError`` (sin detallar por qué: dar
               mensajes distintos para cada fallo crea un "oráculo").
            3. Descifrar con AES-256-GCM pasando IV, AAD y ciphertext+tag.
               La librería VERIFICA EL TAG ANTES de devolver ningún texto claro;
               si no coincide lanza ``InvalidTag`` -> convertidlo en
               ``IntegrityError``. NUNCA uséis un resultado parcial.
            4. Borrar la clave de sesión de memoria.
            5. Registrar en el log: IV, tag (truncado), resultado OK/FALLO.

        POR QUÉ (Cryptographic Doom Principle, Moxie Marlinspike)
            "Si tienes que realizar CUALQUIER operación criptográfica antes de
            verificar el MAC de un mensaje recibido, de algún modo llevará
            inevitablemente a la perdición". Procesar datos no autenticados es
            lo que permite ataques como el padding oracle.

        PREGUNTAS DEFENSA
            * ¿Qué ocurre si alguien cambia un solo bit del ciphertext? ¿Y del
              asunto (que no está cifrado)?
            * ¿Qué es un padding oracle y por qué GCM no lo sufre?
            * Aquí se usa la clave privada RSA antes de saber si el paquete es
              auténtico. ¿Cómo se podría evitar? (Ver GUIA_IMPLEMENTACION.md,
              "Mejora: firma externa".)
        """
        raise NotImplementedError("CryptoService.decrypt_hybrid_message")

    # -------------------------------------------------------------------------
    # FIRMA DIGITAL
    # -------------------------------------------------------------------------
    def sign_message(
        self,
        message: str,
        associated_data: bytes,
        sender_private_pem: bytes | bytearray,
    ) -> bytes:
        """Firma digitalmente un correo con la clave privada del remitente.

        Args:
            message: Cuerpo del correo en claro.
            associated_data: Metadatos canónicos (incluyen remitente y destinatario).
            sender_private_pem: Clave privada de FIRMA del remitente (PEM).

        Returns:
            Bytes de la firma.

        QUÉ HAY QUE HACER
            1. Decidir QUÉ se firma exactamente. Recomendación: una
               concatenación NO AMBIGUA de los metadatos y del cuerpo (por
               ejemplo, con la longitud de cada parte delante), para que nadie
               pueda "mover" bytes de una parte a otra sin invalidar la firma.
            2. Cargar la clave privada y firmar. Ed25519 aplica internamente
               SHA-512; si usáis ECDSA o RSA-PSS debéis indicar SHA-256.
            3. Registrar en el log algoritmo y firma truncada en hex.

        POR QUÉ
            La firma da NO REPUDIO: solo el poseedor de la clave privada pudo
            generarla, así que el remitente no puede negar la autoría. El tag
            GCM NO da no repudio, porque la clave AES la conocen los dos extremos.
            Firmar también los metadatos (que incluyen al DESTINATARIO) impide
            que alguien reenvíe un correo firmado a otra persona haciéndolo
            pasar como dirigido a ella (reenvío subrepticio).

        PREGUNTAS DEFENSA
            * ¿Qué diferencia hay entre un MAC y una firma digital?
            * Se firma el texto claro y la firma viaja sin cifrar: ¿podría un
              atacante usar la firma para confirmar si el cuerpo es un texto
              que él sospecha? ¿Cómo lo evitaríais?
        """
        raise NotImplementedError("CryptoService.sign_message")

    def verify_signature(
        self,
        message: str,
        associated_data: bytes,
        signature: bytes,
        sender_public_pem: bytes,
    ) -> bool:
        """Verifica la firma de un correo con la clave pública del remitente.

        Returns:
            ``True`` si la firma es válida; ``False`` si no lo es.
            (La carcasa convierte ``False`` en ``SignatureError`` y bloquea el
            mensaje. También podéis lanzar ``SignatureError`` directamente.)

        QUÉ HAY QUE HACER
            1. Reconstruir EXACTAMENTE los mismos bytes que se firmaron en
               ``sign_message``.
            2. Cargar la clave pública y verificar. La librería LANZA
               ``InvalidSignature`` si no es válida (no devuelve False):
               capturadla.
            3. Registrar en el log el resultado (válida/inválida) y el algoritmo.

        POR QUÉ
            Si la verificación falla el mensaje debe RECHAZARSE (el enunciado:
            "rechazar firmas modificadas o inválidas"). Un error típico es
            capturar la excepción y seguir como si nada.

        PREGUNTAS DEFENSA
            * Muestra una prueba en la que una firma alterada sea rechazada
              (lo pide literalmente la memoria).
            * ¿Cómo sabes que la clave pública es de verdad del remitente?
        """
        raise NotImplementedError("CryptoService.verify_signature")
