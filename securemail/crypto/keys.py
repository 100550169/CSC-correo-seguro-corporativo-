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


# =============================================================================
# 1. Generación de pares de claves
# =============================================================================
def generate_encryption_keypair() -> tuple[bytes, bytes]:
    """Genera el par de claves para CIFRADO (envoltura de la clave de sesión).

    Returns:
        ``(private_pem, public_pem)``: privada en PEM PKCS#8 SIN cifrar (la
        protegerá después ``protect_private_key``) y pública en PEM
        SubjectPublicKeyInfo.

    QUÉ HAY QUE HACER
        1. Generar un par RSA con el tamaño y exponente público de config
           (vuestra especificación: mínimo 2048 bits, objetivo 4096).
        2. Serializar la privada (PKCS#8) y la pública (SubjectPublicKeyInfo) a PEM.
        3. Registrar en el log el algoritmo y el tamaño en bits (no la clave).

    POR QUÉ
        El tamaño del módulo determina la seguridad: 2048 bits ≈ 112 bits de
        seguridad; 3072 ≈ 128; 4096 algo más, a costa de más tiempo.

    PREGUNTAS DEFENSA
        * ¿Por qué 65537 como exponente público?
        * ¿Cuánto tarda generar una clave de 4096 bits y por qué no importa?

    DOCUMENTACIÓN
        cryptography: "Asymmetric algorithms > RSA" (generación y serialización)
        y "Key Serialization".
    """
    raise NotImplementedError("keys.generate_encryption_keypair")


def generate_signing_keypair() -> tuple[bytes, bytes]:
    """Genera el par de claves para FIRMA DIGITAL.

    Returns:
        ``(private_pem, public_pem)`` con los mismos formatos que la función anterior.

    QUÉ HAY QUE HACER
        1. Generar un par Ed25519 (o ECDSA P-256 si lo preferís; justificadlo).
        2. Serializar ambas a PEM.
        3. Registrar algoritmo y tamaño en el log.

    POR QUÉ
        Ed25519 es rápido, tiene claves pequeñas y es determinista: no necesita
        un número aleatorio por firma (en ECDSA, reutilizar ese número revela
        la clave privada — así se rompió la PlayStation 3).

    PREGUNTAS DEFENSA
        * ¿Qué ventaja tiene Ed25519 frente a ECDSA en cuanto a aleatoriedad?
        * ¿Qué nivel de seguridad ofrece Ed25519?

    DOCUMENTACIÓN
        cryptography: "Asymmetric algorithms > Ed25519 signing".
    """
    raise NotImplementedError("keys.generate_signing_keypair")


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
    raise NotImplementedError("keys.protect_private_key")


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
    raise NotImplementedError("keys.unprotect_private_key")


# =============================================================================
# 3. Utilidades sobre claves públicas (directorio de empleados)
# =============================================================================
def public_key_fingerprint(public_pem: bytes) -> str:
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
    raise NotImplementedError("keys.public_key_fingerprint")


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
    raise NotImplementedError("keys.validate_public_key_pem")


def export_private_key_pem(private_pem: bytes | bytearray, passphrase: str) -> bytes:
    """Exporta una clave privada como PEM PKCS#8 CIFRADO con una passphrase.

    Lo usa la pantalla "Claves" para que el empleado haga una copia de
    seguridad. La exportación nunca debe producir un PEM sin cifrar.

    QUÉ HAY QUE HACER
        Cargar la clave privada y volver a serializarla a PKCS#8 cifrado con la
        passphrase indicada. Registrad en el log que se exportó (no el PEM).
    """
    raise NotImplementedError("keys.export_private_key_pem")
