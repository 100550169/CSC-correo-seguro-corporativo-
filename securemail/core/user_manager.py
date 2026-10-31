"""
user_manager.py — Registro e inicio de sesión de empleados.

Es la clase ``UserManager`` del esqueleto de vuestra especificación. Aquí
está la LÓGICA DE APLICACIÓN (validar entradas, consultar la BD, limitar
intentos), mientras que las operaciones criptográficas se delegan en
``securemail/crypto/passwords.py`` y ``securemail/crypto/keys.py``, que
implementáis vosotros. El enunciado valora esta "separación razonable entre
lógica de aplicación y operaciones criptográficas".

Flujo de REGISTRO
    1. Validar nombre y contraseña (formato, longitud).
    2. Comprobar que el usuario no existe.
    3. passwords.hash_password(...)              -> cadena PHC         [alumnos]
    4. keys.generate_encryption_keypair()        -> par RSA            [alumnos]
    5. keys.generate_signing_keypair()           -> par Ed25519        [alumnos]
    6. keys.protect_private_key(...) x2          -> privadas cifradas  [alumnos]
    7. Guardar en la BD (solo PHC, públicas y privadas PROTEGIDAS).

Flujo de LOGIN
    1. Comprobar si la pareja (cliente, usuario) está bloqueada por demasiados
       intentos fallidos.
    2. passwords.verify_password(...)            (incluso si el usuario no
       existe, contra passwords.dummy_phc(), para no revelar si existe)
    3. keys.unprotect_private_key(...) x2        -> claves en memoria  [alumnos]

Este fichero es CARCASA: ya está completo.
"""

from __future__ import annotations

import re
import threading
import time

from securemail import config
from securemail.core.audit import log_crypto
from securemail.core.session_keys import UnlockedKeys
from securemail.core.storage import Storage
from securemail.crypto import keys, passwords
from securemail.crypto.exceptions import AuthenticationError, KeyProtectionError

_USERNAME_RE = re.compile(config.USERNAME_PATTERN)

#: Mensaje único para cualquier fallo de login. Ser genérico es intencionado:
#: decir "el usuario no existe" o "la contraseña es incorrecta" por separado
#: permitiría a un atacante averiguar qué cuentas existen.
GENERIC_LOGIN_ERROR = "Usuario o contraseña incorrectos."


class UserManager:
    """Gestiona el registro, la autenticación y las credenciales de los empleados."""

    def __init__(self, storage: Storage) -> None:
        self._storage = storage
        # Intentos fallidos por PAREJA (cliente, usuario):
        #   {(client_id, username): (nº_fallos, instante_del_último)}
        # Contar por pareja (y no solo por usuario) evita que un atacante deje
        # sin acceso a la víctima fallando a propósito con su nombre: solo se
        # bloquea a sí mismo (corrección de la revisión de código).
        self._failures: dict[tuple[str, str], tuple[int, float]] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------- validaciones
    @staticmethod
    def validate_username(username: str) -> str:
        """Normaliza (minúsculas, sin espacios) y valida el nombre de usuario.

        Raises:
            ValueError: si no cumple el patrón permitido.
        """
        normalized = username.strip().lower()
        if not _USERNAME_RE.fullmatch(normalized):
            raise ValueError(
                "El usuario debe tener entre 3 y 32 caracteres: letras minúsculas, "
                "números, punto, guion o guion bajo."
            )
        return normalized

    @staticmethod
    def validate_password_policy(password: str) -> None:
        """Política mínima de contraseña (validación de entrada, no criptografía).

        El enunciado pide que las contraseñas sean "a ser posible robustas".

        Raises:
            ValueError: si la contraseña es débil.
        """
        if len(password) < config.MIN_PASSWORD_LENGTH:
            raise ValueError(f"La contraseña debe tener al menos {config.MIN_PASSWORD_LENGTH} caracteres.")
        classes = [
            any(c.islower() for c in password),
            any(c.isupper() for c in password),
            any(c.isdigit() for c in password),
            any(not c.isalnum() for c in password),
        ]
        if sum(classes) < 3:
            raise ValueError(
                "La contraseña debe combinar al menos 3 de: minúsculas, mayúsculas, números y símbolos."
            )

    # ----------------------------------------------------------------- registro
    def register_user(self, username: str, password: str) -> None:
        """Registra un empleado nuevo.

        Raises:
            ValueError: datos de entrada no válidos o usuario ya existente.
            NotImplementedError: alguna función criptográfica aún no existe.
        """
        username = self.validate_username(username)
        self.validate_password_policy(password)
        if self._storage.user_exists(username):
            raise ValueError("Ese nombre de usuario ya está registrado.")

        # --- Operaciones criptográficas (implementadas por los alumnos) ---
        password_phc = passwords.hash_password(password)
        enc_private_pem, enc_public_pem = keys.generate_encryption_keypair()
        sig_private_pem, sig_public_pem = keys.generate_signing_keypair()
        enc_private_protected = keys.protect_private_key(enc_private_pem, password)
        sig_private_protected = keys.protect_private_key(sig_private_pem, password)
        # Nota: enc_private_pem y sig_private_pem son ``bytes`` (inmutables) y
        # no se pueden sobrescribir; se liberan al salir de la función.
        # Comentad esta limitación en la memoria (ver crypto/memory.py).

        self._storage.add_user(
            username,
            password_phc,
            enc_public_pem,
            sig_public_pem,
            enc_private_protected,
            sig_private_protected,
        )
        log_crypto("AUTH", "Usuario registrado; claves generadas y protegidas", user=username)

    # -------------------------------------------------------------------- login
    def _check_lockout(self, key: tuple[str, str]) -> None:
        """Bloquea temporalmente tras demasiados fallos (anti fuerza bruta online)."""
        with self._lock:
            count, last = self._failures.get(key, (0, 0.0))
            if count >= config.MAX_LOGIN_ATTEMPTS:
                if time.monotonic() - last < config.LOGIN_LOCKOUT_SECONDS:
                    log_crypto("ALERTA", "Login bloqueado por exceso de intentos", user=key[1])
                    raise AuthenticationError(
                        "Demasiados intentos fallidos. Espera unos minutos y vuelve a intentarlo."
                    )
                self._failures.pop(key, None)  # el bloqueo ya expiró

    def _register_failure(self, key: tuple[str, str]) -> None:
        """Anota un fallo y mantiene acotado el tamaño de la tabla de fallos."""
        now = time.monotonic()
        with self._lock:
            # 1. Olvidar fallos antiguos (su ventana de bloqueo ya pasó).
            stale = [k for k, (_, last) in self._failures.items()
                     if now - last >= config.LOGIN_LOCKOUT_SECONDS]
            for k in stale:
                del self._failures[k]
            # 2. Si aún está llena, descartar la entrada más antigua: así nadie
            #    puede agotar la memoria probando millones de nombres.
            if key not in self._failures and len(self._failures) >= config.MAX_TRACKED_LOGIN_FAILURES:
                oldest = min(self._failures, key=lambda k: self._failures[k][1])
                del self._failures[oldest]
            count, _ = self._failures.get(key, (0, 0.0))
            self._failures[key] = (count + 1, now)

    def authenticate_user(self, username: str, password: str, client_id: str = "local") -> UnlockedKeys:
        """Autentica a un empleado y desbloquea sus claves privadas.

        Args:
            username: Nombre de usuario introducido.
            password: Contraseña introducida.
            client_id: Identificador del cliente que intenta entrar (la web pasa
                la IP de origen). Los fallos se cuentan por (cliente, usuario).

        Returns:
            Las claves privadas descifradas, para guardarlas en ``KeyVault``.

        Raises:
            AuthenticationError: credenciales incorrectas o cuenta bloqueada.
            NotImplementedError: alguna función criptográfica aún no existe.
        """
        try:
            username = self.validate_username(username)
        except ValueError:
            raise AuthenticationError(GENERIC_LOGIN_ERROR) from None
        attempt_key = (client_id, username)
        self._check_lockout(attempt_key)

        record = self._storage.get_user(username)
        # Si el usuario no existe se verifica contra una cadena PHC ficticia:
        # así el tiempo de respuesta es el mismo y no se revela si existe.
        stored_phc = record.password_phc if record else passwords.dummy_phc()
        password_ok = passwords.verify_password(password, stored_phc)

        if record is None or not password_ok:
            self._register_failure(attempt_key)
            log_crypto("AUTH", "Intento de autenticación", user=username, result="FALLO")
            raise AuthenticationError(GENERIC_LOGIN_ERROR)

        with self._lock:
            self._failures.pop(attempt_key, None)

        try:
            enc_private = keys.unprotect_private_key(record.enc_private_protected, password)
            sig_private = keys.unprotect_private_key(record.sig_private_protected, password)
        except KeyProtectionError:
            # La contraseña era correcta pero la clave no se pudo desproteger:
            # indica datos alterados en la BD. Se trata como incidente.
            log_crypto("ALERTA", "No se pudieron desproteger las claves privadas", user=username)
            raise AuthenticationError("No se pudieron desbloquear tus claves privadas.") from None

        log_crypto("AUTH", "Intento de autenticación", user=username, result="ÉXITO")
        return UnlockedKeys(username, enc_private, sig_private)
