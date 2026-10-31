"""
config.py — Configuración central de la aplicación.

Aquí se agrupan TODOS los parámetros ajustables, para no tener "números mágicos"
repartidos por el código. Hay dos tipos de parámetros:

1. Parámetros de la CARCASA (rutas, límites de tamaño, modo maqueta...).
   Ya están rellenos.

2. Parámetros CRIPTOGRÁFICOS. Están marcados con "TODO (alumnos)". Debéis
   decidir sus valores, usarlos desde securemail/crypto/ y JUSTIFICARLOS en la
   memoria (la rúbrica puntúa la "elección correcta de algoritmos, modos y
   parámetros"). Los valores ``None`` hacen que, si se usan sin rellenar,
   el fallo sea evidente en lugar de silencioso.
"""

from __future__ import annotations

from pathlib import Path

# -----------------------------------------------------------------------------
# 1. CARCASA: rutas y límites
# -----------------------------------------------------------------------------

#: Carpeta raíz del proyecto (la que contiene run.py).
BASE_DIR: Path = Path(__file__).resolve().parent.parent

#: Carpeta para datos generados (base de datos). Está en .gitignore.
INSTANCE_DIR: Path = BASE_DIR / "instance"

#: Fichero SQLite con usuarios, claves públicas, claves privadas PROTEGIDAS
#: y mensajes CIFRADOS. Nunca debe contener nada en claro.
DATABASE_PATH: Path = INSTANCE_DIR / "securemail.db"

#: Carpeta y fichero del log de auditoría criptográfica.
LOG_DIR: Path = BASE_DIR / "logs"
AUDIT_LOG_PATH: Path = LOG_DIR / "audit.log"

#: Nº máximo de entradas del log que se guardan en memoria para la consola web.
AUDIT_BUFFER_SIZE: int = 500

#: Tamaño máximo del cuerpo de un mensaje (5 MB, según el RNF de rendimiento).
#: Validar el tamaño ANTES de procesar evita abusos de memoria/CPU.
MAX_BODY_BYTES: int = 5 * 1024 * 1024

#: Tamaño máximo de UN campo de formulario (el cuerpo del correo).
#: Los formularios viajan "URL-encoded": cada carácter no ASCII (á, ñ, €...)
#: ocupa varios bytes y cada byte se escribe como "%XX" (3 caracteres), así que
#: un texto de 5 MB puede ocupar hasta ~3 veces más en la petición. El límite
#: REAL del cuerpo (5 MB en UTF-8) se comprueba después en MessageProcessor.
#: (Corrección de la revisión de código: Flask 3.1 limita por defecto cada
#: campo a 500 KB, lo que impedía enviar mensajes grandes.)
MAX_FORM_FIELD_BYTES: int = 3 * MAX_BODY_BYTES

#: Tamaño máximo de una petición HTTP completa (todos los campos + margen).
MAX_REQUEST_BYTES: int = MAX_FORM_FIELD_BYTES + 512 * 1024

#: Longitud máxima del asunto.
MAX_SUBJECT_CHARS: int = 200

#: Reglas de formato para nombres de usuario (validación de entradas).
USERNAME_PATTERN: str = r"^[a-z0-9._-]{3,32}$"

#: Longitud mínima de contraseña que exige la carcasa (validación de entrada,
#: NO criptografía). Podéis endurecerla.
MIN_PASSWORD_LENGTH: int = 12

#: Protección básica contra fuerza bruta en el login (lo gestiona la carcasa).
#: Los fallos se cuentan por pareja (cliente, usuario): un atacante solo se
#: bloquea a sí mismo y no puede dejar sin acceso a la víctima desde otro equipo.
MAX_LOGIN_ATTEMPTS: int = 5
LOGIN_LOCKOUT_SECONDS: int = 300
#: Nº máximo de parejas (cliente, usuario) con fallos que se recuerdan. Evita
#: que alguien llene la memoria probando millones de nombres distintos.
MAX_TRACKED_LOGIN_FAILURES: int = 10_000

#: Tiempo de inactividad tras el que se cierra la sesión y se BORRAN de memoria
#: las claves privadas desbloqueadas (aunque el usuario no pulse "Salir").
SESSION_IDLE_SECONDS: int = 15 * 60

#: Duración máxima absoluta de una sesión, aunque haya actividad.
SESSION_MAX_SECONDS: int = 8 * 60 * 60

#: MODO MAQUETA: permite entrar como "invitado" para ver todas las pantallas
#: aunque la criptografía todavía no esté implementada. Muestra mensajes de
#: ejemplo FALSOS (solo visuales). Ponedlo a False para la entrega final.
PREVIEW_MODE_ENABLED: bool = True

# -----------------------------------------------------------------------------
# 2. CRIPTOGRAFÍA — TODO (alumnos): elegid, usad y justificad estos valores.
# -----------------------------------------------------------------------------
# Pistas de vuestra especificación técnica (no son la única opción válida):
#   * Contraseñas: Argon2id (memoria, iteraciones, paralelismo) o PBKDF2 >= 600 000.
#   * Sal: al menos 16 bytes generados con un CSPRNG.
#   * Cifrado simétrico: AES-256-GCM -> clave de 32 bytes, nonce de 12 bytes.
#   * Envoltura de clave: RSA-OAEP con módulo >= 2048 bits (objetivo: 4096).
#   * Firma: Ed25519 (o ECDSA P-256 / RSA-PSS).
# Preguntaos en cada uno: ¿qué ataque mitiga este valor? ¿qué coste tiene?

ARGON2_TIME_COST: int | None = None        # TODO (alumnos): nº de pasadas (t)
ARGON2_MEMORY_COST_KIB: int | None = None  # TODO (alumnos): memoria en KiB (m)
ARGON2_PARALLELISM: int | None = None      # TODO (alumnos): hilos (p)
ARGON2_HASH_LENGTH: int | None = None      # TODO (alumnos): bytes de salida
PASSWORD_SALT_BYTES: int | None = None     # TODO (alumnos): bytes de sal

AES_KEY_BYTES: int | None = None           # TODO (alumnos): tamaño de clave AES
GCM_NONCE_BYTES: int | None = None         # TODO (alumnos): tamaño del nonce/IV
GCM_TAG_BYTES: int | None = None           # TODO (alumnos): tamaño de la etiqueta

RSA_KEY_BITS: int | None = None            # TODO (alumnos): tamaño del módulo RSA
RSA_PUBLIC_EXPONENT: int | None = None     # TODO (alumnos): exponente público
