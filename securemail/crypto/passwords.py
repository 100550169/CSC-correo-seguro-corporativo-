"""
passwords.py — Almacenamiento y verificación de contraseñas. 

Cubre el punto 1 del enunciado ("Registro y autenticación de usuarios") y el
criterio de la rúbrica "Autenticación de usuarios" (1,5 puntos).
Requisito RF-01 de vuestra especificación.

Requisitos que debéis cumplir (de vuestra especificación técnica):
    * PROHIBIDO guardar la contraseña en claro o con un hash simple
      (MD5, SHA-1, SHA-256 sin sal).
    * Usar una función de derivación lenta y con sal: Argon2id (recomendada),
      PBKDF2-HMAC-SHA256 con >= 600 000 iteraciones, o bcrypt.
    * Sal ALEATORIA y ÚNICA por usuario, de al menos 16 bytes, generada con un
      CSPRNG (módulo ``secrets`` u ``os.urandom``; NUNCA el módulo ``random``).
    * Guardar el resultado en formato PHC, por ejemplo:
          $argon2id$v=19$m=<mem>,t=<iter>,p=<hilos>$<sal_b64>$<hash_b64>
    * Comparar en TIEMPO CONSTANTE (``hmac.compare_digest``).

Los parámetros (memoria, iteraciones, tamaño de sal...) están en
``securemail/config.py``
"""

from __future__ import annotations
import secrets
import base64
import hmac
from securemail.core.audit import log_crypto
from argon2.low_level import hash_secret_raw,Type,HashingError
from securemail.config import PASSWORD_SALT_BYTES,ARGON2_TIME_COST,ARGON2_MEMORY_COST_KIB,ARGON2_PARALLELISM,ARGON2_HASH_LENGTH




def hash_password(password: str) -> str:
    """Deriva y devuelve la cadena PHC que se guardará en la base de datos.
    PHC es una especificación sobre el formato de cadenas que son utilizadas en funciones hash.
    No es un estándar, pero es utilizada en el algoritmo argon2."""
    salt=secrets.token_bytes(PASSWORD_SALT_BYTES)
    password_bytes= password.encode("utf-8")

    password_hash = hash_secret_raw(password_bytes,salt,ARGON2_TIME_COST,ARGON2_MEMORY_COST_KIB,ARGON2_PARALLELISM,ARGON2_HASH_LENGTH,Type.ID)
    
    salt_b64=base64.b64encode(salt)
    salt_d=salt_b64.decode("ascii")

    hash_b64=base64.b64encode(password_hash)
    hash_d=hash_b64.decode("ascii")

    salt_clean=salt_d.rstrip("=")
    hash_clean=hash_d.rstrip("=")

    phc = f"$argon2id$v=19$m={ARGON2_MEMORY_COST_KIB},t={ARGON2_TIME_COST},p={ARGON2_PARALLELISM}${salt_clean}${hash_clean}"

    log_crypto(
    "AUTH",
    "Hash de contraseña generado",
    kdf="Argon2id",
    kdf_params=f"m={ARGON2_MEMORY_COST_KIB},t={ARGON2_TIME_COST},p={ARGON2_PARALLELISM}",
    salt_bytes=PASSWORD_SALT_BYTES
    )
    return phc


def verify_password(password: str, stored_phc: str) -> bool:
    """Comprueba una contraseña contra la cadena PHC guardada."""

    #Divide con "$" las distintas partes de la phc y comprueba que estan las 6 partes que debe haber.
    parts=stored_phc.split("$")
    
    #(parts[0] debe estar vacío: la cadena PHC empieza por "$")
    if len(parts)!=6 or parts[0]!="":
        return False
    #Si las partes 1 y dos no coinciden con los valores que deberian, devuelve False. 
    if parts[1]!="argon2id":
        return False
    if parts[2]!="v=19":
        return False
    
    #Recoge los parametros m,t y p y comprueba que no falta ninguna y que los parametros se llaman "m","t" y "p". 
    parametros=parts[3].split(",")

    if len(parametros)!=3:
        return False

    m=parametros[0].split("=")
    if len(m)!=2 or m[0]!="m":
        return False

    t=parametros[1].split("=")
    if len(t)!=2 or t[0]!="t":
            return False
    
    p=parametros[2].split("=")
    if len(p)!=2 or p[0]!="p":
            return False
     
    try:
        memory_cost = int(m[1])
        time_cost = int(t[1])
        parallelism = int(p[1])

    except ValueError:
        return False

    #Comprueba que los valores están dentro de sus parametros.
    #SUELO = lo configurado en config.py: si alguien modifica la BD y pone
    #parámetros más débiles (p. ej. m=8192,t=1), el hash sería mucho más barato
    #de atacar por fuerza bruta. Por eso NUNCA se acepta menos coste del que
    #usa hash_password (ataque de "degradación de parámetros").
    #TECHO = límite anti-DoS: una PHC con m o t enormes haría que cada login
    #consumiera gigas de memoria o minutos de CPU.
    if memory_cost<ARGON2_MEMORY_COST_KIB or memory_cost>2*ARGON2_MEMORY_COST_KIB:
         return False

    if time_cost<ARGON2_TIME_COST or time_cost>2*ARGON2_TIME_COST:
         return False

    if parallelism<1 or parallelism>4:
         return False

    #Recupera el salt
    salt_b64=parts[4]
    padding = (-len(parts[4])) % 4

    salt_b64=salt_b64.ljust(len(salt_b64)+padding,"=") 
    


    #Recupera el hash
    hash_b64=parts[5]
    padding = (-len(parts[5])) % 4
    
    hash_b64=hash_b64.ljust(len(hash_b64)+padding,"=") 
        

    try:
        stored_hash=base64.b64decode(hash_b64,validate=True)
        salt=base64.b64decode(salt_b64,validate=True)
    except ValueError:
         return False 

    if len(salt)!= PASSWORD_SALT_BYTES: 
         return False
    if len(stored_hash)!= ARGON2_HASH_LENGTH: 
             return False
    try:
        calculated_hash = hash_secret_raw(
        password.encode("utf-8"),
        salt,
        time_cost,
        memory_cost,
        parallelism,
        len(stored_hash),
        Type.ID
        )
    except HashingError:
         return False

    #Compara los hashes y devuelve una variable booleana.
    result=hmac.compare_digest(stored_hash,calculated_hash)
    log_crypto(
    "AUTH",
    "Verificación de contraseña",
    kdf="Argon2id",
    result="OK" if result else "FALLO"
    )

    return result


#PHC "señuelo": se calcula UNA sola vez (la primera vez que se pide) y se
#reutiliza. Así un login con usuario inexistente cuesta exactamente lo mismo
#que uno con usuario existente y contraseña mala: UN Argon2id (el de
#verify_password). Si se recalculara en cada llamada costaría DOS, y midiendo
#el tiempo de respuesta se sabría qué usuarios existen (enumeración por tiempo).
_DUMMY_PHC: str | None = None


def dummy_phc() -> str:
    """Devuelve una cadena PHC válida pero que no corresponde a nadie.

    Siempre devuelve la MISMA cadena (calculada una vez y guardada)."""
    global _DUMMY_PHC
    if _DUMMY_PHC is None:
        _DUMMY_PHC = _make_dummy_phc()
    return _DUMMY_PHC


def _make_dummy_phc() -> str:
    """Genera una PHC con los parámetros reales y una contraseña aleatoria
    que nadie conoce (se descarta), así que nunca verificará."""

    # Generamos la contraseña aleatoria y hacemos el hash
    salt=secrets.token_bytes(PASSWORD_SALT_BYTES)

    password_bytes = secrets.token_bytes()
    password_hash = hash_secret_raw(password_bytes,salt,ARGON2_TIME_COST,ARGON2_MEMORY_COST_KIB,ARGON2_PARALLELISM,ARGON2_HASH_LENGTH,Type.ID)
    
    salt_b64=base64.b64encode(salt)
    salt_d=salt_b64.decode("ascii")

    hash_b64=base64.b64encode(password_hash)
    hash_d=hash_b64.decode("ascii")

    salt_clean=salt_d.rstrip("=")
    hash_clean=hash_d.rstrip("=")

    phc = f"$argon2id$v=19$m={ARGON2_MEMORY_COST_KIB},t={ARGON2_TIME_COST},p={ARGON2_PARALLELISM}${salt_clean}${hash_clean}"
    return phc
