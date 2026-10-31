"""
passwords.py — Almacenamiento y verificación de contraseñas.   [ZONA DEL ALUMNO]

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
``securemail/config.py`` como TODO. Rellenadlos y usadlos desde aquí.

Quién llama a estas funciones: ``securemail/core/user_manager.py``.
"""

from __future__ import annotations


def hash_password(password: str) -> str:
    """Deriva y devuelve la cadena PHC que se guardará en la base de datos.

    Args:
        password: Contraseña en claro introducida por el usuario.

    Returns:
        Cadena en formato PHC con algoritmo, versión, parámetros, sal y hash.

    QUÉ HAY QUE HACER
        1. Generar una sal nueva con un CSPRNG del tamaño elegido en config.
        2. Derivar el hash con Argon2id (o la KDF elegida) usando esa sal y los
           parámetros de config. Para poder construir vosotros la cadena PHC y
           hacer la comparación en tiempo constante, os conviene usar la API de
           "bajo nivel" que devuelve los bytes crudos del hash.
        3. Codificar sal y hash (base64 sin relleno es lo habitual en PHC) y
           montar la cadena PHC.
        4. Registrar en el log de auditoría la KDF y sus parámetros (NUNCA la
           contraseña ni el hash): ``log_crypto("AUTH", ..., kdf=..., kdf_params=...)``.

    POR QUÉ
        * La SAL hace que dos usuarios con la misma contraseña tengan hashes
          distintos e inutiliza las tablas precalculadas (rainbow tables).
        * Una KDF LENTA y con mucha MEMORIA (Argon2id) encarece los ataques de
          diccionario/fuerza bruta con GPU si roban la base de datos.
        * El formato PHC guarda los parámetros junto al hash: permite verificar
          y endurecer parámetros en el futuro sin romper cuentas antiguas.

    PREGUNTAS DEFENSA
        * ¿Por qué no basta con SHA-256(contraseña + sal)?
        * ¿Qué diferencia hay entre Argon2i, Argon2d y Argon2id?
        * ¿La sal es secreta? ¿Dónde se guarda?
        * ¿Qué ocurre si dos usuarios eligen la misma contraseña?

    DOCUMENTACIÓN
        argon2-cffi: sección "low_level" (``hash_secret_raw`` y ``Type``).
        Python: módulos ``secrets`` y ``base64``.
    """
    raise NotImplementedError("passwords.hash_password")


def verify_password(password: str, stored_phc: str) -> bool:
    """Comprueba una contraseña contra la cadena PHC guardada.

    Args:
        password: Contraseña en claro que introduce el usuario al hacer login.
        stored_phc: Cadena PHC guardada al registrarse.

    Returns:
        ``True`` si coincide, ``False`` si no.

    QUÉ HAY QUE HACER
        1. Separar la cadena PHC en sus partes y validar que el algoritmo y los
           parámetros son los esperados (¡cuidado con cadenas manipuladas!).
        2. Decodificar la sal y el hash guardado.
        3. Volver a derivar el hash de ``password`` con LA MISMA sal y LOS MISMOS
           parámetros que figuran en la cadena.
        4. Comparar el hash recién calculado con el guardado usando
           ``hmac.compare_digest`` (nunca con ``==``).
        5. Registrar en el log solo el RESULTADO (éxito/fallo).

    POR QUÉ
        La comparación con ``==`` se detiene en el primer byte distinto; midiendo
        tiempos de respuesta un atacante puede ir deduciendo el hash
        (ataque de canal lateral por tiempo). ``compare_digest`` tarda siempre
        lo mismo.

    PREGUNTAS DEFENSA
        * ¿Qué es un timing attack y cómo lo evita ``compare_digest``?
        * ¿Por qué se vuelve a derivar en vez de "descifrar" el hash?

    NOTA (ya resuelto en la carcasa)
        Si el usuario NO existe, ``UserManager`` llama igualmente a esta función
        con una cadena PHC ficticia (``dummy_phc``) para que el tiempo de
        respuesta no revele qué usuarios existen.
    """
    raise NotImplementedError("passwords.verify_password")


def dummy_phc() -> str:
    """Devuelve una cadena PHC válida pero que no corresponde a nadie.

    QUÉ HAY QUE HACER
        Generar (una vez, p. ej. calculándola la primera vez y guardándola en
        una variable del módulo) una cadena PHC con los MISMOS parámetros que
        las reales, a partir de una contraseña aleatoria que nadie conoce.

    POR QUÉ
        ``UserManager`` la usa cuando el usuario no existe: así el login tarda lo
        mismo exista o no el usuario y no se pueden enumerar cuentas.
    """
    raise NotImplementedError("passwords.dummy_phc")
