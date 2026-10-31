"""
memory.py — Borrado de material sensible en memoria.        [ZONA DEL ALUMNO]

Requisito (RNF-3 de vuestra especificación): las variables con material
criptográfico sensible deben sobrescribirse explícitamente tras usarse.

Contexto que debéis entender (y explicar en la memoria):
    * En Python los objetos ``bytes`` y ``str`` son INMUTABLES: no se pueden
      sobrescribir. Por eso el material sensible que queráis borrar debe vivir
      en un ``bytearray`` (mutable).
    * Aun así, Python puede haber hecho copias internas que no controláis
      (por ejemplo, al convertir a ``bytes`` para pasarlo a la librería).
      El borrado es de "mejor esfuerzo", no una garantía absoluta. Reconocer
      esta limitación en la memoria demuestra comprensión.

La carcasa ya llama a ``zeroize`` en dos sitios:
    * Al cerrar sesión, sobre las claves privadas desbloqueadas.
    * Tras procesar cada mensaje, si vuestras funciones devuelven bytearray.
"""

from __future__ import annotations


def zeroize(buffer: bytearray) -> None:
    """Sobrescribe con ceros todo el contenido de ``buffer``.

    QUÉ HAY QUE HACER
        1. Comprobar que ``buffer`` es realmente un ``bytearray`` (si no, no se
           puede borrar: decidid si lanzar ``TypeError``).
        2. Poner a 0 cada uno de sus bytes, SIN cambiar su longitud ni crear un
           objeto nuevo (reasignar la variable no borra el original).

    POR QUÉ
        Si un atacante consigue un volcado de memoria (core dump, fichero de
        paginación, depurador), las claves que sigan en RAM quedarían expuestas.

    PREGUNTAS DEFENSA
        * ¿Por qué no sirve hacer ``clave = None``?
        * ¿Por qué no se puede borrar un objeto ``bytes``?
        * ¿Qué garantías reales da esto en Python frente a Java?

    DOCUMENTACIÓN
        Documentación de Python: tipo ``bytearray`` y asignación por slices.
    """
    raise NotImplementedError("memory.zeroize")
