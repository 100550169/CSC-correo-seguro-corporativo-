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
    """Sobrescribe con ceros todo el contenido de ``buffer``."""
    #comprueba que "buffer" es del tipo bytearray.
    # si no lo es se convierte
    if type(buffer)!= bytearray:
        raise TypeError ("Valor del buffer incorrecto")
    else:
        buffer[:]=bytearray(len(buffer))
    