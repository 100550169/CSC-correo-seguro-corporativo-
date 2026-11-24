"""
memory.py — Borrado de material sensible en memoria.        [ZONA DEL ALUMNO]

Requisito (RNF-3 de la especificación): las variables con material
criptográfico sensible deben sobrescribirse explícitamente tras usarse.

Contexto:
    * En Python los objetos ``bytes`` y ``str`` son INMUTABLES: no se pueden
      sobrescribir. Por eso el material sensible que se quiere borrar vive
      en un ``bytearray`` (mutable), y ``zeroize`` rechaza cualquier otro tipo.
    * Aun así, Python o la librería pueden haber hecho copias internas que no
      controlamos (por ejemplo, al convertir a ``bytes`` para pasarlo a RSA).
      El borrado es de "mejor esfuerzo", no una garantía absoluta.

Dónde se llama a ``zeroize``:
    * keys.py      -> la KEK derivada de la contraseña, al proteger y al
                      desproteger una clave privada.
    * service.py   -> la clave AES de sesión, al cifrar y al descifrar (en un
                      ``finally``: también si el descifrado falla).
    * core/session_keys.py -> las claves privadas desbloqueadas, al cerrar
                      sesión o cuando la sesión caduca.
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
    