"""
securemail.crypto — ZONA DEL ALUMNO: todas las operaciones criptográficas.

    passwords.py   Hash y verificación de contraseñas (Argon2id, formato PHC).
    keys.py        Pares de claves RSA-OAEP y Ed25519, protección de las
                   privadas en reposo (Argon2id + AES-256-GCM), huellas,
                   validación de PEM importados y exportación cifrada.
    service.py     CryptoService: cifrado híbrido (AES-256-GCM + RSA-OAEP)
                   y firma digital Ed25519.
    memory.py      Borrado de material sensible en memoria (zeroize).
    exceptions.py  Excepciones propias que la carcasa traduce a la UI.

El resto de la aplicación (core/, web/) no hace criptografía: solo llama a
estas funciones. Si alguna lanzara ``NotImplementedError``, la interfaz web
mostraría "Pendiente de implementar: <función>" en lugar de fallar.

Ver GUIA_IMPLEMENTACION.md para la relación de cada función con la rúbrica
y con las preguntas de la memoria.
"""
