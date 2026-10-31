# Guía de implementación (para el grupo)

Esta guía os dice **qué** implementar, **en qué orden** y **qué parte de la
nota** cubre cada pieza. No contiene soluciones: el código criptográfico lo
escribís vosotros. Cada función de `securemail/crypto/` tiene además, en su
docstring, los pasos, el porqué y preguntas de defensa.

---

## 1. Orden recomendado

| # | Fichero / función | Qué desbloquea en la app |
|---|---|---|
| 0 | `config.py` → rellenar parámetros `TODO` | Todo lo demás |
| 1 | `crypto/memory.py` → `zeroize` | Borrado de claves al cerrar sesión |
| 2 | `crypto/passwords.py` → `hash_password`, `verify_password`, `dummy_phc` | Registro y login (parcial) |
| 3 | `crypto/keys.py` → `generate_encryption_keypair`, `generate_signing_keypair` | Registro completo |
| 4 | `crypto/keys.py` → `protect_private_key`, `unprotect_private_key` | Login completo |
| 5 | `crypto/keys.py` → `public_key_fingerprint` | Huellas en redactor y claves |
| 6 | `crypto/service.py` → `algorithm_info`, `sign_message`, `encrypt_hybrid_message` | Enviar correos |
| 7 | `crypto/service.py` → `decrypt_hybrid_message`, `verify_signature` | Abrir correos (insignia verde) |
| 8 | `crypto/keys.py` → `validate_public_key_pem`, `export_private_key_pem` | Pantalla de claves |
| 9 | Cuerpos de `tests/test_*.py` | Pruebas positivas y negativas |

Después de cada paso: `python -m pytest -v` y probad en la web.

## 2. Mapa: función → enunciado → rúbrica → memoria

| Función(es) | Punto del enunciado | Criterio de la rúbrica (pts) | Pregunta de la memoria |
|---|---|---|---|
| `passwords.*` | 1. Registro y autenticación | Autenticación de usuarios (1,5) | ¿Cómo se realiza la autenticación…? |
| `encrypt_hybrid_message`, `decrypt_hybrid_message` | 2. Cifrado/descifrado | Cifrado y descifrado (1,5) | ¿Para qué utiliza cifrado simétrico, asimétrico…? |
| Tag AES-GCM + AAD | 3. Etiquetas de autenticación | Integridad/autenticación (1,0) | ¿Cómo garantiza la integridad…? |
| `sign_message`, `verify_signature` | 4. Firma digital | Firma digital (1,5) | ¿Para qué utiliza la firma digital…? |
| `keys.*`, `memory.zeroize`, nonces | 5. Generación y almacenamiento | Claves/IVs/nonces (2,0) | (aparece en varias preguntas) |
| `tests/*` | Otras consideraciones | Calidad del software (2,5) | Pruebas realizadas y 3 ataques mitigados |

## 3. Reglas que no debéis romper

- **Aleatoriedad**: solo `secrets` u `os.urandom` (o lo que use internamente
  `cryptography`). Nunca el módulo `random`.
- **Nada constante**: ni claves, ni sales, ni IV/nonces fijos en el código.
- **Algoritmos prohibidos**: DES, 3DES, RC4, MD5, SHA-1, AES-ECB, AES-CBC sin
  MAC, RSA sin relleno o con PKCS#1 v1.5.
- **Errores de verificación**: un tag o firma inválidos lanzan excepción y el
  procesamiento se detiene. Nunca `except: pass`.
- **Logs**: usad `log_crypto(...)` de `core/audit.py`. Solo campos públicos
  (algoritmo, tamaño, IV en hex, resultado). Jamás claves, contraseñas ni texto claro.
- **Nada de `eval`, `pickle`** ni deserialización insegura.

Comprobación rápida de algoritmos prohibidos (desde la raíz del proyecto):

```bash
grep -rnwE "DES|TripleDES|RC4|ARC4|MD5|SHA1|ECB|PKCS1v15|random" securemail/crypto
```

(Saldrán coincidencias en los comentarios que explican qué está prohibido;
lo importante es que no aparezcan en código ejecutable.)

## 4. Orden de recepción y una mejora que podéis defender

La carcasa (`core/message_processor.py`) sigue el orden del esqueleto de
vuestra especificación:

1. Validar estructura → 2. desenvolver la clave y descifrar con AES-GCM
(que **verifica el tag antes** de dar texto claro) → 3. verificar la firma.

**Debilidades que os pueden preguntar en la defensa:**

- Se usa la **clave privada RSA antes** de saber si el paquete es auténtico.
- La firma se calcula sobre el **texto claro** y viaja **sin cifrar**: quien
  sospeche el contenido puede comprobar su sospecha con la clave pública.

**Mejora propuesta (opcional, puntúa en "comprensión"):** añadir una
**firma externa** sobre *metadatos + IV + ciphertext + tag + clave envuelta*,
verificarla **lo primero** en recepción (antes de tocar la clave privada) y
mover la firma interna **dentro** del contenido cifrado. Tendríais que añadir
un campo al paquete (`models.py`) y ajustar el orden en `message_processor.py`.
Si lo hacéis, explicad en la memoria por qué cumple mejor el *Cryptographic
Doom Principle*.

**Otra limitación a reconocer:** la clave AES es efímera por mensaje, pero
como la clave RSA del destinatario es fija **no hay Perfect Forward Secrecy
completa**: si roban esa clave privada, se pueden descifrar los correos antiguos.

## 5. Tres ataques para la memoria (punto de partida)

| Ataque | Dónde se mitiga | Cómo demostrarlo |
|---|---|---|
| Modificación del correo en tránsito/BD (MITM) | Tag GCM + AAD, firma | Botón *Simular manipulación* del visor; `test_hybrid.py` |
| Suplantación del remitente | Firma Ed25519 ligada a metadatos | *Suplantar al remitente*; `test_signatures.py` |
| Robo de la base de datos | Argon2id con sal; privadas cifradas | `test_keys.py::test_database_contains_no_plaintext_private_keys` |
| Fuerza bruta online / enumeración | Bloqueo por pareja (cliente, usuario), `dummy_phc`, mensaje genérico | Login repetido con contraseña errónea; `test_carcasa_seguridad.py::test_lockout_is_per_client` |
| Repetición de mensajes | `msg_id` único en la BD | `test_storage.py::test_replayed_message_id_rejected` |
| Fuga de actividad entre usuarios por la consola | Consola aislada por `console_id` | `test_web_shell.py::test_logs_api_only_shows_own_entries` |
| Robo de claves de sesiones abandonadas | Caducidad de `KeyVault` + `zeroize` | `test_carcasa_seguridad.py::test_vault_entry_expires_when_idle` |

Las cuatro últimas filas vienen de la revisión de código de la carcasa
([CHANGELOG.md](CHANGELOG.md)): os sirven como ejemplo de "errores
encontrados y cómo se mitigan" para la memoria, junto con los que mitiga
vuestra propia criptografía.

**Para vuestro `zeroize`:** la carcasa lo llama al cerrar sesión **y** cuando
una sesión caduca. Hasta que lo implementéis, veréis una línea PENDIENTE en
esos momentos.

## 6. Skills de Claude que os pueden ayudar (sin hacerlo por vosotros)

Una vez escrito vuestro código, pedid una **revisión**, no una solución:

- `/security-review` — revisión de seguridad de los cambios.
- Plugins recomendados (activables desde el catálogo): **Security Guidance**,
  **soundcheck** (`crypto-library-misuse`, `cryptographic-failures`),
  **securitymaxxing** (`/crypto`, `/authn`), **lattice** (`test-quality`).

## 7. Documentación oficial

- cryptography: <https://cryptography.io/en/latest/> — *Authenticated encryption*,
  *Asymmetric algorithms (RSA, Ed25519)*, *Key serialization*.
- argon2-cffi: <https://argon2-cffi.readthedocs.io/> — sección *low_level*.
- Python `secrets`: <https://docs.python.org/3/library/secrets.html>.
- Python `hmac.compare_digest`: <https://docs.python.org/3/library/hmac.html>.
