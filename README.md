# Correo Seguro Corporativo — Práctica final de Criptografía (UC3M)

Plataforma web local de mensajería/correo interno entre empleados con:
registro y autenticación con contraseña (Argon2id), cifrado híbrido
(AES-256-GCM + RSA-OAEP), integridad por cifrado autenticado (AEAD),
firma digital (Ed25519) y consola de auditoría criptográfica.

> **Estado: iteración 1.1 — carcasa revisada** (cambios en [CHANGELOG.md](CHANGELOG.md)). La interfaz, la base de datos, los logs y
> la orquestación están hechos. **Toda la criptografía está por implementar**
> en `securemail/crypto/` (ver [GUIA_IMPLEMENTACION.md](GUIA_IMPLEMENTACION.md)).
> Mientras falte una función, la app muestra *"Pendiente de implementar: …"*.

---

## 1. Instalación desde un entorno limpio

Requisitos: **Python 3.10 o superior** (probado con 3.12).

```bash
python -m venv .venv
```

Activar el entorno virtual:

```bash
.venv\Scripts\activate
```

(en Linux/macOS: `source .venv/bin/activate`)

```bash
pip install -r requirements.txt
```

### Dependencias (versiones fijadas en `requirements.txt`)

| Librería | Versión | Uso |
|---|---|---|
| `cryptography` | 50.0.2 | AES-GCM, RSA-OAEP, Ed25519, SHA-256, serialización PEM |
| `argon2-cffi` | 25.1.0 | Argon2id para contraseñas |
| `flask` | 3.1.3 | Interfaz web local |
| `flask-wtf` | 1.3.0 | Protección CSRF |
| `pytest` | 9.2.0 | Pruebas |

## 2. Ejecución

```bash
python run.py
```

Abrir <http://127.0.0.1:5000>. La aplicación solo escucha en `localhost`.

**Acceso directo en Windows.** `tools\iniciar_csc.bat` arranca el servidor y abre
el navegador cuando ya responde (si ya estaba en marcha, solo abre el navegador).
Para tener el acceso directo "CSC - Correo Seguro" en el escritorio, con el icono
de `assets/csc.ico`, ejecutar una vez:

```bash
powershell -ExecutionPolicy Bypass -File tools\crear_acceso_directo.ps1
```

La ventana del servidor se abre minimizada; cerrarla detiene la aplicación.

- **Modo maqueta**: en la pantalla de login, *"Entrar como invitado"* permite
  recorrer todas las pantallas con correos de ejemplo (verde, rojo y pendiente)
  sin criptografía. Desactivadlo para la entrega: `PREVIEW_MODE_ENABLED = False`
  en `securemail/config.py`.
- Los datos se guardan en `instance/securemail.db` y el log en `logs/audit.log`
  (ambos en `.gitignore`: **no se entregan**).
- Para empezar de cero, borrad la carpeta `instance/`.

## 3. Pruebas

```bash
python -m pytest -v
```

- `tests/test_storage.py`, `tests/test_web_shell.py` y `tests/test_carcasa_seguridad.py`:
  pruebas de la carcasa (27, todas pasan). La última cubre las correcciones de
  la revisión de código (ver [CHANGELOG.md](CHANGELOG.md)).
- `tests/test_passwords.py`, `test_keys.py`, `test_hybrid.py`, `test_signatures.py`:
  **esqueletos** con el nombre y la descripción de cada prueba positiva y negativa;
  aparecen como *skipped* hasta que escribáis su cuerpo.

## 4. Estructura

```
run.py                      arranque en 127.0.0.1:5000
securemail/
  config.py                 parámetros (los criptográficos son TODO)
  crypto/                   ZONA DEL ALUMNO
    exceptions.py           excepciones propias (completo)
    passwords.py            hash/verificación de contraseñas         [TODO]
    keys.py                 pares de claves, PEM, protección en reposo [TODO]
    service.py              CryptoService: cifrado híbrido y firma    [TODO]
    memory.py               borrado de material sensible             [TODO]
  core/                     CARCASA
    audit.py                log de auditoría con lista blanca de campos
    models.py               EncryptedPackage (formato del correo cifrado)
    storage.py              SQLite con consultas parametrizadas
    session_keys.py         claves privadas desbloqueadas en memoria por sesión
    user_manager.py         registro / login / bloqueo por intentos
    message_processor.py    orden de envío y recepción, estados de seguridad
  web/                      CARCASA: rutas Flask, plantillas, CSS y JS
tests/                      pruebas (carcasa completas + esqueletos)
tools/generar_informe.py    genera en local los informes para NotebookLM (no se suben)
```

Separación de responsabilidades (lo valora el enunciado): `core/` y `web/`
**nunca** hacen operaciones criptográficas; solo llaman a `crypto/` y
traducen sus excepciones a estados de la interfaz.

## 5. Informes por iteración (NotebookLM)

Los informes se generan **solo en local** (`docs/informes/` está en
`.gitignore` y no se sube al repositorio). Cada iteración tiene una carpeta
`docs/informes/iteracion-NN/` con:

- `contenido.md`: texto del informe (se redacta en cada iteración).
- `capturas.json`: qué pantallas y qué funciones fotografiar.
- `capturas/`: PNG generados (interfaz, código y resultado de `pytest`).
- **`informe.pdf`: el fichero para subir a NotebookLM.**

Para regenerarlo (necesita Edge o Chrome instalado):

```bash
pip install -r requirements-dev.txt
```

```bash
python tools/generar_informe.py --iteracion 1
```

Para una iteración nueva: copiad la carpeta de la anterior, actualizad
`contenido.md` y `capturas.json`, y ejecutad el script con el nuevo número.

## 6. Seguridad de la propia carcasa

- Solo `127.0.0.1`; `debug=False`.
- CSRF en todos los formularios; cookies `HttpOnly` y `SameSite=Strict`.
- Cabeceras CSP, `nosniff`, `frame-ancestors 'none'`, `no-store`.
- Autoescapado de Jinja (el cuerpo de un correo no puede inyectar HTML/JS).
- Consultas SQL parametrizadas.
- `SECRET_KEY` aleatoria por arranque (no está en el repositorio).
- Las claves privadas desbloqueadas viven solo en memoria del servidor y se
  borran al cerrar sesión **o al caducar la sesión** (15 min de inactividad,
  8 h como máximo); la cookie solo lleva un identificador aleatorio.
- El log de auditoría rechaza campos fuera de una lista blanca para evitar fugas.
- La consola de auditoría de cada navegador **solo muestra su propia actividad**
  (identificador `console_id` por navegador); el fichero `logs/audit.log` lo
  recoge todo.
- Bloqueo tras 5 fallos de login **por pareja (cliente, usuario)**: un atacante
  no puede dejar sin acceso a otro empleado; la tabla de fallos está acotada.
- Mensajes de hasta 5 MB (límites de Flask ajustados) y aviso amable si se superan.

Todas estas medidas se revisaron en la revisión de código de la iteración 1.1;
el detalle de cada fallo corregido está en [CHANGELOG.md](CHANGELOG.md).
