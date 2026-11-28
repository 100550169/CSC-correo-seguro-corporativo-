# Correo Seguro Corporativo (CSC)

Aplicación web local de mensajería interna desarrollada para la práctica final de Criptografía y Seguridad Informática de la UC3M. Permite enviar mensajes de texto cifrados y firmados entre cuentas registradas en la misma instalación: **solo el destinatario puede leer cada mensaje**, puede comprobar **quién lo envió** y que **nadie lo ha modificado**.

Para probar el envío y la recepción, crea dos cuentas. Si solo quieres ver las pantallas, pulsa **Entrar como invitado** en la página inicial.

| Qué hace | Cómo |
|---|---|
| Registro e inicio de sesión | Contraseña guardada con **Argon2id** y sal única |
| Cifrar el mensaje | **AES-256-GCM** con una clave nueva por mensaje, envuelta con **RSA-OAEP** (3072 bits) |
| Detectar alteraciones | El propio **AES-GCM** (cifrado autenticado) con los metadatos como datos asociados |
| Probar quién lo envió | Firma digital **Ed25519** |
| Proteger las claves privadas | Cifradas con **Argon2id + AES-256-GCM** y borradas de memoria al salir |

## 1. Instalar y arrancar

Necesitas **Python 3.12**, la versión de referencia del proyecto, y un navegador. Descomprime el ZIP o clona el repositorio. Abre una terminal en la carpeta que contiene `run.py` y `requirements.txt`.

### Windows (PowerShell)

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe run.py
```

### macOS o Linux

```bash
python3.12 -m venv .venv
./.venv/bin/python -m pip install -r requirements.txt
./.venv/bin/python run.py
```

Cuando la terminal muestre que el servidor está en marcha, abre [http://127.0.0.1:5000](http://127.0.0.1:5000). La aplicación solo escucha en tu propio equipo. Deja la terminal abierta mientras la uses. Para detenerla, pulsa **Ctrl+C**.

La instalación solo se hace la primera vez. En los siguientes arranques basta con repetir el último comando. En Windows también puedes abrir `tools/iniciar_csc.bat` con doble clic tras crear el entorno e instalar las dependencias. Para crear un acceso directo en el escritorio, con logo e icono:

```powershell
powershell -ExecutionPolicy Bypass -File tools\crear_acceso_directo.ps1
```

## 2. Crear una cuenta

1. En **Iniciar sesión**, pulsa **Crear una cuenta**.
2. En **Usuario**, escribe un nombre de 3 a 32 caracteres. Puedes usar letras minúsculas, números, puntos, guiones y guiones bajos. Por ejemplo, `ana`.
3. En **Contraseña**, escribe al menos 12 caracteres y combina al menos tres de estos tipos: minúsculas, mayúsculas, números y símbolos.
4. Escribe la misma contraseña en **Repite la contraseña** y pulsa **Crear cuenta**.
5. Cuando aparezca **Cuenta creada. Ya puedes iniciar sesión.**, repite el proceso con `luis` si vas a probar el intercambio de mensajes.

La aplicación genera automáticamente una clave de cifrado y otra de firma para cada cuenta y protege las claves privadas con su contraseña. Si olvidas la contraseña, **no se pueden recuperar** tus claves: es el precio de que nadie más pueda leer tus correos.

## 3. Entrar y salir

1. Escribe tu **Usuario** y **Contraseña** en la pantalla **Iniciar sesión**.
2. Pulsa **Entrar**. Se abre la **Bandeja de entrada**. Tras 5 fallos seguidos se bloquea el acceso unos minutos.
3. Para cambiar de cuenta o terminar, pulsa **Salir** en la esquina superior derecha. Tus claves privadas se borran de la memoria del servidor. Si la sesión caduca, vuelve a introducir tus credenciales.

La **barra lateral** contiene todo lo necesario: **Redactar**, **Bandeja de entrada**, **Enviados** y **Claves**.

## 4. Enviar un mensaje

1. Entra como `ana` y pulsa **Redactar**.
2. En **Para**, selecciona `luis`. El selector muestra las otras cuentas registradas en esa instalación.
3. Escribe el **Asunto** y el cuerpo donde dice **Escribe el mensaje**. El asunto admite hasta 200 caracteres y queda visible como metadato. El cuerpo admite hasta 5 MB de texto y se cifra.
4. Pulsa **Enviar**. La aplicación firma el mensaje, lo cifra para el destinatario y abre **Enviados** con una confirmación.
5. Para confirmar el envío más adelante, abre **Enviados**. Verás el destinatario, el asunto y la fecha. El cuerpo solo se puede abrir desde la cuenta destinataria: ni siquiera quien lo envía puede releerlo, porque está cifrado con la clave del destinatario.

Al elegir un destinatario aparece la huella de su clave pública de cifrado. Puedes compararla con la que te proporcione esa persona antes de enviar.

## 5. Leer un mensaje recibido

1. Pulsa **Salir** y entra como `luis`.
2. Abre **Bandeja de entrada** y pulsa el asunto del correo enviado por `ana`.
3. Junto al remitente hay un candado con el resultado de la comprobación:

| Candado | Significado |
|---|---|
| Verde: **Mensaje íntegro y remitente verificado** | No se ha modificado y la firma es del remitente. Se muestra el texto. |
| Rojo: **Mensaje rechazado** | Falló la comprobación. **No se muestra el contenido** y se registra una alerta. |
| Ámbar: **Verificación no disponible** | Falta una función criptográfica para comprobarlo. |

4. Pulsa **Detalles** para ver el resultado de las comprobaciones de integridad y firma y los algoritmos usados.

Este recorrido con dos cuentas permite probar el flujo completo desde un solo navegador.

## 6. Gestionar tus claves

Abre **Claves** en el menú lateral. La huella es el identificador que puedes comparar para comprobar que dos personas tienen la misma clave pública.

### Ver, copiar o descargar una clave pública

1. En **Tus claves públicas**, localiza la clave de **Cifrado** o la de **Firma**.
2. Pulsa **Copiar huella** junto a la que quieras compartir o comparar.
3. Para descargar el archivo de la clave, pulsa **Pública de cifrado** o **Pública de firma**. El navegador descargará un fichero `.pem`.

### Verificar la clave pública de otra persona

1. Pide a la otra persona que descargue su clave pública y te la facilite por un canal conocido (en persona o por teléfono).
2. En **Verificar la clave de un compañero**, escribe su nombre de usuario en **Empleado**.
3. Pega el contenido en **Clave pública (PEM)** o selecciona el archivo en **O sube un fichero .pem**.
4. Pulsa **Validar y comparar**. Si el usuario está registrado, la aplicación indica si la huella coincide con el directorio. Esta consulta deja intactas las claves del directorio.

Para probarlo, descarga **Pública de cifrado** con la cuenta `luis` y valida ese archivo desde la cuenta `ana`, indicando `luis` en **Empleado**.

### Exportar una copia cifrada de tu clave privada

1. En **Copia de seguridad de tu clave privada**, elige **Privada de firma** o **Privada de cifrado** en el selector **Clave**.
2. Escribe una **Frase de paso** que cumpla la misma regla de longitud y combinación de caracteres que la contraseña.
3. Pulsa **Exportar clave cifrada**. Se descargará un archivo `.pem` cifrado con esa frase.
4. Guarda el archivo y la frase por separado. La carga de archivos de esa pantalla es para verificar claves públicas, no para importar claves privadas.

## 7. Consultar la auditoría

1. Con la sesión iniciada, pulsa **Modo auditoría** en la barra superior.
2. Consulta el **Log de auditoría** al pie de la página. La consola muestra la actividad de ese navegador: cada operación criptográfica, sin claves ni contraseñas. El registro local completo se guarda en `logs/audit.log`.
3. Para comprobar el rechazo de una alteración de ejemplo, abre un mensaje recibido en la prueba con dos cuentas y elige **Cambiar 1 bit del texto cifrado** en **Simular manipulación (MITM)**. Verás el rechazo de una copia temporal. Pulsa **Ver el original** para consultar el mensaje guardado.
4. Pulsa de nuevo **Modo auditoría** para ocultar los paneles.

## 8. Explorar como invitado

1. En la pantalla **Iniciar sesión**, pulsa **Entrar como invitado** si aparece.
2. Abre los correos de ejemplo de la **Bandeja de entrada** para ver los estados de mensaje verificado, rechazado y con verificación pendiente.
3. Pulsa **Salir** para volver al inicio. Usa cuentas registradas para enviar mensajes, descargar tus claves públicas o exportar una clave privada.

Este modo es una ayuda para las demostraciones y se controla con `PREVIEW_MODE_ENABLED` en `securemail/config.py` (ponlo en `False` para ocultarlo).

## Si algo falla

| Lo que ves | Qué comprobar |
|---|---|
| El navegador no conecta | Comprueba que el servidor sigue activo en la terminal y abre `http://127.0.0.1:5000`. Si el puerto 5000 está ocupado, revisa si CSC ya está abierto. |
| No aparece el destinatario | Crea una segunda cuenta en la misma instalación y vuelve a abrir **Redactar**. |
| La contraseña o la frase de paso se rechaza | Usa al menos 12 caracteres y combina tres de los cuatro tipos indicados en el registro. |
| El acceso queda bloqueado tras varios fallos | Espera cinco minutos antes de volver a intentar el acceso con ese usuario desde el mismo navegador. |
| La sesión ha caducado | Vuelve a iniciar sesión. El cierre automático se aplica tras 15 minutos de inactividad o al alcanzar 8 horas de sesión. |

## Datos y pruebas

Los datos de la instalación se guardan en `instance/securemail.db` y el registro de auditoría en `logs/audit.log`. Ninguno se sube al repositorio (`.gitignore`). Conserva la base de datos para mantener las cuentas y los mensajes entre arranques; para empezar de cero, borra la carpeta `instance/`.

Para ejecutar las **105 pruebas** del proyecto (positivas y negativas: contraseñas, claves, cifrado híbrido, firma, borrado de memoria, almacenamiento y seguridad web), usa el mismo Python del entorno virtual desde la carpeta del proyecto:

- Windows: `.\.venv\Scripts\python.exe -m pytest -q`
- macOS o Linux: `./.venv/bin/python -m pytest -q`

## Estructura del proyecto

```
run.py                  arranque en 127.0.0.1:5000
securemail/
  config.py             parámetros criptográficos (Argon2id, AES, RSA, tamaños)
  crypto/               operaciones criptográficas
    passwords.py        hash y verificación de contraseñas
    keys.py             pares de claves, huellas, protección y exportación
    service.py          cifrado híbrido, descifrado y firma
    memory.py           borrado de material sensible de la memoria
    exceptions.py       excepciones propias
  core/                 lógica de la aplicación (sin criptografía propia)
    user_manager.py     registro, login y bloqueo por intentos
    message_processor.py orden de envío y recepción, estados de seguridad
    storage.py          SQLite con consultas parametrizadas
    session_keys.py     claves desbloqueadas en memoria, con caducidad
    audit.py            log de auditoría con lista blanca de campos
  web/                  rutas Flask, plantillas, CSS y JS
tests/                  105 pruebas
tools/                  acceso directo de Windows y benchmark de Argon2id
assets/                 logo e icono
docs/memoria/capturas/  capturas de pantalla de la memoria
```

`core/` y `web/` **nunca** hacen operaciones criptográficas: solo llaman a `crypto/` y traducen sus excepciones a estados de la interfaz.

## Seguridad de la aplicación

- Solo `127.0.0.1`; `debug=False`.
- CSRF en todos los formularios; cookies `HttpOnly` y `SameSite=Strict`.
- Cabeceras CSP (sin estilos ni scripts en línea), `nosniff`, `frame-ancestors 'none'` y `no-store`.
- El cuerpo de un correo no puede inyectar HTML o JavaScript (autoescapado de Jinja).
- Consultas SQL parametrizadas y `SECRET_KEY` aleatoria en cada arranque.
- Las claves privadas desbloqueadas viven solo en la memoria del servidor y se borran al salir o al caducar la sesión.
- El log de auditoría rechaza campos fuera de una lista blanca para no filtrar secretos, y cada navegador solo ve su propia actividad.

## Criptografía y dependencias

La autenticación usa Argon2id. El cuerpo de cada mensaje se protege con AES-256-GCM y la clave de sesión se cifra con RSA-OAEP para el destinatario. La firma digital usa Ed25519. El diseño técnico y las decisiones de seguridad están en la memoria de la práctica, que se entrega aparte; sus capturas están en `docs/memoria/capturas`.

| Librería | Versión | Uso |
|---|---|---|
| `cryptography` | 50.0.2 | AES-GCM, RSA-OAEP, Ed25519, SHA-256, serialización PEM |
| `argon2-cffi` | 25.1.0 | Argon2id |
| `flask` | 3.1.3 | Servidor web local |
| `flask-wtf` | 1.3.0 | Protección CSRF |
| `pytest` | 9.2.0 | Pruebas |

El historial de cambios está en [CHANGELOG.md](CHANGELOG.md).
