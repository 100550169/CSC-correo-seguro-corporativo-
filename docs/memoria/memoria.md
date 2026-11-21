## 1. Propósito y estructura interna de la aplicación

**Correo Seguro Corporativo** es un servicio de correo interno para los empleados de una empresa. Garantiza que solo el destinatario pueda leer cada mensaje y que pueda comprobar quién lo envió y que nadie lo ha modificado. Cubre las cuatro funciones obligatorias del enunciado: autenticación de usuarios, cifrado (híbrido y autenticado), integridad mediante cifrado autenticado (AEAD) y firma digital.

La aplicación está escrita en Python 3.12 con Flask. Hemos separado la lógica de aplicación de las operaciones criptográficas, como pide el apartado de calidad del software:

| Capa | Ficheros | Responsabilidad |
| --- | --- | --- |
| Web | `web/routes.py`, plantillas, CSS y JS | Formularios con CSRF, cookies `HttpOnly` y `SameSite=Strict`, CSP sin código en línea, pantalla de alerta |
| Orquestación | `core/user_manager.py`, `core/message_processor.py` | Orden de las operaciones: registrar, autenticar, firmar, cifrar, descifrar y verificar |
| Criptografía | `crypto/passwords.py`, `crypto/keys.py`, `crypto/service.py`, `crypto/memory.py` | Funciones criptográficas implementadas por el grupo |
| Persistencia y auditoría | `core/storage.py`, `core/audit.py`, `core/session_keys.py` | SQLite, log con lista blanca de campos, claves desbloqueadas en memoria con caducidad |
| Parámetros | `config.py` | Todos los tamaños y costes criptográficos, sin números mágicos en el código |

**Flujo de un correo.** El remitente firma el cuerpo y los metadatos con Ed25519, cifra el cuerpo con AES-256-GCM usando una clave nueva y envuelve esa clave con la clave pública RSA-OAEP del destinatario. El destinatario valida la estructura del paquete, desenvuelve la clave, comprueba el tag de GCM y la firma, y solo entonces ve el texto.

<div class="captura">Captura 1: bandeja de entrada y un correo abierto con el sello VERIFICADO.</div>

## 2. Autenticación de usuarios

Los usuarios se autentican con contraseña ("algo que sabemos", la opción mínima obligatoria del enunciado). La contraseña nunca se guarda: se almacena una derivación lenta con **Argon2id** y una sal única por usuario, en formato PHC.

**Fundamento.** Un hash rápido como SHA-256 permite probar miles de millones de contraseñas por segundo con una GPU. Una función de derivación lenta y con coste de memoria (*memory-hard*) encarece cada intento. La sal única impide usar tablas precalculadas y evita que dos usuarios con la misma contraseña tengan el mismo hash. Argon2id ganó la Password Hashing Competition y combina la resistencia a canales laterales de Argon2i con la resistencia a GPU de Argon2d.

| Función | Qué hace |
| --- | --- |
| `hash_password` | Genera una sal de 16 bytes con `secrets` (CSPRNG) y deriva 32 bytes con Argon2id, m = 131 072 KiB (128 MiB), t = 7, p = 2. Devuelve `$argon2id$v=19$m=…,t=…,p=…$sal$hash` |
| `verify_password` | Valida la estructura de la cadena PHC, recalcula el hash con la sal guardada y lo compara con `hmac.compare_digest` (tiempo constante) |
| `dummy_phc` | Cadena PHC señuelo, calculada una sola vez, contra la que se verifica cuando el usuario no existe |

Decisiones de seguridad:

- **Comparación en tiempo constante.** Una comparación que se detiene en el primer byte distinto revela, por el tiempo que tarda, cuántos bytes coinciden.
- **Sin degradación de parámetros.** `verify_password` rechaza una cadena PHC con un coste menor que el de `config.py`. Si alguien modificara la base de datos y pusiera m = 8192, t = 1, el hash sería mucho más barato de atacar. También hay un máximo (el doble de lo configurado) para que una cadena manipulada no bloquee el servidor.
- **Sin enumeración de usuarios.** Con un usuario inexistente se verifica contra `dummy_phc()`, que siempre es la misma cadena, y el mensaje de error es idéntico. Medido: 0,31 s en ambos casos.
- **Fuerza bruta.** Tras 5 fallos se bloquea el acceso durante 300 s. Los fallos se cuentan por pareja (cliente, usuario), para que un atacante no pueda bloquear la cuenta de la víctima.
- **Contraseñas robustas.** Mínimo de 12 caracteres y medidor de fortaleza en el registro.

<div class="captura">Captura 2: registro con el medidor de fortaleza y línea AUTH del log con los parámetros de Argon2id.</div>

## 3. Cifrado simétrico y asimétrico

Usamos ambos en un **esquema híbrido**: AES-256-GCM cifra el cuerpo del correo y RSA-OAEP-SHA256 cifra (envuelve) la clave AES para el destinatario.

**Fundamento.** El cifrado simétrico es rápido pero exige compartir la clave. El asimétrico resuelve el reparto de claves, pero es lento y solo cifra unos pocos bytes (con RSA-3072 y OAEP-SHA256, como máximo 318). El esquema híbrido combina las ventajas de ambos. El enunciado pide cifrado autenticado siempre que sea posible: GCM es un modo AEAD (CTR para la confidencialidad y GHASH para la autenticación). OAEP es el relleno probabilístico seguro de RSA; PKCS#1 v1.5 queda descartado por los ataques de oráculo de relleno de Bleichenbacher.

| Función | Qué hace |
| --- | --- |
| `encrypt_hybrid_message` | Comprueba que la clave pública del destinatario es RSA de al menos 2048 bits. Genera una clave AES de 256 bits y un nonce de 96 bits con `secrets`. Cifra con `AESGCM(clave).encrypt(nonce, cuerpo, AAD)`, separa el ciphertext del tag de 128 bits y envuelve la clave con OAEP (MGF1-SHA-256). Borra la clave de sesión con `zeroize` en un bloque `finally` |
| `decrypt_hybrid_message` | Valida las longitudes (nonce 12 B, tag 16 B, clave envuelta igual al tamaño del módulo, cuerpo de 5 MB como máximo) antes de operar. Desenvuelve con OAEP, descifra con GCM, que verifica el tag antes de devolver nada, y decodifica UTF-8 |

### 3.1 Generación y almacenamiento de claves

Cada empleado tiene dos pares de claves: **RSA-3072** para cifrado y **Ed25519** para firma. Separar los usos evita que un fallo en un esquema comprometa el otro. Las claves privadas solo se guardan cifradas con una clave derivada de la contraseña del usuario. El enunciado (punto 5) permite no almacenar una clave simétrica si "se deriva a partir de una contraseña del usuario", y así obtenemos la KEK (*Key Encryption Key*).

| Función | Qué hace |
| --- | --- |
| `generate_encryption_keypair` | RSA de 3072 bits y e = 65 537. Equivale a unos 128 bits de seguridad (NIST SP 800-57). Privada en PKCS#8 y pública en SubjectPublicKeyInfo (PEM) |
| `generate_signing_keypair` | Ed25519, unos 128 bits de seguridad, con firmas deterministas y rápidas |
| `protect_private_key` | Argon2id (mismos parámetros que el login, sal nueva de 16 bytes) deriva una KEK de 256 bits. AES-256-GCM cifra el PEM con un nonce nuevo de 96 bits. Formato: `SMKEYv1 ‖ sal ‖ nonce ‖ ciphertext ‖ tag`, con la cabecera como AAD |
| `unprotect_private_key` | Valida la estructura, deriva la KEK y descifra. Una contraseña errónea y unos datos alterados dan el mismo `KeyProtectionError` |
| `public_key_fingerprint` | Huella SHA-256 de la codificación DER de la clave pública, en grupos `AB:CD:…` |
| `zeroize` | Sobrescribe con ceros los `bytearray` que contienen secretos (clave de sesión, KEK) |

Descartamos el PKCS#8 cifrado que ofrece la librería porque, con `cryptography` 50, `BestAvailableEncryption` usa PBKDF2-HMAC-SHA256 con solo 2048 iteraciones y AES-256-CBC sin MAC. La sal de la KEK es distinta de la del login: si fuera la misma, la KEK coincidiría con el hash guardado y quien leyera la base de datos podría descifrar las claves. Tras el login, las claves privadas descifradas se guardan en un `KeyVault` que las borra con `zeroize` al cerrar la sesión, tras 15 minutos de inactividad o a las 8 horas.

### 3.2 Gestión de IVs y nonces

- **Clave nueva por mensaje.** Cada correo tiene su propia clave AES, generada con un CSPRNG y borrada después de usarla. Nunca se almacena en claro, solo envuelta con RSA.
- **Nonce único.** En GCM, repetir un nonce con la misma clave rompe la confidencialidad (se obtiene el XOR de los dos textos) y permite falsificar tags. Como la clave es nueva en cada mensaje, el nonce aleatorio de 96 bits nunca se repite con la misma clave. El nonce no es secreto y viaja con el paquete.
- **Aleatoriedad.** Claves, sales y nonces salen siempre de un CSPRNG (`secrets` o el generador de OpenSSL dentro de `cryptography`). El módulo `random` está prohibido en el proyecto.
- **Lo que muestra el log.** Algoritmo, tamaño de clave, nonce y los primeros bytes del tag; nunca claves, contraseñas ni otros secretos.

Rendimiento medido con un cuerpo de 5 MB: cifrar tarda unos 4 ms y descifrar unos 106 ms.

<div class="captura">Captura 3: consola de auditoría con las líneas CIFRADO (AES-256-GCM, nonce, tag) y DESCIFRADO.</div>

## 4. Integridad y autenticidad de los datos

No usamos un HMAC aparte: la integridad la proporciona el cifrado autenticado **AES-256-GCM**, y los metadatos del correo se pasan como datos asociados (AAD). Si cambia un solo byte del cuerpo, del tag o de los metadatos, la verificación falla y el mensaje no se muestra.

**Fundamento.** Un esquema AEAD calcula un tag sobre el texto cifrado y sobre unos datos asociados que no se cifran. Usarlo evita combinar a mano cifrado y MAC, que es una fuente clásica de errores. Con un tag de 128 bits, una falsificación al azar tiene una probabilidad de 2^−128.

- **AAD = metadatos canónicos:** identificador, remitente, destinatario, asunto, fecha y algoritmos. Cambiar el remitente o el asunto en la base de datos invalida el tag aunque el cuerpo no se toque.
- **Gestión de la clave.** La clave del tag es la propia clave de sesión, protegida por el envoltorio RSA-OAEP; no hay una clave de MAC separada que gestionar.
- **Cryptographic Doom Principle.** No se hace nada con un dato antes de comprobar su autenticidad: primero se valida la estructura y AES-GCM verifica el tag antes de devolver el texto, sin resultados parciales.
- **Mensaje de error único.** Un tag inválido, una clave equivocada o un fallo de OAEP producen el mismo `IntegrityError`. Si cada fallo diera un mensaje distinto, el atacante tendría un oráculo.
- **Qué ocurre cuando falla.** El orquestador muestra la pantalla roja "Violación de Integridad Detectada", registra el incidente en el log y nunca enseña el cuerpo.

El visor de correos incluye una simulación de ataque MITM que cambia un bit del texto cifrado, del tag, del nonce, de la clave envuelta o de la firma, o modifica el asunto o el remitente. Los siete casos terminan en rechazo.

<div class="captura">Captura 4: pantalla roja tras modificar el asunto y línea del log con result=FALLO y el motivo.</div>

## 5. Firma digital

Cada correo lo firma su remitente con **Ed25519**, sobre el cuerpo y los metadatos. El destinatario verifica la firma con la clave pública del remitente que figura en el directorio; si no es válida, el correo se bloquea.

**Fundamento.** AES-GCM prueba que el paquete no se ha alterado, pero cualquiera que conozca la clave pública RSA del destinatario podría crear un paquete válido. La firma añade autenticidad de origen y no repudio: solo el poseedor de la clave privada puede producirla. El enunciado propone ECDSA con curvas seguras; elegimos EdDSA (Ed25519, RFC 8032), que ofrece la misma seguridad (unos 128 bits) y es determinista. Así no depende de un número aleatorio por firma: en ECDSA, repetir ese número revela la clave privada.

| Función | Qué hace |
| --- | --- |
| `_signed_payload` | Construye los bytes exactos que se firman: `SECUREMAIL-FIRMA-v1 ‖ len(AAD) ‖ AAD ‖ len(cuerpo) ‖ cuerpo`, con longitudes de 8 bytes *big-endian* |
| `sign_message` | Carga la clave privada de firma, exige que sea Ed25519 y firma `_signed_payload`. La firma ocupa 64 bytes |
| `verify_signature` | Reconstruye los mismos bytes, rechaza un PEM inválido o que no sea Ed25519 y captura `InvalidSignature`. Devuelve `True` solo si la firma es válida |

- **Separación de dominio.** La etiqueta `SECUREMAIL-FIRMA-v1` impide que una firma de esta aplicación sea válida en otro protocolo que use la misma clave.
- **Codificación no ambigua.** Sin las longitudes, "AAD = ab, cuerpo = c" y "AAD = a, cuerpo = bc" producirían los mismos bytes y la misma firma.
- **Separación de usos.** Firmar con la clave RSA o verificar con la pública RSA se rechaza.
- **Tratamiento de errores.** La librería no devuelve `False`, sino que lanza `InvalidSignature`; la capturamos y rechazamos el mensaje con la pantalla "Firma Digital Inválida".
- **Protección de la clave.** La clave privada de firma se guarda cifrada con Argon2id y AES-256-GCM, igual que la de cifrado (apartado 3.1).

**Prueba de firma rechazada.** Partiendo de una firma válida, modificar el cuerpo, modificar los metadatos, recortar un byte de la firma o verificarla con la clave de otro usuario devuelve siempre `False`.

<div class="captura">Captura 5: simulación "Cambiar 1 bit de la firma digital" con la pantalla Firma Digital Inválida y su línea del log.</div>

## 6. Pruebas realizadas y ataques mitigados

Las pruebas automáticas están escritas con `pytest` y se ejecutan con `python -m pytest -v`. Hasta ahora pasan 29 pruebas; las demás pruebas criptográficas se han comprobado manualmente y se están automatizando.

| Fichero | Pruebas | Qué demuestra |
| --- | --- | --- |
| `test_carcasa_seguridad.py` | 8 | Bloqueo por (cliente, usuario), tabla de fallos acotada, caducidad del `KeyVault`, límites de tamaño |
| `test_storage.py` | 11 | Metadatos canónicos deterministas, rechazo de `msg_id` repetido, inyección SQL inocua, paquetes y base64 malformados |
| `test_web_shell.py` | 8 | Páginas protegidas, cabeceras de seguridad, contraseña débil rechazada, log sin campos secretos |
| `test_passwords.py` | 2 | Formato PHC correcto y sal única por usuario |

**Pruebas negativas** (todas terminan en rechazo): AAD, tag o texto cifrado alterados; nonce de longitud incorrecta; clave RSA de otro usuario; clave Ed25519 usada para descifrar; firma con el cuerpo, los metadatos o la propia firma alterados; contraseña errónea al desproteger una clave; cualquier byte alterado de una clave protegida; cadena PHC con parámetros débiles.

**Ataques relevantes y su mitigación:**

| Ataque | Qué haría el atacante | Mitigación |
| --- | --- | --- |
| Manipulación (MITM) | Cambiar un bit del cuerpo, el asunto o el remitente | AES-GCM con los metadatos como AAD y firma Ed25519; rechazo con mensaje único |
| Suplantación del remitente | Crear un correo válido con la clave pública del destinatario fingiendo ser otro empleado | Firma Ed25519 verificada con la clave del remitente de los metadatos autenticados |
| Robo de la base de datos | Atacar sin conexión las contraseñas y las claves privadas | Argon2id (128 MiB, t = 7) para contraseñas y KEK; claves privadas con AES-256-GCM |
| Degradación de parámetros | Reescribir la cadena PHC con m = 8192, t = 1 | `verify_password` exige como mínimo los parámetros de `config.py` |
| Enumeración de usuarios | Medir el tiempo del login para saber qué cuentas existen | `dummy_phc` constante y mensaje de error idéntico (0,31 s en ambos casos) |
| Repetición de mensajes | Volver a insertar un correo ya entregado | `msg_id` único en la base de datos (`test_replayed_message_id_rejected`) |

<div class="captura">Captura 6: salida de python -m pytest -v.</div>

## 7. Librerías, versiones e instalación

Las versiones están fijadas en `requirements.txt` para que la instalación sea reproducible.

| Librería | Versión | Uso |
| --- | --- | --- |
| `cryptography` | 50.0.2 | AES-GCM, RSA-OAEP, Ed25519, SHA-256 y serialización PEM |
| `argon2-cffi` | 25.1.0 | Argon2id |
| `flask` | 3.1.3 | Servidor web local |
| `flask-wtf` | 1.3.0 | Protección CSRF |
| `pytest` | 9.2.0 | Pruebas |

**Algoritmos y parámetros utilizados** (definidos en `config.py`):

| Uso | Algoritmo | Parámetros | Seguridad aprox. |
| --- | --- | --- | --- |
| Contraseñas | Argon2id | m = 128 MiB, t = 7, p = 2, sal 16 B, salida 32 B | Memory-hard |
| Claves privadas en reposo | Argon2id + AES-256-GCM | Sal propia 16 B, nonce 12 B, tag 16 B | 256 bits |
| Cuerpo del correo | AES-256-GCM | Clave 32 B nueva por mensaje, nonce 12 B, tag 16 B | 256 bits |
| Envoltura de la clave de sesión | RSA-OAEP, MGF1-SHA-256 | Módulo 3072 bits, e = 65 537 | 128 bits |
| Firma | Ed25519 | Clave 32 B, firma 64 B | 128 bits |
| Huellas | SHA-256 | Sobre el DER de la clave pública | 128 bits |

No se utiliza ninguno de los algoritmos que consideramos inseguros: DES, 3DES, RC4, MD5, SHA-1, AES-ECB, AES-CBC sin MAC, RSA sin relleno o con PKCS#1 v1.5, ni el módulo `random`.

**Instalación desde un entorno limpio** (Python 3.12):

1. `python -m venv .venv`
2. `.venv\Scripts\activate` en Windows, o `source .venv/bin/activate` en Linux y macOS
3. `pip install -r requirements.txt`
4. `python run.py` y abrir `http://127.0.0.1:5000` en el navegador
5. Pruebas: `python -m pytest -v`

## 8. Limitaciones conocidas

- **Firma visible.** La firma se calcula sobre el texto claro y se guarda sin cifrar; como Ed25519 es determinista, quien la vea puede comprobar si el cuerpo coincide con un texto que sospecha. Mejora: cifrar también la firma.
- **Orden de las operaciones.** La clave privada RSA se usa antes de verificar la firma. OAEP y GCM protegen frente a paquetes manipulados, pero lo ideal sería autenticar el origen primero.
- **Sin PKI.** El vínculo entre clave e identidad depende de que los empleados comparen las huellas por otro canal. Una PKI con certificados X.509 resolvería este punto.
- **Repetición.** Solo se impide repetir un `msg_id`; no hay ventana temporal.
- **Enviados.** El remitente no puede releer sus correos enviados, porque el cuerpo solo se cifra para el destinatario.
- **Borrado de memoria.** Python crea copias inmutables (`bytes`) de algunas claves que `zeroize` no puede sobrescribir.
