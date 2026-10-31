# Historial de cambios

## Iteración 1.1 — Correcciones de la revisión de código (30/10/2026)

Revisión de código de la carcasa (`/code-review`, nivel alto). Se encontraron
9 fallos y se corrigieron los 9. Ninguno afecta a `securemail/crypto/` (la zona
del alumno sigue intacta). Cada corrección tiene su prueba en
`tests/test_carcasa_seguridad.py` o `tests/test_web_shell.py`.

| # | Gravedad | Fallo | Corrección | Prueba |
|---|---|---|---|---|
| 1 | Alta | Los mensajes de más de 500 KB daban error 413: Flask 3.1 limita cada campo de formulario a 500 KB, aunque la app promete 5 MB. Además, la codificación del formulario triplica el tamaño del texto no ASCII. | `MAX_FORM_MEMORY_SIZE` y `MAX_CONTENT_LENGTH` se calculan desde `config.MAX_FORM_FIELD_BYTES` (3 × 5 MB). Si una petición se pasa, se muestra un aviso amable en vez del error crudo. | `test_large_message_body_is_not_rejected_by_form_limit`, `test_oversized_request_gets_friendly_message` |
| 2 | Alta | Fuga de información: `/api/logs` devolvía el log de **todos** los usuarios, incluso a un invitado del modo maqueta sin contraseña. Se veía quién escribía a quién y qué cuentas existían. | Cada navegador recibe un `console_id` aleatorio. Cada entrada del log se etiqueta con su actor (un `ContextVar`) y la consola solo recibe las suyas. Las tareas internas que afectan a otros usuarios se registran solo en el fichero (`as_system()`). | `test_logs_api_only_shows_own_entries` |
| 3 | Alta | Las claves privadas descifradas de una sesión abandonada (navegador cerrado sin "Salir") seguían en memoria hasta reiniciar el servidor. | `KeyVault` caduca las entradas por inactividad (15 min) y por duración máxima (8 h). Al caducar, las borra con `zeroize`. | `test_vault_entry_expires_when_idle`, `test_vault_entry_expires_after_max_lifetime` |
| 4 | Media | Un atacante podía dejar bloqueada la cuenta de cualquier empleado fallando 5 veces con su nombre. Además, la tabla de fallos crecía sin límite. | Los fallos se cuentan por pareja **(cliente, usuario)**. Los fallos antiguos se olvidan y la tabla tiene un máximo (`MAX_TRACKED_LOGIN_FAILURES`). | `test_lockout_is_per_client`, `test_failure_table_is_bounded` |
| 5 | Baja | Tras verificar la clave de un compañero desaparecían las huellas propias de la pantalla de claves. | La función `_own_fingerprints()` se usa en las dos vistas. | — (visual) |
| 6 | Baja | El redactor hacía una consulta a la BD por cada empleado y escribía una línea "PENDIENTE" en el log por cada uno. | Una sola consulta (`Storage.list_encryption_keys`). Si falta la función de huella, se registra una única línea. | `test_storage_directory_single_query` |
| 7 | Baja | Exportar la clave privada con un tipo desconocido exportaba en silencio la clave de cifrado. | Lista blanca `firma` / `cifrado`; cualquier otro valor devuelve 400. | `test_export_rejects_unknown_key_kind` |
| 8 | Limpieza | La misma consulta SQL para listar correos estaba copiada tres veces. | Constante `_SUMMARY_SELECT` y método `_summaries()`. | Pruebas de `test_storage.py` |
| 9 | Limpieza | El script de informes fallaba con un `StopIteration` sin explicación si `capturas.json` citaba una función renombrada. | Mensaje claro con el fichero y el símbolo que no se encuentran. | — (herramienta) |

Durante las correcciones apareció además un fallo propio:
`field(default_factory=time.monotonic)` guardaba la función original al definir
la clase. Se cambió por `lambda: time.monotonic()`, y lo detectó la prueba de
duración máxima.

**Resultado:** 27 pruebas superadas (antes 19) y 37 esqueletos de criptografía
pendientes.

## Iteración 1 — Carcasa (30/10/2026)

Primera versión: interfaz Flask, base de datos, logs de auditoría, orquestación,
stubs criptográficos comentados, esqueletos de pruebas, README, guía de
implementación e informe para NotebookLM.
