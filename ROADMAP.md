# Roadmap de desarrollo (con puntos de commit)

Hay 13 funciones y 10 parámetros por completar. Las fases están ordenadas por
dependencias: cada una desbloquea algo visible en la app. Los pasos, el porqué
y las preguntas de defensa de cada función están en su docstring
(`securemail/crypto/`). Orden y rúbrica: ver también `GUIA_IMPLEMENTACION.md`.

## Cuándo hacer commit (reglas generales)

1. **Un commit por fase terminada**, no por día. Una fase está terminada cuando
   su hito se cumple y `python -m pytest -q` no tiene fallos.
2. **Antes de cada commit**:
   ```bash
   python -m pytest -q
   git status
   ```
   Comprobad que NO aparece ningún `.pem`, `.db`, `instance/` ni `logs/`
   (el enunciado penaliza entregar claves privadas o datos reales).
3. **Commits pequeños dentro de una fase larga** (la 5): uno por función, solo
   si esa función ya tiene su prueba.
4. **Push** al terminar cada fase, para que el resto del grupo lo vea.
5. **Formato del mensaje**: `tipo(ámbito): qué se hace` en minúsculas, en
   presente. Tipos: `feat` (función nueva), `test` (pruebas), `docs`,
   `fix`, `chore`. Si el cuerpo ayuda, explicad el **porqué** de la decisión
   criptográfica: os servirá de apuntes para la memoria y la defensa.
6. **No hagáis commit** con pruebas en rojo ni con parámetros a medias en
   `config.py`.
7. Si trabajáis en paralelo: una rama por persona (`git switch -c fase-2-passwords`)
   y unís con un Pull Request al terminar la fase.

## Fase 0 — Parámetros (`config.py`)

Decidid los 10 valores y `CryptoService.algorithm_info`. Punto de partida de
vuestra especificación (hay que justificarlos):

| Parámetro | Punto de partida |
|---|---|
| `PASSWORD_SALT_BYTES` | ≥ 16 |
| `ARGON2_TIME_COST` / `MEMORY_COST_KIB` / `PARALLELISM` / `HASH_LENGTH` | 3 / 65536 / 4 / 32 |
| `AES_KEY_BYTES` / `GCM_NONCE_BYTES` / `GCM_TAG_BYTES` | 32 / 12 / 16 |
| `RSA_KEY_BITS` / `RSA_PUBLIC_EXPONENT` | 4096 (mínimo 2048) / 65537 |

**Hito:** el grupo está de acuerdo y tiene anotado el motivo de cada valor.

**Commit:**
```
feat(config): fija los parámetros criptográficos del proyecto

Argon2id t=3 m=64MiB p=4, sal de 16 B, AES-256-GCM con nonce de 96 bits,
RSA-4096 con e=65537. Justificación en la memoria.
```
(Ajustad el texto a vuestros valores reales.)

## Fase 1 — `memory.zeroize`

**Hito:** `test_vault_entry_expires_when_idle` pasa sin la línea PENDIENTE.

**Commit:**
```
feat(crypto): implementa zeroize para borrar material sensible de memoria
```

## Fase 2 — Contraseñas (`passwords.py`)

Orden: `hash_password` → `verify_password` → `dummy_phc`.

**Commits** (uno por función, cada uno con su prueba):
```
feat(auth): hashea contraseñas con Argon2id y sal aleatoria en formato PHC
feat(auth): verifica contraseñas en tiempo constante con compare_digest
feat(auth): añade hash ficticio para no revelar si un usuario existe
test(auth): pruebas positivas y negativas de contraseñas
```

**Hito:** `tests/test_passwords.py` completo y en verde.

## Fase 3 — Claves y registro (`keys.py`)

Orden: generar los dos pares → `protect_private_key` → `unprotect_private_key`.

**Commits:**
```
feat(keys): genera pares RSA-4096 (cifrado) y Ed25519 (firma) en PEM
feat(keys): protege las claves privadas en reposo con una clave derivada de la contraseña
feat(keys): desprotege claves privadas y rechaza contraseña incorrecta o datos alterados
test(keys): pruebas de generación, protección y rechazo de claves alteradas
```

**Hito:** os registráis, iniciáis sesión y cerráis sesión desde el navegador.

**Push + marca de fase** (opcional pero útil para el informe):
```bash
git tag -a v0.2-auth-claves -m "Autenticación y gestión de claves completas"
git push --follow-tags
```

## Fase 4 — Huellas

**Commit:**
```
feat(keys): calcula la huella SHA-256 de las claves públicas
```

**Hito:** huellas reales en el redactor y en la pantalla de claves.

## Fase 5 — Núcleo criptográfico (`service.py`)

Orden: firmar y cifrar primero, verificar y descifrar después.

**Commits** (uno por función):
```
feat(crypto): firma mensajes con Ed25519 sobre metadatos y cuerpo
feat(crypto): cifra con AES-256-GCM y envuelve la clave de sesión con RSA-OAEP
feat(crypto): descifra verificando primero el tag AEAD y validando longitudes
feat(crypto): verifica la firma del remitente y rechaza firmas inválidas
test(crypto): pruebas de cifrado híbrido, integridad y firma
```

Si un cambio corrige algo de una función ya commiteada, usad `fix(crypto): ...`
en lugar de reescribir el commit anterior.

**Hito:** enviáis un correo entre dos usuarios y se abre con insignia verde;
cada botón de simulación MITM del visor termina en pantalla roja.

**Tag:**
```bash
git tag -a v0.3-nucleo-cripto -m "Cifrado híbrido, integridad y firma funcionando"
git push --follow-tags
```

## Fase 6 — Pantalla de claves

**Commits:**
```
feat(keys): valida claves públicas importadas y rechaza RSA menor de 2048 bits
feat(keys): exporta la clave privada como PEM cifrado con passphrase
```

## Fase 7 — Pruebas restantes

Completad los 37 esqueletos (alteración de ciphertext/tag/IV/clave
envuelta/metadatos, firma alterada, clave equivocada, nonce no repetido,
BD sin claves en claro, rendimiento < 150 ms con 5 MB).

**Commit** (uno por fichero si el trabajo es grande):
```
test(hybrid): pruebas de manipulación de ciphertext, tag, IV y metadatos
test(signatures): pruebas de firma modificada, mensaje alterado y clave equivocada
test(security): comprueba que la BD no contiene claves privadas en claro
test(perf): comprueba menos de 150 ms para mensajes de 5 MB
```

## Fase 8 — Cierre y entrega

Antes del commit final:
- `PREVIEW_MODE_ENABLED = False` en `config.py`.
- Búsqueda de algoritmos prohibidos (comando en `GUIA_IMPLEMENTACION.md`, sección 3).
- `git status` limpio y sin claves, bases de datos ni logs.
- README y dependencias con las versiones reales usadas.

**Commits:**
```
chore(release): desactiva el modo maqueta para la entrega
docs: actualiza README y changelog con el estado final
```

**Tag de entrega:**
```bash
git tag -a v1.0-entrega -m "Versión entregada"
git push --follow-tags
```

## Resumen de commits por fase

| Fase | Nº de commits aprox. | Tag |
|---|---|---|
| 0 Parámetros | 1 | — |
| 1 zeroize | 1 | — |
| 2 Contraseñas | 4 | — |
| 3 Claves | 4 | `v0.2-auth-claves` |
| 4 Huellas | 1 | — |
| 5 Núcleo cripto | 5 | `v0.3-nucleo-cripto` |
| 6 Pantalla de claves | 2 | — |
| 7 Pruebas | 3-4 | — |
| 8 Entrega | 2 | `v1.0-entrega` |
