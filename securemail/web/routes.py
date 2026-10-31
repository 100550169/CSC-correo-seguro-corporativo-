"""
routes.py — Rutas (pantallas) de la interfaz web.

Pantallas (sección 4 de vuestra especificación):
    /login, /register  -> Pantalla de autenticación
    /inbox, /sent      -> Bandeja de entrada / enviados
    /message/<id>      -> Visor con tarjeta de ESTADO DE SEGURIDAD
    /compose           -> Redactor seguro [Cifrar, Firmar y Enviar]
    /keys              -> Gestión de claves (exportar / verificar PEM)
    /api/logs          -> Datos de la consola de auditoría (JSON)
    /preview           -> MODO MAQUETA (ver config.PREVIEW_MODE_ENABLED)

Patrón para funciones criptográficas aún sin implementar:
    Cualquier ``NotImplementedError`` que suba desde securemail/crypto/ se
    captura aquí, se registra en la consola como PENDIENTE y se muestra al
    usuario "Pendiente de implementar: <función>". Así la app nunca se rompe
    mientras vais completando la práctica.

Este fichero es CARCASA: ya está completo.
"""

from __future__ import annotations

import io
import secrets
import sqlite3
from functools import wraps
from typing import Any, Callable

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)

from securemail.core.audit import get_entries_after, log_pending, set_actor
from securemail.core.message_processor import TAMPER_TARGETS, MessageProcessor
from securemail.core.models import SecurityStatus
from securemail.core.session_keys import KeyVault, UnlockedKeys
from securemail.core.storage import MessageSummary, Storage
from securemail.core.user_manager import UserManager
from securemail.crypto import keys
from securemail.crypto.exceptions import AuthenticationError, SecureMailCryptoError

bp = Blueprint("web", __name__)

PREVIEW_USER = "invitado"


# =============================================================================
# Acceso a los servicios creados en create_app()
# =============================================================================
def _services() -> dict[str, Any]:
    return current_app.extensions["securemail"]


def _storage() -> Storage:
    return _services()["storage"]


def _users() -> UserManager:
    return _services()["users"]


def _processor() -> MessageProcessor:
    return _services()["processor"]


def _vault() -> KeyVault:
    return _services()["vault"]


# =============================================================================
# Utilidades
# =============================================================================
def _pending(exc: NotImplementedError) -> None:
    """Registra y muestra al usuario una función pendiente de implementar."""
    log_pending(str(exc))
    flash(f"Pendiente de implementar: {exc}", "pending")


def _fingerprints(public_pems: dict[str, bytes]) -> dict[str, str | None]:
    """Huella de cada clave pública; ``None`` si no se puede calcular.

    Las huellas son datos "decorativos": su ausencia no debe impedir mostrar
    la página. Si ``public_key_fingerprint`` aún no está implementada, se
    registra UNA sola línea PENDIENTE y se deja de intentar (antes se
    registraba una línea por cada empleado en cada carga de página).
    """
    result: dict[str, str | None] = dict.fromkeys(public_pems)
    for name, pem in public_pems.items():
        try:
            result[name] = keys.public_key_fingerprint(pem)
        except NotImplementedError as exc:
            log_pending(str(exc))
            break
        except (ValueError, SecureMailCryptoError):
            result[name] = None
    return result


def _is_preview() -> bool:
    return bool(session.get("preview"))


def _reset_session() -> None:
    """Vacía la sesión (evita fijación de sesión) conservando la consola.

    ``console_id`` identifica la consola de auditoría de ESTE navegador; se
    conserva para que el usuario siga viendo en su consola lo que acaba de
    ocurrir (p. ej. su propio login) y nada de otros navegadores.
    """
    console_id = session.get("console_id")
    session.clear()
    if console_id:
        session["console_id"] = console_id


@bp.before_app_request
def bind_audit_actor() -> None:
    """Asocia las entradas de log de esta petición a la consola del navegador.

    Cada navegador recibe un ``console_id`` aleatorio (CSPRNG) en su cookie
    de sesión firmada. ``/api/logs`` solo devuelve entradas con ese mismo id,
    así nadie ve la actividad de otros empleados (corrección de la revisión).
    """
    if "console_id" not in session:
        session["console_id"] = secrets.token_urlsafe(16)
    set_actor(session["console_id"])


@bp.teardown_app_request
def unbind_audit_actor(_exc: BaseException | None) -> None:
    set_actor(None)


@bp.app_errorhandler(413)
def request_too_large(_exc: Exception) -> Any:
    """Petición mayor que el máximo permitido: aviso amable en lugar de error crudo."""
    flash("El mensaje supera el tamaño máximo permitido (5 MB).", "error")
    return redirect(url_for("web.compose" if (session.get("username") or _is_preview()) else "web.login"))


def _current_keys() -> UnlockedKeys | None:
    return _vault().get(session.get("vault_id"))


def login_required(view: Callable[..., Any]) -> Callable[..., Any]:
    """Decorador: exige sesión iniciada (real o de maqueta).

    Si la sesión es real pero sus claves ya no están en memoria (tras
    reiniciar el servidor, o porque ``KeyVault`` las borró por inactividad o
    por superar la duración máxima de sesión), se obliga a volver a hacer login.
    """

    @wraps(view)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        if _is_preview():
            return view(*args, **kwargs)
        if session.get("username") and _current_keys() is not None:
            return view(*args, **kwargs)
        _reset_session()
        flash("Inicia sesión para continuar.", "info")
        return redirect(url_for("web.login"))

    return wrapper


@bp.app_context_processor
def inject_globals() -> dict[str, Any]:
    """Variables disponibles en todas las plantillas."""
    return {
        "current_user": PREVIEW_USER if _is_preview() else session.get("username"),
        "is_preview": _is_preview(),
        "preview_enabled": current_app.config["PREVIEW_MODE_ENABLED"],
    }


# =============================================================================
# Autenticación
# =============================================================================
@bp.get("/")
def index() -> Any:
    if _is_preview() or session.get("username"):
        return redirect(url_for("web.inbox"))
    return redirect(url_for("web.login"))


@bp.route("/register", methods=["GET", "POST"])
def register() -> Any:
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if password != request.form.get("password_confirm", ""):
            flash("Las contraseñas no coinciden.", "error")
            return render_template("register.html", username=username)
        try:
            _users().register_user(username, password)
        except NotImplementedError as exc:
            _pending(exc)
            return render_template("register.html", username=username)
        except (ValueError, sqlite3.IntegrityError) as exc:
            flash(str(exc), "error")
            return render_template("register.html", username=username)
        flash("Cuenta creada. Ya puedes iniciar sesión.", "success")
        return redirect(url_for("web.login"))
    return render_template("register.html", username="")


@bp.route("/login", methods=["GET", "POST"])
def login() -> Any:
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        try:
            # La IP de origen identifica al cliente para el bloqueo por intentos
            # (los fallos se cuentan por pareja cliente+usuario).
            unlocked = _users().authenticate_user(
                username, password, client_id=request.remote_addr or "desconocido"
            )
        except NotImplementedError as exc:
            _pending(exc)
            return render_template("login.html", username=username)
        except AuthenticationError as exc:
            flash(str(exc), "error")
            return render_template("login.html", username=username)

        # _reset_session() antes de iniciar sesión evita la "fijación de
        # sesión": no se reutiliza ningún dato de una sesión anterior.
        _vault().discard(session.get("vault_id"))
        _reset_session()
        session["username"] = unlocked.username
        session["vault_id"] = _vault().store(unlocked)
        return redirect(url_for("web.inbox"))
    return render_template("login.html", username="")


@bp.post("/logout")
def logout() -> Any:
    # Se borran de memoria las claves privadas desbloqueadas de esta sesión.
    _vault().discard(session.get("vault_id"))
    _reset_session()
    flash("Sesión cerrada. Las claves privadas se han eliminado de la memoria.", "info")
    return redirect(url_for("web.login"))


@bp.post("/preview")
def preview() -> Any:
    """Entra en MODO MAQUETA para ver las pantallas sin criptografía real."""
    if not current_app.config["PREVIEW_MODE_ENABLED"]:
        abort(404)
    _vault().discard(session.get("vault_id"))
    _reset_session()
    session["preview"] = True
    flash("MODO MAQUETA: los correos que ves son de ejemplo y no se ha hecho ninguna operación criptográfica.", "pending")
    return redirect(url_for("web.inbox"))


# =============================================================================
# Bandeja y visor
# =============================================================================
@bp.get("/inbox")
@login_required
def inbox() -> Any:
    if _is_preview():
        messages = [m["summary"] for m in _PREVIEW_MESSAGES]
    else:
        messages = _storage().list_inbox(session["username"])
    return render_template("inbox.html", messages=messages, folder="inbox")


@bp.get("/sent")
@login_required
def sent() -> Any:
    messages = [] if _is_preview() else _storage().list_sent(session["username"])
    return render_template("inbox.html", messages=messages, folder="sent")


@bp.get("/message/<msg_id>")
@login_required
def view_message(msg_id: str) -> Any:
    """Visor de un correo. ``?tamper=<campo>`` lanza la simulación MITM."""
    tamper = request.args.get("tamper") or None
    if tamper is not None and tamper not in TAMPER_TARGETS:
        abort(400)

    if _is_preview():
        item = next((m for m in _PREVIEW_MESSAGES if m["summary"].msg_id == msg_id), None)
        if item is None:
            abort(404)
        summary, status = item["summary"], item["status"]
    else:
        unlocked = _current_keys()
        assert unlocked is not None  # garantizado por login_required
        try:
            status = _processor().open_secure_email(
                msg_id, session["username"], unlocked.enc_private_pem, tamper_field=tamper
            )
        except LookupError:
            abort(404)
        except PermissionError:
            abort(403)
        summary = _storage().get_message_summary(msg_id)

    return render_template(
        "message.html",
        summary=summary,
        status=status,
        tamper=tamper,
        tamper_targets=TAMPER_TARGETS,
    )


# =============================================================================
# Redactor
# =============================================================================
@bp.route("/compose", methods=["GET", "POST"])
@login_required
def compose() -> Any:
    me = PREVIEW_USER if _is_preview() else session["username"]
    # Una sola consulta trae a todos los destinatarios con su clave pública.
    directory = {} if _is_preview() else _storage().list_encryption_keys(exclude=me)
    recipients = list(directory)

    form = {"recipient": "", "subject": "", "body": ""}
    if request.method == "POST":
        form = {k: request.form.get(k, "") for k in form}
        if _is_preview():
            flash("En MODO MAQUETA no se envían correos. Regístrate cuando hayáis implementado la criptografía.", "pending")
            return render_template("compose.html", recipients=recipients, form=form, fingerprints={})
        unlocked = _current_keys()
        assert unlocked is not None
        try:
            package = _processor().send_secure_email(
                me, form["recipient"], form["subject"], form["body"], unlocked.sig_private_pem
            )
        except NotImplementedError as exc:
            _pending(exc)
        except (ValueError, SecureMailCryptoError) as exc:
            flash(str(exc), "error")
        except sqlite3.IntegrityError:
            flash("No se pudo guardar el correo (identificador repetido).", "error")
        else:
            flash(f"Correo cifrado, firmado y enviado a {package.recipient}.", "success")
            return redirect(url_for("web.sent"))

    # Huella de la clave pública de cada destinatario, para que el usuario
    # pueda compararla por otro canal antes de enviar (ver keys.py).
    fingerprints = _fingerprints(directory)
    return render_template("compose.html", recipients=recipients, form=form, fingerprints=fingerprints)


# =============================================================================
# Gestión de claves
# =============================================================================
@bp.get("/keys")
@login_required
def keys_page() -> Any:
    return render_template("keys.html", info=_own_fingerprints(), check=None)


def _own_fingerprints() -> dict[str, str | None]:
    """Huellas de MIS claves públicas para la tarjeta "Mis claves públicas".

    Se usa tanto al abrir la página como tras verificar la clave de un
    compañero, para que la tarjeta no se quede vacía (corrección de la revisión).
    """
    if _is_preview():
        return {"enc_fp": None, "sig_fp": None}
    me = _storage().get_user(session["username"])
    if me is None:
        return {"enc_fp": None, "sig_fp": None}
    fps = _fingerprints({"enc_fp": me.enc_public_pem, "sig_fp": me.sig_public_pem})
    return {"enc_fp": fps["enc_fp"], "sig_fp": fps["sig_fp"]}


@bp.get("/keys/public/<kind>.pem")
@login_required
def download_public_key(kind: str) -> Any:
    """Descarga una de MIS claves públicas en PEM (no es secreta)."""
    if _is_preview() or kind not in ("cifrado", "firma"):
        abort(404)
    me = _storage().get_user(session["username"])
    if me is None:
        abort(404)
    pem = me.enc_public_pem if kind == "cifrado" else me.sig_public_pem
    return send_file(
        io.BytesIO(pem),
        mimetype="application/x-pem-file",
        as_attachment=True,
        download_name=f"{me.username}_{kind}_publica.pem",
    )


@bp.post("/keys/export")
@login_required
def export_private_key() -> Any:
    """Exporta MI clave privada de firma como PEM cifrado con una passphrase."""
    if _is_preview():
        flash("No disponible en MODO MAQUETA.", "pending")
        return redirect(url_for("web.keys_page"))
    passphrase = request.form.get("passphrase", "")
    kind = request.form.get("kind", "firma")
    # Lista blanca: un valor inesperado NO debe acabar exportando otra clave.
    if kind not in ("firma", "cifrado"):
        abort(400)
    try:
        _users().validate_password_policy(passphrase)
    except ValueError as exc:
        flash(f"Passphrase demasiado débil: {exc}", "error")
        return redirect(url_for("web.keys_page"))
    unlocked = _current_keys()
    assert unlocked is not None
    source = unlocked.sig_private_pem if kind == "firma" else unlocked.enc_private_pem
    try:
        exported = keys.export_private_key_pem(source, passphrase)
    except NotImplementedError as exc:
        _pending(exc)
        return redirect(url_for("web.keys_page"))
    except (ValueError, SecureMailCryptoError) as exc:
        flash(str(exc), "error")
        return redirect(url_for("web.keys_page"))
    return send_file(
        io.BytesIO(exported),
        mimetype="application/x-pem-file",
        as_attachment=True,
        download_name=f"{unlocked.username}_{kind}_privada_cifrada.pem",
    )


@bp.post("/keys/verify")
@login_required
def verify_public_key() -> Any:
    """Importa un PEM público y lo compara con el del directorio.

    Permite comprobar que la clave que el servidor tiene para un compañero es
    la misma que él te ha dado por otro canal (defensa frente a un directorio
    manipulado). No sustituye la clave del directorio: solo compara.
    """
    check: dict[str, Any] = {}
    uploaded = request.files.get("pem_file")
    pem = uploaded.read() if uploaded and uploaded.filename else request.form.get("pem_text", "").encode()
    owner = request.form.get("owner", "").strip().lower()
    if not pem:
        flash("Pega o sube un PEM de clave pública.", "error")
        return redirect(url_for("web.keys_page"))
    try:
        check["description"] = keys.validate_public_key_pem(pem)
        check["fingerprint"] = keys.public_key_fingerprint(pem)
        record = None if _is_preview() else _storage().get_user(owner)
        if record is not None:
            directory_fps = {
                keys.public_key_fingerprint(record.enc_public_pem),
                keys.public_key_fingerprint(record.sig_public_pem),
            }
            check["matches"] = check["fingerprint"] in directory_fps
            check["owner"] = owner
    except NotImplementedError as exc:
        _pending(exc)
        return redirect(url_for("web.keys_page"))
    except ValueError as exc:
        flash(f"Clave rechazada: {exc}", "error")
        return redirect(url_for("web.keys_page"))
    return render_template("keys.html", info=_own_fingerprints(), check=check)


# =============================================================================
# Consola de auditoría
# =============================================================================
@bp.get("/api/logs")
def api_logs() -> Any:
    """Entradas nuevas del log de ESTE navegador (la consola pregunta cada segundo).

    Solo se devuelven las entradas generadas por peticiones de esta misma
    consola (``console_id``): nadie ve la actividad de otros empleados.
    """
    after = request.args.get("after", default=0, type=int)
    return jsonify(get_entries_after(after, session.get("console_id")))


# =============================================================================
# Datos FALSOS del modo maqueta (solo visuales, sin criptografía)
# =============================================================================
_PREVIEW_MESSAGES: list[dict[str, Any]] = [
    {
        "summary": MessageSummary("demo-ok", "usuario.emisor", PREVIEW_USER,
                                  "Reporte Financiero Q3 (EJEMPLO)", "2026-10-30T10:14:02+00:00"),
        "status": SecurityStatus(
            state="ok",
            integrity_label="VERIFICADA — AES-256-GCM",
            signature_label="VÁLIDA — Ed25519 / Remitente confirmado",
            body="[MAQUETA] Así se verá un correo descifrado cuando la etiqueta AEAD "
                 "y la firma digital sean correctas.",
            details={"Algoritmos": "AES-256-GCM / RSA-OAEP-4096 / Ed25519 (ejemplo)"},
        ),
    },
    {
        "summary": MessageSummary("demo-alert", "atacante", PREVIEW_USER,
                                  "Factura urgente (EJEMPLO MANIPULADO)", "2026-10-30T09:02:11+00:00"),
        "status": SecurityStatus(
            state="alert",
            integrity_label="FALLO",
            signature_label="NO EVALUADA",
            error_title="Error Criptográfico: Violación de Integridad Detectada",
            error_detail="[MAQUETA] Así se bloqueará un correo cuyo tag AEAD no coincida.",
        ),
    },
    {
        "summary": MessageSummary("demo-pending", "usuario.emisor", PREVIEW_USER,
                                  "Correo con funciones pendientes (EJEMPLO)", "2026-10-29T18:40:00+00:00"),
        "status": SecurityStatus(
            state="pending",
            integrity_label="SIN VERIFICAR",
            signature_label="SIN VERIFICAR",
            pending_function="CryptoService.decrypt_hybrid_message",
        ),
    },
]
