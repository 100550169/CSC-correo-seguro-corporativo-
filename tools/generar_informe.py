"""
generar_informe.py — Genera el informe PDF de una iteración (para NotebookLM).

Uso (con el entorno virtual activado y requirements-dev.txt instalado):

    python tools/generar_informe.py --iteracion 1

Qué hace:
    1. CAPTURAS DE INTERFAZ: arranca la app en memoria (BD temporal, modo
       maqueta), renderiza cada pantalla y la fotografía con un navegador
       headless (Edge o Chrome).
    2. CAPTURAS DE CÓDIGO: extrae las funciones listadas en el fichero de
       configuración de la iteración, las colorea con Pygments y las fotografía.
    3. RESULTADO DE PRUEBAS: ejecuta pytest y guarda la salida como imagen.
    4. INFORME: convierte ``contenido.md`` (texto redactado a mano para la
       iteración) a HTML con las imágenes y lo imprime a ``informe.pdf``.

Estructura de cada iteración::

    docs/informes/iteracion-01/
      contenido.md     texto del informe (se escribe a mano en cada iteración)
      capturas.json    qué pantallas y qué fragmentos de código fotografiar
      capturas/        PNG generados
      informe.html     informe intermedio
      informe.pdf      <- ESTE es el fichero para subir a NotebookLM

Este script es una herramienta de documentación: no forma parte de la app.
"""

from __future__ import annotations

import argparse
import ast
import html
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import markdown  # noqa: E402
from pygments import highlight  # noqa: E402
from pygments.formatters import HtmlFormatter  # noqa: E402
from pygments.lexers import PythonLexer, TextLexer  # noqa: E402

# Navegadores headless que se prueban, en orden.
BROWSER_CANDIDATES = [
    Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
    Path(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
    Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
    Path("/usr/bin/google-chrome"),
    Path("/usr/bin/chromium"),
    Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
]

CAPTURE_WIDTH = 1280
MAX_CODE_LINES = 60


# =============================================================================
# Navegador headless
# =============================================================================
def find_browser() -> Path:
    for candidate in BROWSER_CANDIDATES:
        if candidate.exists():
            return candidate
    raise SystemExit("No se encontró Edge ni Chrome para hacer capturas.")


def screenshot(browser: Path, html_file: Path, png_file: Path, height: int) -> None:
    """Fotografía un HTML local con el navegador headless."""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
        subprocess.run(
            [
                str(browser), "--headless=new", "--disable-gpu", "--hide-scrollbars",
                "--force-device-scale-factor=1", f"--user-data-dir={profile}",
                f"--window-size={CAPTURE_WIDTH},{height}",
                f"--screenshot={png_file}", html_file.as_uri(),
            ],
            check=True, capture_output=True, timeout=60,
        )


def print_pdf(browser: Path, html_file: Path, pdf_file: Path) -> None:
    """Imprime un HTML local a PDF con el navegador headless."""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
        subprocess.run(
            [
                str(browser), "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
                f"--user-data-dir={profile}", f"--print-to-pdf={pdf_file}", html_file.as_uri(),
            ],
            check=True, capture_output=True, timeout=120,
        )


# =============================================================================
# 1. Capturas de la interfaz
# =============================================================================
def capture_ui(browser: Path, screens: list[dict], out_dir: Path, work: Path) -> None:
    """Renderiza cada pantalla con el cliente de pruebas de Flask y la fotografía."""
    from securemail import create_app
    from securemail.core.audit import get_entries_after

    css = (ROOT / "securemail/web/static/css/app.css").read_text(encoding="utf-8")
    app = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False, "DATABASE_PATH": work / "report.db"})
    for screen in screens:
        # Un "navegador" nuevo por pantalla: sin sesión previa ni mensajes flash
        # arrastrados; en modo maqueta se entra como invitado antes de capturar.
        client = app.test_client()
        if screen.get("preview", True):
            client.post("/preview")
            client.get("/inbox")  # consume el aviso de "modo maqueta"
        method = screen.get("method", "GET").upper()
        if method == "POST":
            res = client.post(screen["path"], data=screen.get("data", {}))
        else:
            res = client.get(screen["path"])
        page = res.get_data(as_text=True)

        # CSS en línea (el HTML se abre como fichero, sin servidor).
        page = re.sub(r'<link rel="stylesheet"[^>]*>', f"<style>{css}</style>", page)
        page = re.sub(r"<script[^>]*></script>", "", page)
        # Rellenar la consola con las últimas entradas de ESTE navegador
        # (la consola está aislada por console_id, igual que en la app real).
        with client.session_transaction() as sess:
            console_id = sess.get("console_id")
        lines = "".join(
            f'<li class="log log-{e["level"]}">&gt; {html.escape(e["line"])}</li>'
            for e in get_entries_after(0, console_id)[-8:]
        )
        page = page.replace('<ol class="console-body" id="console-body"></ol>',
                            f'<ol class="console-body" id="console-body">{lines}</ol>')

        html_file = work / f'{screen["name"]}.html'
        html_file.write_text(page, encoding="utf-8")
        screenshot(browser, html_file, out_dir / f'ui_{screen["name"]}.png', screen.get("height", 820))
        print(f"  [UI]     ui_{screen['name']}.png")


# =============================================================================
# 2. Capturas de código
# =============================================================================
def extract_source(file: Path, qualname: str | None) -> tuple[str, int]:
    """Devuelve (código, primera línea) de una función/clase o del fichero entero."""
    text = file.read_text(encoding="utf-8")
    if not qualname:
        return text, 1
    lines = text.splitlines()
    node: ast.AST = ast.parse(text)
    def defines(n: ast.AST, name: str) -> bool:
        """¿El nodo define ``name``? (función, clase o variable de módulo)"""
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return n.name == name
        if isinstance(n, ast.Assign):
            return any(getattr(t, "id", None) == name for t in n.targets)
        if isinstance(n, ast.AnnAssign):
            return getattr(n.target, "id", None) == name
        return False

    for part in qualname.split("."):
        found = next((n for n in ast.iter_child_nodes(node) if defines(n, part)), None)
        if found is None:
            # Mensaje claro si capturas.json menciona algo renombrado o mal escrito.
            raise SystemExit(
                f"capturas.json: no se encuentra '{qualname}' en {file.relative_to(ROOT)} "
                f"(falla en '{part}'). ¿Se ha renombrado la función?"
            )
        node = found
    start = min([node.lineno] + [d.lineno for d in getattr(node, "decorator_list", [])])
    return "\n".join(lines[start - 1:node.end_lineno]), start


def code_page(title: str, code: str, first_line: int, lexer) -> tuple[str, int]:  # type: ignore[no-untyped-def]
    code_lines = code.splitlines()
    if len(code_lines) > MAX_CODE_LINES:
        code_lines = code_lines[:MAX_CODE_LINES] + ["    # [...] (fragmento recortado para la captura)"]
    formatter = HtmlFormatter(linenos="table", linenostart=first_line, style="friendly", nowrap=False)
    body = highlight("\n".join(code_lines), lexer, formatter)
    page = f"""<!doctype html><html><head><meta charset="utf-8"><style>
      body {{ margin:0; padding:20px 24px; background:#fbfbfd; font:14px/1.45 Consolas, monospace; }}
      .title {{ font:600 15px system-ui, sans-serif; color:#1d2433; margin-bottom:10px; }}
      .highlight pre, .linenos pre {{ margin:0; font:13px/1.45 Consolas, monospace; }}
      .linenos {{ color:#9aa3b2; padding-right:12px; text-align:right; user-select:none; }}
      table.highlighttable {{ border-collapse:collapse; }}
      {formatter.get_style_defs('.highlight')}
    </style></head><body><div class="title">{html.escape(title)}</div>{body}</body></html>"""
    return page, len(code_lines) * 19 + 90


def capture_code(browser: Path, snippets: list[dict], out_dir: Path, work: Path) -> None:
    for snip in snippets:
        code, first = extract_source(ROOT / snip["file"], snip.get("symbol"))
        title = f'{snip["file"]}' + (f' — {snip["symbol"]}' if snip.get("symbol") else "")
        page, height = code_page(title, code, first, PythonLexer())
        html_file = work / f'code_{snip["name"]}.html'
        html_file.write_text(page, encoding="utf-8")
        screenshot(browser, html_file, out_dir / f'code_{snip["name"]}.png', height)
        print(f"  [CÓDIGO] code_{snip['name']}.png")


# =============================================================================
# 3. Resultado de las pruebas
# =============================================================================
def capture_tests(browser: Path, out_dir: Path, work: Path) -> None:
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-v", "--no-header", "-p", "no:cacheprovider"],
        cwd=ROOT, capture_output=True, text=True, timeout=300,
    )
    lines = result.stdout.strip().splitlines()
    page, height = code_page("python -m pytest -v", "\n".join(lines), 1, TextLexer())
    html_file = work / "pytest.html"
    html_file.write_text(page, encoding="utf-8")
    screenshot(browser, html_file, out_dir / "code_pytest.png", min(height, 1400))
    print("  [TESTS]  code_pytest.png")


# =============================================================================
# 4. Informe PDF
# =============================================================================
REPORT_CSS = """
@page { size: A4; margin: 18mm 16mm; }
body { font: 11pt/1.5 Calibri, Arial, sans-serif; color: #1d2433; }
h1 { font-size: 20pt; color: #1f4fd1; border-bottom: 2px solid #1f4fd1; padding-bottom: 4px; }
h2 { font-size: 14pt; color: #1f4fd1; margin-top: 22px; page-break-after: avoid; }
h3 { font-size: 12pt; page-break-after: avoid; }
img { max-width: 100%; border: 1px solid #dde1e7; border-radius: 6px; margin: 6px 0 2px; page-break-inside: avoid; }
p img + em, figcaption { font-size: 9pt; color: #5d6676; }
code { font: 9.5pt Consolas, monospace; background: #f1f3f6; padding: 0 3px; border-radius: 3px; }
pre { background: #f1f3f6; padding: 10px; border-radius: 6px; font-size: 9pt; white-space: pre-wrap; }
table { border-collapse: collapse; width: 100%; font-size: 10pt; margin: 8px 0; page-break-inside: avoid; }
th, td { border: 1px solid #dde1e7; padding: 5px 8px; text-align: left; vertical-align: top; }
th { background: #eef2fb; }
blockquote { border-left: 3px solid #1f4fd1; margin: 8px 0; padding: 4px 12px; color: #3a4456; background: #f6f8fd; }
"""


def build_pdf(browser: Path, it_dir: Path) -> None:
    source = (it_dir / "contenido.md").read_text(encoding="utf-8")
    body = markdown.markdown(source, extensions=["tables", "fenced_code", "toc"])
    page = f'<!doctype html><html lang="es"><head><meta charset="utf-8"><title>{it_dir.name}</title>' \
           f"<style>{REPORT_CSS}</style></head><body>{body}</body></html>"
    html_file = it_dir / "informe.html"
    html_file.write_text(page, encoding="utf-8")
    print_pdf(browser, html_file, it_dir / "informe.pdf")
    print(f"  [PDF]    {(it_dir / 'informe.pdf').relative_to(ROOT)}")


# =============================================================================
def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--iteracion", type=int, required=True)
    args = parser.parse_args()

    it_dir = ROOT / "docs" / "informes" / f"iteracion-{args.iteracion:02d}"
    spec = json.loads((it_dir / "capturas.json").read_text(encoding="utf-8"))
    out_dir = it_dir / "capturas"
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)
    browser = find_browser()
    print(f"Generando informe de {it_dir.name} con {browser.name}")

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        work = Path(tmp)
        capture_ui(browser, spec.get("pantallas", []), out_dir, work)
        capture_code(browser, spec.get("codigo", []), out_dir, work)
        if spec.get("pytest", True):
            capture_tests(browser, out_dir, work)
    build_pdf(browser, it_dir)


if __name__ == "__main__":
    main()
