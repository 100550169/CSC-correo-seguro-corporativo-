"""Convierte memoria.md en memoria.html con portada, índice y formato de memoria."""
import re
import sys
from pathlib import Path

import markdown

here = Path(__file__).parent
body_md = (here / "memoria.md").read_text(encoding="utf-8")
body = markdown.markdown(body_md, extensions=["tables", "md_in_html"])

# Índice a partir de los encabezados h2 y h3
toc_items = []
for level, text in re.findall(r"<h([23])>(.*?)</h\1>", body):
    toc_items.append(f'<li class="toc-l{level}">{text}</li>')
toc = "<ol class='toc'>" + "".join(toc_items) + "</ol>"

css = """
@page { size: A4; margin: 2.2cm 2.2cm 2cm 2.2cm;
        @bottom-center { content: counter(page); font-family: Calibri, Carlito, Arial, sans-serif; font-size: 10pt; color: #555; } }
@page :first { @bottom-center { content: none; } }
html { font-family: Calibri, Carlito, Arial, sans-serif; font-size: 11pt; line-height: 1.15; color: #111; }
body { margin: 0; }
p, li { text-align: justify; hyphens: auto; margin: 0 0 6pt; }
h2 { font-size: 14pt; color: #1f3864; margin: 16pt 0 6pt; border-bottom: 0.75pt solid #1f3864; padding-bottom: 2pt; break-after: avoid; }
h3 { font-size: 12pt; color: #1f3864; margin: 10pt 0 4pt; break-after: avoid; }
ul, ol { margin: 0 0 6pt; padding-left: 18pt; }
code { font-family: Consolas, 'Cascadia Mono', monospace; font-size: 9.5pt; }
table { width: 100%; border-collapse: collapse; margin: 4pt 0 8pt; font-size: 10pt; break-inside: auto; }
tr { break-inside: avoid; }
th { background: #dbe4f0; text-align: left; }
th, td { border: 0.5pt solid #8a96a8; padding: 3pt 5pt; vertical-align: top; text-align: left; }
td code { font-size: 9pt; overflow-wrap: anywhere; }
td:first-child code { white-space: nowrap; overflow-wrap: normal; }
h2 + p, h3 + p { break-after: avoid; }
.keep { break-inside: avoid; }
.captura { border: 1pt dashed #8a96a8; color: #555; font-style: italic; text-align: center; padding: 22pt 8pt; margin: 6pt 0 10pt; font-size: 10pt; break-inside: avoid; }
.cover { height: 24.5cm; display: flex; flex-direction: column; break-after: page; }
.cover .uni { font-size: 11pt; color: #1f3864; letter-spacing: 0.5pt; }
.cover h1 { font-size: 24pt; color: #1f3864; margin: 5.5cm 0 6pt; line-height: 1.15; }
.cover .sub { font-size: 14pt; color: #333; margin-bottom: 3cm; }
.cover dl { display: grid; grid-template-columns: 6.2cm 1fr; gap: 6pt 10pt; font-size: 11pt; margin: 0; }
.cover dt { font-weight: bold; }
.cover dd { margin: 0; }
.cover .fecha { margin-top: auto; color: #555; }
.indice { break-after: page; }
.indice h2 { border: none; }
.toc { list-style: none; padding: 0; }
.toc li { margin: 0 0 5pt; text-align: left; }
.toc .toc-l3 { padding-left: 16pt; color: #333; }
"""

cover = """
<section class="cover">
  <div class="uni">Universidad Carlos III de Madrid · Criptografía y Seguridad Informática</div>
  <h1>Correo Seguro Corporativo</h1>
  <div class="sub">Memoria de la práctica final: plataforma de mensajería y correo seguro corporativo</div>
  <dl>
    <dt>Grupo:</dt><dd>[completar]</dd>
    <dt>ID de grupo de prácticas:</dt><dd>[completar]</dd>
    <dt>Nombre de todos los alumnos:</dt><dd>[completar]</dd>
    <dt>Correo de todos los alumnos:</dt><dd>[completar]</dd>
    <dt>Repositorio de código:</dt><dd>https://github.com/100550169/CSC-correo-seguro-corporativo-</dd>
  </dl>
  <div class="fecha">Noviembre de 2026</div>
</section>
"""

html = f"""<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8"><title>Memoria - Correo Seguro Corporativo</title>
<style>{css}</style></head><body>
{cover}
<section class="indice"><h2>Índice</h2>{toc}</section>
{body}
</body></html>"""

out = Path(sys.argv[1]) if len(sys.argv) > 1 else here / "memoria.html"
out.write_text(html, encoding="utf-8")
print("HTML escrito en", out)
