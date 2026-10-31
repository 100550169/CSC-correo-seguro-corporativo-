/*
 * console.js — Consola de auditoría en tiempo real.
 *
 * Cada segundo pide a /api/logs las entradas nuevas (las que tienen un
 * número de secuencia mayor que la última mostrada) y las añade al panel.
 *
 * Seguridad: el texto se inserta con textContent (nunca innerHTML), de modo
 * que aunque una entrada contuviera etiquetas HTML no se interpretarían.
 */
(function () {
  "use strict";

  const body = document.getElementById("console-body");
  const toggle = document.getElementById("console-toggle");
  const console_ = document.querySelector(".console");
  if (!body) return;

  let lastSeq = 0;
  const MAX_LINES = 300;

  // Recordar si el usuario ocultó la consola (preferencia local, opcional).
  try {
    if (localStorage.getItem("console-hidden") === "1") console_.classList.add("console-collapsed");
  } catch (e) { /* almacenamiento no disponible: se ignora */ }

  toggle.addEventListener("click", function () {
    console_.classList.toggle("console-collapsed");
    const hidden = console_.classList.contains("console-collapsed");
    toggle.textContent = hidden ? "Mostrar" : "Ocultar";
    try { localStorage.setItem("console-hidden", hidden ? "1" : "0"); } catch (e) { /* ignorar */ }
  });
  toggle.textContent = console_.classList.contains("console-collapsed") ? "Mostrar" : "Ocultar";

  function addLine(entry) {
    const li = document.createElement("li");
    li.className = "log log-" + entry.level;
    li.textContent = "> " + entry.line;
    body.appendChild(li);
    while (body.children.length > MAX_LINES) body.removeChild(body.firstChild);
  }

  async function poll() {
    try {
      const res = await fetch("/api/logs?after=" + lastSeq, { credentials: "same-origin" });
      if (res.ok) {
        const entries = await res.json();
        const atBottom = body.scrollTop + body.clientHeight >= body.scrollHeight - 8;
        for (const e of entries) {
          addLine(e);
          lastSeq = Math.max(lastSeq, e.seq);
        }
        if (entries.length && atBottom) body.scrollTop = body.scrollHeight;
      }
    } catch (e) { /* servidor caído momentáneamente: se reintenta */ }
    setTimeout(poll, 1000);
  }
  poll();
})();
