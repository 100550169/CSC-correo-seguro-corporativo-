/*
 * console.js — Consola de auditoría en tiempo real.
 *
 * Cada segundo pide a /api/logs las entradas nuevas (las que tienen un
 * número de secuencia mayor que la última mostrada) y las añade al panel.
 * Las líneas nuevas aparecen con un breve destello (clase .is-new); la
 * primera carga no se anima para no "parpadear" todo el historial.
 *
 * Seguridad: el texto se inserta con textContent (nunca innerHTML), de modo
 * que aunque una entrada contuviera etiquetas HTML no se interpretarían.
 */
(function () {
  "use strict";

  const body = document.getElementById("console-body");
  const toggle = document.getElementById("console-toggle");
  const counter = document.getElementById("console-count");
  const console_ = document.querySelector(".console");
  if (!body || !toggle || !console_) return;

  const toggleLabel = toggle.querySelector("span") || toggle;
  let lastSeq = 0;
  let firstLoad = true;
  const MAX_LINES = 300;

  function render() {
    const hidden = console_.classList.contains("console-collapsed");
    toggleLabel.textContent = hidden ? "Mostrar" : "Ocultar";
    toggle.setAttribute("aria-expanded", String(!hidden));
  }

  // Recordar si el usuario ocultó la consola (preferencia local, opcional).
  try {
    if (localStorage.getItem("console-hidden") === "1") console_.classList.add("console-collapsed");
  } catch (e) { /* almacenamiento no disponible: se ignora */ }
  render();

  toggle.addEventListener("click", function () {
    console_.classList.toggle("console-collapsed");
    const hidden = console_.classList.contains("console-collapsed");
    try { localStorage.setItem("console-hidden", hidden ? "1" : "0"); } catch (e) { /* ignorar */ }
    render();
    if (!hidden) body.scrollTop = body.scrollHeight;
  });

  function addLine(entry, animate) {
    const li = document.createElement("li");
    li.className = "log log-" + entry.level + (animate ? " is-new" : "");
    li.textContent = entry.line;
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
          addLine(e, !firstLoad);
          lastSeq = Math.max(lastSeq, e.seq);
        }
        if (counter) counter.textContent = String(body.children.length);
        if (entries.length && (atBottom || firstLoad)) body.scrollTop = body.scrollHeight;
        firstLoad = false;
      }
    } catch (e) { /* servidor caído momentáneamente: se reintenta */ }
    setTimeout(poll, 1000);
  }
  poll();
})();
