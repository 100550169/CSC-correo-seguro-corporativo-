/*
 * console.js — Consola del log de auditoría (solo en modo auditoría).
 *
 * Mientras el modo auditoría está activo, cada segundo pide a /api/logs las
 * entradas nuevas y las añade al panel. Con el modo desactivado la consola
 * está oculta y deja de consultar el servidor.
 *
 * Seguridad: el texto se inserta con textContent (nunca innerHTML), de modo
 * que aunque una entrada contuviera etiquetas HTML no se interpretarían.
 */
(function () {
  "use strict";

  const body = document.getElementById("console-body");
  const toggle = document.getElementById("console-toggle");
  const counter = document.getElementById("console-count");
  const panel = document.querySelector(".console");
  if (!body || !toggle || !panel) return;

  const toggleLabel = toggle.querySelector("span") || toggle;
  const MAX_LINES = 300;
  let lastSeq = 0;
  let firstLoad = true;
  let timer = null;

  function renderToggle() {
    const collapsed = panel.classList.contains("is-collapsed");
    toggleLabel.textContent = collapsed ? "Mostrar" : "Ocultar";
    toggle.setAttribute("aria-expanded", String(!collapsed));
  }

  try {
    if (localStorage.getItem("console-hidden") === "1") panel.classList.add("is-collapsed");
  } catch (e) { /* almacenamiento no disponible */ }
  renderToggle();

  toggle.addEventListener("click", function () {
    panel.classList.toggle("is-collapsed");
    const collapsed = panel.classList.contains("is-collapsed");
    try { localStorage.setItem("console-hidden", collapsed ? "1" : "0"); } catch (e) { /* ignorar */ }
    renderToggle();
    if (!collapsed) body.scrollTop = body.scrollHeight;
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
    if (timer !== null) timer = setTimeout(poll, 1000);
  }

  function startPolling() {
    if (timer !== null) return;
    timer = 0;
    poll();
  }

  function stopPolling() {
    if (timer) clearTimeout(timer);
    timer = null;
  }

  const audit = window.CSCAudit;
  if (!audit) { startPolling(); return; }   // sin el módulo, se comporta como antes
  if (audit.getAuditMode() === "on") startPolling();
  audit.onAuditModeChange(function (mode) {
    if (mode === "on") startPolling(); else stopPolling();
  });
})();
