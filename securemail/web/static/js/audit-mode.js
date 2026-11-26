/*
 * audit-mode.js — Interruptor del "modo auditoría" (solo interfaz).
 *
 * La interfaz normal se comporta como un cliente de correo: la consola del
 * log y el panel de ataques simulados quedan ocultos. Al activar el modo
 * auditoría (botón de la barra superior) se muestran para la demostración.
 *
 * Se carga en <head>, antes de pintar la página, para que la consola no
 * aparezca y desaparezca de golpe. Guarda la preferencia en localStorage;
 * si el navegador no lo permite, el modo queda desactivado sin dar error.
 *
 * No cambia ninguna operación criptográfica: solo muestra u oculta paneles.
 */
(function () {
  "use strict";

  const KEY = "csc.auditMode";
  const root = document.documentElement;

  /** Devuelve "on" u "off" (por defecto "off"). */
  function getAuditMode() {
    try {
      return localStorage.getItem(KEY) === "on" ? "on" : "off";
    } catch (e) {
      return "off";
    }
  }

  /** Guarda el modo, lo aplica a <html data-audit> y avisa a quien escuche. */
  function setAuditMode(mode) {
    const value = mode === "on" ? "on" : "off";
    root.dataset.audit = value;
    try { localStorage.setItem(KEY, value); } catch (e) { /* sin almacenamiento */ }
    document.dispatchEvent(new CustomEvent("csc:auditmode", { detail: value }));
  }

  /** Registra una función que se llama cada vez que cambia el modo. */
  function onAuditModeChange(callback) {
    document.addEventListener("csc:auditmode", function (ev) { callback(ev.detail); });
  }

  root.dataset.audit = getAuditMode();
  window.CSCAudit = { getAuditMode: getAuditMode, setAuditMode: setAuditMode, onAuditModeChange: onAuditModeChange };

  // El botón existe cuando ya se ha cargado el resto de la página.
  document.addEventListener("DOMContentLoaded", function () {
    const button = document.getElementById("audit-switch");
    if (!button) return;
    const sync = function (mode) { button.setAttribute("aria-pressed", String(mode === "on")); };
    sync(getAuditMode());
    button.addEventListener("click", function () {
      setAuditMode(getAuditMode() === "on" ? "off" : "on");
    });
    onAuditModeChange(sync);
  });
})();
