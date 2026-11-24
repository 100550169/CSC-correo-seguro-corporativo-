/*
 * password.js — Medidor ORIENTATIVO de fortaleza de contraseña.
 *
 * Solo ayuda al usuario mientras escribe. NO es una medida de seguridad:
 * cualquiera puede saltarse el JavaScript, por eso la política real se
 * comprueba en el servidor (UserManager.validate_password_policy).
 * La contraseña nunca sale de este campo por culpa de este script.
 *
 * Visualmente: el medidor (#meter) tiene 4 tramos; el CSS los colorea según
 * el atributo data-score (0-4) con una pequeña animación.
 */
(function () {
  "use strict";
  const input = document.getElementById("password");
  const meter = document.getElementById("meter");
  const bar = document.getElementById("meter-bar");   // compatibilidad con la versión anterior
  const text = document.getElementById("meter-text");
  if (!input || (!meter && !bar)) return;

  const LABELS = ["Muy débil", "Débil", "Aceptable", "Buena", "Robusta"];
  const HINT = text ? text.textContent : "";

  input.addEventListener("input", function () {
    const p = input.value;
    const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((r) => r.test(p)).length;
    let score = 0;
    if (p.length >= 12) score++;
    if (p.length >= 16) score++;
    if (classes >= 3) score++;
    if (classes === 4 && p.length >= 14) score++;
    if (meter) meter.dataset.score = String(score);
    if (bar) {
      bar.style.width = (score / 4) * 100 + "%";
      bar.dataset.score = String(score);
    }
    if (text) text.textContent = p ? "Fortaleza: " + LABELS[score] : HINT;
  });
})();
