/*
 * password.js — Medidor ORIENTATIVO de fortaleza de contraseña.
 *
 * Solo ayuda al usuario mientras escribe. NO es una medida de seguridad:
 * cualquiera puede saltarse el JavaScript, por eso la política real se
 * comprueba en el servidor (UserManager.validate_password_policy).
 * La contraseña nunca sale de este campo por culpa de este script.
 */
(function () {
  "use strict";
  const input = document.getElementById("password");
  const bar = document.getElementById("meter-bar");
  const text = document.getElementById("meter-text");
  if (!input || !bar) return;

  const LABELS = ["Muy débil", "Débil", "Aceptable", "Buena", "Robusta"];

  input.addEventListener("input", function () {
    const p = input.value;
    const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((r) => r.test(p)).length;
    let score = 0;
    if (p.length >= 12) score++;
    if (p.length >= 16) score++;
    if (classes >= 3) score++;
    if (classes === 4 && p.length >= 14) score++;
    bar.style.width = (score / 4) * 100 + "%";
    bar.dataset.score = String(score);
    text.textContent = p ? "Fortaleza: " + LABELS[score] : "";
  });
})();
