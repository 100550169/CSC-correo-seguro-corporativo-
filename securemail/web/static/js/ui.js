/*
 * ui.js — Microinteracciones de la interfaz (carcasa, sin criptografía).
 *
 * Todo es "mejora progresiva": si este script no carga, la aplicación
 * funciona igual (los formularios se envían, los avisos se ven...).
 *
 * Seguridad:
 *   * Se carga desde la propia app (la CSP solo permite scripts de 'self').
 *   * Nunca se usa innerHTML con datos: solo textContent y atributos.
 *   * No toca contraseñas salvo para alternar type="password"/"text" del
 *     campo cuando el usuario pulsa el botón del ojo; no las lee ni envía.
 */
(function () {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";

  /** Crea un icono SVG sencillo (para los botones que se añaden desde JS). */
  function svgIcon(className, paths) {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("class", "icon " + className);
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "2");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    for (const d of paths) {
      const p = document.createElementNS(SVG_NS, d.startsWith("circle:") ? "circle" : "path");
      if (d.startsWith("circle:")) {
        const [cx, cy, r] = d.slice(7).split(",");
        p.setAttribute("cx", cx); p.setAttribute("cy", cy); p.setAttribute("r", r);
      } else {
        p.setAttribute("d", d);
      }
      svg.appendChild(p);
    }
    return svg;
  }

  /* ------------------------------------------------------------------
   * 1. Botón de envío con estado "trabajando".
   *    Argon2id y la generación de claves tardan ~1 s: el botón muestra un
   *    spinner y un texto (data-busy del formulario) y se desactiva para
   *    evitar envíos dobles. Solo si el formulario pasa la validación HTML.
   * ------------------------------------------------------------------ */
  document.querySelectorAll("form[data-busy]").forEach(function (form) {
    form.addEventListener("submit", function () {
      const btn = form.querySelector('button[type="submit"]');
      if (!btn || btn.classList.contains("is-busy")) return;
      const label = document.createElement("span");
      label.className = "btn-busy-label";
      const spin = document.createElement("span");
      spin.className = "spinner";
      spin.setAttribute("aria-hidden", "true");
      label.append(spin, document.createTextNode(form.dataset.busy));
      btn.appendChild(label);
      btn.classList.add("is-busy");
      btn.setAttribute("aria-busy", "true");
      // No se usa "disabled" en el mismo instante: algunos navegadores no
      // enviarían el formulario. pointer-events: none (CSS) evita el doble clic.
    });
  });
  // Si el usuario vuelve con "Atrás", el navegador puede restaurar la página
  // con el botón aún "ocupado": se limpia.
  window.addEventListener("pageshow", function () {
    document.querySelectorAll(".btn.is-busy").forEach(function (btn) {
      btn.classList.remove("is-busy");
      btn.removeAttribute("aria-busy");
      const l = btn.querySelector(".btn-busy-label");
      if (l) l.remove();
    });
  });

  /* ------------------------------------------------------------------
   * 2. Avisos flash: botón de cerrar y desaparición automática de los de
   *    éxito a los 6 s (los de error se quedan hasta que el usuario los lea).
   * ------------------------------------------------------------------ */
  function dismiss(flash) {
    if (flash.classList.contains("is-leaving")) return;
    flash.classList.add("is-leaving");
    flash.addEventListener("animationend", function () { flash.remove(); }, { once: true });
    // Respaldo por si las animaciones están desactivadas.
    setTimeout(function () { flash.remove(); }, 400);
  }
  document.querySelectorAll(".flash").forEach(function (flash) {
    const close = flash.querySelector(".flash-close");
    if (close) {
      close.hidden = false;
      close.addEventListener("click", function () { dismiss(flash); });
    }
    if (flash.dataset.flash === "success") setTimeout(function () { dismiss(flash); }, 6000);
  });

  /* ------------------------------------------------------------------
   * 3. Mostrar / ocultar contraseña (botón del ojo).
   * ------------------------------------------------------------------ */
  const EYE = ["M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z", "circle:12,12,3"];
  const EYE_OFF = [
    "M10 5.8A9.6 9.6 0 0 1 12 5.5c6 0 9.5 6.5 9.5 6.5a17 17 0 0 1-2.6 3.4",
    "M6.6 6.7C3.9 8.4 2.5 12 2.5 12S6 18.5 12 18.5a9 9 0 0 0 5.4-1.7",
    "M9.9 9.9a3 3 0 0 0 4.2 4.2", "m3 3 18 18",
  ];
  document.querySelectorAll('input[type="password"]').forEach(function (input) {
    const wrap = document.createElement("div");
    wrap.className = "password-field";
    input.parentNode.insertBefore(wrap, input);
    wrap.appendChild(input);
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "reveal";
    btn.setAttribute("aria-label", "Mostrar contraseña");
    btn.setAttribute("aria-pressed", "false");
    btn.append(svgIcon("icon-eye", EYE), svgIcon("icon-eye-off", EYE_OFF));
    btn.addEventListener("click", function () {
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.setAttribute("aria-pressed", String(show));
      btn.setAttribute("aria-label", show ? "Ocultar contraseña" : "Mostrar contraseña");
      input.focus();
    });
    wrap.appendChild(btn);
  });
  // Antes de enviar, se vuelven a ocultar (el navegador no debe recordarlas en claro).
  document.querySelectorAll("form").forEach(function (form) {
    form.addEventListener("submit", function () {
      form.querySelectorAll(".password-field input").forEach(function (i) { i.type = "password"; });
    });
  });

  /* ------------------------------------------------------------------
   * 4. Copiar huella al portapapeles (data-copy). La huella es pública.
   * ------------------------------------------------------------------ */
  document.querySelectorAll("[data-copy]").forEach(function (btn) {
    const label = btn.querySelector("span");
    const original = label ? label.textContent : "";
    btn.addEventListener("click", async function () {
      const text = btn.dataset.copy;
      let ok = false;
      try {
        await navigator.clipboard.writeText(text);
        ok = true;
      } catch (e) {
        // Respaldo: seleccionar el texto de la huella para copiarlo a mano.
        const code = btn.closest(".key-item") && btn.closest(".key-item").querySelector(".fingerprint");
        if (code) {
          const range = document.createRange();
          range.selectNodeContents(code);
          const sel = window.getSelection();
          sel.removeAllRanges();
          sel.addRange(range);
        }
      }
      if (label) label.textContent = ok ? "Copiada" : "Selecciónala y copia";
      btn.classList.toggle("is-copied", ok);
      clearTimeout(btn._t);
      btn._t = setTimeout(function () {
        btn.classList.remove("is-copied");
        if (label) label.textContent = original;
      }, 1600);
    });
  });

  /* ------------------------------------------------------------------
   * 5. Bandeja: toda la fila abre el correo (el enlace real está en el
   *    asunto; esto solo amplía la zona de clic con el ratón).
   * ------------------------------------------------------------------ */
  document.querySelectorAll("tr[data-href]").forEach(function (row) {
    row.addEventListener("click", function (ev) {
      if (ev.target.closest("a")) return;          // el enlace ya navega solo
      if (window.getSelection().toString()) return; // no romper la selección de texto
      window.location.href = row.dataset.href;
    });
  });

  /* ------------------------------------------------------------------
   * 6. Redactor: huella del destinatario elegido y contador de caracteres.
   * ------------------------------------------------------------------ */
  const recipient = document.getElementById("recipient");
  const hint = document.getElementById("fingerprint-hint");
  if (recipient && hint) {
    const hintText = hint.querySelector("span");
    const initial = hintText.textContent;
    const update = function () {
      const opt = recipient.selectedOptions[0];
      const fp = opt && opt.dataset.fingerprint;
      if (!opt || !opt.value) {
        hintText.textContent = initial;
      } else if (fp) {
        hintText.textContent = "";
        const strong = document.createElement("span");
        strong.textContent = "Huella SHA-256 de " + opt.value + ": ";
        const code = document.createElement("code");
        code.textContent = fp;
        hintText.append(strong, code);
      } else {
        hintText.textContent = "Huella de " + opt.value + " pendiente de implementar.";
      }
    };
    recipient.addEventListener("change", update);
    update();
  }

  const body = document.getElementById("body");
  const counter = document.getElementById("body-counter");
  if (body && counter) {
    const fmt = new Intl.NumberFormat("es-ES");
    const count = function () {
      const n = body.value.length;
      counter.textContent = fmt.format(n) + (n === 1 ? " carácter" : " caracteres");
    };
    body.addEventListener("input", count);
    count();
  }
})();
