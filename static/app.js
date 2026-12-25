/* Local same-origin UI enhancements (CSP script-src 'self'). No external libraries. */

document.addEventListener("DOMContentLoaded", () => {
  // 1. Password show/hide eye toggle on the login screen
  document.querySelectorAll("[data-toggle-password]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-toggle-password");
      const input = targetId ? document.getElementById(targetId) : null;
      if (!input) return;
      const showing = input.type === "text";
      input.type = showing ? "password" : "text";
      btn.setAttribute("aria-pressed", showing ? "false" : "true");
      btn.setAttribute("aria-label", showing ? "Show password" : "Hide password");
      btn.classList.toggle("is-active", !showing);
      input.focus();
    });
  });

  // 2. Collapsible filter bar & upload drawer toggles on the dashboard
  document.querySelectorAll("[data-toggle-panel]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const panelId = btn.getAttribute("data-toggle-panel");
      const panel = panelId ? document.getElementById(panelId) : null;
      if (!panel) return;
      const isOpen = panel.classList.toggle("is-open");
      btn.setAttribute("aria-expanded", isOpen ? "true" : "false");
      btn.classList.toggle("is-active", isOpen);
    });
  });

  // 3. Subtle loading state on upload form submission to prevent double-clicks
  document.querySelectorAll("form[data-loading-text]").forEach((form) => {
    form.addEventListener("submit", () => {
      const btn = form.querySelector("button[type='submit']");
      if (!btn) return;
      btn.dataset.originalText = btn.textContent || "";
      btn.textContent = form.getAttribute("data-loading-text") || "Working...";
      btn.disabled = true;
      btn.classList.add("is-loading");
    });
  });

  // 4. Auto-dismiss flash banners smoothly on click
  document.querySelectorAll(".flash").forEach((el) => {
    el.addEventListener("click", () => {
      el.classList.add("is-dismissed");
      window.setTimeout(() => el.remove(), 260);
    });
  });
});
