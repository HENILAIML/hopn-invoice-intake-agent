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

  // 3. Custom accessible dropdowns (replaces native OS <select> to eliminate blue Windows highlight)
  const allDropdowns = Array.from(document.querySelectorAll("[data-cselect]"));
  const closeAllDropdowns = (except) => {
    allDropdowns.forEach((dd) => {
      if (dd !== except) {
        dd.classList.remove("is-open");
        const trig = dd.querySelector(".cselect-trigger");
        if (trig) trig.setAttribute("aria-expanded", "false");
      }
    });
  };

  allDropdowns.forEach((dd) => {
    const trigger = dd.querySelector(".cselect-trigger");
    const menu = dd.querySelector(".cselect-menu");
    const labelEl = dd.querySelector(".cselect-label");
    const hiddenInput = dd.querySelector("input[type='hidden']");
    const options = Array.from(dd.querySelectorAll(".cselect-option"));
    if (!trigger || !menu || !labelEl || !hiddenInput) return;

    const selectOption = (opt) => {
      const val = opt.getAttribute("data-value") || "";
      const txt = opt.getAttribute("data-label") || opt.textContent.trim();
      hiddenInput.value = val;
      labelEl.textContent = txt;
      options.forEach((o) => {
        const active = o === opt;
        o.classList.toggle("is-selected", active);
        o.setAttribute("aria-selected", active ? "true" : "false");
      });
      closeAllDropdowns();
      trigger.focus();
      if (dd.hasAttribute("data-auto-submit") && dd.closest("form")) {
        dd.closest("form").submit();
      }
    };

    trigger.addEventListener("click", (ev) => {
      ev.stopPropagation();
      const willOpen = !dd.classList.contains("is-open");
      closeAllDropdowns(dd);
      dd.classList.toggle("is-open", willOpen);
      trigger.setAttribute("aria-expanded", willOpen ? "true" : "false");
      if (willOpen) {
        const selected = dd.querySelector(".cselect-option.is-selected") || options[0];
        if (selected) selected.focus();
      }
    });

    trigger.addEventListener("keydown", (ev) => {
      if (ev.key === "ArrowDown" || ev.key === "ArrowUp" || ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        trigger.click();
      }
    });

    options.forEach((opt, idx) => {
      opt.addEventListener("click", (ev) => {
        ev.stopPropagation();
        selectOption(opt);
      });
      opt.addEventListener("keydown", (ev) => {
        if (ev.key === "ArrowDown") {
          ev.preventDefault();
          options[(idx + 1) % options.length].focus();
        } else if (ev.key === "ArrowUp") {
          ev.preventDefault();
          options[(idx - 1 + options.length) % options.length].focus();
        } else if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          selectOption(opt);
        } else if (ev.key === "Escape") {
          closeAllDropdowns();
          trigger.focus();
        }
      });
    });
  });

  document.addEventListener("click", () => closeAllDropdowns());
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") closeAllDropdowns();
  });

  // 4. Instant client-side search filter on the Documents table (no SQL writes, no network)
  document.querySelectorAll("[data-live-search]").forEach((input) => {
    const tableId = input.getAttribute("data-live-search");
    const table = tableId ? document.getElementById(tableId) : null;
    if (!table) return;
    const rows = Array.from(table.querySelectorAll("tbody tr"));
    const emptyEl = document.getElementById("search-empty");
    const countEl = document.getElementById("docs-count") || document.getElementById("audit-count");

    input.addEventListener("input", () => {
      const q = input.value.trim().toLowerCase();
      let shown = 0;
      rows.forEach((row) => {
        const match = !q || (row.textContent || "").toLowerCase().includes(q);
        row.style.display = match ? "" : "none";
        if (match) shown += 1;
      });
      if (countEl) countEl.textContent = `(${shown})`;
      if (emptyEl) emptyEl.hidden = shown > 0 || rows.length === 0;
    });
  });

  // 5. Subtle loading state on upload form submission to prevent double-clicks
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

  // Reset submit buttons if the browser restores a page from bfcache (Back/Forward)
  window.addEventListener("pageshow", () => {
    document.querySelectorAll("form[data-loading-text] button[type='submit']").forEach((btn) => {
      if (btn.dataset.originalText) {
        btn.textContent = btn.dataset.originalText;
      }
      btn.disabled = false;
      btn.classList.remove("is-loading");
    });
  });

  // 6. Auto-open a <details> section when clicking a shortcut link or arriving with #edit-section
  const openDetailsById = (targetId) => {
    const details = targetId ? document.getElementById(targetId) : null;
    if (details && details.tagName === "DETAILS") {
      details.open = true;
      details.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  };
  document.querySelectorAll("[data-open-details]").forEach((link) => {
    link.addEventListener("click", () => {
      openDetailsById(link.getAttribute("data-open-details"));
    });
  });
  if (window.location.hash === "#edit-section") {
    openDetailsById("edit-section");
  }

  // 7. Compact three-dots row action menus on the Documents list
  const allRowMenus = Array.from(document.querySelectorAll("[data-row-menu]"));
  const closeAllRowMenus = (except) => {
    allRowMenus.forEach((m) => {
      if (m !== except) {
        m.classList.remove("is-open");
        const trig = m.querySelector(".row-menu-trigger");
        if (trig) trig.setAttribute("aria-expanded", "false");
      }
    });
  };
  allRowMenus.forEach((menu) => {
    const trigger = menu.querySelector(".row-menu-trigger");
    if (!trigger) return;
    trigger.addEventListener("click", (ev) => {
      ev.stopPropagation();
      const willOpen = !menu.classList.contains("is-open");
      closeAllRowMenus(menu);
      menu.classList.toggle("is-open", willOpen);
      trigger.setAttribute("aria-expanded", willOpen ? "true" : "false");
    });
  });
  document.addEventListener("click", () => closeAllRowMenus());
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") closeAllRowMenus();
  });

  // 8. Confirm prompt for destructive actions like Delete (CSP script-src 'self' safe)
  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (ev) => {
      const msg = form.getAttribute("data-confirm") || "Are you sure?";
      if (!window.confirm(msg)) {
        ev.preventDefault();
      }
    });
  });

  // 5. Auto-dismiss flash banners smoothly on click
  document.querySelectorAll(".flash").forEach((el) => {
    el.addEventListener("click", () => {
      el.classList.add("is-dismissed");
      window.setTimeout(() => el.remove(), 260);
    });
  });
});
