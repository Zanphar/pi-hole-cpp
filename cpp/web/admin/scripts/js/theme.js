/* Zan-hole: A black hole for Internet advertisements
 *  (c) 2017 Pi-hole, LLC (https://pi-hole.net)
 *  Network-wide ad blocking via your own hardware.
 *
 *  This file is copyright under the latest version of the EUPL.
 *  Please see LICENSE file for your rights under this license. */

/* global ZANHOLE_THEME:false */

"use strict";

// Loaded in <head> before the page paints. The admin theme itself is chosen on
// the server (webserver.interface.theme); this only remembers whether this
// browser wants the light variant, the dark variant, or to follow the operating
// system, and applies the choice before the first paint so the other palette
// never flashes.
(() => {
  const STORAGE_KEY = "zanhole-theme";
  const STATES = ["light", "dark", "auto"];
  const VARIANTS = { light: "default-light", dark: "default-dark" };
  const THEME_HREF = /\/admin\/style\/themes\/default-[a-z]+\.css/;

  // The stylesheet the server chose, kept so "auto" can hand the page back.
  let baseHref = null;

  function storedPreference() {
    try {
      const stored = localStorage.getItem(STORAGE_KEY);
      return STATES.includes(stored) ? stored : null;
    } catch (error) {
      // Storage may be unavailable (private mode, disabled cookies)
      return null;
    }
  }

  function themeLink() {
    return document.querySelector('link[rel="stylesheet"][href*="/admin/style/themes/default-"]');
  }

  // The dedicated themes (lcars, high contrast) have no light/dark counterpart,
  // so the toggle stays hidden there.
  function supported() {
    return themeLink() !== null;
  }

  // Maps a default theme stylesheet back to its theme class.
  function themeClass(href) {
    const match = /default-(auto|light|dark|darker)\.css/.exec(href || "");
    return "default-" + (match ? match[1] : "auto");
  }

  function activeVariant() {
    const forced = document.documentElement.dataset.theme;
    if (forced === "light" || forced === "dark") return forced;
    const link = themeLink();
    if (link) {
      const theme = themeClass(link.getAttribute("href"));
      if (theme === "default-dark" || theme === "default-darker") return "dark";
      if (theme === "default-light") return "light";
    }
    return matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }

  function state() {
    return storedPreference() || "auto";
  }

  function nextState() {
    return STATES[(STATES.indexOf(state()) + 1) % STATES.length];
  }

  function setBodyClass(name) {
    if (!document.body) return;
    for (const theme of ["default-auto", "default-light", "default-dark", "default-darker"]) {
      document.body.classList.remove(theme);
    }
    document.body.classList.add(name);
  }

  // Scripts that cache theme colours (the dashboard charts do) cannot rely on
  // CSS alone, so tell them whenever the effective appearance changed.
  function announce(next) {
    globalThis.dispatchEvent(
      new CustomEvent("zanhole:appearance", {
        detail: { state: next, variant: activeVariant() },
      })
    );
  }

  function apply(next) {
    const link = themeLink();
    if (!link) return;
    if (baseHref === null) baseHref = link.getAttribute("href");

    const auto = next === "auto";
    if (auto) {
      // Hand the page back to the configured theme and the system setting
      delete document.documentElement.dataset.theme;
    } else {
      document.documentElement.dataset.theme = next;
    }
    setBodyClass(auto ? themeClass(baseHref) : VARIANTS[next]);

    const current = link.getAttribute("href");
    const wanted = auto
      ? baseHref
      : current.replace(THEME_HREF, "/admin/style/themes/" + VARIANTS[next] + ".css");
    if (wanted === current) {
      announce(next);
      return;
    }
    // Palette rules (graphs-grid, graphs-ticks, ...) live in the theme
    // stylesheet, so listeners that cache colours must wait until it applied.
    link.addEventListener("load", () => announce(next), { once: true });
    // Do not leave listeners waiting should the stylesheet fail to load
    setTimeout(() => announce(next), 500);
    link.setAttribute("href", wanted);
  }

  const preference = storedPreference();
  if (preference) apply(preference);
  // The theme link lives in <head>, the body is parsed afterwards. Re-apply once
  // it exists so the theme class matches the stylesheet as well.
  document.addEventListener("DOMContentLoaded", () => {
    const remembered = storedPreference();
    if (remembered) apply(remembered);
  });

  globalThis.ZANHOLE_THEME = {
    supported,
    state,
    nextState,
    variant: activeVariant,
    // Cycles light -> dark -> auto, remembers it for this browser and returns
    // the new state. The server-side theme setting is left untouched.
    toggle() {
      const next = nextState();
      try {
        localStorage.setItem(STORAGE_KEY, next);
      } catch (error) {
        // Without storage the toggle still works for the current page
      }
      apply(next);
      return next;
    },
  };

  // Follow the operating system while the appearance is set to auto, so an open
  // tab switches palette immediately instead of on the next navigation.
  const systemScheme = matchMedia("(prefers-color-scheme: dark)");
  if (typeof systemScheme.addEventListener === "function") {
    systemScheme.addEventListener("change", () => {
      if (state() !== "auto") return;
      apply("auto");
    });
  }
})();
