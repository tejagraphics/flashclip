(() => {
  "use strict";

  const id = "G-S5VMK2C0VD";
  const preference = "flashclip.analytics";
  const cookiePath = new URL(".", window.location.href).pathname;
  const disabled = "ga-disable-" + id;
  const panel = document.getElementById("analytics-panel");
  const settings = document.getElementById("analytics-settings");
  const allow = document.getElementById("analytics-allow");
  const decline = document.getElementById("analytics-decline");
  const consent = {
    analytics_storage: "denied",
    ad_storage: "denied",
    ad_user_data: "denied",
    ad_personalization: "denied"
  };
  let choice;
  let loaded = false;
  let counted = false;
  try {
    choice = localStorage.getItem(preference);
  } catch {
    // The choice still applies for this page if storage is unavailable.
  }

  function gtag() {
    window.dataLayer.push(arguments);
  }

  function enableAnalytics() {
    window[disabled] = false;
    if (!loaded) {
      window.dataLayer = window.dataLayer || [];
      gtag("consent", "default", consent);
      gtag("consent", "update", { analytics_storage: "granted" });
      gtag("js", new Date());
      gtag("config", id, {
        allow_google_signals: false,
        allow_ad_personalization_signals: false,
        send_page_view: false,
        page_location: window.location.origin + window.location.pathname,
        cookie_domain: "none",
        cookie_path: cookiePath,
        cookie_prefix: "flashclip"
      });
      const script = document.createElement("script");
      script.async = true;
      script.src = "https://www.googletagmanager.com/gtag/js?id=" + id;
      document.head.append(script);
      loaded = true;
    } else {
      gtag("consent", "update", { analytics_storage: "granted" });
    }
    if (!counted) {
      gtag("event", "page_view", { send_to: id });
      counted = true;
    }
  }

  function setPanel(open) {
    panel.hidden = !open;
    settings.setAttribute("aria-expanded", String(open));
  }

  function choose(value) {
    choice = value;
    try {
      localStorage.setItem(preference, value);
    } catch {
      // The choice still applies for this page if storage is unavailable.
    }
    if (choice === "allow") {
      enableAnalytics();
    } else {
      window[disabled] = true;
      if (loaded) gtag("consent", "update", { analytics_storage: "denied" });
      for (const cookie of document.cookie.split(";")) {
        const name = cookie.split("=")[0].trim();
        if (/^flashclip_ga(?:_|$)/.test(name)) {
          document.cookie = name + "=; Max-Age=0; Path=" + cookiePath + "; SameSite=Lax; Secure";
        }
      }
    }
    setPanel(false);
    settings.focus();
  }

  allow.addEventListener("click", () => choose("allow"));
  decline.addEventListener("click", () => choose("decline"));
  settings.addEventListener("click", () => {
    setPanel(panel.hidden);
    if (!panel.hidden) allow.focus();
  });
  for (const link of document.querySelectorAll("[data-download]")) {
    link.addEventListener("click", () => {
      if (choice === "allow") {
        gtag("event", "download_click", { send_to: id, platform: link.dataset.download });
      }
    });
  }

  settings.hidden = false;
  if (choice === "allow") enableAnalytics();
  if (choice !== "allow" && choice !== "decline") setPanel(true);
})();
