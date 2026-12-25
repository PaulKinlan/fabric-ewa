// External ES module injected into Fabric-hosted Extensible Web Apps (/demos/<app>/).
// Served from 'self' with zero inline scripts so EWA's strict Trusted Types CSP holds.
//
// 1. When ?embed=1 is set (e.g. inside aifoc.us/labs/ iframes):
//    - Hides <nav class="site"> chrome
//    - Posts { type: "aifocus:lab-height", height } on layout changes via ResizeObserver
// 2. Adds a compact bottom-right "Fabric" badge linking to /demos/<app>/_fabric and
//    /?inspect=<app> (avoiding EWA's bottom-left Customize button).

const params = new URLSearchParams(window.location.search);
const isEmbed = params.get("embed") === "1";

function detectAppSlug() {
  const match = window.location.pathname.match(/^\/demos\/([a-z0-9-]+)(?:\/|$)/i);
  return match ? match[1].toLowerCase() : null;
}

if (isEmbed) {
  const style = document.createElement("style");
  style.textContent = "nav.site, body > header nav.site { display: none !important; }";
  document.head.appendChild(style);

  const postHeight = () => {
    if (window.parent === window) return;
    const height = Math.ceil(document.documentElement.scrollHeight);
    window.parent.postMessage({ type: "aifocus:lab-height", height }, "*");
  };

  if (typeof ResizeObserver !== "undefined") {
    const startObserve = () => {
      if (document.body) new ResizeObserver(postHeight).observe(document.body);
      postHeight();
    };
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", startObserve, { once: true });
    } else {
      startObserve();
    }
  }
  window.addEventListener("load", postHeight);
}

function mountFabricBadge() {
  const slug = detectAppSlug();
  if (!slug || document.getElementById("fabric-ewa-badge")) return;
  const prId = document.documentElement.dataset.fabricPr;

  if (prId && !document.getElementById("fabric-pr-banner")) {
    const banner = document.createElement("div");
    banner.id = "fabric-pr-banner";
    banner.setAttribute("role", "status");
    Object.assign(banner.style, {
      position: "fixed",
      top: "10px",
      right: "12px",
      zIndex: "9999",
      display: "flex",
      alignItems: "center",
      gap: "8px",
      padding: "5px 10px",
      borderRadius: "999px",
      border: "1px solid #f59e0b",
      background: "#fef3c7",
      color: "#78350f",
      font: "600 12px/1.2 system-ui, -apple-system, sans-serif",
      boxShadow: "0 2px 8px rgba(0,0,0,0.12)",
    });
    const label = document.createElement("span");
    label.textContent = `Previewing PR #${prId} (not live)`;
    const back = document.createElement("a");
    back.textContent = "Back to live";
    back.href = `/demos/${slug}/`;
    Object.assign(back.style, { color: "#0f4c81", textDecoration: "underline" });
    banner.appendChild(label);
    banner.appendChild(back);
    document.body.appendChild(banner);
  }

  const bar = document.createElement("div");
  bar.id = "fabric-ewa-badge";
  bar.setAttribute("role", "region");
  bar.setAttribute("aria-label", "Fabric protocol links");
  Object.assign(bar.style, {
    position: "fixed",
    right: "12px",
    bottom: "12px",
    zIndex: "9999",
    display: "flex",
    alignItems: "center",
    gap: "6px",
    padding: "5px 10px",
    borderRadius: "999px",
    border: "1px solid rgba(128,128,128,0.45)",
    background: "rgba(17,24,39,0.9)",
    color: "#f9fafb",
    font: "12px/1.2 system-ui, -apple-system, sans-serif",
    backdropFilter: "blur(6px)",
  });

  const makeLink = (label, href) => {
    const a = document.createElement("a");
    a.textContent = label;
    a.href = href;
    a.target = "_blank";
    a.rel = "noopener";
    Object.assign(a.style, {
      color: "#93c5fd",
      textDecoration: "none",
      fontWeight: "600",
    });
    return a;
  };

  const sep = document.createElement("span");
  sep.textContent = "·";
  sep.style.opacity = "0.5";

  bar.appendChild(makeLink("Edit via Fabric", `/?inspect=${encodeURIComponent(slug)}`));
  bar.appendChild(sep);
  bar.appendChild(makeLink("/_fabric", `/demos/${slug}/_fabric`));

  document.body.appendChild(bar);
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", mountFabricBadge, { once: true });
} else {
  mountFabricBadge();
}
