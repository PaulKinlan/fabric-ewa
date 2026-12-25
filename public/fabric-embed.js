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
    padding: "4px 8px",
    borderRadius: "999px",
    border: "1px solid rgba(128,128,128,0.45)",
    background: "rgba(17,24,39,0.88)",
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

  bar.appendChild(makeLink("Fabric", `/demos/${slug}/_fabric`));
  bar.appendChild(sep);
  bar.appendChild(makeLink("Inspect & PR", `/?inspect=${encodeURIComponent(slug)}`));

  document.body.appendChild(bar);
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", mountFabricBadge, { once: true });
} else {
  mountFabricBadge();
}
