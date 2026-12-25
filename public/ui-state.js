// Pure URL state parser/serializer for the fabric-ewa workbench UI.
// Keeps deep links, browser Back/Forward, and Copy Link buttons consistent.

export const VALID_FTABS = new Set(["source", "prs", "data", "inbox"]);

function normalizeTab(raw) {
  const value = String(raw ?? "").trim().toLowerCase();
  return VALID_FTABS.has(value) ? value : "source";
}

function normalizePr(raw) {
  if (raw === null || raw === undefined || raw === "") return null;
  const str = String(raw).trim();
  if (!/^\d+$/.test(str)) return null;
  const num = Number(str);
  return Number.isSafeInteger(num) && num > 0 ? num : null;
}

/**
 * Parses URL query string into a normalized UI state object.
 * @param {string} search
 */
export function parseUiState(search) {
  const params = new URLSearchParams(search || "");
  const embed = params.get("embed") === "1";
  const inspect = (params.get("inspect") ?? "").trim();
  const drawerParam = (params.get("drawer") ?? "").trim().toLowerCase();
  const tab = normalizeTab(params.get("tab"));
  const fileRaw = (params.get("file") ?? "").trim();
  const file = fileRaw.length > 0 ? fileRaw : null;
  const pr = normalizePr(params.get("pr"));

  if (inspect.length > 0) {
    return { embed, drawer: "fabric", inspectApp: inspect, tab, file, pr };
  }
  if (drawerParam === "customize" || drawerParam === "account") {
    return { embed, drawer: drawerParam, inspectApp: "workbench", tab: "source", file: null, pr: null };
  }
  if (drawerParam === "fabric") {
    return { embed, drawer: "fabric", inspectApp: "workbench", tab, file, pr };
  }
  return { embed, drawer: null, inspectApp: "workbench", tab: "source", file: null, pr: null };
}

/**
 * Serializes UI state into a canonical relative URL path + query string.
 * @param {{ embed?: boolean, drawer?: "customize" | "fabric" | "account" | null, inspectApp?: string, tab?: string, file?: string | null, pr?: number | null }} uiState
 * @param {string} [pathname]
 */
export function buildUiUrl(uiState, pathname = "/") {
  const params = new URLSearchParams();
  if (uiState.embed) params.set("embed", "1");

  if (uiState.drawer === "customize" || uiState.drawer === "account") {
    params.set("drawer", uiState.drawer);
  } else if (uiState.drawer === "fabric") {
    const app = (uiState.inspectApp ?? "workbench").trim() || "workbench";
    const tab = normalizeTab(uiState.tab);
    params.set("inspect", app);
    params.set("tab", tab);
    if (tab === "source" && typeof uiState.file === "string" && uiState.file.trim().length > 0) {
      params.set("file", uiState.file.trim());
    } else if (tab === "prs") {
      const pr = normalizePr(uiState.pr);
      if (pr !== null) params.set("pr", String(pr));
    }
  }

  const qs = params.toString();
  return qs ? `${pathname}?${qs}` : pathname;
}
