import { constantTimeEqual } from "./protocol.ts";

export const OWNER_COOKIE_NAME = "fabric_owner";
export const SESSION_COOKIE_NAME = "fabric_session";
export const CHALLENGE_COOKIE_NAME = "fabric_challenge";
const SESSION_PREFIX = "fabric-ewa-owner-session-v1:";
const DEFAULT_TTL_MS = 86_400_000;
const textEncoder = new TextEncoder();

async function hmacHex(message: string, secret: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, textEncoder.encode(message));
  const bytes = new Uint8Array(sig);
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export async function createOwnerSessionCookieValue(
  adminToken: string,
  nowMs = Date.now(),
  ttlMs = DEFAULT_TTL_MS,
): Promise<string> {
  const expiresAt = Math.floor(nowMs + ttlMs);
  const sig = await hmacHex(`${SESSION_PREFIX}${expiresAt}`, adminToken);
  return `${expiresAt}.${sig}`;
}

export async function verifyOwnerSessionCookieValue(
  cookieValue: string,
  adminToken: string,
  nowMs = Date.now(),
): Promise<boolean> {
  if (!cookieValue || !adminToken) return false;
  const parts = cookieValue.split(".");
  if (parts.length !== 2) return false;
  const [expRaw, providedSig] = parts;
  if (!/^\d+$/.test(expRaw) || !/^[0-9a-f]{64}$/i.test(providedSig)) return false;
  const expiresAt = Number(expRaw);
  if (!Number.isSafeInteger(expiresAt) || expiresAt <= nowMs) return false;
  const expectedSig = await hmacHex(`${SESSION_PREFIX}${expiresAt}`, adminToken);
  return constantTimeEqual(providedSig.toLowerCase(), expectedSig);
}

// A pull request preview runs with an opaque origin, so the browser sends no cookies when it loads
// its own files. The owner's preview page puts this short-lived token in their path instead. It
// opens one pull request's preview and nothing else.
const PREVIEW_TTL_MS = 3_600_000;

function previewMessage(appId: string, prId: number, expiresAt: number): string {
  return `fabric-ewa-preview-v1:${appId}:${prId}:${expiresAt}`;
}

export async function createPreviewToken(secret: string, appId: string, prId: number, nowMs = Date.now()): Promise<string> {
  const expiresAt = Math.floor(nowMs + PREVIEW_TTL_MS);
  return `${expiresAt}.${await hmacHex(previewMessage(appId, prId, expiresAt), secret)}`;
}

export async function verifyPreviewToken(secret: string, token: string, appId: string, prId: number, nowMs = Date.now()): Promise<boolean> {
  const match = /^(\d{1,15})\.([0-9a-f]{64})$/.exec(token);
  if (!secret || !match) return false;
  const expiresAt = Number(match[1]);
  if (expiresAt <= nowMs) return false;
  return constantTimeEqual(match[2], await hmacHex(previewMessage(appId, prId, expiresAt), secret));
}

export function parseCookie(cookieHeader: string | null, name: string): string | null {
  if (!cookieHeader) return null;
  const prefix = `${name}=`;
  for (const part of cookieHeader.split(";")) {
    const trimmed = part.trim();
    if (trimmed.startsWith(prefix)) {
      return trimmed.slice(prefix.length);
    }
  }
  return null;
}

export function formatCookie(name: string, value: string, isHttps: boolean, maxAgeSeconds: number): string {
  return `${name}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAgeSeconds}${isHttps ? "; Secure" : ""}`;
}

export function formatClearCookie(name: string, isHttps: boolean): string {
  return `${name}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${isHttps ? "; Secure" : ""}`;
}

export function formatOwnerSetCookie(value: string, isHttps: boolean, maxAgeSeconds = 86400): string {
  return formatCookie(OWNER_COOKIE_NAME, value, isHttps, maxAgeSeconds);
}

export function formatOwnerClearCookie(isHttps: boolean): string {
  return formatClearCookie(OWNER_COOKIE_NAME, isHttps);
}
