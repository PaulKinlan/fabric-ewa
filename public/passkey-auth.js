// Native browser WebAuthn / Passkey client module.
// Loads bundled webauthn-polyfills for parseCreationOptionsFromJSON,
// parseRequestOptionsFromJSON, getClientCapabilities, and .toJSON() support.
import "./webauthn-polyfills.js";

function isValidBase64Url(value) {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length % 4 !== 1 &&
    /^[A-Za-z0-9_-]+$/.test(value)
  );
}

// In-app browsers often have no passkey support, and without this check the page would wait forever.
function unsupportedError() {
  return window.PublicKeyCredential && navigator.credentials
    ? null
    : { ok: false, error: "This browser does not support passkeys. If you opened this page inside another app, open it in Chrome or Safari instead." };
}

let conditionalAbortController = new AbortController();
let conditionalRunning = false;

export async function getPasskeyCapabilities() {
  if (!window.PublicKeyCredential) {
    return { supported: false, conditionalGet: false, platformAuthenticator: false };
  }
  try {
    if (typeof PublicKeyCredential.getClientCapabilities === "function") {
      const caps = await PublicKeyCredential.getClientCapabilities();
      return {
        supported: true,
        conditionalGet: Boolean(caps.conditionalGet),
        platformAuthenticator: Boolean(caps.passkeyPlatformAuthenticator),
      };
    }
  } catch (err) {
    console.warn("getClientCapabilities warning:", err);
  }
  return { supported: true, conditionalGet: false, platformAuthenticator: false };
}

export async function syncAcceptedCredentials(rpId, userId, credentials) {
  if (!window.PublicKeyCredential || !PublicKeyCredential.signalAllAcceptedCredentials) return;
  const credentialIds = (credentials || []).map((c) => c.id);
  if (!rpId || !isValidBase64Url(userId) || !credentialIds.every(isValidBase64Url)) {
    console.warn("signalAllAcceptedCredentials skipped: valid server rpId and Base64URL IDs required.");
    return;
  }
  try {
    await PublicKeyCredential.signalAllAcceptedCredentials({
      rpId,
      userId,
      allAcceptedCredentialIds: credentialIds,
    });
  } catch (err) {
    console.warn("signalAllAcceptedCredentials warning:", err);
  }
}

export async function syncUserDetails(rpId, userId, name, displayName) {
  if (!window.PublicKeyCredential || !PublicKeyCredential.signalCurrentUserDetails) return;
  if (!rpId || !isValidBase64Url(userId)) {
    console.warn("signalCurrentUserDetails skipped: valid server rpId and Base64URL userId required.");
    return;
  }
  try {
    await PublicKeyCredential.signalCurrentUserDetails({
      rpId,
      userId,
      name,
      displayName,
    });
  } catch (err) {
    console.warn("signalCurrentUserDetails warning:", err);
  }
}

async function signalUnknown(rpId, credentialId) {
  if (!window.PublicKeyCredential || !PublicKeyCredential.signalUnknownCredential) return;
  if (!rpId || !isValidBase64Url(credentialId)) return;
  try {
    await PublicKeyCredential.signalUnknownCredential({ rpId, credentialId });
  } catch (err) {
    console.warn("signalUnknownCredential warning:", err);
  }
}

export function abortConditionalLogin() {
  conditionalAbortController.abort();
  conditionalAbortController = new AbortController();
  conditionalRunning = false;
}

export async function initConditionalLogin({ onSuccess, onError }) {
  if (conditionalRunning) return;
  const caps = await getPasskeyCapabilities();
  if (!caps.supported || !caps.conditionalGet) return;

  abortConditionalLogin();
  conditionalRunning = true;
  const signal = conditionalAbortController.signal;

  let publicKey;
  try {
    const optRes = await fetch("/_fabric/auth/login/options", { method: "POST" });
    if (!optRes.ok) {
      conditionalRunning = false;
      return;
    }
    const optData = await optRes.json();
    publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(optData.options);
  } catch {
    conditionalRunning = false;
    return;
  }

  let credential;
  try {
    credential = await navigator.credentials.get({
      publicKey,
      signal,
      mediation: "conditional",
    });
  } catch (err) {
    conditionalRunning = false;
    if (err && (err.name === "NotAllowedError" || err.name === "AbortError")) return;
    console.warn("Conditional passkey login warning:", err);
    return;
  }

  conditionalRunning = false;
  if (!credential) return;
  const encoded = credential.toJSON();
  try {
    const verifyRes = await fetch("/_fabric/auth/login/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(encoded),
    });
    const data = await verifyRes.json();
    if (!verifyRes.ok) {
      if (verifyRes.status === 404) {
        await signalUnknown(publicKey.rpId, encoded.id);
      }
      onError?.(data.error || "Passkey sign-in failed.");
      return;
    }
    onSuccess?.(data);
  } catch (err) {
    onError?.(`Sign-in verification error: ${err instanceof Error ? err.message : String(err)}`);
  }
}

export async function signInWithPasskey() {
  const unsupported = unsupportedError();
  if (unsupported) return unsupported;
  abortConditionalLogin();
  const optRes = await fetch("/_fabric/auth/login/options", { method: "POST" });
  const optData = await optRes.json();
  if (!optRes.ok) {
    return { ok: false, error: optData.error || "Could not start passkey sign-in." };
  }
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(optData.options);

  let credential;
  try {
    credential = await navigator.credentials.get({
      publicKey,
      signal: conditionalAbortController.signal,
    });
  } catch (err) {
    if (err && err.name === "NotAllowedError") {
      return { ok: false, cancelled: true, error: "Passkey prompt was cancelled." };
    }
    if (err && err.name === "AbortError") {
      return { ok: false, cancelled: true, error: "Passkey sign-in was aborted." };
    }
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }

  const encoded = credential.toJSON();
  try {
    const verifyRes = await fetch("/_fabric/auth/login/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(encoded),
    });
    const data = await verifyRes.json();
    if (!verifyRes.ok) {
      if (verifyRes.status === 404) {
        await signalUnknown(publicKey.rpId, encoded.id);
      }
      return { ok: false, error: data.error || `Sign-in failed (${verifyRes.status}).` };
    }
    return { ok: true, user: data.user, rpId: data.rpId };
  } catch (err) {
    return { ok: false, error: `Verification request failed: ${err instanceof Error ? err.message : String(err)}` };
  }
}

export async function registerAccountWithPasskey({ username, displayName }) {
  const unsupported = unsupportedError();
  if (unsupported) return unsupported;
  abortConditionalLogin();
  const optRes = await fetch("/_fabric/auth/register/options", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, displayName }),
  });
  const optData = await optRes.json();
  if (!optRes.ok) {
    return { ok: false, error: optData.error || "Could not start passkey registration." };
  }
  const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(optData.options);

  let credential;
  try {
    credential = await navigator.credentials.create({ publicKey });
  } catch (err) {
    if (err && err.name === "InvalidStateError") {
      return { ok: false, error: "A passkey already exists for this account." };
    }
    if (err && err.name === "SecurityError") {
      return { ok: false, error: "Passkeys require HTTPS (or localhost) and a matching RP ID." };
    }
    if (err && err.name === "NotAllowedError") {
      return { ok: false, cancelled: true, error: "Passkey creation was cancelled." };
    }
    if (err && err.name === "AbortError") {
      return { ok: false, cancelled: true, error: "Passkey creation was aborted." };
    }
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }

  const encoded = credential.toJSON();
  try {
    const verifyRes = await fetch("/_fabric/auth/register/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(encoded),
    });
    const data = await verifyRes.json();
    if (!verifyRes.ok) {
      await signalUnknown(publicKey.rp.id, encoded.id);
      return { ok: false, error: data.error || `Registration failed (${verifyRes.status}).` };
    }
    return { ok: true, user: data.user, rpId: data.rpId };
  } catch (err) {
    await signalUnknown(publicKey.rp.id, encoded.id);
    return { ok: false, error: `Registration verification failed: ${err instanceof Error ? err.message : String(err)}` };
  }
}

export async function addPasskeyToAccount() {
  const unsupported = unsupportedError();
  if (unsupported) return unsupported;
  abortConditionalLogin();
  const optRes = await fetch("/_fabric/auth/credentials/options", { method: "POST" });
  const optData = await optRes.json();
  if (!optRes.ok) {
    return { ok: false, error: optData.error || "Could not start adding passkey." };
  }
  const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(optData.options);

  let credential;
  try {
    credential = await navigator.credentials.create({ publicKey });
  } catch (err) {
    if (err && err.name === "InvalidStateError") {
      return { ok: false, error: "That passkey is already saved for this account." };
    }
    if (err && err.name === "SecurityError") {
      return { ok: false, error: "Passkeys require HTTPS (or localhost) and a matching RP ID." };
    }
    if (err && (err.name === "NotAllowedError" || err.name === "AbortError")) {
      return { ok: false, cancelled: true, error: "Cancelled adding passkey." };
    }
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }

  const encoded = credential.toJSON();
  try {
    const verifyRes = await fetch("/_fabric/auth/credentials/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(encoded),
    });
    const data = await verifyRes.json();
    if (!verifyRes.ok) {
      await signalUnknown(publicKey.rp.id, encoded.id);
      return { ok: false, error: data.error || `Failed saving passkey (${verifyRes.status}).` };
    }
    return { ok: true, credential: data.credential, rpId: data.rpId };
  } catch (err) {
    await signalUnknown(publicKey.rp.id, encoded.id);
    return { ok: false, error: `Failed verifying passkey: ${err instanceof Error ? err.message : String(err)}` };
  }
}
