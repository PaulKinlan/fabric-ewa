import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  getDefaultSupportedAlgorithmIDs,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";

export type UserVerificationLevel = "preferred" | "required";

const USERNAME_RE = /^[a-z0-9][a-z0-9._-]{1,31}$/;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlToBytes(value: string): Uint8Array<ArrayBuffer> {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (value.length % 4)) % 4);
  const binary = atob(padded);
  const buf = new ArrayBuffer(binary.length);
  const out = new Uint8Array(buf);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function isValidBase64Url(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length % 4 !== 1 && BASE64URL_RE.test(value);
}

export function generateBase64UrlId(byteLen = 24): string {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  return bytesToBase64Url(bytes);
}

export function normalizeUsername(raw: string): string | null {
  const normalized = String(raw ?? "").trim().toLowerCase();
  return USERNAME_RE.test(normalized) ? normalized : null;
}

export function resolveRpConfig(
  requestUrl: string,
  configuredRpId?: string,
): { rpId: string; origin: string; rpName: string } {
  const parsed = new URL(requestUrl);
  const rpId = configuredRpId && configuredRpId.trim().length > 0 ? configuredRpId.trim() : parsed.hostname;
  return {
    rpId,
    origin: parsed.origin,
    rpName: "fabric-ewa",
  };
}

export async function createRegistrationOptions(input: {
  rpId: string;
  rpName: string;
  userId: string;
  userName: string;
  userDisplayName: string;
  excludeCredentials?: Array<{ id: string; transports?: string[] }>;
  userVerification?: UserVerificationLevel;
}) {
  const uv = input.userVerification ?? "preferred";
  const supportedAlgorithmIDs = getDefaultSupportedAlgorithmIDs();
  const options = await generateRegistrationOptions({
    rpName: input.rpName,
    rpID: input.rpId,
    userName: input.userName,
    userID: base64UrlToBytes(input.userId),
    userDisplayName: input.userDisplayName || input.userName,
    attestationType: "none",
    excludeCredentials: (input.excludeCredentials ?? []).map((cred) => ({
      id: cred.id,
      transports: cred.transports,
    })),
    authenticatorSelection: {
      residentKey: "required",
      requireResidentKey: true,
      userVerification: uv,
    },
    supportedAlgorithmIDs,
  });
  return { options, userVerification: uv, supportedAlgorithmIDs };
}

export async function verifyPasskeyRegistration(input: {
  response: unknown;
  expectedChallenge: string;
  expectedOrigin: string;
  expectedRpId: string;
  expectedUserVerification: UserVerificationLevel;
  supportedAlgorithmIDs?: number[];
}): Promise<
  | {
      ok: true;
      credentialId: string;
      publicKeyBase64Url: string;
      counter: number;
      deviceType: "singleDevice" | "multiDevice";
      backedUp: boolean;
      aaguid: string;
      transports: string[];
    }
  | { ok: false; error: string }
> {
  try {
    const verification = await verifyRegistrationResponse({
      response: input.response as Parameters<typeof verifyRegistrationResponse>[0]["response"],
      expectedChallenge: input.expectedChallenge,
      expectedOrigin: input.expectedOrigin,
      expectedRPID: input.expectedRpId,
      requireUserVerification: input.expectedUserVerification === "required",
      supportedAlgorithmIDs: input.supportedAlgorithmIDs ?? getDefaultSupportedAlgorithmIDs(),
    });
    if (!verification.verified || !verification.registrationInfo) {
      return { ok: false, error: "Passkey registration verification failed." };
    }
    const { credential, credentialDeviceType, credentialBackedUp, aaguid } = verification.registrationInfo;
    return {
      ok: true,
      credentialId: credential.id,
      publicKeyBase64Url: bytesToBase64Url(credential.publicKey),
      counter: credential.counter,
      deviceType: credentialDeviceType,
      backedUp: credentialBackedUp,
      aaguid: aaguid || "00000000-0000-0000-0000-000000000000",
      transports: Array.isArray(credential.transports) ? credential.transports : [],
    };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

export async function createAuthenticationOptions(input: {
  rpId: string;
  userVerification?: UserVerificationLevel;
}) {
  const uv = input.userVerification ?? "preferred";
  const options = await generateAuthenticationOptions({
    rpID: input.rpId,
    allowCredentials: [],
    userVerification: uv,
  });
  return { options, userVerification: uv };
}

export async function verifyPasskeyAssertion(input: {
  response: unknown;
  expectedChallenge: string;
  expectedOrigin: string;
  expectedRpId: string;
  expectedUserVerification: UserVerificationLevel;
  credential: {
    id: string;
    publicKeyBase64Url: string;
    counter: number;
    transports?: string[];
  };
}): Promise<{ ok: true; newCounter: number } | { ok: false; error: string }> {
  try {
    const verification = await verifyAuthenticationResponse({
      response: input.response as Parameters<typeof verifyAuthenticationResponse>[0]["response"],
      expectedChallenge: input.expectedChallenge,
      expectedOrigin: input.expectedOrigin,
      expectedRPID: input.expectedRpId,
      requireUserVerification: input.expectedUserVerification === "required",
      credential: {
        id: input.credential.id,
        publicKey: base64UrlToBytes(input.credential.publicKeyBase64Url),
        counter: input.credential.counter,
        transports: input.credential.transports as never,
      },
    });
    if (!verification.verified) {
      return { ok: false, error: "Passkey sign-in verification failed." };
    }
    return { ok: true, newCounter: verification.authenticationInfo.newCounter };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}
