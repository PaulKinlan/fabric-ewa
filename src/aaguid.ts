export const ZERO_AAGUID = "00000000-0000-0000-0000-000000000000";

// Minimal UX-only AAGUID display registry (never used for security decisions).
const AAGUID_NAMES: Record<string, { name: string }> = {
  "fbfc3007-154e-4ecc-8c0b-6e020557d7bd": { name: "iCloud Keychain" },
  "dd4ec289-e01d-41c9-bb89-70fa845d4bf2": { name: "iCloud Keychain (Managed)" },
  "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4": { name: "Google Password Manager" },
  "adce0002-35bc-c60a-648b-0b25f1f05503": { name: "Chrome on Mac" },
  "b5397666-4885-aa6b-cebf-e52262a439a2": { name: "Chrome on Windows" },
  "531126d6-e717-415c-9320-3d9aa6981239": { name: "Chrome on Android" },
  "08987058-cadc-4b81-b6e1-30de50dcbe96": { name: "Windows Hello" },
  "9ddd1817-af5a-4672-a2b9-3e3dd95000a9": { name: "Windows Hello" },
  "6028b017-b1d4-4c02-b4b3-afcdafc96bb2": { name: "Windows Hello" },
  "bada5566-a7aa-401f-bd96-45619a55120d": { name: "1Password" },
  "d548826e-79b4-db40-a3d8-11116f7e8349": { name: "Bitwarden" },
  "53414d53-554e-4700-0000-000000000000": { name: "Samsung Pass" },
  "17290f1e-c212-34d0-1423-365d729f09d9": { name: "Dashlane" },
  "39a5647e-1853-446c-a1f6-a79bae9f5bc3": { name: "Keeper" },
  "f3809540-7f14-49d9-a8b3-7a5020810f31": { name: "Proton Pass" },
  "0ea242b4-43c4-4a1b-8b17-dd6d0b6baec6": { name: "Keeper" },
  "2fc0579f-8113-47ea-b116-bb5a8db9202a": { name: "YubiKey 5 Series" },
  "ee882879-721c-4913-9775-3dfcce97072a": { name: "YubiKey 5 Series" },
  "cb69481e-8ff7-4039-93ec-0a2729a154a8": { name: "YubiKey 5 NFC" },
  "fa2b99dc-9e39-4257-8f92-4a30d23c4118": { name: "YubiKey 5C" },
  "c5ef55ff-ad9a-4b9f-b580-adebafe026d0": { name: "YubiKey 5Ci" },
  "0bb43545-fd2c-4185-87dd-feb0b2916ace": { name: "YubiKey 5C NFC" },
  "b84e4048-15dc-4dd0-8640-f4f60813c8af": { name: "Enpass" },
};

function deviceNameFromUserAgent(userAgent?: string | null): string {
  const ua = (userAgent ?? "").toLowerCase();
  if (ua.includes("iphone") || ua.includes("ipad") || ua.includes("ipod")) return "iOS Passkey";
  if (ua.includes("android")) return "Android Passkey";
  if (ua.includes("mac os") || ua.includes("macintosh")) return "macOS Passkey";
  if (ua.includes("windows")) return "Windows Passkey";
  if (ua.includes("linux")) return "Linux Passkey";
  return "Passkey";
}

export function resolvePasskeyProviderName(aaguid: string | undefined, userAgent?: string | null): string {
  const normalized = (aaguid ?? "").trim().toLowerCase();
  if (!normalized || normalized === ZERO_AAGUID) {
    return deviceNameFromUserAgent(userAgent);
  }
  return AAGUID_NAMES[normalized]?.name ?? "Unknown passkey provider";
}
