export class LicenseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "LicenseError";
  }
}

export interface LicenseClaims {
  email: string;
  tier: string;
  issued_at: string;
}

function decodeBase64Url(segment: string): Uint8Array<ArrayBuffer> {
  const normalized = segment.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  const bin = atob(padded);
  const bytes = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

export async function verifyOfflineLicense(
  token: string,
  publicKeyRawB64Url: string,
): Promise<LicenseClaims> {
  const parts = token.trim().split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    throw new LicenseError("Invalid license format; expected '<payload>.<signature>'");
  }
  let payloadBytes: Uint8Array<ArrayBuffer>;
  let sigBytes: Uint8Array<ArrayBuffer>;
  let pubBytes: Uint8Array<ArrayBuffer>;
  try {
    payloadBytes = decodeBase64Url(parts[0]);
    sigBytes = decodeBase64Url(parts[1]);
    pubBytes = decodeBase64Url(publicKeyRawB64Url.trim());
  } catch {
    throw new LicenseError("Malformed base64url encoding in license or public key");
  }
  if (pubBytes.length !== 32) {
    throw new LicenseError("Ed25519 public key must be 32 raw bytes");
  }
  if (sigBytes.length !== 64) {
    throw new LicenseError("Ed25519 signature must be 64 bytes");
  }

  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    pubBytes,
    { name: "Ed25519" },
    false,
    ["verify"],
  );
  const valid = await globalThis.crypto.subtle.verify(
    { name: "Ed25519" },
    key,
    sigBytes,
    payloadBytes,
  );
  if (!valid) {
    throw new LicenseError("License signature verification failed");
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(payloadBytes));
  } catch {
    throw new LicenseError("License payload is not valid UTF-8 JSON");
  }
  if (!parsed || typeof parsed !== "object") {
    throw new LicenseError("License payload must be a JSON object");
  }
  const obj = parsed as Record<string, unknown>;
  if (
    typeof obj.email !== "string" ||
    !obj.email ||
    typeof obj.tier !== "string" ||
    !obj.tier ||
    typeof obj.issued_at !== "string" ||
    !obj.issued_at
  ) {
    throw new LicenseError("License payload missing required fields: email, tier, issued_at");
  }
  return { email: obj.email, tier: obj.tier, issued_at: obj.issued_at };
}
