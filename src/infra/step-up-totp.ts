import crypto from "node:crypto";
import path from "node:path";
import { resolveStateDir } from "../config/paths.js";
import { readDurableJsonFile, writeJsonAtomic } from "./json-files.js";
import { generateSecureUuid } from "./secure-random.js";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const DEFAULT_SECRET_BYTES = 20;
const DEFAULT_DIGITS = 6;
const DEFAULT_PERIOD_SECONDS = 30;
const DEFAULT_WINDOW = 1;
const DEFAULT_ISSUER = "OpenClaw";
const DEFAULT_ACCOUNT_NAME = "Gateway";

export type StepUpTotpAlgorithm = "SHA1";

export type StepUpTotpDevice = {
  id: string;
  label: string;
  secretBase32: string;
  issuer: string;
  accountName: string;
  algorithm: StepUpTotpAlgorithm;
  digits: 6;
  periodSeconds: 30;
  createdAtMs: number;
  lastUsedAtMs?: number;
  status: "active" | "revoked";
};

export type StepUpTotpStoreFile = {
  version: 1;
  devices: StepUpTotpDevice[];
};

export type StepUpTotpVerificationResult =
  | {
      ok: true;
      device: StepUpTotpDevice;
      delta: number;
      counter: number;
    }
  | {
      ok: false;
      reason: "no-active-devices" | "invalid-code";
    };

export function resolveDefaultStepUpTotpPath(env: NodeJS.ProcessEnv = process.env): string {
  return path.join(resolveStateDir(env), "approvals", "step-up-totp.json");
}

export function createEmptyStepUpTotpStore(): StepUpTotpStoreFile {
  return { version: 1, devices: [] };
}

function isStepUpTotpStoreFile(value: unknown): value is StepUpTotpStoreFile {
  return (
    typeof value === "object" &&
    value !== null &&
    (value as { version?: unknown }).version === 1 &&
    Array.isArray((value as { devices?: unknown }).devices)
  );
}

export async function loadStepUpTotpStore(
  filePath = resolveDefaultStepUpTotpPath(),
): Promise<StepUpTotpStoreFile> {
  const raw = await readDurableJsonFile<unknown>(filePath);
  return isStepUpTotpStoreFile(raw) ? raw : createEmptyStepUpTotpStore();
}

export async function saveStepUpTotpStore(
  store: StepUpTotpStoreFile,
  filePath = resolveDefaultStepUpTotpPath(),
): Promise<void> {
  await writeJsonAtomic(filePath, store, {
    mode: 0o600,
    dirMode: 0o700,
    trailingNewline: true,
  });
}

export function encodeBase32(input: Buffer): string {
  let bits = 0;
  let value = 0;
  let output = "";
  for (const byte of input) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export function normalizeBase32Secret(secret: string): string {
  const normalized = secret.replaceAll(/\s|-/g, "").replace(/=+$/g, "").toUpperCase();
  if (!normalized || !/^[A-Z2-7]+$/.test(normalized)) {
    throw new Error("invalid TOTP base32 secret");
  }
  return normalized;
}

export function decodeBase32(secret: string): Buffer {
  const normalized = normalizeBase32Secret(secret);
  let bits = 0;
  let value = 0;
  const output: number[] = [];
  for (const char of normalized) {
    const index = BASE32_ALPHABET.indexOf(char);
    if (index < 0) {
      throw new Error("invalid TOTP base32 secret");
    }
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(output);
}

export function generateTotpSecretBase32(bytes = DEFAULT_SECRET_BYTES): string {
  if (!Number.isSafeInteger(bytes) || bytes < 16 || bytes > 64) {
    throw new Error("TOTP secret byte length must be between 16 and 64");
  }
  return encodeBase32(crypto.randomBytes(bytes));
}

function hotp(params: { secretBase32: string; counter: number; digits?: 6 }): string {
  const digits = params.digits ?? DEFAULT_DIGITS;
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(params.counter));
  const digest = crypto
    .createHmac("sha1", decodeBase32(params.secretBase32))
    .update(counter)
    .digest();
  const offset = digest.at(-1);
  if (offset === undefined) {
    throw new Error("empty TOTP digest");
  }
  const codeInt =
    ((digest[offset & 0x0f] & 0x7f) << 24) |
    ((digest[(offset & 0x0f) + 1] & 0xff) << 16) |
    ((digest[(offset & 0x0f) + 2] & 0xff) << 8) |
    (digest[(offset & 0x0f) + 3] & 0xff);
  return String(codeInt % 10 ** digits).padStart(digits, "0");
}

export function generateTotpCode(params: {
  secretBase32: string;
  nowMs?: number;
  periodSeconds?: 30;
  digits?: 6;
}): string {
  const periodSeconds = params.periodSeconds ?? DEFAULT_PERIOD_SECONDS;
  const counter = Math.floor((params.nowMs ?? Date.now()) / 1000 / periodSeconds);
  return hotp({ secretBase32: params.secretBase32, counter, digits: params.digits });
}

function normalizeTotpCode(code: string, digits = DEFAULT_DIGITS): string | null {
  const normalized = code.trim().replaceAll(/\s|-/g, "");
  return new RegExp(`^\\d{${digits}}$`).test(normalized) ? normalized : null;
}

function timingSafeCodeEqual(left: string, right: string): boolean {
  const leftBuffer = Buffer.from(left);
  const rightBuffer = Buffer.from(right);
  return (
    leftBuffer.length === rightBuffer.length && crypto.timingSafeEqual(leftBuffer, rightBuffer)
  );
}

export function verifyTotpCode(params: {
  secretBase32: string;
  code: string;
  nowMs?: number;
  periodSeconds?: 30;
  digits?: 6;
  window?: number;
}):
  | {
      ok: true;
      delta: number;
      counter: number;
    }
  | {
      ok: false;
      reason: "invalid-code";
    } {
  const digits = params.digits ?? DEFAULT_DIGITS;
  const code = normalizeTotpCode(params.code, digits);
  if (!code) {
    return { ok: false, reason: "invalid-code" };
  }
  const periodSeconds = params.periodSeconds ?? DEFAULT_PERIOD_SECONDS;
  const window = params.window ?? DEFAULT_WINDOW;
  const baseCounter = Math.floor((params.nowMs ?? Date.now()) / 1000 / periodSeconds);
  for (let delta = -window; delta <= window; delta += 1) {
    const counter = baseCounter + delta;
    if (counter < 0) {
      continue;
    }
    const expected = hotp({ secretBase32: params.secretBase32, counter, digits });
    if (timingSafeCodeEqual(code, expected)) {
      return { ok: true, delta, counter };
    }
  }
  return { ok: false, reason: "invalid-code" };
}

export function createTotpUri(params: {
  secretBase32: string;
  issuer?: string;
  accountName?: string;
  algorithm?: StepUpTotpAlgorithm;
  digits?: 6;
  periodSeconds?: 30;
}): string {
  const issuer = params.issuer?.trim() || DEFAULT_ISSUER;
  const accountName = params.accountName?.trim() || DEFAULT_ACCOUNT_NAME;
  const label = `${issuer}:${accountName}`;
  const query = new URLSearchParams({
    secret: normalizeBase32Secret(params.secretBase32),
    issuer,
    algorithm: params.algorithm ?? "SHA1",
    digits: String(params.digits ?? DEFAULT_DIGITS),
    period: String(params.periodSeconds ?? DEFAULT_PERIOD_SECONDS),
  });
  return `otpauth://totp/${encodeURIComponent(label)}?${query.toString()}`;
}

export function createStepUpTotpDevice(params: {
  label: string;
  secretBase32?: string;
  issuer?: string;
  accountName?: string;
  nowMs?: number;
  id?: string;
}): StepUpTotpDevice {
  const label = params.label.trim();
  if (!label) {
    throw new Error("TOTP label is required");
  }
  const issuer = params.issuer?.trim() || DEFAULT_ISSUER;
  return {
    id: params.id ?? generateSecureUuid(),
    label,
    secretBase32: normalizeBase32Secret(params.secretBase32 ?? generateTotpSecretBase32()),
    issuer,
    accountName: params.accountName?.trim() || label,
    algorithm: "SHA1",
    digits: DEFAULT_DIGITS,
    periodSeconds: DEFAULT_PERIOD_SECONDS,
    createdAtMs: params.nowMs ?? Date.now(),
    status: "active",
  };
}

export function upsertStepUpTotpDevice(
  store: StepUpTotpStoreFile,
  device: StepUpTotpDevice,
): StepUpTotpStoreFile {
  return {
    version: 1,
    devices: [...store.devices.filter((item) => item.id !== device.id), device],
  };
}

export function revokeStepUpTotpDevice(
  store: StepUpTotpStoreFile,
  id: string,
  nowMs = Date.now(),
): StepUpTotpStoreFile {
  return {
    version: 1,
    devices: store.devices.map((device) =>
      device.id === id
        ? { ...device, status: "revoked", lastUsedAtMs: device.lastUsedAtMs ?? nowMs }
        : device,
    ),
  };
}

export function verifyStepUpTotpStoreCode(params: {
  store: StepUpTotpStoreFile;
  code: string;
  nowMs?: number;
  window?: number;
}): StepUpTotpVerificationResult {
  const activeDevices = params.store.devices.filter((device) => device.status === "active");
  if (activeDevices.length === 0) {
    return { ok: false, reason: "no-active-devices" };
  }
  for (const device of activeDevices) {
    const result = verifyTotpCode({
      secretBase32: device.secretBase32,
      code: params.code,
      nowMs: params.nowMs,
      periodSeconds: device.periodSeconds,
      digits: device.digits,
      window: params.window,
    });
    if (result.ok) {
      return { ok: true, device, delta: result.delta, counter: result.counter };
    }
  }
  return { ok: false, reason: "invalid-code" };
}

export function markStepUpTotpDeviceUsed(params: {
  store: StepUpTotpStoreFile;
  id: string;
  nowMs?: number;
}): StepUpTotpStoreFile {
  const nowMs = params.nowMs ?? Date.now();
  return {
    version: 1,
    devices: params.store.devices.map((device) =>
      device.id === params.id ? { ...device, lastUsedAtMs: nowMs } : device,
    ),
  };
}

export function redactStepUpTotpDevice(
  device: StepUpTotpDevice,
): Omit<StepUpTotpDevice, "secretBase32"> {
  const { secretBase32: _secretBase32, ...redacted } = device;
  return redacted;
}
