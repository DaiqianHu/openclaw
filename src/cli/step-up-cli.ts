import type { Command } from "commander";
import {
  createStepUpTotpDevice,
  createTotpUri,
  loadStepUpTotpStore,
  markStepUpTotpDeviceUsed,
  redactStepUpTotpDevice,
  resolveDefaultStepUpTotpPath,
  revokeStepUpTotpDevice,
  saveStepUpTotpStore,
  upsertStepUpTotpDevice,
  verifyStepUpTotpStoreCode,
} from "../infra/step-up-totp.js";
import { defaultRuntime } from "../runtime.js";

type JsonOutputOpts = {
  json?: boolean;
};

type TotpStoreOpts = JsonOutputOpts & {
  storeFile?: string;
};

function storePath(opts: TotpStoreOpts): string {
  return opts.storeFile ?? resolveDefaultStepUpTotpPath();
}

function writeResult(opts: JsonOutputOpts, value: unknown, text: string): void {
  if (opts.json) {
    defaultRuntime.writeJson(value);
    return;
  }
  defaultRuntime.log(text);
}

async function enrollTotp(
  opts: TotpStoreOpts & {
    label: string;
    issuer?: string;
    accountName?: string;
  },
): Promise<void> {
  const path = storePath(opts);
  const store = await loadStepUpTotpStore(path);
  const device = createStepUpTotpDevice({
    label: opts.label,
    issuer: opts.issuer,
    accountName: opts.accountName,
  });
  await saveStepUpTotpStore(upsertStepUpTotpDevice(store, device), path);
  const otpauthUri = createTotpUri({
    secretBase32: device.secretBase32,
    issuer: device.issuer,
    accountName: device.accountName,
    algorithm: device.algorithm,
    digits: device.digits,
    periodSeconds: device.periodSeconds,
  });
  writeResult(
    opts,
    { device: redactStepUpTotpDevice(device), secretBase32: device.secretBase32, otpauthUri },
    [
      `Enrolled TOTP step-up factor ${device.id}.`,
      "Import this URI into your authenticator app:",
      otpauthUri,
    ].join("\n"),
  );
}

async function listTotp(opts: TotpStoreOpts): Promise<void> {
  const store = await loadStepUpTotpStore(storePath(opts));
  const devices = store.devices.map((device) => redactStepUpTotpDevice(device));
  writeResult(
    opts,
    { devices },
    devices.length === 0
      ? "No TOTP step-up factors."
      : devices.map((device) => `${device.id}\t${device.status}\t${device.label}`).join("\n"),
  );
}

async function verifyTotp(code: string, opts: TotpStoreOpts): Promise<void> {
  const path = storePath(opts);
  const store = await loadStepUpTotpStore(path);
  const verified = verifyStepUpTotpStoreCode({ store, code });
  if (!verified.ok) {
    writeResult(opts, verified, `TOTP verification failed: ${verified.reason}`);
    return;
  }
  const next = markStepUpTotpDeviceUsed({ store, id: verified.device.id });
  await saveStepUpTotpStore(next, path);
  writeResult(
    opts,
    {
      ok: true,
      device: redactStepUpTotpDevice(verified.device),
      delta: verified.delta,
      counter: verified.counter,
    },
    `TOTP verified for ${verified.device.label}.`,
  );
}

async function revokeTotp(id: string, opts: TotpStoreOpts): Promise<void> {
  const path = storePath(opts);
  const store = await loadStepUpTotpStore(path);
  const existed = store.devices.some((device) => device.id === id);
  const next = revokeStepUpTotpDevice(store, id);
  await saveStepUpTotpStore(next, path);
  writeResult(opts, { id, revoked: existed }, `Revoked TOTP step-up factor ${id}.`);
}

export function registerStepUpCli(program: Command): void {
  const stepUp = program.command("step-up").description("Manage step-up approval state");
  const totp = stepUp.command("totp").description("Manage authenticator-app TOTP step-up factors");

  totp
    .command("enroll")
    .description("Create a TOTP factor and print an authenticator enrollment URI")
    .requiredOption("--label <label>", "Human-readable factor label")
    .option("--issuer <issuer>", "TOTP issuer label", "OpenClaw")
    .option("--account-name <name>", "TOTP account label shown by authenticator apps")
    .option("--store-file <path>", "Private TOTP step-up store JSON file")
    .option("--json", "Output JSON", false)
    .action((opts: TotpStoreOpts & { label: string; issuer?: string; accountName?: string }) =>
      enrollTotp(opts),
    );

  totp
    .command("list")
    .description("List enrolled TOTP factors without showing secrets")
    .option("--store-file <path>", "Private TOTP step-up store JSON file")
    .option("--json", "Output JSON", false)
    .action((opts: TotpStoreOpts) => listTotp(opts));

  totp
    .command("verify")
    .description("Verify a TOTP code against enrolled active factors")
    .argument("<code>", "Authenticator code")
    .option("--store-file <path>", "Private TOTP step-up store JSON file")
    .option("--json", "Output JSON", false)
    .action((code: string, opts: TotpStoreOpts) => verifyTotp(code, opts));

  totp
    .command("revoke")
    .description("Revoke a TOTP factor")
    .argument("<id>", "TOTP factor id")
    .option("--store-file <path>", "Private TOTP step-up store JSON file")
    .option("--json", "Output JSON", false)
    .action((id: string, opts: TotpStoreOpts) => revokeTotp(id, opts));
}
