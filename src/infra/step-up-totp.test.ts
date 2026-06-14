import fs from "node:fs/promises";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { withTempDir } from "../test-helpers/temp-dir.js";
import {
  createStepUpTotpDevice,
  createTotpUri,
  decodeBase32,
  encodeBase32,
  generateTotpCode,
  loadStepUpTotpStore,
  markStepUpTotpDeviceUsed,
  redactStepUpTotpDevice,
  revokeStepUpTotpDevice,
  saveStepUpTotpStore,
  upsertStepUpTotpDevice,
  verifyStepUpTotpStoreCode,
  verifyTotpCode,
} from "./step-up-totp.js";

describe("step-up TOTP", () => {
  it("encodes and decodes RFC 4648 base32 secrets", () => {
    const encoded = encodeBase32(Buffer.from("Hello!", "utf8"));

    expect(encoded).toBe("JBSWY3DPEE");
    expect(decodeBase32(encoded).toString("utf8")).toBe("Hello!");
    expect(decodeBase32("jbsw-y3dp ee====").toString("utf8")).toBe("Hello!");
  });

  it("generates and verifies current TOTP codes with bounded skew", () => {
    const secretBase32 = "JBSWY3DPEHPK3PXP";
    const nowMs = 1_700_000_000_000;
    const code = generateTotpCode({ secretBase32, nowMs });

    expect(code).toMatch(/^\d{6}$/);
    expect(verifyTotpCode({ secretBase32, code, nowMs })).toEqual({
      ok: true,
      delta: 0,
      counter: Math.floor(nowMs / 1000 / 30),
    });
    expect(verifyTotpCode({ secretBase32, code, nowMs: nowMs + 30_000 })).toMatchObject({
      ok: true,
      delta: -1,
    });
    expect(verifyTotpCode({ secretBase32, code, nowMs: nowMs + 90_000 })).toEqual({
      ok: false,
      reason: "invalid-code",
    });
  });

  it("creates authenticator-compatible otpauth URIs", () => {
    const uri = createTotpUri({
      secretBase32: "JBSWY3DPEHPK3PXP",
      issuer: "OpenClaw",
      accountName: "Dai phone",
    });

    expect(uri).toContain("otpauth://totp/OpenClaw%3ADai%20phone?");
    expect(uri).toContain("secret=JBSWY3DPEHPK3PXP");
    expect(uri).toContain("issuer=OpenClaw");
    expect(uri).toContain("algorithm=SHA1");
    expect(uri).toContain("digits=6");
    expect(uri).toContain("period=30");
  });

  it("verifies active devices from the store and updates last-used time", () => {
    const nowMs = 1_700_000_000_000;
    const device = createStepUpTotpDevice({
      id: "totp-1",
      label: "Dai phone",
      secretBase32: "JBSWY3DPEHPK3PXP",
      nowMs,
    });
    const store = upsertStepUpTotpDevice({ version: 1, devices: [] }, device);
    const code = generateTotpCode({ secretBase32: device.secretBase32, nowMs });

    const verified = verifyStepUpTotpStoreCode({ store, code, nowMs });
    expect(verified).toMatchObject({ ok: true, device: { id: "totp-1" } });
    if (!verified.ok) {
      throw new Error("expected TOTP verification to pass");
    }

    const used = markStepUpTotpDeviceUsed({ store, id: verified.device.id, nowMs: nowMs + 1000 });
    expect(used.devices[0]).toMatchObject({ id: "totp-1", lastUsedAtMs: nowMs + 1000 });
  });

  it("does not verify revoked devices", () => {
    const nowMs = 1_700_000_000_000;
    const device = createStepUpTotpDevice({
      id: "totp-1",
      label: "Dai phone",
      secretBase32: "JBSWY3DPEHPK3PXP",
      nowMs,
    });
    const store = revokeStepUpTotpDevice(
      upsertStepUpTotpDevice({ version: 1, devices: [] }, device),
      device.id,
    );
    const code = generateTotpCode({ secretBase32: device.secretBase32, nowMs });

    expect(verifyStepUpTotpStoreCode({ store, code, nowMs })).toEqual({
      ok: false,
      reason: "no-active-devices",
    });
  });

  it("persists private store JSON and redacts secrets for display", async () => {
    await withTempDir({ prefix: "openclaw-step-up-totp-" }, async (dir) => {
      const filePath = path.join(dir, "step-up-totp.json");
      const device = createStepUpTotpDevice({
        id: "totp-1",
        label: "Dai phone",
        secretBase32: "JBSWY3DPEHPK3PXP",
        nowMs: 1000,
      });

      await saveStepUpTotpStore({ version: 1, devices: [device] }, filePath);
      const loaded = await loadStepUpTotpStore(filePath);

      expect(loaded.devices).toEqual([device]);
      expect(redactStepUpTotpDevice(device)).not.toHaveProperty("secretBase32");
      const mode = (await fs.stat(filePath)).mode & 0o777;
      expect(mode).toBe(0o600);
    });
  });
});
