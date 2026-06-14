import path from "node:path";
import { Command } from "commander";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { generateTotpCode } from "../infra/step-up-totp.js";
import { withTempDir } from "../test-helpers/temp-dir.js";
import {
  createCliRuntimeCapture,
  firstWrittenJsonArg,
  mockRuntimeModule,
} from "./test-runtime-capture.js";

const runtime = createCliRuntimeCapture();

vi.mock("../runtime.js", async (loadActual) =>
  mockRuntimeModule(loadActual, runtime.defaultRuntime),
);

function createProgram() {
  const program = new Command();
  program.name("test");
  program.exitOverride();
  return program;
}

async function runStepUp(args: string[]): Promise<void> {
  const { registerStepUpCli } = await import("./step-up-cli.js");
  const program = createProgram();
  registerStepUpCli(program);
  await program.parseAsync(args, { from: "user" });
}

describe("step-up cli", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-06-13T12:00:00Z"));
    runtime.resetRuntimeCapture();
    runtime.defaultRuntime.writeJson.mockClear();
    runtime.defaultRuntime.log.mockClear();
    runtime.defaultRuntime.error.mockClear();
    runtime.defaultRuntime.exit.mockClear();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("enrolls, lists, verifies, and revokes TOTP factors", async () => {
    await withTempDir({ prefix: "openclaw-step-up-cli-" }, async (dir) => {
      const storeFile = path.join(dir, "totp.json");

      await runStepUp([
        "step-up",
        "totp",
        "enroll",
        "--store-file",
        storeFile,
        "--label",
        "Dai phone",
        "--account-name",
        "dai@example.test",
        "--json",
      ]);

      const enrolled = firstWrittenJsonArg<{
        device: { id: string; label: string; status: string };
        secretBase32: string;
        otpauthUri: string;
      }>(runtime.defaultRuntime.writeJson);
      expect(enrolled).toMatchObject({
        device: { label: "Dai phone", status: "active" },
      });
      expect(enrolled?.secretBase32).toMatch(/^[A-Z2-7]+$/);
      expect(enrolled?.otpauthUri).toContain("otpauth://totp/");

      runtime.defaultRuntime.writeJson.mockClear();
      await runStepUp(["step-up", "totp", "list", "--store-file", storeFile, "--json"]);

      const listed = firstWrittenJsonArg<{
        devices: Array<{ id: string; label: string; secretBase32?: string }>;
      }>(runtime.defaultRuntime.writeJson);
      expect(listed?.devices).toEqual([
        expect.objectContaining({ id: enrolled?.device.id, label: "Dai phone" }),
      ]);
      expect(listed?.devices[0]?.secretBase32).toBeUndefined();

      const code = generateTotpCode({
        secretBase32: String(enrolled?.secretBase32),
        nowMs: Date.now(),
      });
      runtime.defaultRuntime.writeJson.mockClear();
      await runStepUp(["step-up", "totp", "verify", code, "--store-file", storeFile, "--json"]);
      expect(firstWrittenJsonArg(runtime.defaultRuntime.writeJson)).toMatchObject({
        ok: true,
        device: { id: enrolled?.device.id, label: "Dai phone" },
        delta: 0,
      });

      runtime.defaultRuntime.writeJson.mockClear();
      await runStepUp([
        "step-up",
        "totp",
        "revoke",
        String(enrolled?.device.id),
        "--store-file",
        storeFile,
        "--json",
      ]);
      expect(firstWrittenJsonArg(runtime.defaultRuntime.writeJson)).toEqual({
        id: enrolled?.device.id,
        revoked: true,
      });

      runtime.defaultRuntime.writeJson.mockClear();
      await runStepUp(["step-up", "totp", "verify", code, "--store-file", storeFile, "--json"]);
      expect(firstWrittenJsonArg(runtime.defaultRuntime.writeJson)).toEqual({
        ok: false,
        reason: "no-active-devices",
      });
    });
  });
});
