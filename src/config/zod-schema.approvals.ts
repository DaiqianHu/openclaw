// Defines command approval Zod schema fragments.
import { z } from "zod";

/** Native exec approval mode accepted by config. */
export const NativeExecApprovalEnableModeSchema = z.union([z.boolean(), z.literal("auto")]);

const ExecApprovalForwardTargetSchema = z
  .object({
    channel: z.string().min(1),
    to: z.string().min(1),
    accountId: z.string().optional(),
    threadId: z.union([z.string(), z.number()]).optional(),
  })
  .strict();

const ExecApprovalForwardingSchema = z
  .object({
    enabled: z.boolean().optional(),
    mode: z.union([z.literal("session"), z.literal("targets"), z.literal("both")]).optional(),
    agentFilter: z.array(z.string()).optional(),
    sessionFilter: z.array(z.string()).optional(),
    targets: z.array(ExecApprovalForwardTargetSchema).optional(),
  })
  .strict()
  .optional();

const StepUpRiskSchema = z.union([
  z.literal("low"),
  z.literal("medium"),
  z.literal("high"),
  z.literal("critical"),
]);

const StepUpTotpSchema = z
  .object({
    issuer: z.string().min(1).optional(),
    digits: z.literal(6).optional(),
    periodSeconds: z.literal(30).optional(),
    window: z.number().int().min(0).max(3).optional(),
  })
  .strict()
  .optional();

const StepUpActionRuleSchema = z
  .object({
    action: z.string().min(1),
    risk: StepUpRiskSchema.optional(),
    requireStepUp: z.boolean().optional(),
    denyFromChat: z.boolean().optional(),
    requireLocalConfirmation: z.boolean().optional(),
  })
  .strict();

const StepUpApprovalSchema = z
  .object({
    enabled: z.boolean().optional(),
    mode: z.union([z.literal("audit"), z.literal("enforce")]).optional(),
    method: z.literal("totp").optional(),
    requireForRisk: StepUpRiskSchema.optional(),
    requireLocalConfirmationForCritical: z.boolean().optional(),
    challengeTtlSeconds: z.number().int().min(15).max(900).optional(),
    totp: StepUpTotpSchema,
    rules: z.array(StepUpActionRuleSchema).optional(),
  })
  .strict()
  .optional();

export const ApprovalsSchema = z
  .object({
    exec: ExecApprovalForwardingSchema,
    plugin: ExecApprovalForwardingSchema,
    stepUp: StepUpApprovalSchema,
  })
  .strict()
  .optional();
