// Defines command approval configuration types.
export type NativeExecApprovalEnableMode = boolean | "auto";

export type ExecApprovalForwardingMode = "session" | "targets" | "both";

export type ExecApprovalForwardTarget = {
  /** Channel id (e.g. "discord", "slack", or plugin channel id). */
  channel: string;
  /** Destination id (channel id, user id, etc. depending on channel). */
  to: string;
  /** Optional account id for multi-account channels. */
  accountId?: string;
  /** Optional thread id to reply inside a thread. */
  threadId?: string | number;
};

export type ExecApprovalForwardingConfig = {
  /** Enable forwarding exec approvals to chat channels. Default: false. */
  enabled?: boolean;
  /** Delivery mode (session=origin chat, targets=config targets, both=both). Default: session. */
  mode?: ExecApprovalForwardingMode;
  /** Only forward approvals for these agent IDs. Omit = all agents. */
  agentFilter?: string[];
  /** Only forward approvals matching these session key patterns (substring or regex). */
  sessionFilter?: string[];
  /** Explicit delivery targets (used when mode includes targets). */
  targets?: ExecApprovalForwardTarget[];
};

export type StepUpActionRisk = "low" | "medium" | "high" | "critical";

export type StepUpApprovalMode = "audit" | "enforce";

export type StepUpApprovalMethod = "totp";

export type StepUpTotpConfig = {
  /** Issuer used in otpauth enrollment URIs. Default: OpenClaw. */
  issuer?: string;
  /** Number of TOTP digits. Default: 6. */
  digits?: 6;
  /** TOTP period in seconds. Default: 30. */
  periodSeconds?: 30;
  /** Accepted clock skew in periods on either side. Default: 1. */
  window?: number;
};

export type StepUpActionRule = {
  /** Action name, for example "command.control" or a future gateway method id. */
  action: string;
  /** Override the computed request risk for this action. */
  risk?: StepUpActionRisk;
  /** Require step-up for this action even below the global risk threshold. */
  requireStepUp?: boolean;
  /** Deny this action when the request originates from chat. */
  denyFromChat?: boolean;
  /** Reserve the action for local confirmation rather than IM-carried step-up. */
  requireLocalConfirmation?: boolean;
};

export type StepUpApprovalConfig = {
  /** Enable step-up policy evaluation. Default: false. */
  enabled?: boolean;
  /** Audit only or enforce blocking behavior. Default: audit. */
  mode?: StepUpApprovalMode;
  /** Step-up method for MVP enforcement. Default: totp. */
  method?: StepUpApprovalMethod;
  /** Risk threshold that requires step-up. Default: high. */
  requireForRisk?: StepUpActionRisk;
  /** Require local confirmation for critical requests. Default: false. */
  requireLocalConfirmationForCritical?: boolean;
  /** Challenge TTL in seconds. Default: 120. */
  challengeTtlSeconds?: number;
  /** TOTP verifier settings; secrets are stored in private state, not config. */
  totp?: StepUpTotpConfig;
  /** Per-action policy overrides. */
  rules?: StepUpActionRule[];
};

export type ApprovalsConfig = {
  exec?: ExecApprovalForwardingConfig;
  plugin?: ExecApprovalForwardingConfig;
  stepUp?: StepUpApprovalConfig;
};
