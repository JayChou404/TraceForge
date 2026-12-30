export const ErrorCodes = {
  // General & Validation
  VALIDATION_ERROR: 'VALIDATION_ERROR',
  INVALID_CONFIGURATION: 'INVALID_CONFIGURATION',
  NOT_FOUND: 'NOT_FOUND',
  CONFLICT: 'CONFLICT',
  INTERNAL_ERROR: 'INTERNAL_ERROR',

  // Capture & Redaction Security
  CAPTURE_FAILED: 'CAPTURE_FAILED',
  UNSAFE_RAW_PATH: 'UNSAFE_RAW_PATH',
  REDACTION_REQUIRED: 'REDACTION_REQUIRED',
  SECRET_LEAK_DETECTED: 'SECRET_LEAK_DETECTED',

  // Auth & Credentials
  CREDENTIAL_NOT_FOUND: 'CREDENTIAL_NOT_FOUND',
  IDENTITY_SCOPE_VIOLATION: 'IDENTITY_SCOPE_VIOLATION',
  AUTH_FAILED: 'AUTH_FAILED',
  AUTH_EXPIRED: 'AUTH_EXPIRED',
  MFA_REAUTH_REQUIRED: 'MFA_REAUTH_REQUIRED',
  SIGNER_FAILED: 'SIGNER_FAILED',

  // Upstream & Operations
  UPSTREAM_HTTP_ERROR: 'UPSTREAM_HTTP_ERROR',
  UPSTREAM_TIMEOUT: 'UPSTREAM_TIMEOUT',
  UPSTREAM_RATE_LIMITED: 'UPSTREAM_RATE_LIMITED',
  SCHEMA_DRIFT_DETECTED: 'SCHEMA_DRIFT_DETECTED',

  // Policy, Safety & Approvals
  POLICY_DENIED: 'POLICY_DENIED',
  RATE_LIMITED: 'RATE_LIMITED',
  APPROVAL_REQUIRED: 'APPROVAL_REQUIRED',
  APPROVAL_INVALID: 'APPROVAL_INVALID',
  WRITE_BLOCKED_IN_READONLY_TIER: 'WRITE_BLOCKED_IN_READONLY_TIER',

  // Pipeline & Verification
  PIPELINE_STAGE_BLOCKED: 'PIPELINE_STAGE_BLOCKED',
  VERIFICATION_FAILED: 'VERIFICATION_FAILED',
  CONNECTOR_LOAD_FAILED: 'CONNECTOR_LOAD_FAILED',
} as const;

export type ErrorCode = (typeof ErrorCodes)[keyof typeof ErrorCodes];

export interface TraceForgeErrorOptions {
  code: ErrorCode;
  message: string;
  recoverable?: boolean;
  recoveryHints?: string[];
  httpStatus?: number;
  details?: Record<string, unknown>;
  cause?: unknown;
}

/**
 * Structured error returned across CLI, Gateway, MCP, REST, and SDK layers.
 * Designed so both human operators and autonomous AI agents can self-recover.
 */
export class TraceForgeError extends Error {
  public readonly code: ErrorCode;
  public readonly recoverable: boolean;
  public readonly recoveryHints: string[];
  public readonly httpStatus: number;
  public readonly details?: Record<string, unknown>;

  constructor(options: TraceForgeErrorOptions) {
    super(options.message, { cause: options.cause });
    this.name = 'TraceForgeError';
    this.code = options.code;
    this.recoverable = options.recoverable ?? false;
    this.recoveryHints = options.recoveryHints ?? [];
    this.httpStatus = options.httpStatus ?? defaultHttpStatusForCode(options.code);
    this.details = options.details;
  }

  toJSON(): Record<string, unknown> {
    return {
      code: this.code,
      message: this.message,
      recoverable: this.recoverable,
      recoveryHints: this.recoveryHints,
      httpStatus: this.httpStatus,
      ...(this.details ? { details: this.details } : {}),
    };
  }
}

export function defaultHttpStatusForCode(code: ErrorCode): number {
  switch (code) {
    case ErrorCodes.VALIDATION_ERROR:
    case ErrorCodes.INVALID_CONFIGURATION:
    case ErrorCodes.UNSAFE_RAW_PATH:
    case ErrorCodes.REDACTION_REQUIRED:
    case ErrorCodes.APPROVAL_INVALID:
      return 400;
    case ErrorCodes.CREDENTIAL_NOT_FOUND:
    case ErrorCodes.AUTH_FAILED:
    case ErrorCodes.AUTH_EXPIRED:
    case ErrorCodes.MFA_REAUTH_REQUIRED:
      return 401;
    case ErrorCodes.IDENTITY_SCOPE_VIOLATION:
    case ErrorCodes.POLICY_DENIED:
    case ErrorCodes.WRITE_BLOCKED_IN_READONLY_TIER:
      return 403;
    case ErrorCodes.NOT_FOUND:
      return 404;
    case ErrorCodes.CONFLICT:
    case ErrorCodes.PIPELINE_STAGE_BLOCKED:
      return 409;
    case ErrorCodes.APPROVAL_REQUIRED:
      return 202;
    case ErrorCodes.RATE_LIMITED:
    case ErrorCodes.UPSTREAM_RATE_LIMITED:
      return 429;
    case ErrorCodes.UPSTREAM_TIMEOUT:
      return 504;
    case ErrorCodes.UPSTREAM_HTTP_ERROR:
    case ErrorCodes.SCHEMA_DRIFT_DETECTED:
      return 502;
    default:
      return 500;
  }
}

export function isTraceForgeError(err: unknown): err is TraceForgeError {
  return err instanceof TraceForgeError;
}

export function toTraceForgeError(err: unknown, fallbackCode: ErrorCode = ErrorCodes.INTERNAL_ERROR): TraceForgeError {
  if (isTraceForgeError(err)) return err;
  if (err instanceof Error) {
    return new TraceForgeError({
      code: fallbackCode,
      message: err.message,
      recoverable: false,
      cause: err,
    });
  }
  return new TraceForgeError({
    code: fallbackCode,
    message: String(err),
    recoverable: false,
  });
}
