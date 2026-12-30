import { z } from 'zod';
import { type TraceForgeError, toTraceForgeError } from './errors.js';

export const CliErrorPayloadSchema = z.object({
  code: z.string(),
  message: z.string(),
  recoverable: z.boolean(),
  recoveryHints: z.array(z.string()),
  details: z.record(z.string(), z.unknown()).optional(),
});

export interface CliEnvelope<T = unknown> {
  ok: boolean;
  command: string;
  timestamp: string;
  data?: T;
  error?: z.infer<typeof CliErrorPayloadSchema>;
  nextRecommendedCommand?: string;
}

export function okEnvelope<T>(
  command: string,
  data: T,
  nextRecommendedCommand?: string,
): CliEnvelope<T> {
  return {
    ok: true,
    command,
    timestamp: new Date().toISOString(),
    data,
    ...(nextRecommendedCommand ? { nextRecommendedCommand } : {}),
  };
}

export function errEnvelope(
  command: string,
  err: unknown,
  nextRecommendedCommand?: string,
): CliEnvelope<never> {
  const tfErr: TraceForgeError = toTraceForgeError(err);
  return {
    ok: false,
    command,
    timestamp: new Date().toISOString(),
    error: {
      code: tfErr.code,
      message: tfErr.message,
      recoverable: tfErr.recoverable,
      recoveryHints: tfErr.recoveryHints,
      ...(tfErr.details ? { details: tfErr.details } : {}),
    },
    ...(nextRecommendedCommand ? { nextRecommendedCommand } : {}),
  };
}
