import fs from 'node:fs';
import path from 'node:path';
import { ErrorCodes, type RawCapture, RawCaptureSchema, TraceForgeError } from '@traceforge/core';

export function resolveRawDir(rawDir?: string): string {
  return path.resolve(rawDir ?? process.env.TRACEFORGE_RAW_DIR ?? '.traceforge/raw');
}

/**
 * Persists a RawCapture ONLY inside the gitignored raw capture isolation directory
 * with restrictive file permissions (0600 on POSIX).
 */
export function writeRawCapture(capture: RawCapture, rawDir?: string): string {
  const validated = RawCaptureSchema.parse(capture);
  const rootDir = resolveRawDir(rawDir);
  const safeAppId = validated.appId.replace(/[^a-zA-Z0-9_-]/g, '_');
  const appDir = path.resolve(rootDir, safeAppId);

  if (!appDir.startsWith(rootDir)) {
    throw new TraceForgeError({
      code: ErrorCodes.UNSAFE_RAW_PATH,
      message: `Refusing to write raw capture outside isolated directory: ${appDir}`,
      recoverable: false,
    });
  }

  fs.mkdirSync(appDir, { recursive: true, mode: 0o700 });
  const filePath = path.join(appDir, `${validated.captureId}.raw.json`);
  fs.writeFileSync(filePath, JSON.stringify(validated, null, 2), { mode: 0o600 });
  try {
    fs.chmodSync(filePath, 0o600);
  } catch {
    // Windows filesystems ignore POSIX chmod
  }
  return filePath;
}

export function readRawCapture(filePath: string): RawCapture {
  const content = fs.readFileSync(filePath, 'utf8');
  return RawCaptureSchema.parse(JSON.parse(content));
}
