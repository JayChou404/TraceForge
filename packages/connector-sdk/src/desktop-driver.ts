import {
  type DesktopDriverCapability,
  ErrorCodes,
  TraceForgeError,
} from '@traceforge/core';

export interface DesktopActionRequest {
  action: 'find_element' | 'click' | 'type_text' | 'read_text' | 'invoke_pattern' | 'screenshot' | 'custom';
  windowTitlePattern?: string;
  processName?: string;
  automationId?: string;
  selector?: string;
  text?: string;
  params?: Record<string, unknown>;
}

export interface DesktopActionResult {
  ok: boolean;
  data?: unknown;
  screenshotBase64?: string;
  durationMs: number;
}

/**
 * Reserved Layer-3 extension contract for pure native GUI Windows applications
 * without HTTP APIs (e.g. legacy Win32/WPF/SAP clients driven via Windows UIA / PowerShell Bridge).
 * Register concrete drivers via `registerDesktopDriver()` without changing Core or Gateway.
 */
export interface DesktopDriverAdapter {
  readonly driverName: string;
  readonly platform: DesktopDriverCapability['platform'];
  healthCheck(capability: DesktopDriverCapability): Promise<{ healthy: boolean; message: string }>;
  execute(
    capability: DesktopDriverCapability,
    request: DesktopActionRequest,
  ): Promise<DesktopActionResult>;
}

const driverRegistry = new Map<string, DesktopDriverAdapter>();

export function registerDesktopDriver(driver: DesktopDriverAdapter): void {
  driverRegistry.set(driver.driverName, driver);
}

export function getDesktopDriver(driverName: string): DesktopDriverAdapter {
  const driver = driverRegistry.get(driverName);
  if (!driver) {
    throw new TraceForgeError({
      code: ErrorCodes.INVALID_CONFIGURATION,
      message: `DesktopDriver "${driverName}" is not registered.`,
      recoverable: true,
      recoveryHints: [
        'Register a Windows UIA / WinAppDriver / PowerShell bridge via registerDesktopDriver() before invoking desktop UI actions.',
        'See .agents/skills/evolve-framework/SKILL.md for the DesktopDriverAdapter extension guide.',
      ],
    });
  }
  return driver;
}

export function listRegisteredDesktopDrivers(): string[] {
  return [...driverRegistry.keys()];
}
