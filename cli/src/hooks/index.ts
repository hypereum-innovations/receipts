/**
 * Public exports and configuration generator helpers for Hivemind Receipts local agent hooks
 * and the out-of-process Ed25519 signer daemon.
 *
 * By default, hook configurations invoke the `hvr` CLI (`hvr hook run claude-code` and
 * `hvr hook run cursor`).
 */
export * from './daemon.js';
export * from './claude-code-hook.js';
export * from './cursor-hook.js';

import type { HookMode } from './daemon.js';

export interface HookConfigGeneratorOptions {
  /** Enforcement mode for generated hook commands (`enforce` or `observe`). */
  readonly mode?: HookMode;
  /** Command prefix invoking the hook entrypoint (defaults to `hvr hook run claude-code` or `hvr hook run cursor`). */
  readonly command?: string;
  /** Optional Unix domain socket path passed via `--socket`. */
  readonly socketPath?: string;
  /** Optional HTTP signer daemon endpoint URL passed via `--url`. */
  readonly endpoint?: string;
  /** Optional Claude Code matcher regex for tool names (defaults to `".*"`). */
  readonly matcher?: string;
}

function formatHookCommand(
  baseCommand: string,
  mode: HookMode,
  socketPath?: string,
  endpoint?: string,
): string {
  const parts = [baseCommand, '--mode', mode];
  if (endpoint) {
    parts.push('--url', endpoint);
  } else if (socketPath) {
    parts.push('--socket', socketPath);
  }
  return parts.join(' ');
}

export interface ClaudeCodeHooksConfig {
  readonly hooks: {
    readonly PreToolUse: ReadonlyArray<{
      readonly matcher: string;
      readonly hooks: ReadonlyArray<{ readonly type: 'command'; readonly command: string }>;
    }>;
    readonly PostToolUse: ReadonlyArray<{
      readonly matcher: string;
      readonly hooks: ReadonlyArray<{ readonly type: 'command'; readonly command: string }>;
    }>;
  };
}

/**
 * Generates a `hooks` configuration block for `.claude/settings.json`, wiring
 * `PreToolUse` and `PostToolUse` to `hvr hook run claude-code` by default.
 */
export function generateClaudeCodeHooksConfig(
  options: HookConfigGeneratorOptions = {},
): ClaudeCodeHooksConfig {
  const mode: HookMode = options.mode ?? 'observe';
  const baseCommand = options.command ?? 'hvr hook run claude-code';
  const cmd = formatHookCommand(baseCommand, mode, options.socketPath, options.endpoint);
  const matcher = options.matcher ?? '.*';
  return {
    hooks: {
      PreToolUse: [{ matcher, hooks: [{ type: 'command', command: cmd }] }],
      PostToolUse: [{ matcher, hooks: [{ type: 'command', command: cmd }] }],
    },
  };
}

export interface CursorHooksConfig {
  readonly version: 1;
  readonly hooks: {
    readonly beforeShellExecution: ReadonlyArray<{ readonly command: string }>;
    readonly afterShellExecution: ReadonlyArray<{ readonly command: string }>;
    readonly beforeMCPExecution: ReadonlyArray<{ readonly command: string }>;
    readonly afterMCPExecution: ReadonlyArray<{ readonly command: string }>;
  };
}

/**
 * Generates a configuration block for `.cursor/hooks.json`, wiring shell and MCP
 * before/after lifecycle events to `hvr hook run cursor` by default.
 */
export function generateCursorHooksConfig(
  options: HookConfigGeneratorOptions = {},
): CursorHooksConfig {
  const mode: HookMode = options.mode ?? 'observe';
  const baseCommand = options.command ?? 'hvr hook run cursor';
  const cmd = formatHookCommand(baseCommand, mode, options.socketPath, options.endpoint);
  return {
    version: 1,
    hooks: {
      beforeShellExecution: [{ command: cmd }],
      afterShellExecution: [{ command: cmd }],
      beforeMCPExecution: [{ command: cmd }],
      afterMCPExecution: [{ command: cmd }],
    },
  };
}
