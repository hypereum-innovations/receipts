/**
 * `hvr hook install` and `hvr hook run` subcommands.
 *
 * Generates and installs Claude Code (`.claude/settings.json`) and Cursor
 * (`.cursor/hooks.json`) hook configurations pointing to `hvr hook run claude-code`
 * and `hvr hook run cursor`. Installation keeps existing handlers in their original order.
 * The run subcommand delegates to the corresponding hook handler.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { runClaudeCodeHookCli } from '../hooks/claude-code-hook.js';
import { runCursorHookCli } from '../hooks/cursor-hook.js';
import type { HookMode } from '../hooks/daemon.js';
import {
  generateClaudeCodeHooksConfig,
  generateCursorHooksConfig,
} from '../hooks/index.js';
import { DEFAULT_CLI_IO, type CliIo } from './verify-cmd.js';

export type HookPlatform = 'claude-code' | 'cursor';

function isPlainRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function validHandler(platform: HookPlatform, handler: unknown): boolean {
  if (!isPlainRecord(handler)) return false;
  const hasCommand = (item: Record<string, unknown>) =>
    typeof item.command === 'string' && item.command.trim().length > 0;
  if (platform === 'cursor') return hasCommand(handler);
  if (handler.matcher !== undefined && typeof handler.matcher !== 'string') return false;
  return Array.isArray(handler.hooks) && handler.hooks.every((hook: unknown) =>
    isPlainRecord(hook) && typeof hook.type === 'string' && hook.type.length > 0 &&
    (hook.type !== 'command' || hasCommand(hook)));
}

function mergeHooks(
  existing: Record<string, unknown>,
  platform: HookPlatform,
  additions: Readonly<Record<string, readonly unknown[]>>,
): Record<string, unknown> | null {
  if (platform === 'cursor' && existing.version !== undefined && existing.version !== 1) return null;
  const previous = existing.hooks === undefined ? {} : existing.hooks;
  if (!isPlainRecord(previous)) return null;
  if (!Object.values(previous).every(group => Array.isArray(group) && group.every(isPlainRecord))) return null;
  const hooks = { ...previous };
  for (const [event, entries] of Object.entries(additions)) {
    const current = previous[event] === undefined ? [] : previous[event];
    if (!Array.isArray(current) || !current.every(handler => validHandler(platform, handler))) return null;
    const missing = entries.filter(entry => !current.some(handler => isDeepStrictEqual(handler, entry)));
    hooks[event] = [...current, ...missing];
  }
  return { ...existing, ...(platform === 'cursor' ? { version: 1 } : {}), hooks };
}

function defaultSettingsPath(platform: HookPlatform): string {
  return platform === 'claude-code'
    ? join(homedir(), '.claude', 'settings.json')
    : join(homedir(), '.cursor', 'hooks.json');
}

function parseInstallArgs(argv: readonly string[]): {
  readonly platform?: HookPlatform;
  readonly mode: HookMode;
  readonly endpoint?: string;
  readonly socketPath?: string;
  readonly matcher?: string;
  readonly settingsPath?: string;
  readonly dryRun: boolean;
} {
  let platform: HookPlatform | undefined;
  let mode: HookMode = 'observe';
  let endpoint: string | undefined;
  let socketPath: string | undefined;
  let matcher: string | undefined;
  let settingsPath: string | undefined;
  let dryRun = false;

  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]!;
    if (a === '--dry-run') {
      dryRun = true;
    } else if (a === '--mode' && argv[i + 1]) {
      const m = argv[i + 1]!.trim().toLowerCase();
      mode = m === 'enforce' ? 'enforce' : 'observe';
      i += 1;
    } else if (a.startsWith('--mode=')) {
      const m = a.slice('--mode='.length).trim().toLowerCase();
      mode = m === 'enforce' ? 'enforce' : 'observe';
    } else if (a === '--endpoint' && argv[i + 1]) {
      endpoint = argv[i + 1]!.trim();
      i += 1;
    } else if (a.startsWith('--endpoint=')) {
      endpoint = a.slice('--endpoint='.length).trim();
    } else if (a === '--socket' && argv[i + 1]) {
      socketPath = argv[i + 1]!.trim();
      i += 1;
    } else if (a.startsWith('--socket=')) {
      socketPath = a.slice('--socket='.length).trim();
    } else if (a === '--matcher' && argv[i + 1]) {
      matcher = argv[i + 1]!;
      i += 1;
    } else if (a.startsWith('--matcher=')) {
      matcher = a.slice('--matcher='.length);
    } else if (a === '--settings-path' && argv[i + 1]) {
      settingsPath = argv[i + 1]!.trim();
      i += 1;
    } else if (a.startsWith('--settings-path=')) {
      settingsPath = a.slice('--settings-path='.length).trim();
    } else if (!a.startsWith('--') && platform === undefined) {
      if (a === 'claude-code' || a === 'cursor') {
        platform = a;
      }
    }
  }

  return {
    ...(platform ? { platform } : {}),
    mode,
    ...(endpoint ? { endpoint } : {}),
    ...(socketPath ? { socketPath } : {}),
    ...(matcher ? { matcher } : {}),
    ...(settingsPath ? { settingsPath } : {}),
    dryRun,
  };
}

/**
 * Executes `hvr hook install <claude-code|cursor> ...` or `hvr hook run <claude-code|cursor> ...`.
 * Returns the exit code. A dry run prints the generated settings without merging or writing them.
 */
export async function runHookCommand(
  args: readonly string[],
  io: CliIo = DEFAULT_CLI_IO,
): Promise<number> {
  const sub = args[0];
  const rest = args.slice(1);

  if (sub === 'install') {
    const parsed = parseInstallArgs(rest);
    if (!parsed.platform) {
      io.stderr(
        'usage: hvr hook install <claude-code|cursor> [--mode enforce|observe] [--endpoint <url>] [--socket <path>] [--settings-path <path>] [--dry-run]',
      );
      return 2;
    }

    const config =
      parsed.platform === 'claude-code'
        ? generateClaudeCodeHooksConfig({
            mode: parsed.mode,
            ...(parsed.endpoint ? { endpoint: parsed.endpoint } : {}),
            ...(parsed.socketPath ? { socketPath: parsed.socketPath } : {}),
            ...(parsed.matcher ? { matcher: parsed.matcher } : {}),
          })
        : generateCursorHooksConfig({
            mode: parsed.mode,
            ...(parsed.endpoint ? { endpoint: parsed.endpoint } : {}),
            ...(parsed.socketPath ? { socketPath: parsed.socketPath } : {}),
          });

    if (parsed.dryRun) {
      io.stdout(JSON.stringify(config, null, 2));
      return 0;
    }

    const destPath = parsed.settingsPath ?? defaultSettingsPath(parsed.platform);
    let merged: Record<string, unknown>;
    if (existsSync(destPath)) {
      try {
        const existing: unknown = JSON.parse(readFileSync(destPath, 'utf8'));
        if (!isPlainRecord(existing)) {
          io.stderr(`Refusing to overwrite non-object settings file at ${destPath}`);
          return 2;
        }
        const updated = mergeHooks(existing, parsed.platform, config.hooks);
        if (!updated) {
          io.stderr(`Refusing to overwrite invalid or unsupported hook settings at ${destPath}`);
          return 2;
        }
        if (isDeepStrictEqual(existing, updated)) {
          io.stdout(`Hivemind Receipts hooks already installed in ${destPath}`);
          return 0;
        }
        merged = updated;
      } catch {
        io.stderr(`Failed to read or parse existing settings at ${destPath}`);
        return 2;
      }
    } else {
      merged = config as unknown as Record<string, unknown>;
    }

    mkdirSync(dirname(destPath), { recursive: true });
    writeFileSync(destPath, `${JSON.stringify(merged, null, 2)}\n`, 'utf8');
    io.stdout(`Installed ${parsed.platform} Hivemind Receipts hooks in ${destPath}`);
    return 0;
  }

  if (sub === 'run') {
    const target = rest[0];
    const hookArgs = rest.slice(1);
    if (target === 'claude-code') {
      return await runClaudeCodeHookCli(hookArgs);
    }
    if (target === 'cursor') {
      return await runCursorHookCli(hookArgs);
    }
    io.stderr('usage: hvr hook run <claude-code|cursor> [--mode enforce|observe] [--socket <path>] [--url <url>]');
    return 2;
  }

  io.stderr('usage: hvr hook <install|run> <claude-code|cursor> [options]');
  return 2;
}
