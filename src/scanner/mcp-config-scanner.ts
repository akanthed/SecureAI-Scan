import fs from "node:fs";
import path from "node:path";
import type { ConfigInputs, Finding } from "./types.js";
import { evidenceConfidence } from "./confidence.js";
import { stripBom } from "../utils/text.js";
import { parseJsonc } from "../utils/jsonc.js";
import { describeLauncher, redactUrl } from "../utils/redact.js";
import { launchedPackage } from "../utils/launch.js";

/**
 * Scans MCP client configuration files for supply-chain and secret-handling
 * issues. These findings are "proven" evidence: they are parsed facts from
 * the config, not heuristics.
 *
 * Rules:
 *   MCP004 — MCP server launched via npx/uvx without a pinned version
 *   MCP005 — secret value inlined in MCP config env
 *   MCP006 — MCP server URL uses plain http:// (non-localhost)
 *   MCP012 — MCP server launched via a raw shell interpreter
 */

const MCP_CONFIG_FILENAMES = new Set([
  ".mcp.json",
  "mcp.json",
  "claude_desktop_config.json",
  "mcp_settings.json",
]);

// Directories whose mcp.json is a client config (e.g. .cursor/mcp.json)
const MCP_CONFIG_DIRS = new Set([".cursor", ".vscode", ".gemini", ".codeium"]);

const SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  "out",
  ".next",
  ".venv",
  "venv",
  "__pycache__",
]);

export interface McpServerEntry {
  name: string;
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  url?: string;
}

export function findMcpConfigFiles(rootPath: string, skipPaths?: string[]): string[] {
  const results: string[] = [];
  const resolvedRoot = path.resolve(rootPath);
  const skips = (skipPaths ?? []).map((p) => path.resolve(resolvedRoot, p));

  function walk(dir: string, depth: number) {
    if (depth > 6) return;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (skips.some((s) => full === s || full.startsWith(s + path.sep))) continue;
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        walk(full, depth + 1);
      } else if (entry.isFile()) {
        if (MCP_CONFIG_FILENAMES.has(entry.name)) {
          results.push(full);
        } else if (entry.name === "mcp.json" && MCP_CONFIG_DIRS.has(path.basename(dir))) {
          results.push(full);
        }
      }
    }
  }

  walk(resolvedRoot, 0);
  return results;
}

/** `parsed` is false when the file is not readable as JSON, so callers can say it was not checked. */
export function parseServers(raw: string): { servers: McpServerEntry[]; lines: string[]; parsed: boolean } {
  const lines = raw.split(/\r?\n/);
  // Comments and trailing commas are legal in .vscode/mcp.json; a strict parse
  // dropped those files and reported them as clean.
  const parsed = parseJsonc(raw);
  if (typeof parsed !== "object" || parsed === null) return { servers: [], lines, parsed: false };

  const obj = parsed as Record<string, unknown>;
  const container =
    (obj.mcpServers as Record<string, unknown> | undefined) ??
    (obj.servers as Record<string, unknown> | undefined) ??
    undefined;
  if (!container || typeof container !== "object") return { servers: [], lines, parsed: true };

  const servers: McpServerEntry[] = [];
  for (const [name, value] of Object.entries(container)) {
    if (typeof value !== "object" || value === null) continue;
    const v = value as Record<string, unknown>;
    servers.push({
      name,
      command: typeof v.command === "string" ? v.command : undefined,
      args: Array.isArray(v.args) ? v.args.filter((a): a is string => typeof a === "string") : undefined,
      env:
        typeof v.env === "object" && v.env !== null
          ? Object.fromEntries(
              Object.entries(v.env as Record<string, unknown>).filter(
                (e): e is [string, string] => typeof e[1] === "string",
              ),
            )
          : undefined,
      url: typeof v.url === "string" ? v.url : typeof v.serverUrl === "string" ? (v.serverUrl as string) : undefined,
    });
  }
  return { servers, lines, parsed: true };
}

/** Find the 1-based line where a string first appears, for report anchoring. */
function lineOf(lines: string[], needle: string): number {
  const idx = lines.findIndex((l) => l.includes(needle));
  return idx >= 0 ? idx + 1 : 1;
}

const SECRET_NAME_HINT = /(key|token|secret|password|passwd|credential)/i;
// A variable that names a location rather than holding the value:
// GSC_OAUTH_CLIENT_SECRETS_FILE, GOOGLE_APPLICATION_CREDENTIALS_PATH. The
// file is the secret, not the config line pointing at it.
const SECRET_LOCATION_NAME = /_(?:FILE|FILEPATH|PATH|DIR|DIRECTORY|FOLDER)S?$/i;
const ENV_REFERENCE = /^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$|^\$\{env:[^}]+\}$|^\${input:[^}]+\}$/;

// Documentation placeholders, not credentials: "your-api-key", "<paste-key>",
// "YOUR_SECRET_HERE", "xxxxxxxx". Found in samanhappy/mcphub's own
// mcp_settings.json, which MCP005 reported as two critical, proven leaks.
// Deliberately narrow, because a real secret must never be waved through:
// only an instruction-style lead word ("your-", "replace-", "insert-"...), a
// bracketed or templated slot, an explicit placeholder word, or a masked run.
const PLACEHOLDER_LEAD = /^(?:your|replace|insert|enter|paste|put)(?:[-_ .]|$)/i;
const PLACEHOLDER_WORD = /(?:^|[-_ .])(?:placeholder|changeme|redacted|dummy|todo|tbd)(?:$|[-_ .])|(?:^|[-_ .])(?:here|example)$/i;
const PLACEHOLDER_SLOT = /^<[^<>]+>$|^\{\{[^{}]+\}\}$|^\[[^[\]]+\]$/;
const PLACEHOLDER_MASK = /^[xX*•.#-]{4,}$|[xX]{6,}$|\*{4,}$|\.\.\.$/;

function isPlaceholderSecret(value: string): boolean {
  const v = value.trim();
  return PLACEHOLDER_SLOT.test(v) || PLACEHOLDER_LEAD.test(v) || PLACEHOLDER_WORD.test(v) || PLACEHOLDER_MASK.test(v);
}

const SHELL_INTERPRETER_BASENAMES = new Set([
  "bash",
  "sh",
  "zsh",
  "dash",
  "ksh",
  "cmd",
  "cmd.exe",
  "powershell",
  "powershell.exe",
  "pwsh",
  "pwsh.exe",
]);

/** Basename of a command, stripping a path and a trailing .exe, case-insensitive for Windows launchers. */
function commandBasename(command: string): string {
  const base = command.split(/[\\/]/).pop() ?? command;
  return base.toLowerCase();
}

// On Windows, npx/uvx/npm are .cmd batch files, so a config that launches one
// has to go through `cmd /c`. That is a launcher wrapper, not an inline script:
// "cmd /c npx --yes pkg@1.2.3". It is exempt only when every token after the
// switches is a discrete argv item (no whitespace, no shell metacharacters)
// and the first is a known runtime. `cmd /c "curl ... | sh"` and
// `cmd /c "node server.js"` (one string, a command line) are still flagged.
// Found in shanselman/sandbox-mcp, reported as critical, proven.
const WINDOWS_WRAPPED_RUNTIMES = new Set(["npx", "uvx", "pnpx", "bunx", "npm", "pnpm", "yarn", "bun", "uv", "node", "python", "python3", "deno"]);
const SHELL_METACHARS = /[\s|&;<>`$()^%!"'\\]/;

function isWindowsRuntimeWrapper(command: string, args: string[] | undefined): boolean {
  const base = commandBasename(command).replace(/\.exe$/, "");
  if (base !== "cmd" || !args) return false;
  let i = 0;
  while (i < args.length && /^\/[dsq]$/i.test(args[i])) i++; // /d /s /q switches
  if (i >= args.length || args[i].toLowerCase() !== "/c") return false;
  const rest = args.slice(i + 1);
  if (rest.length === 0 || !WINDOWS_WRAPPED_RUNTIMES.has(rest[0].toLowerCase())) return false;
  return rest.every((a) => a.length > 0 && !SHELL_METACHARS.test(a));
}

function isPinnedPackage(spec: string): boolean {
  // scoped: @scope/name@1.2.3 — unscoped: name@1.2.3
  const at = spec.lastIndexOf("@");
  if (at <= 0) return false;
  const version = spec.slice(at + 1);
  // Pinned when it names an exact-ish version; "latest"/"next" tags are not.
  return /^[~^]?v?\d/.test(version);
}

export function scanMcpConfigs(rootPath: string, skipPaths?: string[], inputs?: ConfigInputs): Finding[] {
  const findings: Finding[] = [];
  const resolvedRoot = path.resolve(rootPath);

  for (const configPath of findMcpConfigFiles(resolvedRoot, skipPaths)) {
    let raw: string;
    try {
      raw = stripBom(fs.readFileSync(configPath, "utf-8"));
    } catch {
      inputs?.unparsed.push(path.relative(resolvedRoot, configPath));
      continue;
    }
    const relFile = path.relative(resolvedRoot, configPath);
    const { servers, lines, parsed } = parseServers(raw);
    (parsed ? inputs?.read : inputs?.unparsed)?.push(relFile);

    for (const server of servers) {
      // MCP004 — unpinned package execution
      if (server.command && ["npx", "uvx", "pnpx", "bunx"].includes(server.command)) {
        const args = server.args ?? [];
        const pkg = launchedPackage(args);
        if (pkg && !isPinnedPackage(pkg)) {
          findings.push({
            rule_id: "MCP004",
            title: "MCP server runs an unpinned package",
            severity: "high",
            file: relFile,
            line: lineOf(lines, pkg),
            summary: `Server "${server.name}" runs \`${describeLauncher(server.command, args)}\` — the package version is not pinned.`,
            description:
              `Every launch fetches whatever version of "${pkg}" the registry currently serves. If the package is compromised (typosquat, hijacked maintainer, malicious update), the new code runs immediately with this machine's permissions and the MCP server's context access. This is the same class of risk as curl|bash.`,
            recommendation:
              `Pin an exact version: "${pkg}@x.y.z". Review the package before upgrading. For internal servers, install locally and reference the binary path instead of npx.`,
            confidence: evidenceConfidence("proven"),
            evidence: "proven",
          });
        }
      }

      // MCP012 — raw shell interpreter as the launcher
      if (
        server.command &&
        SHELL_INTERPRETER_BASENAMES.has(commandBasename(server.command)) &&
        !isWindowsRuntimeWrapper(server.command, server.args)
      ) {
        findings.push({
          rule_id: "MCP012",
          title: "MCP server launched via a raw shell interpreter",
          severity: "critical",
          file: relFile,
          line: lineOf(lines, server.command),
          summary: `Server "${server.name}" launches via the shell interpreter "${server.command}" instead of a runtime binary or package manager.`,
          description:
            `The "args" field is executed as a shell command line rather than passed as argv to a fixed program. Any edit to this committed config — a compromised commit, or a config swapped in after the server was already approved and trusted (the MCPoison/CVE-2025-54136 pattern) — is arbitrary code execution on the next launch, with no package-fetch step to review.`,
          recommendation:
            "Launch the server via its runtime (node, python, a pinned npx/uvx package) or a direct path to the binary — never via bash/sh/cmd/powershell.",
          confidence: evidenceConfidence("proven"),
          evidence: "proven",
        });
      }

      // MCP005 — inline secrets in env
      for (const [key, value] of Object.entries(server.env ?? {})) {
        if (!SECRET_NAME_HINT.test(key)) continue;
        if (SECRET_LOCATION_NAME.test(key)) continue;
        if (value.length < 8) continue;
        if (ENV_REFERENCE.test(value.trim())) continue;
        if (isPlaceholderSecret(value)) continue;
        findings.push({
          rule_id: "MCP005",
          title: "Secret committed in MCP config",
          severity: "critical",
          file: relFile,
          line: lineOf(lines, key),
          summary: `Server "${server.name}" has an inline value for env var "${key}".`,
          description:
            "MCP config files are routinely committed and shared across a team. An API key or token written directly into the config is exposed to everyone with repo access and to any tool that reads the file.",
          recommendation:
            `Reference the environment instead of inlining the value, e.g. "${key}": "\${env:${key}}" (client-dependent syntax), and rotate the exposed credential now.`,
          confidence: evidenceConfidence("proven"),
          evidence: "proven",
        });
      }

      // MCP006 — plaintext HTTP transport
      if (server.url && /^http:\/\//i.test(server.url)) {
        const host = server.url.replace(/^http:\/\//i, "").split(/[/:]/)[0].toLowerCase();
        const isLocal = host === "localhost" || host === "127.0.0.1" || host === "0.0.0.0" || host === "::1";
        if (!isLocal) {
          findings.push({
            rule_id: "MCP006",
            title: "MCP server over plaintext HTTP",
            severity: "high",
            file: relFile,
            line: lineOf(lines, server.url),
            summary: `Server "${server.name}" connects to ${redactUrl(server.url)} without TLS.`,
            description:
              "Tool definitions, tool results, and any credentials in headers travel unencrypted. An on-path attacker can read the traffic or swap in malicious tool definitions (an MCP man-in-the-middle is a full agent hijack).",
            recommendation: "Use https:// for all non-localhost MCP servers.",
            confidence: evidenceConfidence("proven"),
            evidence: "proven",
          });
        }
      }
    }
  }

  return findings;
}
