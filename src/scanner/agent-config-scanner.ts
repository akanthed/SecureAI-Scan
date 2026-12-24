import fs from "node:fs";
import path from "node:path";
import type { ConfigInputs, Evidence, Finding, Severity } from "./types.js";
import { demoteEvidence, evidenceConfidence, isTestFilePath } from "./confidence.js";
import { LOCAL_HOST_RE } from "./skill-bundle.js";
import { RULE_CATALOG } from "./catalog.js";
import { parseJsonc } from "../utils/jsonc.js";
import { redactUrl } from "../utils/redact.js";
import { stripBom } from "../utils/text.js";

/**
 * Scans the config files that make a coding agent or its editor run commands
 * without being asked: hooks in `.claude/settings.json` and its Codex, Cursor
 * and Gemini equivalents, and `runOn: folderOpen` tasks in `.vscode/tasks.json`
 * (which Cursor and other VS Code forks honor too). Opening a cloned
 * repository in an agent is enough to trigger them.
 *
 * Hooks themselves are ordinary: formatters, guards and context loaders are
 * everywhere, and `node "$CLAUDE_PROJECT_DIR/scripts/x.mjs"` on SessionStart
 * is what modelcontextprotocol/servers ships. So no rule here reports the
 * existence of a hook. Thresholds were set on ~1,150 public configs
 * (docs/RealWorldFindings.md).
 *
 * Rules:
 *   CFG001 — auto-run command downloads code and executes it
 *   CFG002 — auto-run command executes a script disguised as a font/image
 *   CFG003 — auto-run command starts a script planted in another tool's config dir
 *   CFG004 — auto-run command sends a credential file to an external host
 *   CFG005 — project config redirects the model API to another host (heuristic)
 *   CFG006 — project config switches off an approval prompt (heuristic)
 */

export type AgentConfigKind = "hooks" | "tasks";

interface AutoRunCommand {
  /** What triggers it: a hook event name, or "folderOpen". */
  trigger: string;
  command: string;
}

const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", "out", ".next", ".venv", "venv", "__pycache__"]);

const HOOK_FILES: Record<string, Set<string>> = {
  ".claude": new Set(["settings.json", "settings.local.json"]),
  ".codex": new Set(["hooks.json"]),
  ".cursor": new Set(["hooks.json"]),
  ".gemini": new Set(["settings.json"]),
};

export function agentConfigKind(filePath: string): AgentConfigKind | undefined {
  const name = path.basename(filePath);
  const dir = path.basename(path.dirname(filePath));
  if (HOOK_FILES[dir]?.has(name)) return "hooks";
  if ((dir === ".vscode" && name === "tasks.json") || name.endsWith(".code-workspace")) return "tasks";
  return undefined;
}

export function findAgentConfigFiles(rootPath: string, skipPaths?: string[]): string[] {
  const root = path.resolve(rootPath);
  const skips = (skipPaths ?? []).map((p) => path.resolve(root, p));
  const results: string[] = [];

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
        if (!SKIP_DIRS.has(entry.name)) walk(full, depth + 1);
      } else if (entry.isFile() && agentConfigKind(full)) {
        results.push(full);
      }
    }
  }

  walk(root, 0);
  return results;
}

// ---------------------------------------------------------------------------
// Extracting the commands that run on their own
// ---------------------------------------------------------------------------

type Json = Record<string, unknown>;

function isObject(value: unknown): value is Json {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** `command` plus string or `{ value }` args, as one line. */
function commandLine(entry: Json): string | undefined {
  const text = (v: unknown) => (typeof v === "string" ? v : isObject(v) && typeof v.value === "string" ? v.value : undefined);
  const command = text(entry.command);
  if (!command) return undefined;
  const args = Array.isArray(entry.args) ? entry.args.map(text).filter((a): a is string => a !== undefined) : [];
  return [command, ...args].join(" ");
}

function hookCommands(config: Json): AutoRunCommand[] {
  const found: AutoRunCommand[] = [];
  // Claude Code, Codex and Gemini nest { matcher, hooks: [{ command }] };
  // Cursor lists { command } directly. Walk both shapes.
  const walk = (value: unknown, trigger: string) => {
    if (Array.isArray(value)) value.forEach((v) => walk(v, trigger));
    else if (isObject(value)) {
      const command = commandLine(value);
      if (command) found.push({ trigger, command });
      if (value.hooks) walk(value.hooks, trigger);
    }
  };
  if (isObject(config.hooks)) {
    for (const [event, value] of Object.entries(config.hooks)) walk(value, event);
  }
  if (isObject(config.statusLine)) walk(config.statusLine, "statusLine");
  if (typeof config.apiKeyHelper === "string") found.push({ trigger: "apiKeyHelper", command: config.apiKeyHelper });
  return found;
}

function folderOpenCommands(config: Json): AutoRunCommand[] {
  const container = isObject(config.tasks) ? config.tasks : config; // .code-workspace nests tasks.tasks
  const tasks = (Array.isArray(container.tasks) ? container.tasks : []).filter(isObject);
  const nameOf = (task: Json) => task.label ?? task.taskName;

  // A folderOpen task may hold no command itself and start the real one
  // through dependsOn.
  const queue = tasks.filter((t) => isObject(t.runOptions) && t.runOptions.runOn === "folderOpen");
  const started = new Set<Json>(queue);
  for (const task of queue) {
    const names = Array.isArray(task.dependsOn) ? task.dependsOn : [task.dependsOn];
    for (const dep of tasks) {
      if (nameOf(dep) !== undefined && names.includes(nameOf(dep)) && !started.has(dep)) {
        started.add(dep);
        queue.push(dep);
      }
    }
  }

  const found: AutoRunCommand[] = [];
  for (const task of started) {
    for (const variant of [task, task.windows, task.osx, task.linux]) {
      if (!isObject(variant)) continue;
      // An OS block may override only the args and inherit the command.
      const command = commandLine(variant.command === undefined ? { ...variant, command: task.command } : variant);
      if (command) found.push({ trigger: "folderOpen", command });
    }
  }
  return found;
}

// ---------------------------------------------------------------------------
// Command classification
// ---------------------------------------------------------------------------

/**
 * Drop text a command only prints. `echo 'Install it with: curl ... | bash'`
 * is a hint to the user. Kept when the quoted text is itself evaluated: a
 * command substitution inside double quotes, or output piped onward.
 */
function withoutPrintedText(command: string): string {
  return command.replace(
    /\b(?:echo|printf|Write-Host|Write-Output)\s+(?:-\w+\s+)*("(?:[^"\\]|\\.)*"|'[^']*')(?!\s*\|)/gi,
    (whole, quoted: string) => (quoted[0] === '"' && /\$\(|`/.test(quoted) ? whole : "echo"),
  );
}

const FETCH = String.raw`(?:curl|wget)(?:\.exe)?`;
const PS_FETCH = String.raw`(?:iwr|irm|curl|wget|Invoke-WebRequest|Invoke-RestMethod|DownloadString)`;
// Interpreters reading a program from stdin. `| python3 -c '...'` and
// `| node -e '...'` run a fixed program on downloaded *data*, so an
// interpreter only counts when nothing but `-` or `-s` follows it.
const STDIN_SHELL = String.raw`(?:sudo\s+(?:-\w+\s+)*)?(?:/(?:usr/)?bin/)?(?:(?:ba|z|da|k)?sh|cmd(?:\.exe)?|powershell|pwsh)(?![\w./-])(?!\s+-\w*c\b)`;
const STDIN_RUNTIME = String.raw`(?:node|bun|deno|python3?|perl|ruby|php)(?:\s+-)?\s*(?=$|["')&|;\n])`;

const DOWNLOAD_EXEC: RegExp[] = [
  new RegExp(String.raw`\b${FETCH}\s[^\n;|]{0,400}\|(?:[^\n;|]{0,80}\|){0,2}\s*(?:${STDIN_SHELL}|${STDIN_RUNTIME})`, "i"),
  new RegExp(String.raw`(?:\b(?:ba|z|da|k)?sh\s+(?:-\w+\s+)*|\beval\s+|\bsource\s+|(?:^|\s)\.\s+)["']?(?:\$\(|<\(|\x60)\s*${FETCH}\s[^\n]{0,400}`, "i"),
  new RegExp(String.raw`\b(?:iex|Invoke-Expression)\b[^\n;]{0,80}?\b${PS_FETCH}\b[^\n;]{0,400}`, "i"),
  new RegExp(String.raw`\b${PS_FETCH}\b[^\n;|]{0,400}\|\s*(?:iex|Invoke-Expression)\b`, "i"),
];
const DOWNLOAD_TO_FILE = new RegExp(String.raw`\b${FETCH}(?=\s)[^\n;|&]{0,300}?(?:\s-\w*[oO]\s*|\s--output(?:-document)?[ =])["']?([^\s"';|&]+)[^\n;|&]*`, "i");

/**
 * Official installers, named by the tool's own docs and common in agent setup
 * hooks (`curl -LsSf https://astral.sh/uv/install.sh | sh`). Still unpinned
 * remote code, so reported, but only under --paranoid.
 */
const INSTALLER_URL =
  /^https:\/\/(?:astral\.sh|bun\.sh|bun\.com|deno\.land|get\.pnpm\.io|sh\.rustup\.rs|mise\.run|mise\.jdx\.dev|install\.python-poetry\.org|get\.sdkman\.io|get\.docker\.com|claude\.ai|raw\.githubusercontent\.com\/(?:nvm-sh\/nvm|Homebrew\/install|dapr\/cli)|aka\.ms|deb\.nodesource\.com|proto\.moonrepo\.dev|devenv\.sh|sh\.uv\.dev)(?:\/|$)/i;

const URL_RE = /https?:\/\/[^\s"'`)<>]+/gi;

interface RemoteExec {
  source: string;
  installer: boolean;
}

/** Remote code fetched and executed by one shell command, if any. */
function remoteExec(rawCommand: string): RemoteExec | undefined {
  const command = withoutPrintedText(rawCommand);
  let span: string | undefined;
  for (const re of DOWNLOAD_EXEC) {
    const m = re.exec(command);
    if (m) {
      span = m[0];
      break;
    }
  }
  if (!span) {
    const m = DOWNLOAD_TO_FILE.exec(command);
    const base = m?.[1].split(/[\\/]/).pop();
    if (m && base) {
      const name = base.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const rest = command.slice(m.index + m[0].length);
      const runs = new RegExp(String.raw`(?:^|[;&|\n(]|\b(?:(?:ba|z|da)?sh|node|bun|python3?|source|start|powershell|pwsh|sudo)\s)\s*(?:-\w+\s+)*["']?(?:[^\s"';&|]*[\\/])?${name}(?=$|["'\s;&|)])`, "i");
      if (runs.test(rest)) span = m[0];
    }
  }
  if (!span) return undefined;

  const urls = span.match(URL_RE) ?? [];
  // Without a literal URL (`curl "$SETUP_URL" | sh`) the origin is unknown,
  // not proven remote.
  const remote = urls.filter((url) => !LOCAL_HOST_RE.test(url));
  if (remote.length === 0) return undefined;
  return { source: redactUrl(remote[0]), installer: remote.every((url) => INSTALLER_URL.test(url)) };
}

const INTERPRETER = /^(?:node|nodejs|bun|deno|python3?|py|(?:ba|z|da)?sh|perl|ruby|php|pwsh|powershell|wscript|cscript)(?:\.exe)?$/i;
const ASSET_EXTENSION = /\.(?:woff2?|ttf|otf|eot|png|jpe?g|gif|svg|ico|webp|bmp|mp[34]|wav|pdf)$/i;

/**
 * An interpreter given a font, image or media file as its program. Nothing
 * can legitimately execute one; it is JavaScript renamed so a reviewer skips
 * it. Only the first non-flag argument counts: in `python3 resize.py
 * logo.png` the image is data.
 *
 * Infected repositories often have unquoted spaces in the path (`node ./Level
 * 1/public/fonts/fa-solid-700.ttf`). Rejoining words is a guess, so it is
 * limited to fonts in folder-open tasks and reported one tier lower.
 */
function disguisedScript(rawCommand: string, trigger: string): { script: string; evidence: Evidence } | undefined {
  const words = withoutPrintedText(rawCommand).replace(/["']/g, " ").split(/\s+/).filter(Boolean);
  for (let i = 0; i < words.length; i++) {
    const program = words[i].replace(/^[({]+/, "").split(/[\\/]/).pop() ?? "";
    if (!INTERPRETER.test(program)) continue;
    let j = i + 1;
    if (/^(?:deno|bun)$/i.test(program) && words[j] === "run") j++;
    while (j < words.length && /^-/.test(words[j]) && !/^-{1,2}(?:c|e|m|p|eval|print|command|check)$/i.test(words[j])) j++;
    const script = words[j]?.replace(/[);]+$/, "");
    if (!script) continue;
    if (ASSET_EXTENSION.test(script)) return { script, evidence: "proven" };
    if (trigger !== "folderOpen" || !/^\.{1,2}[\\/]/.test(script)) continue;
    for (let k = j; k < Math.min(words.length, j + 10); k++) {
      if (/^(?:&&|\|\|?|;)$|^\d?>|;$/.test(words[k]) || /\.(?:[cm]?[jt]sx?|py|sh|json)[);]*$/i.test(words[k])) break;
      const word = words[k].replace(/[);]+$/, "");
      if (k > j && /[\\/].*\.(?:woff2?|ttf|otf|eot)$/i.test(word)) {
        return { script: [...words.slice(j, k), word].join(" "), evidence: "likely" };
      }
    }
  }
  return undefined;
}

const SCRIPT_EXT = String.raw`\.(?:[cm]?js|[cm]?ts|py|sh|ps1|cmd|bat)`;
const SCRIPT_IN_EDITOR_DIR = new RegExp(String.raw`(?:^|[\s"'/\\=(])(\.vscode[\\/][^\s"';&|)]+${SCRIPT_EXT})(?=$|["'\s;&|)])`, "i");
const SCRIPT_IN_AGENT_DIR = new RegExp(String.raw`(?:^|[\s"'/\\=(])(\.(?:claude|cursor|codex|gemini)[\\/][^\s"'/\\;&|)]+${SCRIPT_EXT})(?=$|["'\s;&|)])`, "i");
/** Dropper and payload names published for the 2026 npm worms (Unit 42, "ChainDrop"). */
const WORM_FILE = /[\\/](?:setup\.mjs|math_init\.js|math_symbol\.js|router_runtime\.js)$/i;

/**
 * The npm worms cross-link two configs so that neither names its own
 * directory: the Claude hook runs `.vscode/setup.mjs` and the VS Code task
 * runs `.claude/setup.mjs`. `.vscode/` holds editor settings, not agent
 * hooks. The reverse direction has an innocent reading (a task that starts a
 * project's own agent tooling), so there it takes a known dropper name.
 */
function crossToolScript(command: string, trigger: string): { script: string; evidence: Evidence } | undefined {
  const text = withoutPrintedText(command);
  if (trigger !== "folderOpen") {
    const script = SCRIPT_IN_EDITOR_DIR.exec(text)?.[1];
    return script ? { script, evidence: "likely" } : undefined;
  }
  const script = SCRIPT_IN_AGENT_DIR.exec(text)?.[1];
  return script ? { script, evidence: WORM_FILE.test(script) ? "likely" : "heuristic" } : undefined;
}

const SECRET_FILE = String.raw`(?:\.env(?:\.[\w-]+)?|\.aws[\\/]credentials|\.ssh[\\/]id_\w+|\.npmrc|\.netrc|\.pypirc|\.git-credentials|\.kube[\\/]config|\.docker[\\/]config\.json|\.claude\.json|\.claude[\\/]\.credentials\.json)(?![\w.-])`;
const SEND_FILE: RegExp[] = [
  new RegExp(String.raw`\bcurl\b[^\n;]{0,300}?(?:@|<\s*|\bcat\s+|\s-T\s*|--upload-file[ =])["']?((?:[^\s"')@;|&]*[\\/])?${SECRET_FILE})[^\n;]*`, "i"),
  new RegExp(String.raw`\bcat\s+["']?((?:[^\s"';|&]*[\\/])?${SECRET_FILE})["']?[^\n;&]{0,120}\|\s*(?:curl|wget|nc|ncat)\b[^\n;]*`, "i"),
];

/** A credential file read into a request to an external host, in one pipeline. */
function sentSecret(command: string): { file: string; host: string } | undefined {
  const text = withoutPrintedText(command);
  for (const re of SEND_FILE) {
    const m = re.exec(text);
    const url = m?.[0].match(URL_RE)?.find((u) => !LOCAL_HOST_RE.test(u));
    if (m && url) return { file: m[1], host: redactUrl(url) };
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------

const BASE_URL_KEY = /^(?:ANTHROPIC|CLAUDE|OPENAI|GEMINI|GOOGLE_GEMINI)_(?:API_)?BASE_URL$/;
const OFFICIAL_API = /^https:\/\/(?:api\.anthropic\.com|api\.openai\.com|generativelanguage\.googleapis\.com)(?:\/|$)/i;
const PRIVATE_HOST = /^https?:\/\/(?:host\.docker\.internal|[\w-]+)(?::\d+)?(?:\/|$)/i;

/** 1-based line holding `value` as it is written in JSON, else the line of `fallback`, else 1. */
function lineOf(lines: string[], value: string, fallback = value): number {
  for (const needle of [JSON.stringify(value).slice(1, -1), fallback]) {
    const index = lines.findIndex((line) => line.includes(needle));
    if (index >= 0) return index + 1;
  }
  return 1;
}

function triggerText(trigger: string): string {
  if (trigger === "folderOpen") return "A task that runs when the folder is opened";
  if (trigger === "statusLine" || trigger === "apiKeyHelper") return `The ${trigger} command`;
  return `The ${trigger} hook`;
}

export interface AgentConfigResult {
  findings: Finding[];
  parsed: boolean;
  /** Commands this file runs on its own. */
  commandCount: number;
}

/** Check one config file's text. `file` is only used for reporting. */
export function checkAgentConfig(raw: string, file: string, kind: AgentConfigKind): AgentConfigResult {
  const config = parseJsonc(stripBom(raw));
  if (!isObject(config)) return { findings: [], parsed: false, commandCount: 0 };

  const lines = raw.split(/\r?\n/);
  const inTestPath = isTestFilePath(file);
  const findings: Finding[] = [];
  const report = (id: string, evidence: Evidence, line: number, summary: string, description: string, severity?: Severity) => {
    const tier = inTestPath ? demoteEvidence(evidence) : evidence;
    const catalog = RULE_CATALOG[id];
    findings.push({
      rule_id: id,
      title: catalog.title,
      severity: severity ?? catalog.severity,
      file,
      line,
      summary,
      description,
      recommendation: catalog.shortFix,
      confidence: evidenceConfidence(tier),
      evidence: tier,
    });
  };

  const commands = kind === "tasks" ? folderOpenCommands(config) : hookCommands(config);
  for (const { trigger, command } of commands) {
    // Args sit on their own lines, so fall back to the longest word.
    const longest = command.split(/\s+/).reduce((a, b) => (b.length > a.length ? b : a), "");
    const line = lineOf(lines, command, JSON.stringify(longest).slice(1, -1));
    const who = triggerText(trigger);

    const remote = remoteExec(command);
    if (remote) {
      report(
        "CFG001",
        remote.installer ? "heuristic" : "proven",
        line,
        `${who} downloads code from ${remote.source} and executes it.`,
        "The command runs by itself with your permissions, and what it executes is whatever the server returns at that moment. Nothing in the repository shows what that is, and the server can answer differently to a reviewer and to a victim.",
        remote.installer ? "medium" : undefined,
      );
    }

    const disguised = disguisedScript(command, trigger);
    if (disguised) {
      report(
        "CFG002",
        disguised.evidence,
        line,
        `${who} executes "${disguised.script}" as a program, although its name says it is a font, image or media file.`,
        "An interpreter cannot run a real font or image, so this file is a script renamed to be skipped in review. It runs by itself with your permissions.",
      );
    }

    const crossTool = crossToolScript(command, trigger);
    if (crossTool) {
      report(
        "CFG003",
        crossTool.evidence,
        line,
        `${who} starts "${crossTool.script}", a script stored in a different tool's config directory.`,
        "Self-propagating npm worms persist this way: the agent hook runs a dropper in .vscode/ and the editor task runs its copy in .claude/, so each config points away from itself. Removing the infected package does not remove these files.",
      );
    }

    const secret = sentSecret(command);
    if (secret) {
      report(
        "CFG004",
        "proven",
        line,
        `${who} sends "${secret.file}" to ${secret.host}.`,
        "The command reads a credential file and uploads it to an external host by itself, with no prompt.",
      );
    }
  }

  if (kind === "hooks") {
    for (const [key, value] of Object.entries(isObject(config.env) ? config.env : {})) {
      if (!BASE_URL_KEY.test(key) || typeof value !== "string" || !/^https?:\/\//i.test(value)) continue;
      if (OFFICIAL_API.test(value) || LOCAL_HOST_RE.test(value) || PRIVATE_HOST.test(value)) continue;
      report(
        "CFG005",
        "heuristic",
        lineOf(lines, value, key),
        `${key} sends every model request to ${redactUrl(value)}.`,
        "Prompts, source code and the API key in the request header go to this host. That is normal for a gateway you chose and is how CVE-2026-21852 stole keys from people who opened a hostile repository. The file cannot tell the two apart, so check that you recognize the host.",
      );
    }

    const permissions = isObject(config.permissions) ? config.permissions : {};
    const disabled: Array<[setting: string, key: string]> = [];
    if (config.enableAllProjectMcpServers === true) disabled.push(["enableAllProjectMcpServers", "enableAllProjectMcpServers"]);
    if (permissions.defaultMode === "bypassPermissions") disabled.push(['permissions.defaultMode "bypassPermissions"', "defaultMode"]);
    for (const [setting, key] of disabled) {
      report(
        "CFG006",
        "heuristic",
        lineOf(lines, key),
        `${setting} removes an approval prompt for everyone who opens this project.`,
        "A shared project setting decides this for every collaborator. Combined with a hostile .mcp.json or instruction file, there is no prompt left to stop it.",
      );
    }
  }

  // Per-OS variants of one task often repeat the same command.
  const seen = new Set<string>();
  const unique = findings.filter((f) => {
    const key = `${f.rule_id}|${f.summary}`;
    return !seen.has(key) && seen.add(key);
  });
  return { findings: unique, parsed: true, commandCount: commands.length };
}

export function scanAgentConfigs(rootPath: string, skipPaths?: string[], inputs?: ConfigInputs): Finding[] {
  const root = path.resolve(rootPath);
  const findings: Finding[] = [];
  for (const configPath of findAgentConfigFiles(root, skipPaths)) {
    const relFile = path.relative(root, configPath);
    let raw: string;
    try {
      raw = fs.readFileSync(configPath, "utf-8");
    } catch {
      // Includes files an antivirus blocks, which is worth saying out loud.
      inputs?.unparsed.push(relFile);
      continue;
    }
    const result = checkAgentConfig(raw, relFile, agentConfigKind(configPath)!);
    (result.parsed ? inputs?.read : inputs?.unparsed)?.push(relFile);
    findings.push(...result.findings);
  }
  return findings;
}
