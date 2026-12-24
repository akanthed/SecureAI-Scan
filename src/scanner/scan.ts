import path from "node:path";
import type { ConfigInputs, Finding, RuleContext } from "./types.js";
import { RULES } from "./rules/index.js";
import { createScanProject } from "./project.js";
import { selectRules } from "./filters.js";
import { scanPythonFiles } from "./python-scanner.js";
import { scanMcpConfigs } from "./mcp-config-scanner.js";
import { scanLiteLlmConfigs } from "./litellm-config-scanner.js";
import { scanSkillFiles } from "./skill-scanner.js";
import { scanAgentConfigs } from "./agent-config-scanner.js";
import { countUncoveredSources, coverageCounts, type ScanCoverage } from "./coverage.js";
import { dependencyManifests } from "./dependency-guard.js";
import type { SourceFile } from "ts-morph";

export interface ScanResult {
  findings: Finding[];
  ignoredFindings: IgnoredFinding[];
  scannedFiles: string[];
  pythonFiles?: string[];
  /** What was read, what was present but not readable by any rule, and what failed. */
  coverage: ScanCoverage;
}

export interface IgnoredFinding {
  finding: Finding;
  reason: string;
  annotationLine: number;
}

export function scanRepositoryDetailed(
  rootPath: string,
  options?: { rules?: string[]; skipPaths?: string[]; blockedRules?: string[] },
): ScanResult {
  const project = createScanProject(rootPath, options?.skipPaths);
  const sourceFiles = project.getSourceFiles();

  const context: RuleContext = {
    project,
    sourceFiles,
    rootPath: path.resolve(rootPath),
  };

  const findings: Finding[] = [];
  const failedRules: string[] = [];
  const activeRules = selectRules(RULES, options?.rules, options?.blockedRules);

  for (const rule of activeRules) {
    try {
      findings.push(...rule.run(context));
    } catch (err) {
      // A crash in one rule (e.g. a ts-morph type-checker failure on an
      // unusual file in a large multi-tsconfig monorepo) must not silently
      // discard every other rule's findings for the whole repository —
      // found scanning BerriAI/litellm, where a single dashboard file
      // crashed AI001 and took the entire scan down with it.
      failedRules.push(rule.id);
      console.error(
        `Warning: rule ${rule.id} failed and was skipped: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  // Python scanning — merged into same findings list
  const pythonResult = scanPythonFiles(rootPath, {
    rules: options?.rules,
    blockedRules: options?.blockedRules,
    skipPaths: options?.skipPaths,
  });
  findings.push(...pythonResult.findings);

  const newInputs = (): ConfigInputs => ({ read: [], unparsed: [] });
  const [mcpInputs, agentInputs, liteLlmInputs, skillInputs] = [newInputs(), newInputs(), newInputs(), newInputs()];

  // MCP client config files (.mcp.json, claude_desktop_config.json, ...)
  const mcpConfigFindings = scanMcpConfigs(rootPath, options?.skipPaths, mcpInputs).filter(
    (f) =>
      (!options?.rules || options.rules.includes(f.rule_id)) &&
      !options?.blockedRules?.includes(f.rule_id),
  );
  findings.push(...mcpConfigFindings);

  // Coding-agent and editor configs that run commands on their own
  // (.claude/settings.json hooks, .vscode/tasks.json folderOpen, ...)
  const agentConfigFindings = scanAgentConfigs(rootPath, options?.skipPaths, agentInputs).filter(
    (f) =>
      (!options?.rules || options.rules.includes(f.rule_id)) &&
      !options?.blockedRules?.includes(f.rule_id),
  );
  findings.push(...agentConfigFindings);

  // LiteLLM proxy config files (config.yaml)
  const liteLlmConfigFindings = scanLiteLlmConfigs(rootPath, options?.skipPaths, liteLlmInputs).filter(
    (f) =>
      (!options?.rules || options.rules.includes(f.rule_id)) &&
      !options?.blockedRules?.includes(f.rule_id),
  );
  findings.push(...liteLlmConfigFindings);

  // Agent Skill files (SKILL.md)
  const skillFindings = scanSkillFiles(rootPath, options?.skipPaths, skillInputs).filter(
    (f) =>
      (!options?.rules || options.rules.includes(f.rule_id)) &&
      !options?.blockedRules?.includes(f.rule_id),
  );
  findings.push(...skillFindings);

  const deduped = dedupeFindings(findings);
  const { activeFindings, ignoredFindings } = applyIgnoreAnnotations(
    sourceFiles,
    deduped,
    context.rootPath,
  );

  return {
    findings: activeFindings,
    ignoredFindings,
    scannedFiles: sourceFiles.map((file) => file.getFilePath()),
    pythonFiles: pythonResult.scannedFiles,
    coverage: {
      checked: coverageCounts([
        ["TS/JS", sourceFiles.length],
        ["Python", pythonResult.scannedFiles.length],
        ["MCP config", mcpInputs.read.length],
        ["agent config", agentInputs.read.length],
        ["Agent Skill", skillInputs.read.length],
        ["LiteLLM config", liteLlmInputs.read.length],
        ["dependency manifest", dependencyManifests(rootPath).length],
      ]),
      notCovered: countUncoveredSources(rootPath, options?.skipPaths),
      unparsed: [...mcpInputs.unparsed, ...agentInputs.unparsed],
      failedRules,
    },
  };
}

export function scanRepository(
  rootPath: string,
  options?: { rules?: string[]; skipPaths?: string[]; blockedRules?: string[] },
): Finding[] {
  return scanRepositoryDetailed(rootPath, options).findings;
}

function dedupeFindings(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  const unique: Finding[] = [];
  for (const finding of findings) {
    const fileKey = normalizeFileKey(finding.file);
    const key = [
      finding.rule_id,
      fileKey,
      finding.line,
      finding.summary,
    ].join("|");
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    unique.push(finding);
  }
  return unique;
}

function normalizeFileKey(filePath: string): string {
  const normalized = filePath.replace(/\\/g, "/").toLowerCase();
  return normalized.replace(/\.(ts|tsx|js|jsx)$/, "");
}

interface IgnoreDirective {
  ruleId: string;
  reason: string;
  line: number;
  consumed: boolean;
}

function applyIgnoreAnnotations(
  sourceFiles: SourceFile[],
  findings: Finding[],
  rootPath: string,
): { activeFindings: Finding[]; ignoredFindings: IgnoredFinding[] } {
  const directivesByFile = parseIgnoreDirectives(sourceFiles, rootPath);
  const activeFindings: Finding[] = [];
  const ignoredFindings: IgnoredFinding[] = [];

  const sortedFindings = [...findings].sort((a, b) => {
    const fileCompare = normalizeFileKey(a.file).localeCompare(normalizeFileKey(b.file));
    if (fileCompare !== 0) {
      return fileCompare;
    }
    return a.line - b.line;
  });

  for (const finding of sortedFindings) {
    const fileKey = normalizeFileKey(finding.file);
    const directives = directivesByFile.get(fileKey) ?? [];
    const match = directives.find(
      (directive) =>
        !directive.consumed &&
        directive.ruleId === finding.rule_id &&
        directive.line < finding.line,
    );

    if (match) {
      match.consumed = true;
      ignoredFindings.push({
        finding,
        reason: match.reason,
        annotationLine: match.line,
      });
      continue;
    }

    activeFindings.push(finding);
  }

  return { activeFindings, ignoredFindings };
}

function parseIgnoreDirectives(
  sourceFiles: SourceFile[],
  rootPath: string,
): Map<string, IgnoreDirective[]> {
  const byFile = new Map<string, IgnoreDirective[]>();
  const pattern = /^\s*\/\/\s*secureai-ignore\s+([A-Za-z0-9_]+)\s*:\s*(.+)\s*$/;

  for (const sourceFile of sourceFiles) {
    const directives: IgnoreDirective[] = [];
    const lines = sourceFile.getFullText().split(/\r?\n/);

    for (let index = 0; index < lines.length; index += 1) {
      const line = lines[index];
      const match = line.match(pattern);
      if (!match) {
        continue;
      }
      const reason = match[2].trim();
      if (reason.length === 0) {
        continue;
      }
      directives.push({
        ruleId: match[1].toUpperCase(),
        reason,
        line: index + 1,
        consumed: false,
      });
    }

    if (directives.length > 0) {
      const relative = path.relative(rootPath, sourceFile.getFilePath());
      byFile.set(normalizeFileKey(relative), directives);
    }
  }

  return byFile;
}
