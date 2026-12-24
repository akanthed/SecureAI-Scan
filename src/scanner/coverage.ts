import fs from "node:fs";
import path from "node:path";

/**
 * What a scan actually looked at. A report with no findings is only
 * meaningful next to this: "nothing wrong in 40 files" and "nothing here we
 * know how to read" must never print the same green tick.
 */
export interface ScanCoverage {
  /** Inputs that were read and checked, by kind. Kinds with a zero count are omitted. */
  checked: CoverageCount[];
  /** Source files present in the target that no rule reads, by extension. */
  notCovered: CoverageCount[];
  /** Config files that were found but could not be parsed (relative paths). */
  unparsed: string[];
  /** Rules that crashed, so their silence means nothing. */
  failedRules: string[];
}

export interface CoverageCount {
  label: string;
  count: number;
}

/** What `scan` knows how to read, for the message shown when it found none of it. */
export const SUPPORTED_INPUTS =
  "TypeScript/JavaScript, Python, MCP configs, agent hook/task configs, Agent Skills, LiteLLM configs, package.json, requirements.txt";

export function coverageTotal(coverage: ScanCoverage): number {
  return coverage.checked.reduce((sum, entry) => sum + entry.count, 0);
}

export function coverageCounts(entries: Array<[label: string, count: number]>): CoverageCount[] {
  return entries.filter(([, count]) => count > 0).map(([label, count]) => ({ label, count }));
}

// Languages MCP servers and agents are commonly written in, plus the JS/TS
// module extensions createScanProject does not load.
const UNCOVERED_SOURCE = new Set([
  ".mjs", ".cjs", ".mts", ".cts", ".ipynb", ".go", ".rs", ".java", ".kt", ".cs", ".rb", ".php", ".swift",
]);

const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", "out", ".next", ".venv", "venv", "__pycache__"]);

/** Count source files under `rootPath` that no rule reads. */
export function countUncoveredSources(rootPath: string, skipPaths?: string[]): CoverageCount[] {
  const root = path.resolve(rootPath);
  const skips = (skipPaths ?? []).map((p) => path.resolve(root, p));
  const counts = new Map<string, number>();

  function walk(dir: string) {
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
        if (!SKIP_DIRS.has(entry.name)) walk(full);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (UNCOVERED_SOURCE.has(ext)) counts.set(ext, (counts.get(ext) ?? 0) + 1);
      }
    }
  }

  walk(root);
  return [...counts].sort((a, b) => b[1] - a[1]).map(([label, count]) => ({ label, count }));
}
