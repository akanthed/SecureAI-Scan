import { ts } from "ts-morph";

/**
 * Parse JSON that may carry comments and trailing commas, which VS Code,
 * Cursor and Claude Code all accept in their config files. Returns undefined
 * instead of throwing. A strict `JSON.parse` on such a file fails, and a
 * swallowed failure is reported to the user as a clean file.
 */
export function parseJsonc(raw: string): unknown {
  try {
    const result = ts.parseConfigFileTextToJson("config.json", raw);
    return result.error ? undefined : result.config;
  } catch {
    return undefined;
  }
}
