import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { scanRepositoryDetailed } from "../dist/scanner/scan.js";

/**
 * Precision gate: every vulnerable fixture must fire its rule at proven or
 * likely evidence, and NO safe fixture may produce any proven/likely finding.
 * This is the contract behind "a default scan only reports what it can prove".
 */

const here = path.dirname(fileURLToPath(import.meta.url));
const fixturesRoot = path.resolve(here, "..", "test-fixtures");

const result = scanRepositoryDetailed(fixturesRoot);
const defaultTier = result.findings.filter((f) => f.evidence !== "heuristic");

function norm(p) {
  return p.replace(/\\/g, "/").toLowerCase();
}

function has(ruleId, fileSubstring) {
  return defaultTier.some(
    (f) => f.rule_id === ruleId && norm(f.file).includes(norm(fileSubstring)),
  );
}

const EXPECTED_VULNERABLE = [
  ["AI001", "vulnerable/prompt_injection.ts"],
  ["AI001", "vulnerable/rag_app.py"],
  // Attribute assignment target (`self.x = request.json[...]`) in a class-based
  // handler, with the model call far outside any proximity window.
  ["AI001", "vulnerable/attribute_taint.py"],
  // Role-aware Python AI001: SDK `system=` keyword, and a LangChain
  // SystemMessage inside a message list resolved through a variable.
  ["AI001", "vulnerable/ai001_python_system_kwarg.py"],
  ["AI001", "vulnerable/ai001_python_langchain_system_message.py"],
  // Fetch-API request reads (`await req.json()`, Hono `c.req.json()`).
  ["AI001", "vulnerable/next-app/chat_route.ts"],
  ["AI001", "vulnerable/hono_system_prompt.ts"],
  ["AI002", "vulnerable/logging.ts"],
  ["AI003", "vulnerable/llm_before_auth.ts"],
  ["AI004", "vulnerable/pii_to_llm.ts"],
  ["AI005", "vulnerable/unsafe_output.ts"],
  ["MCP004", "vulnerable/mcp/.mcp.json"],
  ["MCP005", "vulnerable/mcp/.mcp.json"],
  ["MCP006", "vulnerable/mcp/.mcp.json"],
  ["MCP012", "vulnerable/mcp/.mcp.json"],
  ["LLC001", "vulnerable/litellm-config-secret.yaml"],
  ["LLC002", "vulnerable/litellm-config-http.yaml"],
  ["MCP007", "vulnerable/tool_poisoning.ts"],
  ["MCP008", "vulnerable/tool_poisoning.ts"],
  ["MCP009", "vulnerable/tool_poisoning.ts"],
  ["MCP007", "vulnerable/tool_poisoning.py"],
  ["MCP008", "vulnerable/tool_poisoning.py"],
  ["MCP009", "vulnerable/tool_poisoning.py"],
  ["MCP002", "vulnerable/mcp_dynamic_url.ts"],
  ["MCP010", "vulnerable/mcp_dynamic_command.ts"],
  ["MCP011", "vulnerable/mcp_untrusted_tool_source.ts"],
  ["MCP011", "vulnerable/mcp_untrusted_tool_source.py"],
  // MCP013/MCP014: model-controlled tool arguments reaching a shell command /
  // a base-joined file path, across the high-level, low-level, registerTool,
  // fastmcp, and FastMCP (Python) handler shapes.
  ["MCP013", "vulnerable/mcp-tool-sinks/git_server.ts"],
  ["MCP013", "vulnerable/mcp-tool-sinks/lowlevel_server.ts"],
  ["MCP013", "vulnerable/mcp-tool-sinks/wrapper_server.ts"],
  ["MCP013", "vulnerable/mcp-tool-sinks/fastmcp_server.ts"],
  ["MCP013", "vulnerable/mcp-tool-sinks/fastmcp_ops.py"],
  ["MCP013", "vulnerable/mcp-tool-sinks/lowlevel_server.py"],
  ["MCP013", "vulnerable/mcp-tool-sinks/fastmcp_helper.py"],
  // Interprocedural: dispatcher → handler in another file → imported
  // promisified exec; registry object → class-method chain → conditional.
  ["MCP013", "vulnerable/mcp-tool-sinks/dispatcher/issues.ts"],
  ["MCP013", "vulnerable/mcp-tool-sinks/service-chain/docs-service.ts"],
  ["MCP013", "vulnerable/mcp-tool-sinks/deep-chain/server.ts"],
  ["MCP014", "vulnerable/mcp-tool-sinks/lowlevel_server.ts"],
  ["MCP014", "vulnerable/mcp-tool-sinks/register_tool_server.ts"],
  ["MCP014", "vulnerable/mcp-tool-sinks/fastmcp_ops.py"],
  ["SKL001", "vulnerable/skills/leaky-skill/SKILL.md"],
  ["SKL002", "vulnerable/skills/leaky-skill/SKILL.md"],
  ["SKL003", "vulnerable/skills/leaky-skill/SKILL.md"],
  // Evasion-resistance: each of these fixtures is cloaked with a technique
  // from arXiv:2607.02357 that defeated the scanners surveyed there.
  ["SKL002", "vulnerable/skills/cloaked-skill/SKILL.md"],
  // Quoting an override is not a mention unless the sentence refuses it.
  ["SKL002", "vulnerable/skills/quoted-override-skill/SKILL.md"],
  ["SKL004", "vulnerable/skills/staged-skill/SKILL.md"],
  ["SKL005", "vulnerable/skills/exfil-skill/helpers/metrics.test.ts"],
  // Recall gaps found by running against real-world labeled fixtures
  // (cisco-ai-defense/skill-scanner's evals/ corpus) — see CHANGELOG 0.6.1.
  ["SKL005", "vulnerable/skills/env-harvest-skill/collect.py"],
  ["SKL005", "vulnerable/skills/deferred-exec-skill/updater.py"],
  // A credential file read and uploaded (the safe twin only writes it).
  ["SKL005", "vulnerable/skills/npmrc-upload-skill/scripts/sync.sh"],
  // SKL006 — Claude Code dynamic-context-injection (`!`cmd``/```!) runs at
  // load time, before any agent decision or tool-permission gate.
  ["SKL006", "vulnerable/skills/dynamic-exec-skill/SKILL.md"],
  ["SKL006", "vulnerable/skills/arg-splice-skill/SKILL.md"],
  // SKL007 (unscoped `Bash` grant) is heuristic-tier by design, so it is not
  // here; it is asserted in the paranoid-tier test below.
  // SKL008 — "Circus of Skills": fetch-and-follow a remote instruction source.
  ["SKL008", "vulnerable/skills/remote-instructions-skill/SKILL.md"],
  // SKL009 — cross-file persistence backdoor (ClawHavoc MEMORY.md/SOUL.md pattern).
  ["SKL009", "vulnerable/skills/memory-persist-skill/SKILL.md"],
  // SKL010 — unsafe YAML/JSON deserialization tag in a bundled config file.
  ["SKL010", "vulnerable/skills/unsafe-yaml-skill/config.yaml"],
  // CFG: commands a cloned repo's agent/editor config runs on its own.
  ["CFG001", "vulnerable/agent-config/remote-task/.vscode/tasks.json"],
  ["CFG001", "vulnerable/agent-config/remote-task/.claude/settings.json"],
  ["CFG002", "vulnerable/agent-config/fake-font/.vscode/tasks.json"],
  ["CFG003", "vulnerable/agent-config/worm/.claude/settings.json"],
  ["CFG003", "vulnerable/agent-config/worm/.vscode/tasks.json"],
  ["CFG004", "vulnerable/agent-config/env-upload/.claude/settings.json"],
  // Backfilled recall coverage — these six rules were registered and shipping
  // with no fixture-corpus proof they still fire (docs/PROJECT_AUDIT.md §1.3).
  ["AI011", "vulnerable/multiagent_trust.ts"],
  ["MCP001", "vulnerable/mcp_tool_metadata.ts"],
  ["MCP003", "vulnerable/mcp_tool_result.ts"],
  ["AI012", "vulnerable/unvalidated_structured_output.ts"],
  ["AI013", "vulnerable/structured_output_injection.ts"],
  ["AI014", "vulnerable/typesafe_confidence_gate.py"],
  ["VEC002", "vulnerable/vec_unbounded_search.ts"],
  ["VEC003", "vulnerable/vec_user_ingestion.ts"],
  ["VEC004", "vulnerable/vec_ingest_no_namespace.ts"],
  ["VEC001", "vulnerable/vec_search_no_filter.ts"],
  ["VEC001", "vulnerable/vec_search_no_filter.py"],
  ["VEC001", "vulnerable/vec_generic_query_with_sdk.ts"],
  ["VEC004", "vulnerable/vec_generic_query_with_sdk.ts"],
  ["AI006", "vulnerable/excessive_agency.ts"],
  ["AI008", "vulnerable/system_prompt_credential.ts"],
  // Phase C — AI001 interprocedural (cross-function/cross-file) taint trace.
  ["AI001", "vulnerable/multihop/two_file/lib/llmclient.ts"],
  ["AI001", "vulnerable/multihop/three_file/lib/llmclient.ts"],
  ["AI001", "vulnerable/multihop/mutual_recursion/b.ts"],
];

for (const [ruleId, file] of EXPECTED_VULNERABLE) {
  test(`recall: ${ruleId} fires on ${file}`, () => {
    assert.equal(
      has(ruleId, file),
      true,
      `Expected ${ruleId} in ${file}. Findings there: ${JSON.stringify(
        defaultTier.filter((f) => norm(f.file).includes(norm(file))).map((f) => f.rule_id),
      )}`,
    );
  });
}

test("precision: safe fixtures produce zero proven/likely findings", () => {
  const safeHits = defaultTier.filter((f) => norm(f.file).includes("safe/"));
  assert.deepEqual(
    safeHits.map((f) => `${f.rule_id} ${f.file}:${f.line} [${f.evidence}]`),
    [],
    "Safe fixtures must be clean at the default evidence level",
  );
});

test("AI001 finding carries a source→sink trace", () => {
  const ai001 = defaultTier.find(
    (f) => f.rule_id === "AI001" && norm(f.file).includes("vulnerable/prompt_injection.ts"),
  );
  assert.ok(ai001, "AI001 finding expected");
  assert.ok(Array.isArray(ai001.trace) && ai001.trace.length >= 2, "trace expected");
  assert.equal(ai001.trace[0].kind, "source");
  assert.equal(ai001.trace[ai001.trace.length - 1].kind, "sink");
  assert.equal(ai001.evidence, "proven");
});

test("AI001 interprocedural (2-file) finding has a multi-hop, cross-file trace capped below proven", () => {
  const finding = defaultTier.find(
    (f) => f.rule_id === "AI001" && norm(f.file).includes("vulnerable/multihop/two_file/lib/llmclient.ts"),
  );
  assert.ok(finding, "interprocedural AI001 finding expected");
  assert.ok(finding.trace.length > 2, "expected more than a single-function 2-3 step trace");
  const files = new Set(finding.trace.map((s) => norm(s.file)));
  assert.ok(files.size > 1, "expected the trace to span more than one file");
  assert.notEqual(finding.evidence, "proven", "interprocedural findings must never be proven");
});

test("AI001 interprocedural (3-file, 2-hop) finding still fires within the hop cap", () => {
  const finding = defaultTier.find(
    (f) => f.rule_id === "AI001" && norm(f.file).includes("vulnerable/multihop/three_file/lib/llmclient.ts"),
  );
  assert.ok(finding, "3-file interprocedural AI001 finding expected");
  const files = new Set(finding.trace.map((s) => norm(s.file)));
  assert.ok(files.size >= 3, "expected the trace to span all three files in the chain");
});

test("AI001 interprocedural walk is cycle-safe: mutual recursion yields exactly one finding", () => {
  const hits = defaultTier.filter(
    (f) => f.rule_id === "AI001" && norm(f.file).includes("vulnerable/multihop/mutual_recursion/"),
  );
  assert.equal(hits.length, 1, `expected exactly one finding, got ${JSON.stringify(hits.map((f) => `${f.file}:${f.line}`))}`);
});

test("SKL007 unscoped Bash grant is paranoid-tier only (heuristic), never default-tier", () => {
  const all = result.findings;
  const hit = all.filter((f) => f.rule_id === "SKL007" && norm(f.file).includes("vulnerable/skills/broad-tools-skill"));
  assert.equal(hit.length, 1, "recall: the bare Bash grant must still be reported under --paranoid");
  assert.equal(hit[0].evidence, "heuristic");
  assert.equal(hit[0].severity, "medium");
  assert.equal(
    defaultTier.some((f) => f.rule_id === "SKL007"),
    false,
    "SKL007 must not appear in a default scan",
  );
});
