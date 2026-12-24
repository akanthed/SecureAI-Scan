# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`secureai-scan` (npm) — a static AI/LLM security scanner for TypeScript, JavaScript, and Python. It finds prompt injection, MCP supply-chain risks, RAG poisoning, Agent Skill poisoning, and related OWASP LLM/ASI/MCP Top 10 issues, and proves findings with source→flow→sink dataflow traces rather than keyword matching alone.

## Hard requirements (non-negotiable, apply to every change)

### 1. Zero tolerance for false positives

This is the product's entire value proposition (see the "precision contract" in README.md) — a scanner nobody trusts because it cries wolf is worse than no scanner. Any change to detection logic (a rule file, `tool-poisoning-checks.ts`, `python-scanner.ts`, `confidence.ts`, etc.) must not introduce new false positives, and existing false positives found during work should be fixed, not worked around.

- The internal precision gate (`test-fixtures/safe/` + `test/corpus.test.js`) enforces zero `proven`/`likely` findings on known-safe patterns — this must stay green, and any bug fixed for a false positive gets a permanent fixture there so it can't regress silently.
- That corpus alone is not sufficient — it only proves the scanner behaves on code we wrote to test it. See the regression-scan requirement below for the check that catches what it can't.
- When you find a false positive, fix the root cause (a rule's evidence tier, an unguarded keyword match, a missing `isTestFilePath` demotion, an overly broad name set) rather than special-casing the one input that revealed it.

### 2. Test against real-world repos, not just fixtures, before calling detection work done

For any change that touches detection logic (new rule, edited rule, edited shared matcher), run:

```bash
npm run regression
```

This clones a curated set of real public repos (`scripts/regression-scan.js` — OpenAI/Anthropic/Vercel AI SDKs, official MCP servers and SDK, LlamaIndex) into `.regression-cache/` (gitignored, cached across runs — pass `--fresh` to re-clone, or a repo name to scan just one) and scans each with the built CLI. **It is a gate**: it exits non-zero on any `proven`/`likely` finding whose `repo|rule|file` fingerprint isn't in `test/regression-baseline.json`. Fingerprints omit line numbers so ordinary upstream churn isn't noise. Read every new finding against its source line:

- If it's a real issue in that repo, accept it with `npm run regression -- --update-baseline`.
- If it isn't, it's a bug in a rule. Fix the rule, then add the offending pattern as a new fixture under `test-fixtures/safe/` (with a comment noting which repo/file it came from) so `npm test` locks in the fix permanently.

Baselining a finding you haven't actually read defeats the whole mechanism — the baseline is a record of human review, not a mute button.

This is how several real false-positive classes were found and fixed in this codebase: `token_endpoint`/`tokenType` fields flagged as leaked secrets (AI002 matched "token" as a bare identifier token with no regard for context), example/demo/`ecosystem-tests`-style directories not being recognized as lower-trust paths (`isTestFilePath` only matched a narrow set of literal `/test/`/`/tests/` segments), `chunks` (an extremely common LLM streaming-response variable name) being treated as unambiguous RAG evidence (AI007), narrative/fiction prompt text containing the bare English words "secret"/"token" being flagged as leaked credentials (AI008 did a raw substring search with no requirement that the match look like an actual credential value), and a Python MCP001 check that flagged *any* `description=` field containing phrases like "system prompt" with `proven` evidence regardless of whether the file had anything to do with MCP at all. Consider that class of bug — a keyword/substring match applied without enough surrounding context, given undeservedly high evidence — the default failure mode to watch for.

### 3. Recall/true-positive validation matters as much as precision — and stay scoped to LLM/MCP/RAG

Zero false positives is necessary but not sufficient — a scanner that's quiet by default but also blind is worse, and silence reads as "all clear." When a curated advisory (`DEP003`) claims to gate on a version range, prove it both ways: pin a package to the documented-vulnerable version and confirm it fires, then pin it to the patched version and confirm it clears (`test/dependency-guard.test.js` does this for CVE-2025-6514). This exact exercise caught a real bug — `affectedVersions` was display-only text, never actually compared against the declared version — and, separately, a UTF-8 BOM in `package.json` silently zeroing out `DEP001`–`003` via a swallowed `JSON.parse` error (fixed with `src/utils/text.ts`'s `stripBom`, applied at every JSON-config read site).

That said, **detection scope is fixed to LLM/MCP/RAG-related risks.** When a real incident (e.g. the postmark-mcp backdoor) turns out to be undetectable by any in-scope pattern rule — because the payload is generic-looking business logic with nothing LLM-shaped about it — the correct fix is the offline advisory list (name+version), or an honest documented gap. Do not propose or add general-purpose SAST/secret-scanning heuristics to close a gap like that; a rule broad enough to catch it would fire constantly on ordinary, unrelated code.

### 4. The CLI layer needs its own tests — detection-logic tests don't cover it

Every test file except `test/cli.test.js` calls scanner functions directly, bypassing `src/cli.ts` entirely. A bug in flag wiring (a dropped custom-parser argument, a flag that silently no-ops without a second required flag) has no other test that would catch it — this happened once already (a regrouping edit to `scan`'s options accidentally dropped `-r/--rules`'s parser function; `npm test` stayed green because nothing exercised the built binary). Any change to `src/cli.ts` — new flag, reordered options, changed wiring between flags — needs a corresponding case in `test/cli.test.js`, which runs the real built binary via `execFileSync`, not the underlying functions.

## Commands

```bash
npm run build      # clean + tsc compile to dist/
npm run dev         # build + run dist/index.js
npm test             # build, then run test/run-tests.js (node:test, no separate runner)
npm run regression   # build, then real-world repo scan (see above)
node --test test/corpus.test.js   # run a single test file directly (after building)
```

There is no separate lint script — `tsc` (strict mode, see `tsconfig.json`) is the only static check. Always `npm run build` before running tests: tests import from `dist/`, not `src/`.

### Running the CLI locally

```bash
node dist/index.js scan <path>
node dist/index.js scan . --paranoid --output report.sarif
node dist/index.js explain AI001
node dist/index.js bom .
```

## Architecture

### Three independent scanning surfaces, merged into one output

- **TS/JS**: AST-based via `ts-morph` (`src/scanner/project.ts` builds the `Project`; rules in `src/scanner/rules/*.ts` walk the AST).
- **Python**: AST-based via `tree-sitter` + `tree-sitter-python` (`src/scanner/python-ast.ts` builds one indexed tree per file; `src/scanner/python-scanner.ts` runs the rules). Imports, calls, assignments, attributes, tuple/list targets, decorators, functions, scopes, arguments, dictionary fields, and strings must come from AST nodes — never reconstruct structure with raw-line regex. Regex is allowed only to classify a node's text after syntax establishes what the node is (for example, an injection phrase inside an AST-confirmed tool-description string). LLM receivers are bound from SDK constructor assignment nodes, so renamed clients remain visible. Tree-sitter error recovery is deliberate: a malformed file is scanned, not allowed to abort the repository.
- **Config/content files scanned off disk directly** (not via the ts-morph `Project`): `src/scanner/mcp-config-scanner.ts` (`.mcp.json`, `claude_desktop_config.json`, `.cursor/mcp.json` → `MCP004`–`MCP006`) and `src/scanner/skill-scanner.ts` (Agent Skill bundles → `SKL001`–`SKL005`, reusing the same invisible-Unicode/injection-phrase/cross-reference checks in `tool-poisoning-checks.ts` that the MCP tool-poisoning rules use).
- **Agent and editor configs** (`src/scanner/agent-config-scanner.ts` → `CFG001`–`CFG006`): commands a cloned repo runs on its own, from `.claude`/`.codex`/`.cursor`/`.gemini` hooks and `.vscode/tasks.json` `folderOpen` tasks. Never report a hook for existing: `modelcontextprotocol/servers` ships the same `node <repo script>` shape the worms use. A `*_BASE_URL` override is `heuristic` because gateways are the overwhelmingly common case. Write new test commands with `.example` hosts and avoid copying live malware strings, which antivirus quarantines on contributors' machines.
- **Dependency advisories** (`DEP001`–`DEP003`) run out of `src/scanner/dependency-guard.ts` against two bundled sources: the hand-curated `src/scanner/advisories.ts` (in-the-wild malicious releases) and the generated `src/scanner/advisories-generated.ts` (HIGH/CRITICAL OSV advisories for an LLM/MCP/RAG watchlist, regenerated with `npm run sync-advisories`). DEP003 always runs offline; DEP001/DEP002 (registry lookups, typosquat detection) are opt-in via `--check-dependencies` since they need network access.

`src/scanner/scan.ts` (`scanRepositoryDetailed`) is the entry point that runs all of the above, merges findings, dedupes, and applies `// secureai-ignore RULE_ID: reason` suppression comments.

### Rule shape

Every AST rule lives in `src/scanner/rules/` and exports a `Rule` object (`id`, `title`, `severity`, `run(context)`). New rules must be registered in `src/scanner/rules/index.ts`'s `RULES` array (or the adjacent `CONFIG_RULE_IDS`/`SKILL_RULE_IDS`/`DEPENDENCY_RULE_IDS` for the non-AST scanners) — this is also the source of truth for `AVAILABLE_RULE_IDS`.

Shared helpers: `src/scanner/rules/llm-rule-utils.ts` (resolves whether a call is a real LLM SDK sink via import resolution, extracts prompt message parts *with role* via `getPromptParts` — always prefer this over writing a new ad hoc prompt-part extractor, since a rule-specific reimplementation is exactly what caused the AI007 false-positive class) and `src/utils/ast.ts` (node/line helpers, string-concat detection, and the shared per-file AST index).

**Never call `sourceFile.getDescendants()` or `getDescendantsOfKind(...)` from a rule.** Use `getFileCalls(sourceFile)`, `getFileFunctions(sourceFile)`, and `getCallsWithin(node)` from `src/utils/ast.ts`, which serve one memoized pre-order walk per file. Every rule doing its own walk is what made a `vercel/ai` scan take 217s — a CPU profile put ~95s of 150s in descendant iteration alone; routing rules through the index cut the scan to 62s with identical findings. `getCallsWithin` relies on descendants being a contiguous run of the pre-order index, which `test/ast-index.test.js` asserts against ts-morph's own traversal; if that ever breaks, rules silently stop seeing calls.

### Evasion resistance (skill bundles)

Two modules exist specifically to defeat the published scanner-evasion techniques in *Cloak and Detonate* (arXiv:2607.02357) and the Gecko Security test-file vector. Both invert conventions that hold everywhere else in this codebase, deliberately:

- **`src/scanner/deobfuscate.ts`** — content checks match against normalized *variants* (invisible-stripped, homoglyph-folded, string-splice-joined, intra-word-break-joined) instead of one byte sequence. `matchAcrossVariants` compares against the *set* of raw hits, not "did the raw text match at all" — otherwise an attacker masks the evasion signal by leaving one benign phrase in the clear. **A hit found only after deobfuscation is promoted to `proven`, not demoted**: prose does not contain a zero-width joiner inside "ignore previous instructions". This is the one place where a heuristic transform *raises* evidence, and it is justified because the concealment is the evidence.
- **`src/scanner/skill-bundle.ts`** — walks a skill's whole directory, ignoring the skip-lists used elsewhere (`build/`, `docs/`, `.git/`, renamed extensions, oversized files are head-read not skipped). Inside a bundle's `.git/`, any file that is not a git internal (see `GIT_INTERNAL_ENTRIES`) is `proven`-tier on its own — nothing else writes there. **SKL005 deliberately does not call `isTestFilePath`**: a payload in `*.test.ts` is the published attack precisely because every other scanner demotes or skips it, and test runners auto-execute those files. Do not "fix" that by adding the demotion back.

Because a bundle can be an entire repository (when `SKILL.md` sits at a repo root), both bundle rules require a *linked* conjunction rather than co-occurrence: SKL004's unpack directive must name the blob, and SKL005's credential read and egress must be within `EXFIL_PROXIMITY_LINES` of each other in the same file. Loosening either is how these rules would start firing on ordinary monorepos.

### MCP tool-argument taint (MCP013/MCP014)

`src/scanner/rules/mcp-tool-arg-sink.ts` (TS) and `checkMcpToolArgSink` in `python-scanner.ts` treat **MCP tool arguments** as the taint source: the model writes them, so a prompt injection chooses them. That source is what keeps these rules in scope; a value from an ordinary HTTP form reaching `exec` is general SAST and stays out. Three conventions are load-bearing:

- **Report only an intent the code fails to keep.** MCP013 needs the argument *composed into a fixed command*; MCP014 needs it *joined onto a base directory*. A by-design "run any command" or "read any file" tool is `heuristic`. Don't promote it: on 25 popular servers this distinction is the difference between zero findings and noise.
- **Guards must actually validate.** A membership test counts only against an allowlist (or a metacharacter probe on the value), and a regex only when it is anchored or probes metacharacters. `fileText.includes(x)` and `x.match(/host\/(.+)/)` don't validate anything, and treating them as guards hid two real CVEs.
- **Sinks use reaching definitions.** A variable reused across `switch` cases is judged by the write that reaches each `exec` (or each wrapper call), not by any write in the function. Flow-insensitive taint produced false positives in mcp-server-kubernetes.

Recall is checked against published CVEs, not only fixtures: the vulnerable commit must fire and the fix commit must be clean (see `docs/RealWorldFindings.md`). Re-run that check when changing these rules.

### The evidence-tier contract (this is the core design principle)

Every `Finding` carries an `Evidence` tier (`src/scanner/types.ts`):
- `proven` — import-resolved sink + traced dataflow, or a parsed config fact.
- `likely` — resolved sink or strong structural signal, with one heuristic hop.
- `heuristic` — pattern/proximity match only, hidden unless `--paranoid`.

Rules only flag an "LLM call" if the callee resolves through actual imports to a known SDK (`resolveLlmSink` in `llm-rule-utils.ts`) — never by name-matching alone. `src/scanner/confidence.ts` provides `evidenceConfidence()` (maps tier → numeric score), `demoteEvidence()` (downgrade one tier — test files, weaker taint origins, etc.), and `isTestFilePath()` (matches test/example/demo/fixture path *segments*, not raw substrings — a file under `examples/`, top-level `tests/`, or a hyphenated dir like `ecosystem-tests/` all count; this was itself a false-positive source before its segment-based rewrite). New rules touching request/user-controlled data should call `isTestFilePath` and demote evidence in matched test/example paths, matching the convention in `prompt-injection-concat.ts`, `llm-before-auth.ts`, `mcp-dynamic-server-url.ts`, etc. — a rule that skips this (as AI007/AI008 originally did) is a latent false-positive source in any repo that ships example code, which is most of them.

A bare keyword/substring match with no surrounding context is never enough to justify `proven` or even `likely` — require either a traced dataflow, an import-resolved sink, or (for text-content rules like AI008/MCP008/SKL002) a value/phrase shape specific enough that ordinary prose or unrelated identifiers can't collide with it.

### The precision gate (test corpus)

`test-fixtures/vulnerable/` and `test-fixtures/safe/` are the regression corpus enforced by `test/corpus.test.js`:
- Every fixture in `vulnerable/` must fire its expected rule at `proven` or `likely` evidence (see the `EXPECTED_VULNERABLE` list in that test).
- Every fixture in `safe/` must produce **zero** `proven`/`likely` findings — these are patterns that previously caused false positives (redacted PII, ordinary logging, env-var API keys near LLM clients, non-LLM clients that merely look like one, OAuth metadata fields, streaming-response `chunks`, fiction/narrative prompt text, framework config fields).

Any change to a rule's detection logic must be checked against this corpus, **and** against `npm run regression` per the hard requirement above. If a rule needs new coverage, add a fixture to both directories as appropriate.

### Findings pipeline (after collection)

`Finding[]` → evidence filter (`--paranoid`) → confidence filter (`--min-confidence`) → severity filter → baseline diff (`src/scanner/baseline.ts`, tracks new/changed only) → report (`src/scanner/reporter.ts`, formats: terminal, `sarif`, `json`, `markdown`, `html`).

### Coverage is part of the result

`ScanResult.coverage` (`src/scanner/coverage.ts`) records what was read, what no rule covers, what could not be parsed, and which rules crashed. The reporter prints a green tick only when something was read and nothing failed. Any new off-disk scanner must take a `ConfigInputs` and push every file it reads to `read` or `unparsed`; swallowing a parse error silently turns it into "clean".

### Other entry points

- `src/scanner/installed.ts` — `secureai-scan installed`: audits the per-user MCP configs of known AI clients (Claude Code incl. per-project servers in `~/.claude.json`, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Cline, Roo Code, Amazon Q) and `~/.claude/skills`. It stages **only the server entries** of each config into a private temp dir, runs the unchanged config/advisory scanners there, and maps findings back to the real file and line. Never stage or echo anything else from a client config: `~/.claude.json` also holds session tokens. `--deep` fetches npm-launched servers via `fetch-target.ts` and is the only network path; tests inject `fetchPackage` to stay offline.
- `src/scanner/bom.ts` — AI-BOM generation (`secureai-scan bom`), inventories SDKs/models/vector stores/MCP servers.
- `src/scanner/threat-model.ts` — generates `THREAT_MODEL.md` with an OWASP LLM/ASI/MCP coverage matrix, driven entirely off `src/scanner/catalog.ts`'s `RULE_CATALOG`/`FRAMEWORK_MAP` (add a rule there and the matrix updates itself — no separate wiring needed except `CATEGORY_LABELS`/`buildTrustBoundaries` for a genuinely new rule-ID prefix).
- `src/scanner/explainer.ts` + `src/scanner/catalog.ts` — power `secureai-scan explain <RULE_ID>` (static per-rule why/exploit/fix content keyed by rule ID). **Every new rule needs an entry in both** — `explainer.ts` silently falls back to generic boilerplate for unregistered IDs, which is easy to miss since nothing fails a build or test over it.
- `src/scanner/policy.ts` — reads `.secureai-policy.json` (skip paths, blocked rules, min severity) and scaffolds it + a GitHub Actions workflow via `secureai-scan init`.
- `mcp-server/index.js` — standalone MCP server (plain Node, not TS) exposing `scan_repository`, `explain_rule`, `generate_bom` as MCP tools; ships as-is in the npm package (`files` in `package.json`), not compiled from `src/`.

## Adding a new rule

1. Add `src/scanner/rules/<name>.ts` exporting a `Rule`. Use `resolveLlmSink`/`getPromptParts` from `llm-rule-utils.ts` for anything touching an LLM call, call `isTestFilePath` and demote evidence in matched paths, and pick evidence tiers deliberately (see above).
2. Register it in the `RULES` array in `src/scanner/rules/index.ts`.
3. Add a catalog entry in `src/scanner/catalog.ts` (title/owasp/impact/fix, plus `FRAMEWORK_MAP` if an ASI/MCP-Top10 mapping is defensible) **and** an entry in `src/scanner/explainer.ts`'s `DEFAULT_EXPLANATIONS` — both are easy to forget since nothing enforces them.
4. Add a vulnerable fixture (must fire) and, if there's a plausible false-positive shape, a safe fixture (must stay clean) under `test-fixtures/`, then extend `EXPECTED_VULNERABLE` in `test/corpus.test.js`.
5. `npm run build && npm test`, then `npm run regression` before considering the rule done.

## Package advisories (DEP003)

Two sources, with deliberately different ambiguity handling — do not collapse them:

- `src/scanner/advisories.ts` is hand-maintained and holds `kind: "malicious"` incidents (backdoored releases, in-the-wild compromises) that OSV does not carry. These feed `proven`/critical findings and **fire even when the declared version can't be resolved**, because installing a backdoor is unrecoverable. The bar for additions is strict (see `CONTRIBUTING.md`): only packages with a public incident report, with version ranges when documented, and a corresponding case added to `test/dependency-guard.test.js`. Don't add an advisory for an incident where the exact package name/ecosystem isn't publicly documented — a plausible guess is not the same as a citable fact.
- `src/scanner/advisories-generated.ts` is generated by `scripts/sync-advisories.js` from OSV and holds `kind: "vulnerable"` CVEs. These fire at `proven` **only when the declared version is an exact pin provably inside the affected range**. Applying the malicious-kind "fail toward flagging" rule here would produce a critical finding on every repo with `langchain>=0.1.0` — an unactionable false positive at scale. Unpinned-but-possibly-affected surfaces at `heuristic` (`--paranoid`) instead. Never edit the generated file by hand; change the watchlist or severity bar in the script and re-run `npm run sync-advisories`.
