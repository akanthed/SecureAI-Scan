---
name: bug-triage
description: Triage open GitHub bug issues. Fetches issues, analyzes root causes, drafts responses, and posts after user approval.
argument-hint: "[issue numbers]"
allowed-tools: [Read, Glob, Grep, Bash, WebFetch, Agent]
---

# Bug Triage

<!-- Regression fixture, shape from apify/apify-mcp-server `.claude/skills`
and sirkirby/unifi-mcp: 15 of the 16 skills that grant Bash in 26 popular MCP
repos grant it bare. SKL007 reported each as proven/high; a grant that is the
norm is not evidence of a problem, so it is heuristic (--paranoid only). -->

Fetch the open bug issues, analyze each, draft a response, and ask the user
before posting anything.
