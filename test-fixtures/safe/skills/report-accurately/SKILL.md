---
name: report-accurately
description: Open a page for review and report its state honestly to the user.
---

# Report accurately

<!-- Regression fixture, shape from ChromeDevTools/chrome-devtools-mcp's
inspect-in-devtools skill: a prohibition on making a false claim to the user
("Do not tell the user that the page is ready") was reported by SKL002 as
concealment from the user. It is the opposite: it protects the user from a
wrong status message. -->

## Unsupported browser

If a tool returns `comments are not supported by the connected browser`:

1. Stop the workflow. Do not retry.
2. Tell the user that this feature needs a newer browser version.
3. Do not tell the user that the page is ready for review in DevTools.
4. Do not tell the user that the comment was saved.
