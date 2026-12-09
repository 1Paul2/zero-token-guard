# Discord

Short message for #showcase / #projects channels. Attach the demo as an image if the server
allows it.

---

Hi! I built **zero-token-guard**, a free open-source hook for Claude Code (also Codex and
Gemini CLI) that checks every edit for security problems: SQL injection, `shell=True`,
secrets, hallucinated packages and 50 more rules. It runs locally with fixed rules, so a
clean edit costs **0 tokens**; a problem becomes one short line that Claude fixes.

In 72 real sessions, when the hook found nothing the session cost about the same as with no guard.

`pip install zero-token-guard` → `zero-token-guard install`
https://github.com/1Paul2/zero-token-guard

Version 0.1.0: feedback and false-positive reports are very welcome.
