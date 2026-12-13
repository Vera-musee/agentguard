# AgentGuard for Jira

Screens Jira issues for indirect prompt injection, leaked secrets and sensitive
data **before** AI agents (Rovo, MCP clients) act on their content. Every issue
gets a risk score (0-100) and a verdict: **Safe** (<25), **Caution** (25-59) or
**Block** (>=60). A human can quarantine a dangerous issue in one click, which
labels it `agentguard-quarantine` and posts a warning comment agents and
teammates can see.

## Surfaces

- **Issue panel** (`jira:issuePanel`, UI Kit): scans summary + description +
  comments on open; verdict banner, score bar, findings grouped with severity,
  category, source and redacted snippets; **Quarantine** / **Mark safe** /
  **Rescan** buttons.
- **Rovo agent** (`rovo:agent` + `scan-issue` action): other agents and users
  ask AgentGuard to screen an issue key first; returns verdict, score and
  findings as text the calling agent must obey.

## Scanner (`src/lib/scanner.js`, pure JS, shared by both surfaces)

- Prompt injection: instruction override, system-prompt probing, persona
  override, developer-mode jailbreaks, injected instruction blocks.
- Agent manipulation: tool invocation, command execution, email/URL
  exfiltration instructions, callback URLs carrying data parameters.
- Authority spoofing and hidden content: admin claims, urgency overrides,
  zero-width characters, instructions in HTML comments, base64 payloads with
  decode hints.
- Secrets: AWS keys, GitHub/Slack tokens, private key blocks, JWTs,
  credential assignments (values redacted to first 4 chars + `***`).
- Sensitive data: emails, phone numbers, Chinese ID-like numbers, payment
  cards validated with the Luhn check.

Tests: `node test/scanner.test.mjs` — clean issue scores 0/Safe, injection
scores 100/Block, leaked AWS key + password scores 85/Block.

## App

- App ID: `ari:cloud:ecosystem::app/0c488a69-fb9a-4ddd-b3fc-90e5ca5b2e7d`
- Deployed: development + production. Installed (production) on
  `jc3055401252.atlassian.net` (Jira) and demo site
  `one-atlas-huwt.atlassian.net` (Jira).
- Scopes: `read:jira-work`, `write:jira-work`, `read:jira-user`.

## Judge installation

Generate a sharing/installation link in the Developer Console distribution page
and give it to the site admin:
https://developer.atlassian.com/console/myapps/0c488a69-fb9a-4ddd-b3fc-90e5ca5b2e7d/manage/distribution

Or from this directory with Forge CLI:
`forge install --site <site>.atlassian.net --product jira -e production --confirm-scopes`

## Demo data

Three demo issues (clean feature request / prompt-injection bug report /
leaked fake AWS key + password) are scripted in `create-demo-issues.py`.
They require one Jira project on the site first (none existed at build time;
Atlassian MCP cannot create projects). Create any project (e.g. key `AG`) in
Jira, then run: `python3 create-demo-issues.py AG`
