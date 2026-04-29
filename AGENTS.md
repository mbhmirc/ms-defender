# AGENTS.md

How to use the AI agent briefs shipped in `subagents/`.

## What this is

The `subagents/` directory ships reusable agent briefs — Markdown files describing focused review/audit/improvement tasks that can be handed to an AI agent. They are designed to be read by humans operating an AI assistant (Claude, GPT, etc.) or by automated agents that consume Markdown briefs.

The briefs are independent of any one AI provider; they describe the task, the scope, and the expected output format.

## Available briefs

(Read the individual files for full content.)

| File | Purpose |
|---|---|
| [`subagents/README.md`](subagents/README.md) | Index + recommended execution order. |
| [`subagents/orchestrator-subagent.md`](subagents/orchestrator-subagent.md) | Unattended hourly checks (no UAC, no live Defender). |
| [`subagents/latest-info-subagent.md`](subagents/latest-info-subagent.md) | Validate guidance against current Microsoft documentation. |
| [`subagents/audit-subagent.md`](subagents/audit-subagent.md) | Code correctness and safety review. |
| [`subagents/document-subagent.md`](subagents/document-subagent.md) | README/help accuracy vs. code. |
| [`subagents/test-subagent.md`](subagents/test-subagent.md) | Fixture, module, and smoke test review. |
| [`subagents/idea-subagent.md`](subagents/idea-subagent.md) | Improvement proposals. |

## How to use them

1. Pick the brief that matches your task.
2. Pass the file's contents to an AI agent as the system prompt or initial instruction.
3. Provide repo access (read-only is enough for review briefs; write access for `idea-subagent` if you want suggested edits applied).
4. Review the agent's output against the brief's expected format.

## Adding a new brief

- Match the existing structure: mission, focus areas, output format, references.
- Keep the brief independent of repo-internal details that change frequently. Reference paths and concepts, not line numbers.
- Cross-link from `subagents/README.md`.

## See also

- [CLAUDE.md](CLAUDE.md) — project guide read by Claude Code agents.
- [CONTRIBUTING.md](CONTRIBUTING.md) — local development loop.
