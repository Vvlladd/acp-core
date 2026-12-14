# Design proposal: validated Claude effort selection (acp-core #8)

Status: proposal for human review. Nothing here is integrated until a human approves the gate.

## Evidence

- Installed CLI: `claude --version` printed `2.1.322 (Claude Code)`. `claude --help` lists
  `--effort <level>  Effort level for the current session (low, medium, high, xhigh, max)`.
- Host-captured docs (2026-11-10, worker egress denied; reference data only, not proof about older
  installed versions):
  `model-config.md` sha256 `0c49809e…4013`, `cli-reference.md` sha256 `f6223158…072d`. The
  model-config effort table lists `low`…`max` for current Opus models. Opus 5.5 defaults to
  `medium`. `--effort` is resolved per session and is not persisted, including on resume. The
  `CLAUDE_CODE_EFFORT_LEVEL` environment variable would override it.

## Closed catalog

`roles/roles.json` → `providers.claude.efforts = ["medium"]`, and `modelEfforts` narrows
`fable`, `sonnet` and `haiku` to `[]`. Only `opus` + `medium` is selectable. No new models or levels.
The existing loader rule (a narrowing must be a subset of the provider list and name a listed
model) still applies.

### Revision (2026-12-14): every alias, every Claude Code level

The `opus` + `medium` restriction refused requests the models support. One example was a Fable
debater at `medium` (`model fable takes no reasoning effort`). The catalog is now
`providers.claude.efforts = ["low", "medium", "high", "xhigh", "max"]` with no `modelEfforts`, so
`fable`, `opus`, `sonnet` and `haiku` each take all five levels.

Evidence: Claude Code 2.1.341 `--help` lists exactly those five levels. Claude Code's model
configuration lists them for Fable models, Opus 5.5, Sonnet 5.5 and Haiku 5.5, the models these
aliases resolve to on the Anthropic API. On some cloud providers an alias resolves to an older
model. A level that model lacks runs at the highest level it supports at or below it. Models
missing from that table, such as Haiku 4.5, take no effort, and the documentation does not say
what `--effort` then does. The catalog stays closed. `minimal` is not a Claude level, and the
adapter spells only the four aliases. This was not verified by a live provider run.

The validation and argv rules below are unchanged. Only which pairs reach them changed, so
`opus` + `high` and `sonnet` + `medium` are now accepted.

## Validation (`src/core/team.rs`)

- If a model's narrowed list is empty, setting an effort returns `effort_unsupported`, the same
  code a provider with no efforts returns (today, `local`).
- A level outside the model's list (for claude, only `minimal`) returns `effort_not_allowed`.
- An unknown string still fails to deserialize into the closed `Effort` enum.
- A team that omits `effort` validates as before and gets byte-identical argv.

## Argv (`src/providers/claude.rs`)

When effort is set, the argv gets exactly two tokens, `--effort` and `<level>`, straight after
`--model <model>`. The value comes from a match over the enum that covers every case, so no
free-form string reaches it. `Minimal` is not a Claude level and is never emitted. When effort is
`None`, no token is added. The argv still passes through `assert_safe_argv`. The worker
environment allowlist stays as it is, so `CLAUDE_CODE_EFFORT_LEVEL` is never inherited.

## Lifecycle

- Fresh spawn: the recorded assignment's effort, as before.
- Resume (`--resume <id>`): Claude does not persist `--effort`, so the claude adapter emits the
  same `--effort` on resume. In the loop, a send-message resume now takes the recorded execution
  effort for workers too, not only for the lead. It only does this while the recorded assignment
  still names the agent's provider and model. Codex's resume argv still ignores `effort`.
- Recovery/retry (`spawn_for_agent`): already re-derives from the recorded execution. No change.
- Saved team edits do not alter a recorded execution (existing behaviour).
