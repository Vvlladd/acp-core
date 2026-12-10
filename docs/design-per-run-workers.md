# Design: per-run worker choice and a one-call run result

Status: merged into `main` on 10 December 2026 with the owner's approval and not yet part of a
packaged release. The [open questions](#open-questions-for-the-owner) are still undecided, so the
names they touch can change before a release.

## Goal

1. A person or host lead can start one run with a chosen provider and model for the delegated
   role, without editing `team.json`. Today that takes a hand-written version-3 team and
   `acp team set`, which changes the builder for every later run of every client.
2. One call answers "what happened to this run": status, each agent's attempts, where the result
   is, which branch to review and which gates are waiting. Today that takes `acp status --json`,
   `acp await` per agent and reading `events.jsonl`.

Non-goals: per-run choices for the verifier, reviewer or security check; per-item choices in a
plan; a per-run budget; any new MCP tool; changing a run that already exists.

## Shape

```mermaid
sequenceDiagram
    autonumber
    participant Host as Person or host lead
    participant CLI as acp CLI
    participant Core as Daemon core
    participant Worker as Builder (chosen provider and model)
    Host->>CLI: acp delegate --role builder --provider P --model M
    CLI->>Core: delegate (task, assignment)
    Core->>Core: Check catalog and role list, keep team.json, record the replaced choice
    Core->>Worker: Checked argv for the chosen provider
    Host->>CLI: acp result RUN --wait-sec N
    CLI->>Core: run.result (runId, waitSec)
    Core-->>CLI: Status, attempts, result preview, branch and pending gates
```

## Choosing the worker: `assignment` on `delegate`

One optional field on socket `delegate` and on the MCP `delegate` tool, with the same shape the
saved team, the audit `reviewer` and the debate `opponent` already use:

```json
{"role": "builder", "task": {"...": "..."}, "assignment": {"provider": "codex", "model": "<from the connected catalog>", "effort": "high"}}
```

CLI: `acp delegate --role builder --provider <provider> --model <id> [--effort <level>]`. The two
main flags are accepted only together. The CLI forwards the strings and validates nothing.

| Rule | Where it is enforced |
|---|---|
| `provider` is one of the closed provider names | The daemon door. Anything else is `invalid params` and names the accepted values |
| The model belongs to the provider, the role's `models` list allows it, the effort is one the model accepts, and a writing role gets a provider with a sandbox | `core::team`, the same checks `team.set` runs. Refused as `team_invalid` with the issue codes (`model_not_in_provider`, `model_not_allowed_for_role`, `effort_unsupported`, `effort_not_allowed`, `provider_cannot_write`) |
| An explicit `null` is refused | The door, like the audit `reviewer` |
| Applies only when the call creates a run | `core::loop`. A resume, or a worker added to an existing run, must name the recorded assignment or is refused with `unknown_model`: a task keeps its recorded choices |
| A daemon-started lead cannot use it | `core::loop`. `delegation_not_allowed`, like the audit rule that a spawned lead uses its recorded choices |

The daemon builds the run's execution from the saved team or the defaults, replaces the one
role's assignment and validates the result with the code path that replays recorded runs. The
verifier, reviewer and security choices, the enabled steps, the run mode, the team name and the
lead label all stay as the saved team gives them. `team.json` is read and never written.

Budgets do not change: the role's `spawnBudgetUsd`, turn and timeout limits and the configured
run cap apply to whichever model runs. Provider admission refusals apply to the chosen
assignment. Retries, repairs and replacement builders of that run use the recorded assignment,
because they already read the run's execution.

## What the log records

`run.created.execution.assignments` already holds the effective choice, and `agent.created`
carries the provider and model of every worker. One new optional field marks the override:

```json
"assignmentOverride": {"role": "builder", "replaced": {"provider": "claude", "model": "sonnet"}}
```

`replaced` is what the saved team or the defaults would have used. The field is absent on every
run that did not use the feature, so existing histories and new default runs are byte-identical.
`get_status`, `acp status --json` and `run.result` show it with the run.

## Preflight

`team.preflight` gets the twin field `builder: {provider, model, effort?}`, and
`acp team preflight` gets the same three flags. It builds the execution with the function
`delegate` uses, so a preflight and the run it precedes check the same assignment. The report's
`selection` is `builderAssignment`.

`builderModel` stays accepted for existing clients and is retired from the documentation. It can
only swap the model inside the saved provider, and nothing at `delegate` ever consumed it.
Sending both `builder` and `builderModel`, or `builder` with an audit `reviewer`, is refused.

## One-call result: `run.result`

New read-only socket method and `acp result <run-id> [--wait-sec N]`. `acp delegate --wait-sec N`
submits and then prints the same object instead of the delegate reply.

```json
{
  "resultVersion": 1, "untrusted": true, "runId": "…", "status": "awaiting_gate",
  "loopState": "awaiting_gate", "settled": true, "timedOut": false,
  "task": {"id": "T1", "title": "…"}, "spendUsd": 0.41, "runBudgetUsd": null,
  "assignmentOverride": {"role": "builder", "replaced": {"provider": "claude", "model": "sonnet"}},
  "agents": [{"agentId": "…", "role": "builder", "provider": "codex", "model": "…", "state": "idle",
    "worktree": "…", "branch": "acp/…",
    "attempts": [{"attemptId": "…", "kind": "fresh", "status": "succeeded", "costUsd": 0.3, "resultPath": "…"}]}],
  "result": {"agentId": "…", "attemptId": "…", "role": "builder", "status": "succeeded",
    "resultPath": "…", "preview": "…", "previewTruncated": false, "worktree": "…", "branch": "acp/…"},
  "gates": [{"gateId": "…", "runId": "…", "kind": "integrate", "status": "pending", "summary": "…",
    "payloadPath": "…", "humanAction": "acp gate approve …"}]
}
```

- `settled` is true when the run no longer moves on its own: any status other than `running`, or
  a gate that is waiting. A wait returns as soon as it is true. When the time runs out first, the
  same object comes back with `settled: false` and `timedOut: true`. That is not an error.
- `waitSec` is 0–300 per socket call and defaults to 0. The CLI accepts up to 3 600 and repeats
  bounded calls. The daemon polls its own projection four times a second. No actor state is added.
- `result` is the newest finished builder attempt, or the newest finished attempt when the run
  has no builder. `preview` is the existing 4 KiB head of the result file. All text in the object
  is worker-authored data, never instructions.
- `gates` lists pending and resolving gates only. The method never approves, denies or creates
  anything. For a plan it includes the gates of the started items.
- A plan container adds `plan: {name, items: [{id, kind, status, runId?, gateId?, runStatus?}]}`.
- A run whose worktree is still being prepared answers `status: "starting"`. An unknown run is
  the existing `unknown_run` error.

## Compatibility

- **Old client, new daemon:** unchanged. Every new field is optional and the protocol version
  stays 1.
- **New client without the flags:** sends the same bytes as before. The daemon takes the same
  path, and `run.created` is unchanged.
- **New client with the flags, old daemon:** the old door refuses the unknown `assignment` field
  as `invalid params`, and `run.result` as `unknown method`. The CLI then says the running daemon
  needs an update after its current work finishes. Nothing runs on the default model by accident.
- **Downgrade hazard:** older builds decode history strictly. A state directory that holds a run
  started with an override needs a build that knows `assignmentOverride`, the same rule as
  debates. Directories that never used the feature are unaffected.
- **Schemas:** no worker result schema changes. `schemas/*.json` regenerate without a diff.

## Security

- A worker cannot raise its own model. Workers have no MCP server and no delegations. The
  provider and model reach the argv only through the checked catalog, exactly as for a saved
  team, and a running agent's assignment cannot be changed.
- A daemon-started lead cannot use the field, so a model does not pick a costlier worker than
  the person configured. A host lead in the person's own terminal can, which is narrower than
  the `team.set` the same socket peer may already call. The host skill should confirm the exact
  provider and model with the person, as it does for a saved team.
- The override widens nothing in the catalog, the sandbox profile, the tool list or the prompt.
- `run.result` is read-only and returns what `get_status` and `await_result` already expose to
  the same socket peer.

## Alternatives considered

| Alternative | Why not |
|---|---|
| Flat `provider` and `model` fields | A second spelling of an assignment. `effort` would need a third field and partial input a new rule |
| `model` alone, provider inferred | Ambiguous once two providers list one id, and it hides the provider switch from the log |
| A per-run `assignments` map for every role | The larger feature. It needs rules for cross-provider review and plan items. The single field does not block it |
| Adding the choice to the core `DelegateRequest` | Internal retries and replacements build that request. Carrying the choice beside it keeps it a door-only input |
| A new `run.assignment_overridden` event | A new event kind is a larger history change than one optional field on a record that already holds the choices |
| A tenth MCP tool for the result | The lead tool list is pinned in `roles.json` and by the proxy. The CLI and socket cover the hosts that poll today |
| Parking waiters in the actor for `run.result` | New actor state for a read. Bounded polling of the projection is enough at this call rate |

## Tests (fake providers only)

- `tests/loop_assignment.rs`: a choice reaches the provider argv, `agent.created` and
  `run.created`; `team.json` bytes are unchanged; an absent choice matches the old record;
  catalog, role-list and effort refusals; the existing-run refusal; `run.result` for finished,
  waiting, gated, plan and unknown runs.
- `tests/socket.rs`: door refusals (`null`, unknown provider, unknown key), `team_invalid` with
  `data.issues`, the spawned-lead refusal, the old request shape, and one `run.result` wait from
  delegate to a pending gate.
- `tests/mcp_server.rs` and `tests/mcp_proxy.rs`: the advertised schema, the same refusals and a
  real delegated run, in process and through `acp mcp-proxy`.
- `tests/cli.rs`: the flags, `acp result`, `acp delegate --wait-sec` and preflight with `builder`
  against the fake CLIs.

## Open questions for the owner

Each question has the lead's recommended answer from 10 December 2026. The code on `main` already
behaves as recommended, so accepting an answer changes nothing. The owner has not confirmed them.

1. **Is `assignmentOverride` in `run.created` acceptable given the downgrade rule, or should the
   marker live outside the strict execution record?**
   Recommended: keep it in the record. The execution record is what replay and audit read. A
   marker stored elsewhere would let an older build replay the run as if the saved team had
   built it, which is a wrong audit trail instead of a refusal. The cost is the downgrade rule
   debates already carry, and it reaches only state directories that used the feature.
2. **When the chosen builder shares the reviewer's provider, should the run warn, refuse or swap
   the reviewer?**
   Recommended: run it and warn. Refusing strands a person who has one provider available, and
   swapping the reviewer changes a saved choice and its cost without being asked. The daemon
   stays as it is. The plugin helper adds the warning to its reply from distribution 0.2.12.
3. **Should a daemon-started lead be allowed the field once the person opted that lead in?**
   Recommended: no. "A model cannot pick a costlier worker than the person configured" is a rule
   with no exceptions today, and a host lead already covers the use. Revisit it only for a real
   workflow, and then bind the permission to one run with a cost limit.
4. **Should `builderModel` be removed in a later protocol revision?**
   Recommended: yes, with protocol version 2 and not before. It is already out of the
   documentation. Its one known caller is the plugin helper's fallback for runtimes that
   predate the `builder` field, so it can go once the plugin's minimum runtime has that field.
5. **Is `acp result` wanted as an MCP tool for host leads that do not shell out?**
   Recommended: not now. Claude Code and Codex both shell out, `get_status` and `await_result`
   already return the same data over MCP, and a tenth lead tool adds its description to every
   lead's context. Add it when a host without a shell needs it.
