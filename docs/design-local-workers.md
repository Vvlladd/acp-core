# Design: a local-model builder and local-first delegation

Status: proposed on 12 December 2026. The owner chose the daemon-side builder (question 1). The
`local` provider, `acp local-worker`, a fake launcher and fake-only tests are implemented. The
[changes from this proposal](#changes-made-while-implementing) are listed at the end. No live
LocalModels run has been made.

## Goal

1. A run's builder can be a model from the LocalModels framework on this Mac. The proposal still
   gets ACP's isolated worktree, verifier, reviewer and human integration gate.
2. A person can save a **local-first** policy. A host lead then delegates a bounded task to the
   local builder without being asked each time. On a typed local failure it falls back to the
   paid builder that the same policy names.

Non-goals: local reviewers, verifiers, security checks, debaters or leads; a local model that
runs tools or shell commands; multi-file work beyond the launcher's limits; cross-host GPU
scheduling; any change to the LocalModels repository. Requests to that framework are listed
[separately](#requests-to-localmodels).

## Why a worker cannot call local models itself

The other way to read "ACP workers delegate to LocalModels" is to let a Claude or Codex builder
run `local-models` from inside its own turn. Every layer of today's worker profile refuses that,
on purpose:

| Layer | Today | What `local-models run` needs |
|---|---|---|
| Claude writer sandbox | `allowWrite` is the worktree, `denyWrite` is `~/` | Its ledger, receipts and job store under `~/LocalModels` and `~/.local` |
| Codex writer sandbox | Seatbelt denies `$HOME` writes and all network | The loopback model server on `127.0.0.1:1234` and its daemon socket |
| Worker environment | Six inherited keys, no `ACP_*` keys | The launcher's runtime paths |
| MCP | Workers get an empty configuration | The LocalModels MCP bridge |
| Builder prompt | Pinned by SHA-256 and says "never start other agents" | A prompt that tells it to start one |

Opening any row widens every writer's profile, not just the one that wants local help. A
loopback port reachable from a sandboxed worker is also a channel between workers. This design
keeps the worker profile unchanged. Instead, the daemon runs the local model as the builder,
outside the worker sandbox. The model can only propose text, and ACP's own code applies it.
LocalModels proposed this direction in its ADR-0003 and orchestrator notes.

## Shape

```mermaid
sequenceDiagram
    autonumber
    participant Host as Host lead (Claude Code or Codex)
    participant CLI as acp CLI
    participant Core as Daemon core
    participant LW as acp local-worker (unsandboxed, no model tools)
    participant LM as local-models launcher
    participant Checks as Verifier and reviewer (sandboxed, unchanged)
    Host->>CLI: acp delegate --role builder --provider local --model auto
    CLI->>Core: delegate (task, assignment)
    Core->>LW: Checked argv: worktree, model, task file, result file
    LW->>LM: route, then run with the brief on stdin, no check command
    LM-->>LW: Receipt: status, job id, diff against the named files
    LW->>LW: Confine the diff to the task's files, git apply in the worktree
    LW-->>Core: build-result JSON
    Core->>Checks: The usual verify, review and security steps
    Core-->>Host: Integration gate for a person, as today
```

## The `local` provider

One new value in the closed provider list, usable only by the **builder** role.

| Item | Rule |
|---|---|
| Catalog | `providers.local.models` in `roles/roles.json`: `auto` and the model ids a launcher brief accepts (`qwen3.8-27b`, `swift-qwen3.8-27b`, `inkling-2-mini`, `inkling-2-mini-dflash2`). `auto` sends the brief without `model` and lets the launcher pick |
| Roles | Only `builder.models` lists them. `team.set`, `delegate{assignment}` and preflight refuse `local` for any other role with the existing `model_not_allowed_for_role` |
| Efforts | None. A local assignment with an effort is refused with `effort_unsupported` |
| Program | The resolved `acp` binary itself, with the hidden subcommand `local-worker`. Never a command from `PATH` or from the task |
| Launcher | The worker resolves `local-models` on its own `PATH`, the daemon's sanitized one, and refuses a launcher inside the worktree. The chokepoint refuses absolute argv paths outside the state directory and the worktree, so the path is not an argument |
| Rates | No entry. Spend is recorded as zero, and `agent.created.provider == "local"` is what marks a local attempt, not a missing rate |

### What `acp local-worker` does

1. Prints one session line with an ACP-minted id before anything else. Without it the supervisor
   classes the attempt as `no_session`. Then it reads `local-models status` and declines when
   `version` is not 1 or `gpu.gpu_busy` or `gpu.proposal_busy` is true. Then it reads the task
   that the supervisor wrote to the attempt directory. It needs one or two
   `files`, each ending in `.py`, `.rs` or `.swift`. Otherwise it declines (step 6).
2. Builds the launcher brief: `{"kind":"code","paths":files,"prompt":title and description,
   "acceptance":numbered acceptance}`, plus `model` when the assignment is not `auto`. It sends
   no `check`, because the launcher runs that command with the person's rights and no sandbox.
   ACP's sandboxed verifier runs the checks instead.
3. Runs `local-models route --workspace <worktree>` with the brief first. `route: lead`
   declines. `route` loads no model, but for a coding brief it starts or reuses a LocalModels
   workspace daemon, as `run` does. Its state lives under
   `~/.local/state/localmodels/workspaces/`, outside the worktree, so the builder's diff stays
   clean. Nothing stops that daemon afterwards (see [requests](#requests-to-localmodels)).
4. Runs `local-models run --workspace <worktree> --task-id <task.id>` with the brief on stdin,
   under the attempt's timeout and cancellation. `task.id` is the key the plugin helper already
   passes as `--task-id`. It fits the 1–64 `[A-Za-z0-9._-]` form that LocalModels ADR-0105
   carries between tools, so `local-models budget task <task.id>` finds every try.
5. Reads the receipt as untrusted data. It requires the receipt's changed paths to be a subset
   of the task's files, and it refuses a patch that names any other path, an absolute path, `..`,
   a symlink or a mode change. The patch sits in `result.patch`, where the launcher's own
   `build_check.py` reads it. The worker takes the paths from the patch's own headers rather than
   from `result.paths`, and the task's files must already exist as regular files. It applies the diff with
   `git apply --check`, then `git apply`, in the worktree. ACP's existing denylist and
   no-commit checks still run at finalization.
6. Writes one `build-result` document. `summary` names the launcher's route, job id and
   proposal status. A decline or a busy GPU ends with a typed error instead:

| Launcher outcome | ACP error | Effect, using rules that exist today |
|---|---|---|
| `route: lead`, unsupported file, more than two files, unknown status `version` | `provider_model_unavailable` | Run blocks without a strike, no replacement. The host may fall back |
| `status` reports the GPU or the proposal lock busy, or the model server cannot start | `provider_usage_limit` | Same as above |
| The lock is taken after the status check | None | A coding `run` waits on the host's proposal lock rather than exiting. The attempt timeout bounds the wait and ends it as `timeout`, a strike |
| No proposal, invalid diff, or a diff outside the files | `provider_error` | Ordinary failed attempt, counted as a strike |
| Proposal applied | `succeeded` | Verify, review and gate as today |

### Repairs and resumes

A local attempt has no provider session, so the worker's first line names an ACP-minted session
id. With that id recorded, the supervisor's existing resume path calls the adapter's
`build_resume`. For `local` that is the same `local-worker` argv plus a file holding the
follow-up: the earlier attempt's verifier or reviewer findings, quoted as data. The launcher runs
the brief afresh with that text appended and the same `--task-id <task.id>`, so its ledger groups
every try. Strike and lineage limits apply unchanged, so
`strikesBeforeReplacement` stops a local lineage the same way it stops a paid one.

### What confines a local builder

A Claude or Codex writer is confined by a kernel sandbox. The local builder is not, so the
policy chokepoint needs a third rule, and `SECURITY.md` must say so plainly:

- The model never executes anything. It returns text, and the only writes in the worktree come
  from ACP's own `git apply`, limited to the task's named files.
- The launcher writes its own state under the person's home directory, as it does when a host
  calls it. That is the person's own tool acting for them, the same trust as the daemon.
- The chokepoint asserts the exact argv shape for `local`: the resolved `acp` path, then
  `local-worker`, then the fixed flags whose values are the attempt's own worktree and files.
  Any other shape is refused as `unsafe_argv`.
- `sandboxes_writes(Local)` returns true, with a comment that the boundary is the applier, not
  a seatbelt. Doctor prints that difference.

## Local-first delegation (host side)

The automatic choice belongs in the plugin's flow helper, not the daemon. The daemon keeps
running exactly the assignment that it is given.

| Step | Behavior |
|---|---|
| Opt in | `acp_flow.py default-model --local-first on [--local-model M] [--fallback-provider P --fallback-model M]` saves the policy in the existing `flow-defaults.json`. Only that explicit command writes it, and saving a model keeps it |
| Choose | `acp_flow.py delegate` for the builder, with no `--to` or `--model`, in build mode, naming one or two `.py`, `.rs` or `.swift` files. The helper reads `local-models status` and skips local when the GPU or proposal lock is busy. Then the daemon's own `team preflight --provider=local` decides, because the worker's `PATH` is the daemon's. A passing preflight delegates with `--provider local` |
| Report | Every such reply carries `localFirst`: whether the local builder was chosen, why it was skipped, the fallback and any declined run |
| Fall back | The helper waits once on the local builder agent, 45 seconds by default, which stays under a host's shell timeout. A decline or busy GPU usually ends the attempt sooner. On `provider_model_unavailable` or `provider_usage_limit` it starts one new run with the saved fallback under the same task id. A builder still working returns `delegated` |
| Later declines | `result` on a blocked local run names the fallback command in `next`. It never starts work |
| The local run after a fallback | It stays blocked with its worktree kept. The helper cannot cancel or clean up a run. The reply names the run, and a person closes it with the usual cleanup |
| Command surface | The helper's `acp` list is unchanged. Its launcher list is `local-models status` alone, pinned by `check_package.py`. The helper does not call `route`, which starts a workspace daemon for the main checkout, and it does not call `run` |
| No fallback named | Stop with `needs_human` and the typed reason. Never pick a paid model the person did not name |

## What the log records

`agent.created` already records the provider and model, and `run.created.execution.assignments`
records the choice. With `local` as a new provider value, nothing else is needed. The
`build-result` summary carries the launcher job id as worker-authored data.

## Compatibility

- **Old client, new daemon:** unchanged. Protocol version stays 1.
- **New client, old daemon:** the old door refuses `local` as an unknown provider. The helper
  reports that the daemon needs an update and does not fall back on its own.
- **Downgrade hazard:** a history with a `local` provider is unreadable to older builds, under
  the same rule as debates and `assignmentOverride`. State directories that never used it are
  unaffected.
- **Schemas:** `ProviderName` gains `local` in `handoff-envelope.json`. Worker result schemas do
  not change.
- **LocalModels versions:** the worker uses only `status`, `route` and `run`. It reads only the
  receipt fields `status`, `job_id`, `model`, `base_tree`, `result.patch`, `result.paths` and
  `error`. It requires the launcher's `version: 1` status and refuses any other value.

## Security

- No worker profile widens. Claude and Codex writers, reviewers and verifiers keep today's
  sandbox, tools, environment and empty MCP configuration.
- The local model gets the task text and the named files only, which is less than a Claude or
  Codex builder can read.
- A local proposal is reviewed by the sandboxed verifier and reviewer, then a person, exactly
  like a paid builder's proposal. The run's integration rules do not change.
- The fallback starts paid work only from a saved policy that names the exact assignment, and
  every reply reports it.

## Alternatives considered

| Alternative | Why not |
|---|---|
| Open loopback and home writes to sandboxed workers | Widens every writer's profile and adds a cross-worker channel. See [why](#why-a-worker-cannot-call-local-models-itself) |
| Give workers the LocalModels MCP bridge | Workers have no MCP server by design. A bridge is a tool the model drives, outside ACP's checks |
| Host-side routing only, no ACP provider | Cheapest to build, but local proposals then skip ACP's isolation, verifier and gate. Kept as the fallback answer to question 1 |
| A Rust HTTP worker that talks to LM Studio directly | Duplicates the launcher's routing, admission, GPU permit and ledger, and adds `reqwest`. The launcher is the measured contract |
| Codex with a local Responses provider | Needs a model that drives tools reliably, plus version-specific sandbox checks. Possible later as a second route |
| Fallback inside the daemon as a replacement lineage with another provider | Replacements reuse the recorded assignment today. Changing that touches recovery and audit. The helper can do it with a new run |

## Tests (fake providers only)

- `src/bin/fake-local-models.rs`, configured by a `.acp-fake-local.json` file found above the
  worktree, so parallel tests never share settings: a good diff, busy GPU, unknown status
  version, route `lead`, route error, no patch, a failed receipt, a diff outside the files and a
  mode change.
- `tests/local_worker.rs` runs `acp local-worker` with a cleared environment and a `PATH` that
  cannot reach `~/.local/bin`: the applied diff and the brief it sent (numbered acceptance, no
  `check`, `--task-id`), each decline and refusal with the file left untouched, a missing
  launcher, and a resume that keeps its session id and quotes the follow-up.
- `tests/loop_local.rs`: a local builder's diff reaches the worktree, then the fake verifier and
  reviewer run and the integration gate waits. A declined brief blocks the run with one
  `spawn_failed` attempt and no replacement. The next local task is still accepted, and a paid
  run under the same task id builds to its gate. A failed review resumes the local builder with
  its session id, a follow-up file and the same `--task-id`, and the second brief quotes the
  findings. An effort or a non-local model is refused. The history reopens with the `local`
  agent.
- `tests/cli.rs`: `team preflight --provider local --model auto` finds the fake launcher on the
  daemon's `PATH` and is not blocked. An effort is refused. Every test binary puts the fake
  `local-models` first on `PATH`, so no test can reach a real launcher.
- Unit tests: the chokepoint takes only the exact fresh and resume argv, patch confinement, hunk
  counting and the brief.
- `tests/team.rs`: `local` is refused for the reviewer and the lead, and with an effort.
- A launcher that never answers is gone once the attempt times out, and a cancelled builder
  leaves none behind. A unit test feeds the patch check a diff made with the launcher's own
  `git diff` flags, with `index` and `\ No newline at end of file` lines, and applies it.
- Not covered: a missing session line in the loop, and an older build refusing the history. That
  last needs an older binary.

No test starts a model. A live check needs the person's explicit go-ahead and a free GPU.

## Requests to LocalModels

These are for that framework's maintainers. This design does not edit that repository.

1. Accept `--client acp` so the ledger attributes ACP jobs separately from Claude Code and Codex.
   The launcher accepts only `codex` and `claude` today, so the worker passes no `--client`.
2. Add a `receipt_version` to `run` receipts, so ACP can refuse a shape it does not know.
3. Confirm that `--workspace` pointing at a Git worktree resolves the named files against that
   worktree and not the main checkout. The launcher's `workspace_root` resolves an explicit
   `--workspace` to that path itself, so this is answered by its code. No live run has shown it.
4. A way to stop, or not start, the workspace daemon that `route` and `run` start for each
   workspace. Every ACP local attempt has its own worktree, so each one leaves a daemon behind
   today.
5. Name the receipt fields that hold the patch and its paths on the private-server routes (plain
   Qwen and Inkling), the same as on the daemon route.

## Open questions for the owner

1. **Daemon-side local builder, or host-side routing only?**
   Recommended: the daemon-side builder. Local proposals then get the same worktree isolation,
   verifier, reviewer and gate as paid ones. Host-only routing is faster to build and needs no
   core change, but local diffs would skip those checks.
2. **Where should the fallback to a paid builder live?**
   Recommended: in the plugin helper, as a new run under the same task id. The daemon then
   needs no cross-provider replacement rule.
3. **Should the launcher's `check` command ever be passed through?**
   Recommended: no, until LocalModels sandboxes that command. Its roadmap lists the work. ACP's
   verifier already runs the checks inside a sandbox.
4. **Should local-first be on for QRSPI task slices as well as single delegations?**
   Recommended: yes, for slices that name one or two supported files. QRSPI keeps its own gates.

## Changes made while implementing

- There is no `--launcher` argument. The chokepoint refuses absolute argv paths outside the
  state directory and the worktree, so the worker resolves `local-models` on its own `PATH`.
- The patch field is `result.patch`, confirmed in the launcher's code.
- `team.roles`, the setup catalog that the Mac app and the plugin read, leaves out `local` and
  its models, as it does for the debater. A host chooses `local` per run.
- Offline evidence is refused for a local builder.
- The worker passes no `--client`, because the launcher accepts only `codex` and `claude`.
- A local decline is not recorded as an admission refusal. A Claude or Codex
  `provider_model_unavailable` blocks later runs on the same assignment until a person acts. A
  local one describes one brief, so it would otherwise switch the local builder off after the
  first task the launcher routes to the lead.
- The plugin helper calls no `route` and no `budget` command. The worker routes the brief in its
  own worktree, and `run --task-id` already records each local try in the launcher's ledger.
- A failed local run that spends its strikes is not retried on the fallback automatically.
  `result` names the fallback, and the lead repeats the call.
- Questions 2 and 3 are implemented as recommended: the fallback lives in the plugin helper, and
  the launcher's `check` is never sent. Question 4 is not: QRSPI slices go through `acp plan`,
  which uses the saved team.
