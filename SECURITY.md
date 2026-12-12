# Security and trust boundaries

Report suspected vulnerabilities through [GitHub private vulnerability reporting](https://github.com/Vvlladd/acp-core/security/advisories/new).
Do not post credentials, customer code or raw private agent logs in public issues.

ACP validates roles, provider/model choices and argv; writing workers use isolated Git worktrees
and provider-specific sandboxing. It records review evidence against the exact attempt and diff.
Ordinary integration requires human approval. For an authorized run, only its designated lead
can use the lead decision path and only for plans or eligible local integration. Direct MCP
cannot approve. Escalations, external verification and native access grants remain human decisions.

The local Unix socket accepts the owning OS user. Same-user shell access can impersonate an
ordinary CLI client. For a lead opt-in and human decisions on an opted-in run, the daemon uses a
macOS system dialog with Cancel as the default. It binds the affirmative response to the exact
operation and rechecks the actor state before recording a decision. Systems without interactive
macOS confirmation refuse these operations. This is a local interaction boundary. Protect the OS
account, trusted desktop automation, runtime and state directory.

Claude code and security reviewers receive only Read, Glob and Grep as built-in
tools, with an empty strict MCP configuration. The CLI denies additional permission
prompts. These tool restrictions do not provide kernel filesystem confinement.
Managed policy may deny reads or require hooks. Only assign repositories and
artifacts that the selected provider may inspect. Binary metadata controls the
review patch, while the isolated checkout still contains tracked assets. A visual
report is a worker assertion. ACP validates eligible paths, coverage and hashes.

Claude and Codex sandbox behavior is provider- and version-specific. The spawned Codex lead is
pinned to `codex-cli 0.171.0-alpha.13`. The writing-worker sandbox has a separate measurement
baseline at `codex-cli 0.132.0` and Doctor warns on drift. After a Codex upgrade,
`python3 scripts/codex-sandbox-probe.py` re-measures a worker's write and connection limits with
Codex's own sandbox command and the worker's settings. It starts no model and is not a worker
run. On 11 December 2026 it found the baseline's limits on `codex-cli 0.177.0-alpha.2.1`: a
writer could write only inside its worktree. Use the executable catalog and Doctor
before provider work. Dated rates are estimates,
and a model with no rate may have incomplete dollar accounting.

A local builder (`--provider local`) has no kernel sandbox. ACP's own `acp local-worker`
asks the LocalModels launcher for one proposal and never sends the launcher's `check` command,
which would run with the person's rights. The worker applies only a patch to the task's named
`.py`, `.rs` or `.swift` files. It refuses new, deleted, renamed, copied, mode-changed and binary
files, and runs no worker-supplied command. The launcher and its model run outside the worktree
with the person's own rights. Its workspace daemon keeps state under `~/.local/state/localmodels`,
and ACP does not stop that daemon. Doctor says when `local-models` is missing and that this patch
check is the boundary. See [the local builder](docs/PROTOCOL.md#local-builder).

Swift Review uses a bounded source-only request to its fixed local helper and remains advisory.
Disabled, unavailable, interrupted or failed checks must stay distinguishable from successful ones.
Downloaded previews are currently ad hoc signed, not notarized. Preserve quarantine and do not
use this project's installer to disable OS protection. Official signed distribution is pending.
