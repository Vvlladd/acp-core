# ACP Core

**A local agent control plane for work you can inspect and approve.** Keep your existing Claude Code
or Codex conversation as the lead. ACP coordinates role-scoped workers, isolated Git worktrees,
selected checks, recorded evidence and recovery. You approve integration by default. You can also
authorize the lead for one run. ACP then checks the selected results against the exact patch
before committing locally. [Per-run lead approval](docs/PROTOCOL.md#lead-approval-for-one-run)

**MIT licensed:** Rust CLI/daemon, MCP/socket interfaces, roles, schemas, tests and the matching
Swift Review analyzer. The optional Mac app is developed separately and remains private. It is
not required to install, build or use this core. Provider access comes from your own accounts.

[Install](docs/INSTALLATION.md) · [Host skill](https://github.com/Vvlladd/acp-plugin) ·
[Architecture](#architecture) · [Contribute](CONTRIBUTING.md) · [Security](SECURITY.md) ·
[Roadmap](ROADMAP.md) · [MIT license](LICENSE)

## Install

Most users should install the compiled CLI/helper and the free host plugin using the
[installation guide](https://github.com/Vvlladd/acp-plugin/blob/main/docs/INSTALLATION.md).
No Rust compiler or Mac app is needed for the binary route. Apple Silicon/macOS 26+ is the initial
preview target; local verification is on macOS 27. Downloads are currently ad hoc signed,
**not Developer ID signed or notarized**. Clean-machine and full fresh-host acceptance remain open.

Contributors with Rust 1.94+ and Xcode 27 can build both executables from this repository:

```sh
git clone https://github.com/Vvlladd/acp-core.git
cd acp-core
bash scripts/install-source.sh
```

The script prints the exact PATH command for its new install directory. It does not overwrite an
existing runtime, edit shell profiles, start a daemon or install a host plugin. Then follow the
[skill installation steps](https://github.com/Vvlladd/acp-plugin/blob/main/docs/INSTALLATION.md#2-install-the-skill-in-your-preferred-host)
and run `acp doctor --repo /absolute/path/to/your/repository` before delegating.

## What is implemented

- Build with isolated workers and selected verifier/reviewer/security checks.
- Audit an explicitly selected source snapshot without a builder or integration.
- Record execution choices, attempts, evidence and recoverable history locally.
- Freeze review evidence and offer human approval by default. An explicitly authorized lead can
  decide plans and authorize one verified local commit per integration gate.
- Run standalone advisory Swift Review using the bundled, locally sandboxed analyzer.
- [Debate another model](#debate-another-model): the host argues one side and a read-only
  worker from the other provider argues the other, until the host stops it.

### Audits in CLI 0.1.2

Choose [a reviewer for one audit](docs/PROTOCOL.md#one-reviewer-for-a-single-audit)
without changing the saved team. ACP records binary metadata, supports optional
visual inspection and divides large text patches into bounded review batches.
The host can [recover a lost submission reply](docs/PROTOCOL.md#recover-an-uncertain-audit-submission)
using the original guarded request. Check [coverage and upgrade compatibility](docs/PROTOCOL.md#audit-batches-and-coverage)
before upgrading existing state. Use compatible readers after writing a new
audit snapshot or debate. Older owners may refuse the entire history.

### Other December preview features

- [Check the team](docs/PROTOCOL.md#preflight-before-delegation) before delegation.
  Add `--native` to plan which checks need the host.
- A builder or verifier whose only schema error is a long summary can keep its
  original result and continue after bounded shortening and full validation.
- [Record host delivery](docs/PROTOCOL.md#record-a-separate-host-delivery) against
  a separate local commit. A person decides closure and any later
  [worktree retirement](docs/PROTOCOL.md#retained-worktrees-and-deliberate-cleanup) independently.
- [Inspect storage or export diagnostics](docs/PROTOCOL.md#storage-and-diagnostics).
  Worktree retirement uses system Trash and checks the returned recovery location.
- The matching viewer groups plan items across restarts. Use compatible
  readers before recording new delivery events.

An existing host conversation stays the lead. Switching its model is the host's responsibility.
The daemon has a closed provider/model catalog; MCP support does not imply compatibility with
arbitrary providers or models. Automatic Swift checks in builder workflows and the proposed
codebase decision-memory product are future work, not features of this preview.

### Lead approval for one run

A person can authorize a designated Claude Code or Codex lead for an eligible run from the CLI,
the optional Mac app, or a paired browser client that implements the [socket contract](docs/PROTOCOL.md#lead-approval-for-one-run).
The daemon asks for confirmation in a macOS system dialog. A lead can then decide plans and
authorize integration after the selected checks pass for the exact frozen builder attempt.
ACP creates the commit in the task worktree. Merging, pushing, escalations, external verification
and native access grants require separate human action. Ordinary runs keep their existing human
approval workflow. This grant applies to ACP run decisions independently of QRSPI development gates.

The public core provides the CLI and daemon contract. The optional browser and Mac interfaces
are maintained separately. Downloaded previews may predate these capabilities.

### Working away from the Mac

Choose lead approval for a single build or a plan of related tasks. Confirm that run
once in macOS before leaving if the lead should make eligible local commits. The
lead can then handle routine decisions and repairs within the authorized scope.
Without that confirmation, checks can still run and the commit waits. Native access,
host verification attestations, escalations and publishing remain human decisions.

[Verifier scratch and blocked checks](docs/PROTOCOL.md#blocked-verification-and-human-host-evidence)
explain how the reviewer can finish while a test environment is blocked. Before
proposing a push, check that verifier scratch was removed and the reviewed diff
contains only intended source files.

### Debate another model

With CLI 0.1.2, `acp debate start <file.json>` starts a read-only
**debater** from a per-debate opponent, usually the other provider: Claude Code debates a Codex
model and Codex debates a Claude model. The host conversation argues its side through
`acp await` and `acp send` until it decides to stop, unless the person sets `rounds` or
`runBudgetUsd`. The debater works in an empty private directory with no repository, MCP server,
gate or commit, and each turn is a schema-checked `debate-turn`. `acp debate end <run-id>` closes it. A state directory that
holds a debate needs a build with debates. [Protocol](docs/PROTOCOL.md#debates) ·
[Design](docs/design-debate.md) · host skill `acp-debate` in the [plugin](https://github.com/Vvlladd/acp-plugin)

```mermaid
sequenceDiagram
    autonumber
    participant Host as Host conversation (Claude Code or Codex)
    participant CLI as acp CLI
    participant Core as Daemon core
    participant Worker as Debater (other provider, read-only)
    Host->>CLI: acp debate start debate.json
    CLI->>Core: debate.start (topic, position, opponent, rounds, budget)
    Core->>Core: Validate catalog, admission and budget, record run (mode debate)
    Core->>Worker: Turn 1 with checked argv
    Worker-->>Core: debate-turn JSON (schema-validated)
    Host->>CLI: acp await agent
    CLI-->>Host: Bounded head of the turn
    loop Until the round limit, convergence or end
        Host->>CLI: acp send agent rebuttal
        CLI->>Core: send_message (round check, framed as argument data)
        Core->>Worker: Resume the provider session
        Worker-->>Core: Next debate-turn JSON
        Host->>CLI: acp await agent
    end
    Host->>CLI: acp debate end run
    CLI->>Core: debate.end, run Completed
```

### Choose one run's worker and read its result

On `main` since 10 December 2026 and not yet in a packaged release:
[design](docs/design-per-run-workers.md).

`acp delegate --role builder --provider <provider> --model <id> [--effort <level>]` starts one
run on a worker other than the saved team's, without editing `team.json`. The daemon checks the
choice against its catalog and the role's model list, records it on the run and refuses it for an
existing run or a daemon-started lead. `acp team preflight --provider … --model …` checks the same
choice first. `acp result <run-id> [--wait-sec N]`, or `--wait-sec N` on `acp delegate`, prints
one JSON object with the run's status, each agent's attempts, the result path and a bounded
preview, the branch to review and the gates waiting for a person. It reads only and never decides
a gate. A builder can also be a model from the LocalModels framework on this Mac:
`--provider local --model auto`. It is the builder only, for one or two existing `.py`, `.rs` or
`.swift` files. ACP applies only its patch to those files, then verifies and reviews it as usual.
[Worker choice](docs/PROTOCOL.md#one-runs-worker) ·
[Local builder](docs/PROTOCOL.md#local-builder) ·
[Run result](docs/PROTOCOL.md#one-call-run-result)

```sh
acp delegate --role builder --provider codex --model gpt-6-astra --effort high \
  --accept "add(1, 2) === 3" --wait-sec 600 "Add src/adder.ts exporting add(a, b)."
```

## Architecture

### HLD — clients, runtime and authority

```mermaid
flowchart TB
    subgraph public["MIT public components"]
        skill["Host skill and plugin<br/>acp-plugin"]
        cli["acp CLI / MCP proxy"]
        daemon["Rust daemon<br/>one owner per repository"]
        analyzer["Matching Swift analyzer<br/>standalone advisory checks"]
    end
    host["Existing Claude Code / Codex conversation"]
    human["Human developer"]
    app["Optional private Mac app"]
    workers["Role-scoped Claude / Codex workers<br/>Builder · Verifier · Reviewer · Security"]
    trees[("Isolated Git worktrees")]
    records[("Local event history<br/>frozen diffs and check evidence")]
    skill --> host --> cli
    cli -->|CLI: local socket, MCP: agent tools| daemon
    app -->|local socket| daemon
    human -->|setup and approval via own CLI / app| daemon
    daemon -->|checked argv and provider sandbox| workers --> trees
    daemon --> records
    daemon -->|bounded source-only request| analyzer
    records --> human
    classDef free fill:#dcfce7,stroke:#15803d,color:#14532d
    classDef human fill:#fef3c7,stroke:#b45309,color:#451a03
    class skill,cli,daemon,analyzer free
    class human,app human
```

### LLD — execution and evidence

```mermaid
sequenceDiagram
    autonumber
    actor Human
    participant Lead as Host and skill / MCP
    participant Entry as CLI or MCP boundary
    participant CoreActor as Core actor and policy
    participant Supervisor as Checked process supervisor
    participant Git as Isolated worktree
    participant History as Durable events and frozen evidence
    Human->>Lead: Task, reuse saved team or confirm exact setup
    Lead->>Entry: Submit bounded work
    Entry->>CoreActor: Validate role, caller scope and execution settings
    CoreActor->>History: Record run and selected checks
    CoreActor->>Git: Prepare isolated builder worktree
    CoreActor->>Supervisor: Launch builder with checked argv
    Supervisor->>Git: Builder edits, workers never commit
    Supervisor-->>CoreActor: Schema-validated result
    CoreActor->>Supervisor: Run selected checks on this attempt
    alt Repair required and allowed
        CoreActor->>Supervisor: Repair and repeat selected checks
    else Ready for a decision
        CoreActor->>History: Freeze exact diff, attempt and check evidence
        CoreActor-->>Lead: Pending gate
        alt Ordinary run
            Lead-->>Human: Present evidence and wait
            Human->>Entry: Approve using human CLI / socket client
            Entry->>CoreActor: Human gate approval
        else Run authorized by a person
            Lead->>Entry: Cite the exact builder attempt and frozen hash
            Entry->>CoreActor: Authenticate lead and validate selected checks
        end
        CoreActor->>Git: Recheck approved bytes under worktree lock, commit locally
        CoreActor->>History: Record resulting commit
    end
    Note over Lead,CoreActor: Direct MCP cannot approve. Opt-in and human decisions on opted-in runs use a macOS system dialog.
```

### Source map

| Responsibility | Source |
|---|---|
| CLI and setup | `src/cli.rs`, `src/cli_entry.rs`, `src/cli_app.rs` |
| Agent MCP and human socket doors | `src/mcp/`, `src/ipc/` |
| Policy, teams, loop, gates and history | `src/core/` |
| Checked process launch and recovery | `src/core/supervisor.rs`, `src/core/recovery.rs` |
| Git isolation and immutable snapshots | `src/workspace/` |
| Provider-specific adapters | `src/providers/` |
| Embedded catalog, prompts and schemas | `roles/`, `schemas/` |
| Advisory Swift analysis | `src/checks/`, `tools/acp-swift-checks/` |
| Fake-provider tests and fixtures | `tests/`, `fixtures/`, `src/bin/` |

## Development

```sh
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
swift test --package-path tools/acp-swift-checks --force-resolved-versions
```

Tests use fake providers by default. Real-provider probes stay ignored and require explicit human
authorization; ordinary contributions must not run them. Local sockets, Git and process inspection
must work in the test environment. Read [CONTRIBUTING.md](CONTRIBUTING.md) for the trust boundaries.
Historical design references in code comments refer to internal development records that are not
part of this fresh public history; public behavior is described here and in [the protocol guide](docs/PROTOCOL.md).

## License and dependencies

ACP code in this repository is [MIT](LICENSE), including the original Swift analyzer. Dependencies
retain their own licenses: see [third-party guidance](THIRD-PARTY-NOTICES.md). Binary distributions
include dependency notices. The license does not cover the separately maintained private Mac app.

## Verification — 2026-10-12

The independent core passed **658 Rust tests, with nine live probes ignored**, warnings-denied
Clippy and **five Swift analyzer tests**. The source installer built both executables. The packaged
preview passed disposable Swift Review acceptance and sandbox denial checks. The public
[plugin compatibility record](https://github.com/Vvlladd/acp-plugin/blob/main/docs/COMPATIBILITY.md)
records the anonymous download and isolated skill-installation check. No provider calls were made.
Clean-machine, complete fresh-host/provider workflows and notarization remain separate acceptance.
