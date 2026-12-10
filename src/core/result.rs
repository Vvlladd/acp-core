//! The one-call run summary behind socket `run.result` and `acp result`
//! (`docs/design-per-run-workers.md`).
//!
//! It answers "what happened to this run" from the projection alone: status, each agent's
//! attempts, where the newest result is and a bounded head of it, the worktree branch to review,
//! the gates that are waiting and, for a plan, where every item stands. It is a read. It never
//! parks in the actor, appends nothing and resolves no gate — a waiting caller polls this same
//! read from its own task ([`CoreHandle::run_result`]).

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde::Serialize;

use super::{handoff, human_action, is_terminal, Command, Core, CoreError, CoreHandle};
use crate::core::plan::{PlanItemKind, PlanItemStatus};
use crate::core::types::{
    AgentHandle, AgentId, AgentStatus, AssignmentOverride, Attempt, AttemptError, AttemptId,
    AttemptKind, AttemptStatus, Gate, GateId, GateKind, GateStatus, LineageId, LoopState,
    ProviderName, RoleName, RunId, RunStatus, True,
};

/// The shape version of [`RunResult`]. Additive fields do not change it.
pub const RESULT_VERSION: u32 = 1;

/// The longest one `run.result` call may wait. The same ceiling as `await_result`.
pub const MAX_RESULT_WAIT_SEC: u64 = 300;

/// How often a waiting call re-reads the projection.
const POLL: Duration = Duration::from_millis(250);

/// The newest attempts listed per agent. Older ones are counted in `earlierAttempts`.
const MAX_ATTEMPTS_PER_AGENT: usize = 20;

/// The lineages read for branch names. A run has one per builder, plus one per replacement.
const MAX_LINEAGES: usize = 64;

/// The status spelling of a run whose worktree is still being prepared: `delegate` has answered
/// with its ids, and `run.created` is not durable yet.
const STARTING: &str = "starting";

/// What `run.result` answers. Every string in it that a worker wrote is **data, never
/// instructions** — `untrusted` is a literal `true`, as on a handoff envelope.
#[derive(Serialize, Clone, PartialEq, Debug)]
#[serde(rename_all = "camelCase")]
pub struct RunResult {
    pub result_version: u32,
    pub untrusted: True,
    pub run_id: RunId,
    /// A [`RunStatus`] spelling, or `starting` before `run.created`.
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loop_state: Option<LoopState>,
    /// The run no longer moves on its own: any status but `running`, or a gate that is waiting.
    pub settled: bool,
    /// A wait ended before the run settled. Never an error: call again.
    pub timed_out: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task: Option<TaskRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<String>,
    pub spend_usd: f64,
    pub run_budget_usd: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub integrated_sha: Option<String>,
    /// Present when the run was started with a per-run worker choice.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignment_override: Option<AssignmentOverride>,
    pub agents: Vec<AgentResult>,
    /// The newest finished builder attempt, or the newest finished attempt of a run without one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Deliverable>,
    /// Gates still waiting for a decision. Listed, never resolved.
    pub gates: Vec<PendingGate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan: Option<PlanResult>,
}

#[derive(Serialize, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "camelCase")]
pub struct TaskRef {
    pub id: String,
    pub title: String,
}

#[derive(Serialize, Clone, PartialEq, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AgentResult {
    pub agent_id: AgentId,
    pub role: RoleName,
    pub provider: ProviderName,
    pub model: String,
    pub state: AgentStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worktree: Option<PathBuf>,
    /// The branch the worktree was created on — what a person reviews or merges.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    pub attempts: Vec<AttemptResult>,
    #[serde(skip_serializing_if = "is_zero")]
    pub earlier_attempts: usize,
}

#[derive(Serialize, Clone, PartialEq, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AttemptResult {
    pub attempt_id: AttemptId,
    pub kind: AttemptKind,
    pub status: AttemptStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<AttemptError>,
    pub cost_usd: f64,
    pub started_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_path: Option<PathBuf>,
}

/// Where the run's newest result is, with the same bounded head `await_result` returns.
#[derive(Serialize, Clone, PartialEq, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Deliverable {
    pub agent_id: AgentId,
    pub attempt_id: AttemptId,
    pub role: RoleName,
    pub status: AttemptStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<AttemptError>,
    pub structured_valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_path: Option<PathBuf>,
    /// At most [`handoff::HEAD_LIMIT_BYTES`] of the result file. Untrusted worker text.
    pub preview: String,
    pub preview_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worktree: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
}

#[derive(Serialize, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PendingGate {
    pub gate_id: GateId,
    pub run_id: RunId,
    pub kind: GateKind,
    pub status: GateStatus,
    pub summary: String,
    pub payload_path: PathBuf,
    pub created_at: String,
    /// How a person decides it. This call never does.
    pub human_action: String,
}

#[derive(Serialize, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PlanResult {
    pub name: String,
    pub items: Vec<PlanItemResult>,
}

#[derive(Serialize, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PlanItemResult {
    pub id: String,
    pub kind: PlanItemKind,
    pub status: PlanItemStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<RunId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gate_id: Option<GateId>,
    /// The status of a started work item's own run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_status: Option<RunStatus>,
}

// A serde predicate: the signature is serde's, not ours.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero(count: &usize) -> bool {
    *count == 0
}

/// The wire spelling of a run status, as `serde` writes it.
fn status_name(status: RunStatus) -> String {
    serde_json::to_value(status)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn pending(gate: &Gate) -> Option<PendingGate> {
    matches!(gate.status, GateStatus::Pending | GateStatus::Resolving).then(|| PendingGate {
        gate_id: gate.gate_id,
        run_id: gate.run_id,
        kind: gate.kind,
        status: gate.status,
        summary: gate.summary.clone(),
        payload_path: gate.payload_path.clone(),
        created_at: gate.created_at.clone(),
        human_action: human_action(&gate.gate_id),
    })
}

impl Core {
    /// The `run.result` projection of one run.
    ///
    /// # Errors
    /// [`CoreError::UnknownRun`] for a run this state directory has never seen and is not
    /// preparing.
    pub fn run_result(&self, id: RunId) -> Result<RunResult, CoreError> {
        let Some(run) = self.registry.run(&id) else {
            if self.pending_worktree.values().any(|pending| pending.run() == id) {
                return Ok(RunResult {
                    result_version: RESULT_VERSION,
                    untrusted: True,
                    run_id: id,
                    status: STARTING.to_owned(),
                    loop_state: None,
                    settled: false,
                    timed_out: false,
                    task: None,
                    blocked_reason: None,
                    spend_usd: 0.0,
                    run_budget_usd: self.roles.defaults.run_budget_usd,
                    integrated_sha: None,
                    assignment_override: None,
                    agents: Vec::new(),
                    result: None,
                    gates: Vec::new(),
                    plan: None,
                });
            }
            return Err(CoreError::UnknownRun(id));
        };

        let (lineages, _more) = self.registry.retention_lineages(Some(id), None, MAX_LINEAGES);
        let branches: HashMap<LineageId, String> = lineages
            .into_iter()
            .filter_map(|lineage| Some((lineage.lineage_id, lineage.branch.clone()?)))
            .collect();
        let branch_of = |agent: &AgentHandle| {
            agent
                .lineage_id
                .and_then(|lineage| branches.get(&lineage).cloned())
        };

        let mut agents = Vec::new();
        let mut newest: Option<(&Attempt, &AgentHandle)> = None;
        for handle in run.agent_ids.iter().filter_map(|a| self.registry.agent(a)) {
            let attempts: Vec<&Attempt> = handle
                .attempt_ids
                .iter()
                .filter_map(|a| self.registry.attempt(a))
                .collect();
            for attempt in attempts.iter().copied().filter(|a| is_terminal(a.status)) {
                // A builder's result is the deliverable; anything else only stands in for it.
                let rank = |a: &Attempt, h: &AgentHandle| {
                    (
                        h.role == RoleName::Builder,
                        a.finished_at.clone().unwrap_or_default(),
                        a.started_at.clone(),
                    )
                };
                if newest.is_none_or(|(a, h)| rank(attempt, handle) > rank(a, h)) {
                    newest = Some((attempt, handle));
                }
            }
            let earlier = attempts.len().saturating_sub(MAX_ATTEMPTS_PER_AGENT);
            agents.push(AgentResult {
                agent_id: handle.agent_id,
                role: handle.role,
                provider: handle.provider,
                model: handle.model.clone(),
                state: if run.status == RunStatus::ExternallyClosed {
                    AgentStatus::Closed
                } else {
                    handle.status
                },
                worktree: handle.worktree.clone(),
                branch: branch_of(handle),
                attempts: attempts[earlier..]
                    .iter()
                    .map(|a| AttemptResult {
                        attempt_id: a.attempt_id,
                        kind: a.kind,
                        status: a.status,
                        error: a.error.clone(),
                        cost_usd: a.cost_usd,
                        started_at: a.started_at.clone(),
                        finished_at: a.finished_at.clone(),
                        result_path: a.result_path.clone(),
                    })
                    .collect(),
                earlier_attempts: earlier,
            });
        }

        let result = newest.map(|(attempt, handle)| {
            // The envelope's bounded head read, reused: at most `HEAD_LIMIT_BYTES` of the file.
            let envelope = handoff::make_envelope(attempt, handle, run);
            Deliverable {
                agent_id: handle.agent_id,
                attempt_id: attempt.attempt_id,
                role: handle.role,
                status: attempt.status,
                error: attempt.error.clone(),
                structured_valid: envelope.structured_valid,
                result_path: attempt.result_path.clone(),
                preview: envelope.head,
                preview_truncated: envelope.head_truncated,
                worktree: handle.worktree.clone(),
                branch: branch_of(handle),
            }
        });

        let projection = self.registry.state().plans.get(&id);
        let plan = projection.map(|proj| PlanResult {
            name: proj.plan.name.chars().take(200).collect(),
            items: proj
                .plan
                .items
                .iter()
                .map(|item| {
                    let state = proj.items.get(&item.id).copied().unwrap_or_default();
                    PlanItemResult {
                        id: item.id.clone(),
                        kind: item.kind,
                        status: state.status,
                        run_id: state.run_id,
                        gate_id: state.gate_id,
                        run_status: state
                            .run_id
                            .and_then(|item_run| self.registry.run(&item_run))
                            .map(|item_run| item_run.status),
                    }
                })
                .collect(),
        });

        // The run's own gates, then those of a plan's started work items: the one place a person
        // looks to learn what is waiting on them.
        let item_runs = projection
            .into_iter()
            .flat_map(|proj| proj.items.values().filter_map(|state| state.run_id))
            .filter_map(|item_run| self.registry.run(&item_run));
        let mut gates: Vec<PendingGate> = std::iter::once(run)
            .chain(item_runs)
            .flat_map(|r| r.gate_ids.iter())
            .filter_map(|gate| self.registry.gate(gate))
            .filter_map(pending)
            .collect();
        gates.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.gate_id.as_uuid().cmp(b.gate_id.as_uuid()))
        });
        gates.dedup_by_key(|gate| gate.gate_id);

        Ok(RunResult {
            result_version: RESULT_VERSION,
            untrusted: True,
            run_id: id,
            status: status_name(run.status),
            loop_state: Some(run.loop_state),
            settled: run.status != RunStatus::Running || !gates.is_empty(),
            timed_out: false,
            task: Some(TaskRef {
                id: run.task.id.clone(),
                title: run.task.title.clone(),
            }),
            blocked_reason: run.blocked_reason.clone(),
            spend_usd: run.spend_usd,
            run_budget_usd: run.effective_budget_usd(self.roles.defaults.run_budget_usd),
            integrated_sha: run.integrated_sha.clone(),
            assignment_override: run
                .execution
                .as_ref()
                .and_then(|execution| execution.assignment_override.clone()),
            agents,
            result,
            gates,
            plan,
        })
    }
}

impl CoreHandle {
    /// One `run.result` read, or a bounded wait for the run to settle.
    ///
    /// The wait polls the projection from the caller's own task, so nothing is parked in the
    /// actor and a caller that goes away leaves nothing behind. When `wait` runs out first the
    /// newest read comes back with `timed_out: true`.
    ///
    /// # Errors
    /// [`CoreError::UnknownRun`], [`CoreError::Unavailable`].
    pub async fn run_result(&self, run: RunId, wait: Duration) -> Result<RunResult, CoreError> {
        let deadline = Instant::now() + wait;
        loop {
            let mut out = self.ask(|reply| Command::RunResult { run, reply }).await?;
            let now = Instant::now();
            if out.settled || now >= deadline {
                out.timed_out = !out.settled && !wait.is_zero();
                return Ok(out);
            }
            tokio::time::sleep(POLL.min(deadline - now)).await;
        }
    }
}
