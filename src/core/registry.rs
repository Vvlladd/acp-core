//! The event log and its projection — sole writer of `events.jsonl`.
//! Implemented in T09 (`reports/03-design.md` § `src/core/registry.rs`).
//!
//! `<state_dir>/runs/<runId>/events.jsonl` is the only durable truth (design, § On-disk layout).
//! [`Registry::append`] writes and flushes the line **before** [`reduce`] touches the projection —
//! write-then-apply, so a crash can only ever lose the in-memory copy of state the log rebuilds.
//! [`Registry::open`] replays every log through the same [`reduce`] used at write time, which is
//! what makes "reopen after kill" produce a byte-for-byte identical [`State`].
//!
//! Idempotency (C2) is a property of [`reduce`], not of the caller: a duplicated tail line —
//! re-parsed after a restart and appended again with a fresh `seq` — must not regress a terminal
//! attempt's status and must not charge its cost twice. Tailer-derived events therefore carry
//! `srcLine`, and the reducer dedupes `attempt.usage` / `attempt.result` on
//! `(attemptId, kind, srcLine)`.
//!
//! Directories are created 0700 and files 0600. `libc::umask(0o077)` is set once at process start
//! (T43, `src/main.rs`), so the explicit modes here are belt-and-braces for a state dir a caller
//! points us at rather than the only control.
//!
//! This module must not know about providers, git or processes (design, § `src/core/registry.rs`).

use super::types::Task;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;

use crate::core::types::{
    GateRepairBinding,
    AgentHandle, AgentId, AgentStatus, Attempt, AttemptId, AttemptStatus, Event, EventBase,
    EventPayload, Gate, GateId, GateStatus, LineageId, LineageState, LoopState, MessageRole,
    NewEvent, Run, RunId, RunStatus,
};

/// Slots in the event broadcast channel; a subscriber that falls further behind is lagged on
/// purpose rather than allowed to grow an unbounded queue (design, § Local IPC contract).
pub const EVENT_CHANNEL_CAPACITY: usize = 1024;

/// `<state_dir>/runs/` — one directory per run (design, § On-disk layout).
const RUNS_DIR: &str = "runs";
/// `<state_dir>/runs/<runId>/events.jsonl` — the only durable truth.
const EVENTS_FILE: &str = "events.jsonl";
/// `<state_dir>/audit.jsonl` — policy rejections, which never touch a run log.
const AUDIT_FILE: &str = "audit.jsonl";
const COMPATIBILITY_EXAMPLE_LIMIT: usize = 8;
const MAX_RECOVERABLE_TAIL_BYTES: u64 = 8 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Anything that can stop the log being read or written. A syntactically partial trailing line
/// is tolerated; incompatible event schemas must not authorize execution from an incomplete replay.
#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    #[error("history contains {count} incompatible event record(s); use a matching ACP build; inspect with acp status --json before continuing")]
    IncompatibleHistory { count: usize },
    #[error("an inspection-only registry cannot append events")]
    InspectionOnly,
    #[error("{op} {path}: {source}")]
    Io {
        op: &'static str,
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("encoding {what}: {source}")]
    Encode {
        what: &'static str,
        #[source]
        source: serde_json::Error,
    },
}

/// Bounded, non-operational facts recovered from valid JSON records whose event schema this build
/// cannot decode. These values are for status display only and are never folded into [`State`].
#[derive(Clone, Default, Serialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CompatibilitySummary {
    pub incompatible_records: usize,
    pub run_created_records: usize,
    pub attempt_started_records: usize,
    pub other_records: usize,
    pub run_examples: Vec<IncompatibleRun>,
    pub run_examples_truncated: bool,
    pub attempt_examples: Vec<IncompatibleAttempt>,
    pub attempt_examples_truncated: bool,
}

#[derive(Clone, Serialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "camelCase")]
pub struct IncompatibleRun {
    pub run_id: RunId,
}

#[derive(Clone, Serialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "camelCase")]
pub struct IncompatibleAttempt {
    pub run_id: RunId,
    pub attempt_id: AttemptId,
    pub agent_id: AgentId,
}

fn io_err<'a>(op: &'static str, path: &'a Path) -> impl FnOnce(io::Error) -> RegistryError + 'a {
    move |source| RegistryError::Io {
        op,
        path: path.to_path_buf(),
        source,
    }
}

// ---------------------------------------------------------------------------
// Audit
// ---------------------------------------------------------------------------

/// One policy rejection, appended to `<state_dir>/audit.jsonl` (design, § Event union: "Policy
/// rejections never touch a run log (fail closed, no side effects)").
///
/// `code` is a plain string rather than `policy::PolicyCode` so the registry keeps knowing nothing
/// about policy; `policy.rs` owns the codes and stringifies them here.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntry {
    pub ts: String,
    pub tool: String,
    pub code: String,
    pub reason: String,
    pub request_digest: String,
}

impl AuditEntry {
    /// A rejection stamped with the current time.
    #[must_use]
    pub fn new(
        tool: impl Into<String>,
        code: impl Into<String>,
        reason: impl Into<String>,
        request_digest: impl Into<String>,
    ) -> Self {
        Self {
            ts: now_rfc3339(),
            tool: tool.into(),
            code: code.into(),
            reason: reason.into(),
            request_digest: request_digest.into(),
        }
    }
}

// ---------------------------------------------------------------------------
// State + reducer
// ---------------------------------------------------------------------------

/// Which tailer-derived event a `(attempt, srcLine)` pair was already applied for. `attempt.usage`
/// and `attempt.result` can be derived from the *same* transcript line (Claude's final `result`
/// line carries both), so the source line alone is not a unique key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum TailEvent {
    Usage,
    Result,
}

/// The projection of one state dir's event logs: every run, agent, attempt and gate the control
/// plane knows about. Rebuilt from scratch by [`Registry::open`], so two processes replaying the
/// same logs hold equal `State`s.
#[derive(Clone, Default, PartialEq, Debug)]
pub struct State {
    pub(super) plan_parents: HashMap<RunId, (RunId, String)>,
    last_builder: HashMap<(RunId, LineageId), AttemptId>,
    frozen_hash: HashMap<(RunId, AttemptId), (String, super::delivery::Frozen)>,
    delivery_evidence: HashMap<RunId, super::delivery::Evidence>,
    pub(super) admissions: super::preflight::AdmissionHistory,
    pub runs: HashMap<RunId, Run>,
    pub agents: HashMap<AgentId, AgentHandle>,
    pub attempts: HashMap<AttemptId, Attempt>,
    pub gates: HashMap<GateId, Gate>,
    /// B3: the plan each container run carries, folded from `plan.created`/`plan.item`. The
    /// conductor reads only this — replayed state, never anything in-memory-only.
    pub plans: HashMap<RunId, PlanProjection>,
    lineage_tasks: HashMap<(RunId, LineageId), Task>,
    /// C2 bookkeeping: the `(attempt, kind, srcLine)` triples already folded in. Private so the
    /// idempotency invariant cannot be broken from outside this module.
    pub(super) worker_inputs: HashSet<(RunId, AgentId, AttemptId)>,
    applied: HashSet<(AttemptId, TailEvent, u64)>,
}

/// One container run's plan, as the log tells it.
#[derive(Clone, PartialEq, Debug)]
pub struct PlanProjection {
    pub plan: crate::core::plan::Plan,
    pub items: std::collections::BTreeMap<String, PlanItemState>,
}

/// Where one plan item stands.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PlanItemState {
    pub status: crate::core::plan::PlanItemStatus,
    pub run_id: Option<RunId>,
    pub gate_id: Option<GateId>,
}

impl Default for PlanItemState {
    fn default() -> Self {
        PlanItemState {
            status: crate::core::plan::PlanItemStatus::Pending,
            run_id: None,
            gate_id: None,
        }
    }
}

fn close_lineage(lineage: &mut LineageState, agents: &mut HashMap<AgentId, AgentHandle>, reason: &str) {
    if !lineage.closed {
        lineage.closed = true;
        lineage.closed_reason = Some(reason.to_owned());
    }
    for id in &lineage.agent_ids {
        if let Some(agent) = agents.get_mut(id) {
            agent.resumable = false;
            agent.status = AgentStatus::Closed;
        }
    }
}

/// Folds one event into the projection. Pure, total and **idempotent for terminal attempts** (C2):
/// re-applying an already-folded `attempt.finished` / `attempt.usage` / `attempt.result` leaves
/// `State` unchanged, so a duplicated tail line replayed after a restart cannot regress a status or
/// double-charge a run.
///
/// An event about an entity we have never seen (a hand-written log, a truncated prefix) is dropped
/// rather than fabricating one: `run.created`, `agent.created`, `attempt.started`,
/// `worktree.created` and `gate.created` are the only constructors.
pub fn reduce(s: &mut State, e: &Event) {
    let run_id = e.base.run_id;
    if let Some(run) = s.runs.get_mut(&run_id) {
        run.last_seq = run.last_seq.max(e.base.seq);
        if let Some(summary) = &mut run.host_delivery {
            if summary.disposition == super::delivery::Disposition::Recorded {
                summary.stale = Some(run.last_seq) != summary.target.expected_seq.checked_add(1);
            }
        }
    }

    match &e.payload {
        EventPayload::AttemptStarted {
            attempt_id,
            agent_id,
            ..
        } => {
            if let Some(agent) = s
                .agents
                .get(agent_id)
                .filter(|a| a.run_id == run_id && a.role == super::types::RoleName::Builder)
            {
                if let Some(lineage) = agent.lineage_id {
                    s.last_builder.insert((run_id, lineage), *attempt_id);
                }
            }
        }
        EventPayload::DiffFrozen {
            attempt_id,
            diff_hash,
            diff_path,
            source_inventory_hash,
            ..
        } => {
            s.frozen_hash.insert(
                (run_id, *attempt_id),
                (
                    diff_hash.clone(),
                    super::delivery::Frozen {
                        path: diff_path.clone(),
                        inventory: source_inventory_hash.clone(),
                    },
                ),
            );
        }
        EventPayload::PlanItem {
            item_id,
            run_id: Some(child),
            ..
        } => {
            s.plan_parents.insert(*child, (run_id, item_id.clone()));
        }
        _ => {}
    }
    match &e.payload {
        EventPayload::HostDeliveryUpdated { summary, evidence } => {
            if let Some(run) = s.runs.get_mut(&run_id) {
                run.host_delivery = Some((**summary).clone());
                if let Some(evidence) = evidence {
                    s.delivery_evidence.insert(run_id, (**evidence).clone());
                }
                if summary.disposition != super::delivery::Disposition::Recorded {
                    run.status = RunStatus::ExternallyClosed;
                    run.loop_state = super::types::LoopState::Done;
                    run.blocked_reason = None;
                    // Run policy refuses further work. Preserve the provider session and
                    // lineage records until a separate, confirmed retirement closes them.
                    if let Some(plan) = s.plans.get_mut(&run_id) {
                        use super::plan::PlanItemStatus;
                        for item in plan.items.values_mut() {
                            if matches!(
                                item.status,
                                PlanItemStatus::Started | PlanItemStatus::Pending
                            ) {
                                item.status = PlanItemStatus::Skipped;
                            }
                        }
                    }
                }
            }
        }
        EventPayload::RunRecovered { recovery } => super::recovery::reduce(s, e, recovery),
        EventPayload::RunLeadAuthorized { .. } => {
            if let Some(execution) = s.runs.get_mut(&e.base.run_id).and_then(|r| r.execution.as_mut()) {
                execution.lead_approval_run_id = Some(e.base.run_id);
            }
        }
        EventPayload::AuditPrepared { snapshot } => {
            if let Some(run) = s.runs.get_mut(&run_id) {
                if run.audit.is_none() {
                    run.base_sha = snapshot.base_sha.clone();
                    run.audit = Some(crate::core::types::AuditRecord {
                        snapshot: snapshot.clone(),
                        checks: vec![],
                    });
                }
            }
        }
        EventPayload::AuditChecked { check } => {
            if let Some(audit) = s.runs.get_mut(&run_id).and_then(|run| run.audit.as_mut()) {
                if !audit
                    .checks
                    .iter()
                    .any(|old| old.attempt_id == check.attempt_id)
                {
                    audit.checks.push(check.clone());
                }
            }
        }
        EventPayload::RunCreated {
            run_budget_usd,
            repo_root,
            state_dir,
            base_ref,
            base_sha,
            task,
            steps,
            execution,
            ..
        } => {
            s.runs.entry(run_id).or_insert_with(|| Run {
                host_delivery: None, plan_parent_id: None, plan_item_id: None,
                audit: None,
                run_id,
                repo_root: repo_root.clone(),
                state_dir: state_dir.clone(),
                base_ref: base_ref.clone(),
                base_sha: base_sha.clone(),
                task: task.clone(),
                status: RunStatus::Running,
                blocked_reason: None,
                loop_state: LoopState::Building,
                created_at: e.base.ts.clone(),
                spend_usd: 0.0,
                run_budget_usd: run_budget_usd.unwrap_or(Some(15.0)),
                budget_recorded: run_budget_usd.is_some(),
                agent_ids: Vec::new(),
                gate_ids: Vec::new(),
                integrated_sha: None,
                lineages: Vec::new(),
                last_seq: e.base.seq,
                steps: *steps,
                execution: execution.clone(),
            });
        }

        EventPayload::TaskEvidenceUpdated { evidence } => {
            if let Some(run) = s.runs.get_mut(&run_id) {
                run.task.evidence = Some(evidence.clone());
            }
        }

        EventPayload::RunStatus_ { status, reason } => {
            if let Some(run) = s.runs.get_mut(&run_id) {
                run.status = *status;
                run.blocked_reason = reason.clone();
            }
        }

        EventPayload::RunBudgetChanged { run_budget_usd, .. } => {
            if let Some(run) = s.runs.get_mut(&run_id) {
                run.run_budget_usd = *run_budget_usd;
                run.budget_recorded = true;
            }
        }

        EventPayload::RunBudgetBlocked { .. } => {}

        EventPayload::LoopStateChanged { state, .. } => {
            if let Some(run) = s.runs.get_mut(&run_id) {
                run.loop_state = *state;
            }
        }

        EventPayload::WorktreeCreated {
            agent_id,
            lineage_id,
            path,
            delegated_task,
            ..
        } => {
            if let Some(run) = s.runs.get_mut(&run_id) {
                let lineage = lineage_mut(run, *lineage_id);
                lineage.worktree.clone_from(path);
                if let Some(task) = delegated_task {
                    s.lineage_tasks.entry((run_id, *lineage_id)).or_insert_with(|| task.clone());
                }
                if !lineage.agent_ids.contains(agent_id) {
                    lineage.agent_ids.push(*agent_id);
                }
            }
        }

        // The worktree is gone from disk, so the lineage that owned it is over. `lineage.closed`
        // normally arrives first and is authoritative about the reason; this only closes a lineage
        // that is somehow still open.
        EventPayload::WorktreeRetired { path, reason, .. } => {
            if let Some(run) = s.runs.get_mut(&run_id) {
                // An explicit lineage.closed already selected its owner. A legacy path-only
                // record can select a lineage only when that path has one recorded owner.
                let mut owners = run.lineages.iter_mut().filter(|lineage| lineage.worktree == *path);
                if let (Some(owner), None) = (owners.next(), owners.next()) {
                    close_lineage(owner, &mut s.agents, reason);
                }
            }
        }

        EventPayload::AgentCreated {
            agent_id,
            role,
            provider,
            model,
            lineage_id,
            depth,
            parent_agent_id,
            origin,
            writes,
            cwd,
            worktree,
        } => {
            s.agents.entry(*agent_id).or_insert_with(|| AgentHandle {
                agent_id: *agent_id,
                run_id,
                role: *role,
                provider: *provider,
                model: model.clone(),
                lineage_id: *lineage_id,
                depth: *depth,
                parent_agent_id: *parent_agent_id,
                origin: *origin,
                writes: *writes,
                worktree: worktree.clone(),
                cwd: cwd.clone(),
                session_id: None,
                status: AgentStatus::Starting,
                resumable: false,
                attempt_ids: Vec::new(),
                created_at: e.base.ts.clone(),
            });
            if let Some(run) = s.runs.get_mut(&run_id) {
                if !run.agent_ids.contains(agent_id) {
                    run.agent_ids.push(*agent_id);
                }
                if let Some(lineage_id) = lineage_id {
                    let lineage = lineage_mut(run, *lineage_id);
                    if lineage.worktree.as_os_str().is_empty() {
                        if let Some(worktree) = worktree {
                            lineage.worktree.clone_from(worktree);
                        }
                    }
                    if !lineage.agent_ids.contains(agent_id) {
                        lineage.agent_ids.push(*agent_id);
                    }
                }
            }
        }

        EventPayload::AgentSession {
            agent_id,
            attempt_id,
            session_id,
            src_line,
        } => {
            if let Some(agent) = s.agents.get_mut(agent_id) {
                agent.session_id = Some(session_id.clone());
                agent.resumable = agent.status != AgentStatus::Closed;
            }
            bump_src_line(s, attempt_id, *src_line);
        }

        EventPayload::AgentStatusChanged {
            agent_id, status, ..
        } => {
            if let Some(agent) = s.agents.get_mut(agent_id) {
                if agent.status != AgentStatus::Closed {
                    agent.status = *status;
                }
                if agent.status == AgentStatus::Closed {
                    agent.resumable = false;
                }
            }
        }

        EventPayload::AttemptStarted {
            attempt_id,
            agent_id,
            attempt_kind,
            dir,
            pid,
            pgid,
            start_time,
            pre_sha,
            timeout_sec,
            spawn_budget_usd,
            ..
        } => {
            // A duplicated `attempt.started` must not reset a finished attempt to `running` (C2).
            if !s.attempts.contains_key(attempt_id) {
                s.attempts.insert(
                    *attempt_id,
                    Attempt {
                        attempt_id: *attempt_id,
                        agent_id: *agent_id,
                        run_id,
                        kind: *attempt_kind,
                        dir: dir.clone(),
                        pid: Some(*pid),
                        pgid: Some(*pgid),
                        start_time: Some(start_time.clone()),
                        status: AttemptStatus::Running,
                        error: None,
                        started_at: e.base.ts.clone(),
                        finished_at: None,
                        pre_sha: pre_sha.clone(),
                        post_sha: None,
                        exit_code: None,
                        signal: None,
                        cost_usd: 0.0,
                        tokens: None,
                        src_line: 0,
                        byte_offset: 0,
                        timeout_sec: *timeout_sec,
                        spawn_budget_usd: *spawn_budget_usd,
                        result_path: None,
                        structured_valid: None,
                        summary_repair: None,
                        structured: None,
                        violations: Vec::new(),
                        diff_path: None,
                    },
                );
            }
            if let Some(agent) = s.agents.get_mut(agent_id) {
                if !agent.attempt_ids.contains(attempt_id) {
                    agent.attempt_ids.push(*attempt_id);
                }
            }
        }

        EventPayload::AgentProgress {
            attempt_id,
            src_line,
            ..
        } => bump_src_line(s, attempt_id, *src_line),

        // `agent.progress` is the line-level cursor commit after every message block from that
        // provider line is durable. Advancing on an individual message would let a crash skip its
        // later siblings on restart.
        EventPayload::WorkerMessage { agent_id, attempt_id, .. } => {
            s.worker_inputs.insert((run_id, *agent_id, *attempt_id));
        }
        EventPayload::AgentMessage { .. } => {}

        // B3: the conductor's projection. `plan.created` seeds every item `pending`; each
        // `plan.item` is a transition the conductor made durable before acting on it.
        EventPayload::PlanCreated { plan } => {
            s.plans.entry(run_id).or_insert_with(|| PlanProjection {
                plan: plan.clone(),
                items: plan
                    .items
                    .iter()
                    .map(|item| (item.id.clone(), PlanItemState::default()))
                    .collect(),
            });
        }
        EventPayload::PlanItem {
            item_id,
            status,
            run_id: item_run,
            gate_id,
        } => {
            if let Some(plan) = s.plans.get_mut(&run_id) {
                if let Some(item) = plan.items.get_mut(item_id) {
                    item.status = *status;
                    if item_run.is_some() {
                        item.run_id = *item_run;
                    }
                    if gate_id.is_some() {
                        item.gate_id = *gate_id;
                    }
                }
            }
        }

        // Cost accrues per transcript line, so the dedup key is the source line — *not* the
        // attempt's terminal status: the drain that produces `attempt.usage` can land after
        // `attempt.finished`, and that first copy still has to be counted (exactly once).
        EventPayload::AttemptUsage {
            attempt_id,
            src_line,
            cost_usd,
            tokens,
            ..
        } => {
            if let Some(attempt) = s.attempts.get_mut(attempt_id) {
                if s.applied.insert((*attempt_id, TailEvent::Usage, *src_line)) {
                    attempt.cost_usd += *cost_usd;
                    attempt.tokens = Some(*tokens);
                    attempt.src_line = attempt.src_line.max(*src_line);
                    if let Some(run) = s.runs.get_mut(&run_id) {
                        run.spend_usd += *cost_usd;
                    }
                }
            }
        }

        EventPayload::AttemptResult {
            attempt_id,
            src_line,
            result_path,
            summary_repair,
            structured_valid,
            structured,
            ..
        } => {
            if let Some(attempt) = s.attempts.get_mut(attempt_id) {
                if s.applied
                    .insert((*attempt_id, TailEvent::Result, *src_line))
                {
                    attempt.result_path = Some(result_path.clone());
                    attempt.structured_valid = Some(*structured_valid);
                    attempt.summary_repair = summary_repair.clone();
                    attempt.structured = structured.clone();
                    attempt.src_line = attempt.src_line.max(*src_line);
                }
            }
        }

        // A cancellation *request* is a durable record; the outcome arrives as `attempt.finished`.
        EventPayload::AttemptCancelRequested { .. } => {}

        EventPayload::AttemptFinished {
            attempt_id,
            status,
            exit_code,
            signal,
            post_sha,
            error,
            ..
        } => {
            if let Some(attempt) = s.attempts.get_mut(attempt_id) {
                // C2: the first terminal status wins; a replayed copy never regresses it.
                if attempt.status == AttemptStatus::Running {
                    attempt.status = *status;
                    attempt.exit_code = *exit_code;
                    attempt.signal = signal.clone();
                    attempt.post_sha = post_sha.clone();
                    attempt.error = error.clone();
                    attempt.finished_at = Some(e.base.ts.clone());
                    super::preflight::record_outcome(s, *attempt_id);
                }
            }
        }

        EventPayload::PolicyViolated {
            attempt_id,
            violation,
            ..
        } => {
            if let Some(attempt) = attempt_id.as_ref().and_then(|id| s.attempts.get_mut(id)) {
                if !attempt.violations.contains(violation) {
                    attempt.violations.push(violation.clone());
                }
            }
        }

        EventPayload::DiffFrozen {
            attempt_id,
            diff_path,
            ..
        } => {
            if let Some(attempt) = s.attempts.get_mut(attempt_id) {
                attempt.diff_path = Some(diff_path.clone());
            }
        }

        // The verdict drives `loop.state` and `gate.created`; the reviewer's own attempt already
        // carries the structured payload, so there is nothing further to project.
        EventPayload::ReviewVerdict { .. } => {}

        // Same shape as the verdict above: the verify step's outcome will drive the loop's branch
        // decision (T64), and the verifier's own attempt will carry the structured report.
        EventPayload::VerifyReport { .. } => {}

        // The event carries the resulting count, not an increment, so replaying it is a no-op.
        EventPayload::LineageStrike {
            lineage_id,
            strikes,
            ..
        } => {
            if let Some(run) = s.runs.get_mut(&run_id) {
                if let Some(lineage) = run
                    .lineages
                    .iter_mut()
                    .find(|l| l.lineage_id == *lineage_id)
                {
                    lineage.strikes = *strikes;
                }
            }
        }

        EventPayload::LineageClosed { lineage_id, reason } => {
            if let Some(run) = s.runs.get_mut(&run_id) {
                if let Some(lineage) = run
                    .lineages
                    .iter_mut()
                    .find(|l| l.lineage_id == *lineage_id)
                {
                    close_lineage(lineage, &mut s.agents, reason);
                }
            }
        }

        EventPayload::GateCreated {
            gate_id,
            gate_kind,
            summary,
            payload_path,
            requested_by,
            ..
        } => {
            s.gates.entry(*gate_id).or_insert_with(|| Gate {
                gate_id: *gate_id,
                run_id,
                kind: *gate_kind,
                status: GateStatus::Pending,
                summary: summary.clone(),
                payload_path: payload_path.clone(),
                requested_by: *requested_by,
                created_at: e.base.ts.clone(),
                resolved_at: None,
                resolved_by: None,
                lead_decision: None,
                lead_evidence: None,
                approve: None,
                feedback: None,
                sha: None,
                commit: None,
            });
            if let Some(run) = s.runs.get_mut(&run_id) {
                if !run.gate_ids.contains(gate_id) {
                    run.gate_ids.push(*gate_id);
                }
            }
        }

        EventPayload::GateResolving {
            gate_id,
            approve,
            feedback,
            by,
            lead_decision,
            commit,
            ..
        } => {
            if let Some(gate) = s.gates.get_mut(gate_id) {
                // Only a pending gate enters the in-flight window; a resolved one stays resolved.
                if gate.status == GateStatus::Pending {
                    gate.status = GateStatus::Resolving;
                }
                gate.approve = Some(*approve);
                gate.resolved_by = Some(by.clone());
                if lead_decision.is_some() { gate.lead_decision = *lead_decision; }
                if feedback.is_some() {
                    gate.feedback.clone_from(feedback);
                }
                // What the commit helper was told to do, so finishing it never has to re-read the
                // gate's payload file. Kept on the same "a later `None` does not erase it" rule as
                // `feedback`: a denial carries none, and must not blank a target already recorded.
                if commit.is_some() {
                    gate.commit.clone_from(commit);
                }
            }
        }

        // `approve` is what the resolver *asked for* and is recorded by `gate.resolving`; the final
        // status is not evidence of it (an approved gate whose commit fails is not an approval).
        EventPayload::GateResolved {
            gate_id,
            status,
            sha,
            feedback,
        } => {
            if let Some(gate) = s.gates.get_mut(gate_id) {
                gate.status = *status;
                gate.resolved_at = Some(e.base.ts.clone());
                if sha.is_some() {
                    gate.sha.clone_from(sha);
                }
                if feedback.is_some() {
                    gate.feedback.clone_from(feedback);
                }
            }
        }

        EventPayload::IntegrateCommitted { gate_id, sha, .. } => {
            if let Some(run) = s.runs.get_mut(&run_id) {
                run.integrated_sha = Some(sha.clone());
            }
            if let Some(gate) = s.gates.get_mut(gate_id) {
                gate.sha = Some(sha.clone());
            }
        }

        // `loop.dispatched` carries nothing the projection needs: it is a marker the restart path
        // reads straight out of the log, and folding it in would put a fact about the *daemon's*
        // progress into a projection that describes the run (`core::mod`, `loop_dispatch`).
        EventPayload::LoopDispatched { .. } => {}

        // T84: a linkage on the *lead's* run to a run its delegation caused. Nothing the
        // projection tracks describes a run from the outside looking in; the delegated run's own
        // events are what drive its own state.
        EventPayload::RunDelegated { .. }
        | EventPayload::SecurityVerdict { .. }
        | EventPayload::ExternalVerificationPrepared { .. } => {}
    }
}

/// The lineage with this id, created empty if `worktree.created` has not been seen for it yet.
fn lineage_mut(run: &mut Run, lineage_id: LineageId) -> &mut LineageState {
    if let Some(i) = run.lineages.iter().position(|l| l.lineage_id == lineage_id) {
        return &mut run.lineages[i];
    }
    run.lineages.push(LineageState {
        lineage_id,
        agent_ids: Vec::new(),
        worktree: PathBuf::new(),
        strikes: 0,
        closed: false,
        closed_reason: None,
    });
    run.lineages.last_mut().expect("just pushed")
}

/// `lastSrcLine` is the high-water mark over every tailer-derived event, and it is what a
/// re-attached tailer skips to (design, § Process model: "Re-attach").
fn bump_src_line(s: &mut State, attempt_id: &AttemptId, src_line: u64) {
    if let Some(attempt) = s.attempts.get_mut(attempt_id) {
        attempt.src_line = attempt.src_line.max(src_line);
    }
}

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

/// The event log and its projection: the append handles, the replayed [`State`], the per-run event
/// history and the broadcast channel every subscriber (MCP `get_status`, socket `subscribe`, the
/// loop) reads.
pub struct Registry {
    state_dir: PathBuf,
    state: State,
    /// Append handles, opened lazily on the first append for a run.
    logs: HashMap<RunId, File>,
    /// Every event, in `seq` order per run — what `events(run, since, limit)` backfills from.
    events: HashMap<RunId, Vec<Arc<Event>>>,
    /// Sparse replay-built indexes for reconstructing repair prompts. Keeping only the three
    /// event families that participate in that decision avoids cloning a run's complete event
    /// history (or rereading its log) on the actor thread.
    repair_history: HashMap<RunId, RepairHistoryIndex>,
    /// Sparse worktree facts used by retention. The ordered map gives the global page its stable
    /// run/lineage order without materializing and sorting every run at request time.
    retention_lineages: HashMap<(RunId, LineageId), RetentionLineage>,
    retention_by_run: HashMap<RunId, BTreeMap<u64, LineageId>>,
    retention_by_lineage: HashMap<LineageId, RunId>,
    retention_order: BTreeMap<(String, String, u64), (RunId, LineageId)>,
    retired_worktrees: HashMap<RunId, HashSet<PathBuf>>,
    integrated_worktrees: HashMap<RunId, HashSet<(PathBuf, String)>>,
    retention_live_agents: HashSet<AgentId>,
    retention_live_by_lineage: HashMap<(RunId, LineageId), usize>,
    retention_resolving_gates: HashSet<GateId>,
    retention_resolving_by_run: HashMap<RunId, usize>,
    retention_running_attempts: HashSet<AttemptId>,
    retention_running_by_run: HashMap<RunId, usize>,
    audit: Option<File>,
    tx: broadcast::Sender<Arc<Event>>,
    inspection_only: bool,
    skipped_event_lines: usize,
    incompatible_event_lines: usize,
    compatibility: CompatibilitySummary,
}

#[derive(Default)]
struct RepairHistoryIndex {
    attempt_started: HashMap<AttemptId, u64>,
    human_integration_denials: Vec<IndexedDenial>,
    frozen: HashMap<(PathBuf, String), AttemptId>,
    frozen_events: usize,
    integration_gate_targets: HashMap<GateId, IntegrationRepairTarget>,
}

#[derive(Clone)]
pub(crate) struct IntegrationRepairTarget {
    pub builder_attempt_id: AttemptId,
    pub lineage_id: LineageId,
    pub diff_hash: String,
}

struct IndexedDenial {
    seq: u64,
    gate_id: GateId,
    feedback: Option<String>,
    target: Option<IntegrationRepairTarget>,
}

#[derive(Debug)]
pub(crate) struct RetentionLineage {
    pub run_id: RunId,
    pub lineage_id: LineageId,
    pub worktree: PathBuf,
    pub branch: Option<String>,
}

impl Registry {
    /// Compare an explicitly supplied host artifact reference with the latest recorded check.
    pub fn recorded_host_check(&self, id: RunId, commit: &str, check: &str, digest: &str) -> bool {
        self.state.delivery_evidence.get(&id).is_some_and(|e| e.matches_check(commit, check, digest))
    }

    /// Derive relationships after replay, independent of cross-run log loading order.
    pub fn project_run_history(&self, run: &mut Run) {
        let state = self.state();
        if let Some((parent, item)) = state.plan_parents.get(&run.run_id) {
            run.plan_parent_id = Some(*parent);
            run.plan_item_id = Some(item.clone());
        }
        if run.status == RunStatus::Blocked {
            if let Some(plan) = state.plans.get(&run.run_id) {
                let external = plan
                    .items
                    .iter()
                    .filter_map(|(name, item)| {
                        let child = self.run(&item.run_id?)?;
                        (child.status == RunStatus::ExternallyClosed).then_some(name.as_str())
                    })
                    .collect::<Vec<_>>();
                if !external.is_empty() {
                    run.blocked_reason = Some(format!("Externally closed items ({}) did not supply an integrated dependency. Review remaining items before superseding the plan.", external.join(", ")));
                }
            }
        }
    }

    pub(super) fn delivery_inputs(
        &self,
        id: RunId,
        lineage: Option<LineageId>,
    ) -> (
        Option<AttemptId>,
        Option<(String, super::delivery::Frozen)>,
        Option<super::delivery::Evidence>,
    ) {
        let s = self.state();
        let attempt = lineage.and_then(|l| s.last_builder.get(&(id, l)).copied());
        let hash = attempt.and_then(|a| s.frozen_hash.get(&(id, a)).cloned());
        (attempt, hash, s.delivery_evidence.get(&id).cloned())
    }

    /// Replays every `runs/*/events.jsonl` under `state_dir` through [`reduce`]. Takes no lock —
    /// `acp status` reads a state dir with no daemon running (design, § Process model).
    ///
    /// Only a final unterminated fragment with an EOF parse error is skipped. Incompatible event
    /// schemas and all other malformed records fail closed; use `open_for_inspection` to inspect
    /// the readable history and bounded compatibility metadata.
    ///
    /// # Errors
    /// Fails on genuine I/O or, for an execution registry, any incompatible event record.
    pub fn open(state_dir: &Path) -> Result<Self, RegistryError> {
        Self::open_inner(state_dir, false)
    }

    /// Inspect compatible portions of a log without authorizing execution or appends when this
    /// reader cannot understand all event schemas. Status must disclose the incomplete projection.
    pub fn open_for_inspection(state_dir: &Path) -> Result<Self, RegistryError> {
        Self::open_inner(state_dir, true)
    }

    fn open_inner(state_dir: &Path, inspection_only: bool) -> Result<Self, RegistryError> {
        let (tx, _rx) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        let mut registry = Self {
            state_dir: state_dir.to_path_buf(),
            state: State::default(),
            logs: HashMap::new(),
            events: HashMap::new(),
            repair_history: HashMap::new(),
            retention_lineages: HashMap::new(),
            retention_by_run: HashMap::new(),
            retention_by_lineage: HashMap::new(),
            retention_order: BTreeMap::new(),
            retired_worktrees: HashMap::new(),
            integrated_worktrees: HashMap::new(),
            retention_live_agents: HashSet::new(),
            retention_live_by_lineage: HashMap::new(),
            retention_resolving_gates: HashSet::new(),
            retention_resolving_by_run: HashMap::new(),
            retention_running_attempts: HashSet::new(),
            retention_running_by_run: HashMap::new(),
            audit: None,
            tx,
            inspection_only,
            skipped_event_lines: 0,
            incompatible_event_lines: 0,
            compatibility: CompatibilitySummary::default(),
        };

        let runs_dir = state_dir.join(RUNS_DIR);
        if inspection_only {
            if !runs_dir.exists() {
                return Ok(registry);
            }
        } else {
            create_dir_0700(state_dir)?;
            create_dir_0700(&runs_dir)?;
        }

        let mut dirs = Vec::new();
        for entry in fs::read_dir(&runs_dir).map_err(io_err("read_dir", &runs_dir))? {
            let entry = entry.map_err(io_err("read_dir", &runs_dir))?;
            if entry.path().is_dir() {
                dirs.push(entry.path());
            }
        }
        // Replay order is deterministic across restarts; `seq` ordering *within* a run is the log's.
        dirs.sort();
        for dir in dirs {
            registry.replay(&dir.join(EVENTS_FILE))?;
        }
        if !inspection_only && registry.incompatible_event_lines > 0 {
            return Err(RegistryError::IncompatibleHistory {
                count: registry.incompatible_event_lines,
            });
        }
        Ok(registry)
    }

    /// Appends an event to `run`'s log and folds it into the projection.
    ///
    /// `seq` is monotonic per run and `ts` is RFC 3339 `now`. The line is written **and flushed
    /// before** [`reduce`] runs (write-then-apply), and the `Arc<Event>` is broadcast only after
    /// the write succeeded, so no subscriber can observe an event that is not on disk.
    ///
    /// # Errors
    /// Fails if the run directory or log cannot be opened or written, or the event cannot be
    /// encoded (a non-finite `costUsd` is the only realistic case).
    pub fn append(&mut self, run: &RunId, e: NewEvent) -> Result<Arc<Event>, RegistryError> {
        if self.inspection_only {
            return Err(RegistryError::InspectionOnly);
        }
        let seq = self
            .events
            .get(run)
            .and_then(|events| events.last())
            .map_or(0, |last| last.base.seq)
            + 1;
        let event = Event {
            base: EventBase {
                seq,
                ts: now_rfc3339(),
                run_id: *run,
            },
            payload: e,
        };
        let line = serde_json::to_string(&event).map_err(|source| RegistryError::Encode {
            what: "an event",
            source,
        })?;

        let path = self.log_path(run);
        if !self.logs.contains_key(run) {
            self.logs.insert(*run, open_append(&path, true)?);
        }
        let file = self.logs.get_mut(run).expect("just inserted");
        append_line(file, &line, &path)?;

        let event = Arc::new(event);
        reduce(&mut self.state, event.as_ref());
        self.index_repair_event(event.as_ref(), false);
        self.index_retention_event(event.as_ref());
        self.events
            .entry(*run)
            .or_default()
            .push(Arc::clone(&event));
        // No subscribers is not an error — the log on disk is the recoverable truth.
        let _ = self.tx.send(Arc::clone(&event));
        Ok(event)
    }

    /// The whole projection — the snapshot a replay-equality check compares.
    #[must_use]
    pub fn state(&self) -> &State {
        &self.state
    }

    /// The state dir this registry replayed.
    #[must_use]
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Counts only; diagnostics never echo raw event values, prompts or provider errors.
    #[must_use]
    pub fn skipped_event_lines(&self) -> usize {
        self.skipped_event_lines
    }

    #[must_use]
    pub fn incompatible_event_lines(&self) -> usize {
        self.incompatible_event_lines
    }

    /// Read-only compatibility metadata. It cannot be used to resume or mutate a run.
    #[must_use]
    pub fn compatibility_summary(&self) -> &CompatibilitySummary {
        &self.compatibility
    }

    #[must_use]
    pub(super) fn lineage_task(&self, run: &RunId, lineage: &LineageId) -> Option<&Task> {
        self.state.lineage_tasks.get(&(*run, *lineage))
    }

    pub fn run(&self, id: &RunId) -> Option<&Run> {
        self.state.runs.get(id)
    }

    #[must_use]
    pub fn agent(&self, id: &AgentId) -> Option<&AgentHandle> {
        self.state.agents.get(id)
    }

    #[must_use]
    pub fn attempt(&self, id: &AttemptId) -> Option<&Attempt> {
        self.state.attempts.get(id)
    }

    #[must_use]
    pub fn gate(&self, id: &GateId) -> Option<&Gate> {
        self.state.gates.get(id)
    }

    /// Every run, oldest first (ties broken by id) so listings do not shuffle between calls.
    pub fn runs(&self) -> impl Iterator<Item = &Run> {
        let mut runs: Vec<&Run> = self.state.runs.values().collect();
        runs.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.run_id.as_uuid().cmp(b.run_id.as_uuid()))
        });
        runs.into_iter()
    }

    /// The agents that may be writing in `worktree` right now: a writing role in a live state
    /// (design, § `src/core/policy.rs`: one writer per worktree, C5). There are no lease files —
    /// this scan *is* the rule. Paths are compared as recorded; the caller resolves symlinks.
    #[must_use]
    pub fn live_writers(&self, worktree: &Path) -> Vec<&AgentHandle> {
        let mut writers: Vec<&AgentHandle> = self
            .state
            .agents
            .values()
            .filter(|a| a.writes && is_live(a.status) && a.worktree.as_deref() == Some(worktree))
            .collect();
        writers.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.agent_id.as_uuid().cmp(b.agent_id.as_uuid()))
        });
        writers
    }

    /// Up to `limit` of `run`'s events with `seq > since_seq` — the socket's `sinceSeq` backfill.
    #[must_use]
    pub fn events(&self, run: &RunId, since_seq: Option<u64>, limit: usize) -> Vec<Arc<Event>> {
        let since = since_seq.unwrap_or(0);
        let Some(events) = self.events.get(run) else { return vec![] };
        let start = events.partition_point(|event| event.base.seq <= since);
        events[start..].iter().take(limit).map(Arc::clone).collect()
    }

    /// A stable, bounded page of lineages which have an actual recorded worktree identity.
    /// Narrowed lookups use keyed indexes and therefore remain independent of the global page.
    pub(crate) fn retention_lineages(
        &self,
        run_id: Option<RunId>,
        lineage_id: Option<LineageId>,
        limit: usize,
    ) -> (Vec<&RetentionLineage>, bool) {
        let mut values = Vec::with_capacity(limit.min(128));
        if let Some(lineage_id) = lineage_id {
            if let Some(run_id) = run_id {
                if let Some(value) = self.retention_lineages.get(&(run_id, lineage_id)) {
                    values.push(value);
                }
            } else if let Some(run_id) = self.retention_by_lineage.get(&lineage_id) {
                if let Some(value) = self.retention_lineages.get(&(*run_id, lineage_id)) {
                    values.push(value);
                }
            }
        } else if let Some(run_id) = run_id {
            for lineage_id in self
                .retention_by_run
                .get(&run_id)
                .into_iter()
                .flat_map(|lineages| lineages.values())
            {
                if let Some(value) = self.retention_lineages.get(&(run_id, *lineage_id)) {
                    values.push(value);
                    if values.len() > limit {
                        break;
                    }
                }
            }
        } else {
            for key in self.retention_order.values().take(limit.saturating_add(1)) {
                if let Some(value) = self.retention_lineages.get(key) {
                    values.push(value);
                }
            }
        }
        let truncated = values.len() > limit;
        values.truncate(limit);
        (values, truncated)
    }

    #[must_use]
    pub(crate) fn retention_retired(&self, run: &RunId, path: &Path) -> bool {
        self.retired_worktrees
            .get(run)
            .is_some_and(|paths| paths.contains(path))
    }

    #[must_use]
    pub(crate) fn retention_integrated(&self, run: &RunId, path: &Path, sha: &str) -> bool {
        self.integrated_worktrees
            .get(run)
            .is_some_and(|commits| commits.contains(&(path.to_path_buf(), sha.to_owned())))
    }

    #[must_use]
    pub(crate) fn retention_lineage_is_live(&self, run: &RunId, lineage: &LineageId) -> bool {
        self.retention_live_by_lineage
            .get(&(*run, *lineage))
            .is_some_and(|count| *count > 0)
    }

    #[must_use]
    pub(crate) fn retention_gate_is_resolving(&self, run: &RunId) -> bool {
        self.retention_resolving_by_run
            .get(run)
            .is_some_and(|count| *count > 0)
    }

    #[must_use]
    pub(crate) fn retention_run_has_running_attempt(&self, run: &RunId) -> bool {
        self.retention_running_by_run
            .get(run)
            .is_some_and(|count| *count > 0)
    }

    /// Sequence at which an attempt began, from the sparse history index rebuilt during replay.
    #[must_use]
    pub(crate) fn attempt_started_seq(&self, run: &RunId, attempt: &AttemptId) -> Option<u64> {
        self.repair_history.get(run)?.attempt_started.get(attempt).copied()
    }

    /// Newest human/socket integration denial strictly before `before_seq`.
    ///
    /// MCP resolutions are deliberately absent from this index, so direct and proxied MCP
    /// feedback cannot replace a human repair criterion. The vector is append ordered, making
    /// lookup logarithmic even after a long run.
    pub(crate) fn human_integration_denial_before(
        &self,
        run: &RunId,
        before_seq: u64,
    ) -> Option<(
        u64,
        GateId,
        Option<&str>,
        Option<&IntegrationRepairTarget>,
    )> {
        let denials = &self.repair_history.get(run)?.human_integration_denials;
        let index = denials.partition_point(|denial| denial.seq < before_seq);
        let denial = denials.get(index.checked_sub(1)?)?;
        Some((
            denial.seq,
            denial.gate_id,
            denial.feedback.as_deref(),
            denial.target.as_ref(),
        ))
    }

    /// Number of already-durable **assistant** `agent.message` events for one attempt, stopping
    /// at the only meaningful ceiling (500 messages plus one marker). Used to restore the cap on
    /// reattach. A `user` turn (T82) shares the resumed attempt's id but is the human's, not one
    /// of the provider's 500 — counting it would cost the lead a message and, at exactly 500,
    /// hide a truncation marker that was never written.
    pub(crate) fn agent_message_count(&self, run: &RunId, attempt: &AttemptId) -> usize {
        self.events
            .get(run)
            .into_iter()
            .flatten()
            .filter(|event| {
                matches!(
                    &event.payload,
                    EventPayload::AgentMessage {
                        attempt_id,
                        role: MessageRole::Assistant,
                        ..
                    } if attempt_id == attempt
                )
            })
            .take(501)
            .count()
    }

    /// Whether at least `wanted` byte-identical payloads are already durable for `run`. The bound
    /// keeps retry dedup finite even when several identical text blocks share one `srcLine`.
    pub(crate) fn has_payload_occurrence(
        &self,
        run: &RunId,
        payload: &EventPayload,
        wanted: usize,
    ) -> bool {
        self.events
            .get(run)
            .into_iter()
            .flatten()
            .filter(|event| event.payload == *payload)
            .take(wanted)
            .count()
            == wanted
    }

    /// A receiver for every event appended from now on. Attach it *before* taking a backfill
    /// snapshot: the contract delivers an event twice rather than dropping it (design, § Local IPC
    /// contract).
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<Arc<Event>> {
        self.tx.subscribe()
    }

    /// The broadcast sender, for the `CoreHandle` the MCP and socket doors share.
    #[must_use]
    pub fn event_sender(&self) -> broadcast::Sender<Arc<Event>> {
        self.tx.clone()
    }

    /// Records a policy rejection in `<state_dir>/audit.jsonl`. Rejections are fail-closed and have
    /// no side effects, so an audit that cannot be written is logged and dropped rather than turned
    /// into a second failure for the caller to handle.
    pub fn audit(&mut self, entry: AuditEntry) {
        if let Err(err) = self.write_audit(&entry) {
            tracing::warn!(%err, tool = %entry.tool, code = %entry.code, "audit entry not recorded");
        }
    }

    fn write_audit(&mut self, entry: &AuditEntry) -> Result<(), RegistryError> {
        if self.inspection_only {
            return Err(RegistryError::InspectionOnly);
        }
        let line = serde_json::to_string(entry).map_err(|source| RegistryError::Encode {
            what: "an audit entry",
            source,
        })?;
        let path = self.state_dir.join(AUDIT_FILE);
        if self.audit.is_none() {
            self.audit = Some(open_append(&path, false)?);
        }
        let file = self.audit.as_mut().expect("just inserted");
        append_line(file, &line, &path)
    }

    fn log_path(&self, run: &RunId) -> PathBuf {
        self.state_dir
            .join(RUNS_DIR)
            .join(run.to_string())
            .join(EVENTS_FILE)
    }

    /// Folds one `events.jsonl` into the projection, skipping lines that do not parse.
    fn replay(&mut self, path: &Path) -> Result<(), RegistryError> {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(io_err("open", path)(err)),
        };

        let mut reader = BufReader::new(file);
        let mut bytes = Vec::new();
        let mut index = 0usize;
        loop {
            bytes.clear();
            let read = reader
                .read_until(b'\n', &mut bytes)
                .map_err(io_err("read", path))?;
            if read == 0 {
                break;
            }
            index = index.saturating_add(1);
            let terminated = bytes.last() == Some(&b'\n');
            let body = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
            if (!terminated || body.contains(&0x1e)) && tail_marker_completion(body).is_some_and(|remaining| {
                !terminated || (remaining.is_empty() && body.contains(&0x1e))
            }) {
                self.skipped_event_lines = self.skipped_event_lines.saturating_add(1);
                tracing::warn!(path = %path.display(), line = index,
                    "skipping an interrupted event fragment with a valid recovery boundary");
                continue;
            }
            let line = match std::str::from_utf8(&bytes) {
                Ok(line) => line,
                Err(_) => {
                    self.skipped_event_lines = self.skipped_event_lines.saturating_add(1);
                    self.incompatible_event_lines = self.incompatible_event_lines.saturating_add(1);
                    self.record_unreadable();
                    tracing::warn!(path = %path.display(), line = index,
                        "skipping an incompatible undecodable event record");
                    continue;
                }
            };
            if line.trim().is_empty() {
                continue;
            }
            match decode_event_strict(line) {
                Ok(event) => {
                    let event = Arc::new(event);
                    reduce(&mut self.state, event.as_ref());
                    self.index_repair_event(event.as_ref(), true);
                    self.index_retention_event(event.as_ref());
                    self.events
                        .entry(event.base.run_id)
                        .or_default()
                        .push(event);
                }
                Err(_) => {
                    self.skipped_event_lines = self.skipped_event_lines.saturating_add(1);
                    self.incompatible_event_lines = self.incompatible_event_lines.saturating_add(1);
                    self.record_incompatible(line);
                    tracing::warn!(path = %path.display(), line = index,
                        "skipping an incompatible event record");
                }
            }
        }
        Ok(())
    }

    pub(crate) fn gate_repair_binding(
        &self, run: &RunId, path: Option<&Path>, hash: Option<&str>,
    ) -> GateRepairBinding {
        let (Some(path), Some(hash)) = (path, hash) else { return GateRepairBinding::Unbound; };
        let Some(attempt) = self.repair_history.get(run)
            .and_then(|h| h.frozen.get(&(path.to_owned(), hash.to_owned()))) else {
            return GateRepairBinding::Unbound;
        };
        GateRepairBinding::Frozen { builder_attempt_id: *attempt, diff_hash: hash.to_owned() }
    }

    // Historical gates did not record their exact draft. The old payload can corroborate a
    // unique candidate only. When history is ambiguous, a mutable file cannot supply authority.
    fn legacy_gate_binding(&self, run: &RunId, gate: &GateId, path: &Path) -> Option<GateRepairBinding> {
        if self.repair_history.get(run)?.frozen_events != 1
            || path != super::gates::payload_path(&self.state_dir, run, gate) {
            return None;
        }
        const LIMIT: u64 = 1024 * 1024;
        let file = OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(path).ok()?;
        let metadata = file.metadata().ok()?;
        if !metadata.is_file() || metadata.len() > LIMIT { return None; }
        let mut bytes = Vec::new();
        file.take(LIMIT + 1).read_to_end(&mut bytes).ok()?;
        if bytes.len() as u64 > LIMIT { return None; }
        let payload: super::gates::GatePayload = serde_json::from_slice(&bytes).ok()?;
        Some(self.gate_repair_binding(run, payload.diff_path.as_deref(), payload.diff_hash.as_deref()))
    }

    fn index_repair_event(&mut self, event: &Event, replay: bool) {
        let run = event.base.run_id;
        match &event.payload {
            EventPayload::AttemptStarted { attempt_id, .. } => {
                self.repair_history
                    .entry(run)
                    .or_default()
                    .attempt_started
                    .entry(*attempt_id)
                    .or_insert(event.base.seq);
            }
            EventPayload::DiffFrozen { attempt_id, diff_path, diff_hash, .. } => {
                let history = self.repair_history.entry(run).or_default();
                history.frozen_events = history.frozen_events.saturating_add(1);
                history.frozen.insert((diff_path.clone(), diff_hash.clone()), *attempt_id);
            }
            EventPayload::GateCreated {
                gate_id, gate_kind: crate::core::types::GateKind::Integrate, payload_path,
                repair_binding, ..
            } => {
                let binding = repair_binding.clone().or_else(|| {
                    if replay { self.legacy_gate_binding(&run, gate_id, payload_path) } else { None }
                });
                if let Some(GateRepairBinding::Frozen { builder_attempt_id, diff_hash }) = binding {
                    let Some(agent) = self.state.attempts.get(&builder_attempt_id)
                        .and_then(|a| self.state.agents.get(&a.agent_id)) else { return; };
                    if agent.run_id != run || agent.role != crate::core::types::RoleName::Builder { return; }
                    if let Some(lineage_id) = agent.lineage_id {
                        self.repair_history.entry(run).or_default().integration_gate_targets.insert(
                            *gate_id, IntegrationRepairTarget { builder_attempt_id, lineage_id, diff_hash });
                    }
                }
            }
            EventPayload::GateResolving {
                gate_id,
                approve: false,
                feedback,
                ..
            } if self.state.gates.get(gate_id).is_some_and(|gate| {
                gate.kind == crate::core::types::GateKind::Integrate
                    && matches!(gate.resolved_by, Some(crate::core::types::Actor::Socket { .. }))
            }) => {
                let target = self.repair_history.get(&run).and_then(|history| {
                    history.integration_gate_targets.get(gate_id).cloned()
                });
                self.repair_history
                    .entry(run)
                    .or_default()
                    .human_integration_denials
                    .push(IndexedDenial {
                        seq: event.base.seq,
                        gate_id: *gate_id,
                        feedback: feedback.clone(),
                        target,
                    });
            }
            _ => {}
        }
    }

    fn index_retention_event(&mut self, event: &Event) {
        let run_id = event.base.run_id;
        match &event.payload {
            EventPayload::AgentCreated {
                agent_id,
                lineage_id: Some(lineage_id),
                worktree: Some(worktree),
                ..
            } => {
                self.ensure_retention_lineage(run_id, *lineage_id, worktree);
                self.sync_retention_agent(*agent_id);
            }
            EventPayload::AgentCreated { agent_id, .. }
            | EventPayload::AgentStatusChanged { agent_id, .. } => {
                self.sync_retention_agent(*agent_id);
            }
            EventPayload::WorktreeCreated {
                lineage_id,
                path,
                branch,
                ..
            } => {
                self.ensure_retention_lineage(run_id, *lineage_id, path);
                if let Some(lineage) = self.retention_lineages.get_mut(&(run_id, *lineage_id)) {
                    lineage.worktree.clone_from(path);
                    lineage.branch = Some(branch.clone());
                }
            }
            EventPayload::WorktreeRetired { path, .. } => {
                self.retired_worktrees
                    .entry(run_id)
                    .or_default()
                    .insert(path.clone());
                let agents = self
                    .state
                    .runs
                    .get(&run_id)
                    .map(|run| run.agent_ids.clone())
                    .unwrap_or_default();
                for agent_id in agents {
                    self.sync_retention_agent(agent_id);
                }
            }
            EventPayload::IntegrateCommitted { worktree, sha, .. } => {
                self.integrated_worktrees
                    .entry(run_id)
                    .or_default()
                    .insert((worktree.clone(), sha.clone()));
            }
            EventPayload::LineageClosed { .. } => {
                let agents = self
                    .state
                    .runs
                    .get(&run_id)
                    .map(|run| run.agent_ids.clone())
                    .unwrap_or_default();
                for agent_id in agents {
                    self.sync_retention_agent(agent_id);
                }
            }
            EventPayload::GateResolving { gate_id, .. }
            | EventPayload::GateResolved { gate_id, .. } => {
                self.sync_retention_gate(*gate_id);
            }
            EventPayload::AttemptStarted { attempt_id, .. }
            | EventPayload::AttemptFinished { attempt_id, .. } => {
                self.sync_retention_attempt(*attempt_id);
            }
            _ => {}
        }
    }

    fn sync_retention_agent(&mut self, agent_id: AgentId) {
        let Some(agent) = self.state.agents.get(&agent_id) else {
            return;
        };
        let Some(lineage_id) = agent.lineage_id else {
            return;
        };
        let key = (agent.run_id, lineage_id);
        let live = matches!(agent.status, AgentStatus::Starting | AgentStatus::Running);
        let was_live = self.retention_live_agents.contains(&agent_id);
        match (was_live, live) {
            (false, true) => {
                self.retention_live_agents.insert(agent_id);
                *self.retention_live_by_lineage.entry(key).or_default() += 1;
            }
            (true, false) => {
                self.retention_live_agents.remove(&agent_id);
                if let Some(count) = self.retention_live_by_lineage.get_mut(&key) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        self.retention_live_by_lineage.remove(&key);
                    }
                }
            }
            _ => {}
        }
    }

    fn sync_retention_gate(&mut self, gate_id: GateId) {
        let Some(gate) = self.state.gates.get(&gate_id) else {
            return;
        };
        let run_id = gate.run_id;
        let resolving = gate.status == GateStatus::Resolving;
        let was_resolving = self.retention_resolving_gates.contains(&gate_id);
        match (was_resolving, resolving) {
            (false, true) => {
                self.retention_resolving_gates.insert(gate_id);
                *self.retention_resolving_by_run.entry(run_id).or_default() += 1;
            }
            (true, false) => {
                self.retention_resolving_gates.remove(&gate_id);
                if let Some(count) = self.retention_resolving_by_run.get_mut(&run_id) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        self.retention_resolving_by_run.remove(&run_id);
                    }
                }
            }
            _ => {}
        }
    }

    fn sync_retention_attempt(&mut self, attempt_id: AttemptId) {
        let Some(attempt) = self.state.attempts.get(&attempt_id) else {
            return;
        };
        let run_id = attempt.run_id;
        let running = attempt.status == AttemptStatus::Running;
        let was_running = self.retention_running_attempts.contains(&attempt_id);
        match (was_running, running) {
            (false, true) => {
                self.retention_running_attempts.insert(attempt_id);
                *self.retention_running_by_run.entry(run_id).or_default() += 1;
            }
            (true, false) => {
                self.retention_running_attempts.remove(&attempt_id);
                if let Some(count) = self.retention_running_by_run.get_mut(&run_id) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        self.retention_running_by_run.remove(&run_id);
                    }
                }
            }
            _ => {}
        }
    }

    fn ensure_retention_lineage(
        &mut self,
        run_id: RunId,
        lineage_id: LineageId,
        worktree: &Path,
    ) {
        let key = (run_id, lineage_id);
        if self.retention_lineages.contains_key(&key) {
            return;
        }
        let Some(run) = self.state.runs.get(&run_id) else {
            return;
        };
        let ordinal = run
            .lineages
            .iter()
            .position(|lineage| lineage.lineage_id == lineage_id)
            .unwrap_or(run.lineages.len()) as u64;
        self.retention_by_run
            .entry(run_id)
            .or_default()
            .insert(ordinal, lineage_id);
        self.retention_by_lineage.insert(lineage_id, run_id);
        self.retention_order.insert(
            (run.created_at.clone(), run_id.to_string(), ordinal),
            key,
        );
        self.retention_lineages.insert(
            key,
            RetentionLineage {
                run_id,
                lineage_id,
                worktree: worktree.to_path_buf(),
                branch: None,
            },
        );
    }

    /// Extract only identifiers from the two historical field families known to affect status.
    /// Unknown fields and all other values (including prompts and provider errors) stay unread.
    fn record_incompatible(&mut self, line: &str) {
        self.compatibility.incompatible_records = self.compatibility.incompatible_records.saturating_add(1);
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            self.compatibility.other_records = self.compatibility.other_records.saturating_add(1);
            return;
        };
        match value.get("kind").and_then(serde_json::Value::as_str) {
            Some("run.created") => {
                self.compatibility.run_created_records = self.compatibility.run_created_records.saturating_add(1);
                let run_id = value.get("runId").and_then(serde_json::Value::as_str).and_then(|id| id.parse::<RunId>().ok());
                if let Some(run_id) = run_id {
                    if self.compatibility.run_examples.len() < COMPATIBILITY_EXAMPLE_LIMIT {
                        self.compatibility.run_examples.push(IncompatibleRun { run_id });
                    } else { self.compatibility.run_examples_truncated = true; }
                } else {
                    self.compatibility.run_examples_truncated = true;
                }
            }
            Some("attempt.started") => {
                self.compatibility.attempt_started_records = self.compatibility.attempt_started_records.saturating_add(1);
                let run_id = value.get("runId").and_then(serde_json::Value::as_str).and_then(|id| id.parse::<RunId>().ok());
                let attempt_id = value.get("attemptId").and_then(serde_json::Value::as_str).and_then(|id| id.parse::<AttemptId>().ok());
                let agent_id = value.get("agentId").and_then(serde_json::Value::as_str).and_then(|id| id.parse::<AgentId>().ok());
                let ids = (run_id, attempt_id, agent_id);
                if let (Some(run_id), Some(attempt_id), Some(agent_id)) = ids {
                    if self.compatibility.attempt_examples.len() < COMPATIBILITY_EXAMPLE_LIMIT {
                        self.compatibility.attempt_examples.push(IncompatibleAttempt { run_id, attempt_id, agent_id });
                    } else { self.compatibility.attempt_examples_truncated = true; }
                } else {
                    self.compatibility.attempt_examples_truncated = true;
                }
            }
            _ => self.compatibility.other_records = self.compatibility.other_records.saturating_add(1),
        }
    }

    fn record_unreadable(&mut self) {
        self.compatibility.incompatible_records = self.compatibility.incompatible_records.saturating_add(1);
        self.compatibility.other_records = self.compatibility.other_records.saturating_add(1);
    }
}

/// Decode one durable event without silently projecting fields this build does not know. The
/// public `Event` type remains forward-tolerant for read-only protocol clients; operational replay
/// is the fail-closed boundary.
fn decode_event_strict(line: &str) -> Result<Event, serde_json::Error> {
    // Parse the original bytes first. Going through `Value` would collapse duplicate object
    // members and could turn a record the typed wire parser rejects into an accepted event.
    let event: Event = serde_json::from_str(line)?;
    let value: serde_json::Value = serde_json::from_str(line)?;
    let canonical = serde_json::to_value(&event)?;
    // Reuse one probe tree for every omitted-field check. Mutating and restoring a leaf avoids
    // cloning the complete event once per optional field (notably inside bounded plan arrays).
    let mut probe = value.clone();
    let mut path = Vec::new();
    if contains_unknown_field(&value, &canonical, &mut probe, &mut path) {
        return Err(<serde_json::Error as serde::de::Error>::custom(
            "event contains a field unknown to this build",
        ));
    }
    Ok(event)
}

#[derive(Clone)]
enum JsonStep {
    Key(String),
    Index(usize),
}

fn contains_unknown_field(
    original: &serde_json::Value,
    canonical: &serde_json::Value,
    probe: &mut serde_json::Value,
    path: &mut Vec<JsonStep>,
) -> bool {
    match (original, canonical) {
        (serde_json::Value::Object(original), serde_json::Value::Object(canonical)) => {
            for (key, value) in original {
                path.push(JsonStep::Key(key.clone()));
                let unknown = match canonical.get(key) {
                    Some(known) => contains_unknown_field(value, known, probe, path),
                    None => field_is_ignored(probe, path),
                };
                path.pop();
                if unknown {
                    return true;
                }
            }
            false
        }
        (serde_json::Value::Array(original), serde_json::Value::Array(canonical)) => {
            for (index, (value, known)) in original.iter().zip(canonical).enumerate() {
                path.push(JsonStep::Index(index));
                let unknown = contains_unknown_field(value, known, probe, path);
                path.pop();
                if unknown {
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

/// A field omitted by canonical serialization can still be a known optional field. Replacing it
/// with a deliberately incompatible object distinguishes that case from serde's ignored fields:
/// known typed fields reject the probe, while an unknown field is ignored again.
fn field_is_ignored(root: &mut serde_json::Value, path: &[JsonStep]) -> bool {
    let replace = |root: &mut serde_json::Value, replacement| {
        let mut cursor = root;
        for step in path {
            cursor = match step {
                JsonStep::Key(key) => &mut cursor[key],
                JsonStep::Index(index) => &mut cursor[index],
            };
        }
        std::mem::replace(cursor, replacement)
    };
    let probes = [
        serde_json::json!({"__acpUnknownFieldProbe": true}),
        serde_json::Value::String("__acpUnknownFieldProbe".into()),
        serde_json::json!(["__acpUnknownFieldProbe"]),
        serde_json::Value::Bool(true),
        serde_json::json!(1),
    ];
    let original = replace(root, probes[0].clone());
    for probe in probes.iter().skip(1) {
        if Event::deserialize(&*root).is_err() {
            replace(root, original);
            return false;
        }
        replace(root, probe.clone());
    }
    let ignored = Event::deserialize(&*root).is_ok();
    replace(root, original);
    ignored
}

/// The agent statuses that count as "might be writing" for C5.
fn is_live(status: AgentStatus) -> bool {
    matches!(
        status,
        AgentStatus::Starting | AgentStatus::Running | AgentStatus::Idle
    )
}

fn create_dir_0700(path: &Path) -> Result<(), RegistryError> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(io_err("create_dir", path))
}

/// Opens `path` for appending, creating it 0600 with its parents 0700.
///
/// If the file does not end in a newline — a kill mid-write — one is written first, so the next
/// event lands on a line of its own instead of being concatenated onto the fragment (which would
/// make the *new* event unreadable too). The fragment itself is left alone: nothing on this path
/// ever deletes log bytes.
fn open_append(path: &Path, event_log: bool) -> Result<File, RegistryError> {
    if let Some(parent) = path.parent() {
        create_dir_0700(parent)?;
    }
    let mut file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o600)
        .open(path)
        .map_err(io_err("open", path))?;

    let len = file.seek(SeekFrom::End(0)).map_err(io_err("seek", path))?;
    if len > 0 {
        file.seek(SeekFrom::Start(len - 1))
            .map_err(io_err("seek", path))?;
        let mut last = [0_u8; 1];
        file.read_exact(&mut last).map_err(io_err("read", path))?;
        if last[0] != b'\n' {
            if event_log {
                let start = len.saturating_sub(MAX_RECOVERABLE_TAIL_BYTES + 1);
                file.seek(SeekFrom::Start(start)).map_err(io_err("seek", path))?;
                let mut suffix = Vec::new();
                (&mut file).take(MAX_RECOVERABLE_TAIL_BYTES + 1)
                    .read_to_end(&mut suffix).map_err(io_err("read", path))?;
                let last_newline = suffix.iter().rposition(|byte| *byte == b'\n');
                if start > 0 && last_newline.is_none() {
                    return Err(io_err("recover_tail", path)(io::Error::new(
                        io::ErrorKind::InvalidData, "unterminated event exceeds the recovery bound")));
                }
                let tail = &suffix[last_newline.map_or(0, |index| index + 1)..];
                // A complete event lacking only its newline needs no recovery annotation.
                if serde_json::from_slice::<Event>(tail).is_err()
                    && !tail.iter().all(u8::is_ascii_whitespace)
                {
                    let completion = tail_marker_completion(tail).ok_or_else(|| {
                        io_err("recover_tail", path)(io::Error::new(
                            io::ErrorKind::InvalidData, "unterminated event is not a recoverable interrupted append"))
                    })?;
                    file.write_all(&completion).map_err(io_err("write", path))?;
                }
            }
            file.write_all(b"\n").map_err(io_err("write", path))?;
        }
    }
    Ok(file)
}

/// The non-JSON record separator cannot occur literally in a serialized event. Before appending
/// past a known interrupted tail, retain its bytes and append a deterministic SHA-256 annotation.
/// A complete annotation identifies that exact fragment on later replays. A crash at any byte of
/// the annotation remains a final recoverable prefix; the next append completes only its suffix.
/// This is an integrity boundary, not authentication against someone able to rewrite the log.
fn tail_marker_completion(tail: &[u8]) -> Option<Vec<u8>> {
    if tail.len() as u64 > MAX_RECOVERABLE_TAIL_BYTES {
        return None;
    }
    let marker_at = tail.iter().position(|byte| *byte == 0x1e).unwrap_or(tail.len());
    let fragment = &tail[..marker_at];
    if fragment.iter().all(u8::is_ascii_whitespace) {
        return None;
    }
    if !serde_json::from_slice::<Event>(fragment).err()?.is_eof() {
        return None;
    }
    let marker = format!("\x1eACP-TAIL-V1:{:x}", Sha256::digest(fragment));
    if fragment.len().saturating_add(marker.len()) as u64 > MAX_RECOVERABLE_TAIL_BYTES {
        return None;
    }
    let present = &tail[marker_at..];
    marker.as_bytes().strip_prefix(present).map(<[u8]>::to_vec)
}

fn append_line(file: &mut File, line: &str, path: &Path) -> Result<(), RegistryError> {
    file.write_all(line.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.flush())
        .map_err(io_err("write", path))
}

// ---------------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------------

/// `2026-08-22T09:41:07.412Z` — the RFC 3339 UTC form every `ts` / `createdAt` / `finishedAt`
/// carries. Hand-rolled because the design's dependency set has no date crate, and the format has
/// to be stable: these strings are compared across restarts.
#[must_use]
pub fn now_rfc3339() -> String {
    let since_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    rfc3339_utc(
        i64::try_from(since_epoch.as_secs()).unwrap_or(i64::MAX),
        since_epoch.subsec_millis(),
    )
}

fn rfc3339_utc(unix_secs: i64, millis: u32) -> String {
    let (year, month, day) = civil_from_days(unix_secs.div_euclid(86_400));
    let secs_of_day = unix_secs.rem_euclid(86_400);
    format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z",
        hour = secs_of_day / 3600,
        minute = (secs_of_day / 60) % 60,
        second = secs_of_day % 60,
    )
}

/// Days since 1970-01-01 → `(year, month, day)`. Howard Hinnant's `civil_from_days`, the standard
/// branch-free proleptic-Gregorian conversion.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = shifted - era * 146_097; // [0, 146_096]
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365; // [0, 399]
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100); // [0, 365]
    let month_prime = (5 * day_of_year + 2) / 153; // [0, 11], March-based
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1; // [1, 31]
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    (year + i64::from(month <= 2), month, day)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn created(dir: &std::path::Path) -> EventPayload {
        EventPayload::RunCreated {
            run_budget_usd: None,
            execution: None,
            repo_root: dir.join("repo"),
            state_dir: dir.to_path_buf(),
            base_ref: "HEAD".into(),
            base_sha: "0".repeat(40),
            task: crate::core::types::Task {
                id: "budget-replay".into(),
                title: "budget replay".into(),
                description: "verify durable budget replay".into(),
                files: vec![],
                acceptance: vec!["reopens".into()],
                evidence: None,
            },
            version: 1,
            lead: None,
            team_name: None,
            steps: None,
        }
    }

    #[test]
    fn run_budget_replays_and_historical_absence_keeps_legacy_cap() {
        let dir = TempDir::new().expect("tempdir");
        let legacy = RunId::new_v4();
        let unlimited = RunId::new_v4();
        {
            let mut registry = Registry::open(dir.path()).expect("registry");
            registry.append(&legacy, created(dir.path())).expect("legacy run");
            registry.append(&unlimited, created(dir.path())).expect("new run");
            registry.append(&unlimited, EventPayload::RunBudgetChanged {
                run_budget_usd: None,
                previous_run_budget_usd: Some(15.0),
                actor: "configuration".into(),
                continuation: None,
            }).expect("budget event");
        }
        let replayed = Registry::open(dir.path()).expect("reopen");
        assert_eq!(replayed.run(&legacy).expect("legacy").run_budget_usd, Some(15.0));
        assert_eq!(replayed.run(&unlimited).expect("unlimited").run_budget_usd, None);
    }

    #[test]
    fn legacy_gate_payload_cannot_disambiguate_repeated_frozen_artifacts() {
        let dir = TempDir::new().expect("tempdir");
        let run = RunId::new_v4();
        let gate = GateId::new_v4();
        let diff_path = dir.path().join("same.patch");
        let diff_hash = "a".repeat(64);
        let mut registry = Registry::open(dir.path()).expect("registry");
        registry.append(&run, created(dir.path())).expect("run");
        for _ in 0..2 {
            registry.append(&run, EventPayload::DiffFrozen {
                attempt_id: AttemptId::new_v4(),
                diff_path: diff_path.clone(),
                diff_hash: diff_hash.clone(),
                source_inventory_hash: None,
                files: vec![],
                added: 0,
                deleted: 0,
            }).expect("frozen artifact");
        }
        let payload_path = super::super::gates::payload_path(dir.path(), &run, &gate);
        std::fs::create_dir_all(payload_path.parent().expect("gate directory")).unwrap();
        std::fs::write(&payload_path, serde_json::to_vec(&super::super::gates::GatePayload {
            diff_path: Some(diff_path),
            diff_hash: Some(diff_hash),
            ..Default::default()
        }).unwrap()).unwrap();

        assert_eq!(registry.legacy_gate_binding(&run, &gate, &payload_path), None);
    }

    #[test]
    fn rfc3339_renders_known_epochs() {
        assert_eq!(rfc3339_utc(0, 0), "1970-01-01T00:00:00.000Z");
        assert_eq!(rfc3339_utc(1_700_000_000, 412), "2023-11-14T22:13:20.412Z");
        // The leap day the naive `days / 365` conversions get wrong.
        assert_eq!(rfc3339_utc(1_709_164_800, 0), "2024-02-29T00:00:00.000Z");
        assert_eq!(rfc3339_utc(1_709_251_199, 999), "2024-02-29T23:59:59.999Z");
    }

    #[test]
    fn now_rfc3339_is_sortable_and_well_formed() {
        let now = now_rfc3339();
        assert_eq!(now.len(), 24, "{now}");
        assert!(now.ends_with('Z'), "{now}");
        // Lexical order is chronological order, which is what `runs()` and `status` rely on.
        assert!(now.as_str() > "2026-01-01T00:00:00.000Z", "{now}");
    }

    #[test]
    fn live_statuses_are_exactly_starting_running_idle() {
        assert!(is_live(AgentStatus::Starting));
        assert!(is_live(AgentStatus::Running));
        assert!(is_live(AgentStatus::Idle));
        assert!(!is_live(AgentStatus::Lost));
        assert!(!is_live(AgentStatus::Cancelled));
        assert!(!is_live(AgentStatus::Closed));
    }
}
