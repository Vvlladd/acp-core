//! Host-to-worker debates (`docs/design-debate.md`). A debate run has exactly one read-only
//! debater, no worktree, no lineage, no gate and no integration. The host argues one side through
//! `send_message`; each debater turn is a schema-bound `debate-turn` document.
use super::*;
use crate::core::loop_dispatch;
use crate::core::team::Assignment;
use crate::core::types::DebateSettings;
use serde::{Deserialize, Serialize};

const MIN_TOPIC_CHARS: usize = 10;
const MAX_TOPIC_CHARS: usize = 4_000;
const MAX_POSITION_CHARS: usize = 4_000;
const MAX_TITLE_CHARS: usize = 80;
const DEBATE_DIR: &str = "debate";

/// `debate.start`'s request: the whole contract a host may set for one debate. Without `rounds`
/// there is no round limit, and without `runBudgetUsd` the configured run cap applies (unlimited
/// as shipped): the host decides when to stop.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DebateRequest {
    pub topic: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_position: Option<String>,
    pub opponent: Assignment,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rounds: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_budget_usd: Option<f64>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "camelCase")]
pub struct DebateStarted {
    pub run_id: RunId,
    pub agent_id: AgentId,
    pub round: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rounds: Option<u8>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "camelCase")]
pub struct DebateEnded {
    pub run_id: RunId,
    pub status: RunStatus,
}

fn invalid(reason: impl Into<String>) -> PolicyError {
    PolicyError::new(PolicyCode::InvalidTask, reason)
}

/// Is `run` a debate? Keyed on the recorded execution, never on a role seen later.
pub(crate) fn is_debate(run: &Run) -> bool {
    run.execution
        .as_ref()
        .is_some_and(|execution| execution.mode == RunMode::Debate)
}

/// The recorded round limit, or `None` when the host decides when to stop.
fn rounds_of(run: &Run) -> Option<u8> {
    run.execution
        .as_ref()
        .and_then(|execution| execution.debate)
        .and_then(|settings| settings.rounds)
}

fn char_prefix(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

impl Core {
    /// Validates a debate request, records the run and its debater, and starts the opening turn.
    ///
    /// # Errors
    /// `invalid_task` for a malformed request, `team_invalid` for an opponent outside the closed
    /// catalog, an admission refusal recorded for that model, or the spawn's own policy refusal.
    pub fn start_debate(&mut self, req: DebateRequest) -> Result<DebateStarted, CoreError> {
        let topic = req.topic.trim();
        let topic_chars = topic.chars().count();
        if !(MIN_TOPIC_CHARS..=MAX_TOPIC_CHARS).contains(&topic_chars) {
            return Err(invalid(format!(
                "topic must be {MIN_TOPIC_CHARS}–{MAX_TOPIC_CHARS} characters"
            ))
            .into());
        }
        let position = req
            .host_position
            .as_deref()
            .map(str::trim)
            .filter(|position| !position.is_empty());
        if position.is_some_and(|p| p.chars().count() > MAX_POSITION_CHARS) {
            return Err(invalid(format!(
                "hostPosition must be at most {MAX_POSITION_CHARS} characters"
            ))
            .into());
        }
        let rounds = req.rounds;
        if rounds == Some(0) {
            return Err(
                invalid("rounds must be at least 1; omit it to let the host decide").into(),
            );
        }
        let Some(spec) = self.roles.roles.get(&RoleName::Debater) else {
            return Err(PolicyError::new(
                PolicyCode::UnknownRole,
                "this daemon's role catalog has no debater",
            )
            .into());
        };
        let turn_cap = spec.spawn_budget_usd;
        team::check_debater(&self.roles, &req.opponent).map_err(|issues| {
            let detail: Vec<String> = issues.into_iter().map(|issue| issue.detail).collect();
            PolicyError::new(PolicyCode::TeamInvalid, detail.join("; "))
        })?;
        // No requested cap: the configured run cap applies, as for every other run. A requested
        // cap must leave room for at least one turn's reservation.
        let configured = self.roles.defaults.run_budget_usd;
        let budget = match req.run_budget_usd {
            Some(budget) if !budget.is_finite() || budget <= 0.0 => {
                return Err(invalid("runBudgetUsd must be a positive number").into());
            }
            Some(budget) if configured.is_some_and(|cap| budget > cap) => {
                return Err(invalid("runBudgetUsd is above the configured run cap").into());
            }
            Some(budget) if budget < turn_cap => {
                return Err(invalid(format!(
                    "runBudgetUsd must cover at least one turn (${turn_cap:.2})"
                ))
                .into());
            }
            Some(budget) => Some(budget),
            None => configured,
        };

        let mut assignments = std::collections::BTreeMap::new();
        assignments.insert(
            role_key(RoleName::Debater).to_string(),
            req.opponent.clone(),
        );
        let execution = RunExecution {
            lead_approval_run_id: None,
            lead_owner_run_id: None,
            terminal_lead_requested: false,
            authorized_audit_selection: None,
            audit_selection: None,
            inspect_images: false,
            guarded_audit: false,
            steps: RunSteps {
                verify: false,
                review: false,
                security: false,
            },
            version: 1,
            mode: RunMode::Debate,
            assignments,
            debate: Some(DebateSettings { rounds }),
            assignment_override: None,
        };
        self.check_provider_admission(&execution)?;

        let run = RunId::new_v4();
        let cwd = self
            .state_dir
            .join(RUNS_DIR)
            .join(run.to_string())
            .join(DEBATE_DIR);
        create_private_dir(&cwd).map_err(|err| {
            PolicyError::new(
                PolicyCode::RunBlocked,
                format!("the debate directory could not be created: {err}"),
            )
        })?;
        let description = match position {
            Some(position) => format!("Topic: {topic}\n\nHost position: {position}"),
            None => format!("Topic: {topic}"),
        };
        let task = Task {
            id: "debate".into(),
            title: char_prefix(topic, MAX_TITLE_CHARS),
            description,
            files: Vec::new(),
            acceptance: vec!["Argue the other side honestly and concede correct points".into()],
            evidence: None,
        };
        self.registry.append(
            &run,
            EventPayload::RunCreated {
                run_budget_usd: Some(budget),
                steps: Some(execution.steps),
                execution: Some(execution),
                repo_root: self.repo_root.clone(),
                state_dir: self.state_dir.clone(),
                base_ref: String::new(),
                base_sha: String::new(),
                task,
                version: RUN_VERSION,
                lead: None,
                team_name: None,
            },
        )?;
        let agent = AgentId::new_v4();
        self.registry.append(
            &run,
            EventPayload::AgentCreated {
                agent_id: agent,
                role: RoleName::Debater,
                provider: req.opponent.provider,
                model: req.opponent.model.clone(),
                lineage_id: None,
                depth: 1,
                parent_agent_id: None,
                origin: Origin::ControlPlane,
                writes: false,
                cwd,
                worktree: None,
            },
        )?;
        if let Err(err) = self.start_debate_opening(run, agent, AttemptId::new_v4()) {
            self.finish_debate(
                &run,
                RunStatus::Failed,
                &format!("the opening turn could not start: {}", err.reason),
            );
            return Err(err.into());
        }
        Ok(DebateStarted {
            run_id: run,
            agent_id: agent,
            round: 1,
            rounds,
        })
    }

    /// The opening prompt, also used when a restart finds the debater's spawn still owed.
    pub(crate) fn debate_opening_prompt(&self, run: &RunId) -> Option<String> {
        let record = self.registry.run(run)?;
        Some(handoff::build_debate_opening(
            &record.task,
            rounds_of(record),
            &schema_hint(RoleName::Debater),
        ))
    }

    fn start_debate_opening(
        &mut self,
        run: RunId,
        agent: AgentId,
        attempt: AttemptId,
    ) -> Result<(), PolicyError> {
        let prompt = self.debate_opening_prompt(&run).ok_or_else(|| {
            PolicyError::new(PolicyCode::RunBlocked, "the debate run is not on record")
        })?;
        let spawn = self
            .spawn_for_agent(&agent, attempt, prompt)
            .ok_or_else(|| {
                PolicyError::new(
                    PolicyCode::RunBlocked,
                    "the debater has no recorded spawn configuration",
                )
            })?;
        self.start_attempt(spawn)
    }

    /// Checks a host follow-up against the debate's state and round limit, and frames it as an
    /// argument for the debater's next turn.
    pub(crate) fn debate_followup(
        &self,
        run: &RunId,
        agent: &AgentId,
        message: &str,
    ) -> Result<String, PolicyError> {
        let record = self.registry.run(run).ok_or_else(|| {
            PolicyError::new(PolicyCode::RunBlocked, "the debate run is not on record")
        })?;
        // The round limit is checked first: a debate that used every round has also completed,
        // and the limit is the more useful answer.
        let rounds = rounds_of(record);
        let turns = self
            .registry
            .agent(agent)
            .map_or(0, |handle| handle.attempt_ids.len());
        if let Some(rounds) = rounds.filter(|rounds| turns >= usize::from(*rounds)) {
            return Err(PolicyError::new(
                PolicyCode::DebateRoundLimit,
                format!(
                    "this debate used all {rounds} rounds; end it with `acp debate end`, or start a new debate"
                ),
            )
            .with_detail(serde_json::json!({ "rounds": rounds })));
        }
        if record.status != RunStatus::Running {
            return Err(PolicyError::new(
                PolicyCode::RunBlocked,
                "this debate has ended; start a new debate",
            ));
        }
        let round = u32::try_from(turns + 1).unwrap_or(u32::MAX);
        Ok(handoff::build_debate_rebuttal(message, round, rounds))
    }

    /// A debater attempt ended. A valid turn leaves the debate open for the host, or completes it
    /// at the round limit. Any other ending finishes the debate; v1 has no repair.
    pub(crate) fn debate_attempt_finished(&mut self, attempt: AttemptId) {
        let Some(a) = self.registry.attempt(&attempt) else {
            return;
        };
        if !is_terminal(a.status) {
            return;
        }
        let (run, agent, status) = (a.run_id, a.agent_id, a.status);
        let accepted = a.structured_valid == Some(true);
        let reason = a.error.as_ref().map_or_else(
            || format!("the debate turn ended as {}", attempt_status_key(status)),
            |err| format!("{}: {}", error_key(err.code), err.message),
        );
        if self
            .registry
            .run(&run)
            .is_none_or(|record| record.status != RunStatus::Running)
        {
            return;
        }
        match status {
            AttemptStatus::Cancelled => {
                self.finish_debate(&run, RunStatus::Cancelled, "the debate turn was cancelled");
            }
            AttemptStatus::Lost => {
                self.finish_debate(&run, RunStatus::Failed, "the debate turn was lost");
            }
            AttemptStatus::Succeeded if accepted => {
                self.mark_debate(&run, attempt);
                let turns = self
                    .registry
                    .agent(&agent)
                    .map_or(0, |handle| handle.attempt_ids.len());
                let rounds = self.registry.run(&run).and_then(rounds_of);
                if rounds.is_some_and(|rounds| turns >= usize::from(rounds)) {
                    self.finish_debate(&run, RunStatus::Completed, "round limit");
                }
            }
            _ => {
                self.mark_debate(&run, attempt);
                self.finish_debate(&run, RunStatus::Failed, &reason);
            }
        }
    }

    fn mark_debate(&mut self, run: &RunId, attempt: AttemptId) {
        if loop_dispatch(&self.registry, &attempt).is_none() {
            self.emit(
                run,
                EventPayload::LoopDispatched {
                    attempt_id: attempt,
                    branch: LoopBranch::Debate,
                },
            );
        }
    }

    /// Ends a debate the host is finished with. Idempotent: an ended debate reports its status.
    ///
    /// # Errors
    /// `invalid_task` for a run that is not a debate, `agent_busy` while a turn is running.
    pub fn end_debate(&mut self, run: RunId) -> Result<DebateEnded, CoreError> {
        let Some(record) = self.registry.run(&run) else {
            return Err(invalid("no debate with that run id").into());
        };
        if !is_debate(record) {
            return Err(invalid("this run is not a debate").into());
        }
        if record.status != RunStatus::Running {
            return Ok(DebateEnded {
                run_id: run,
                status: record.status,
            });
        }
        if let Some(agent) = self.debater_of(&run) {
            if self.agent_busy(&agent).is_some() {
                return Err(PolicyError::new(
                    PolicyCode::AgentBusy,
                    "a debate turn is still running; wait for it, or cancel it first",
                )
                .into());
            }
        }
        self.finish_debate(&run, RunStatus::Completed, "ended by host");
        Ok(DebateEnded {
            run_id: run,
            status: RunStatus::Completed,
        })
    }

    fn debater_of(&self, run: &RunId) -> Option<AgentId> {
        self.registry
            .run(run)?
            .agent_ids
            .iter()
            .copied()
            .find(|id| {
                self.registry
                    .agent(id)
                    .is_some_and(|agent| agent.role == RoleName::Debater)
            })
    }

    /// Records the debate's terminal status once, and closes its debater.
    pub(crate) fn finish_debate(&mut self, run: &RunId, status: RunStatus, reason: &str) {
        if self
            .registry
            .run(run)
            .is_none_or(|record| record.status != RunStatus::Running)
        {
            return;
        }
        if let Some(agent) = self.debater_of(run) {
            let open = self.registry.agent(&agent).is_some_and(|handle| {
                matches!(
                    handle.status,
                    AgentStatus::Starting | AgentStatus::Running | AgentStatus::Idle
                )
            });
            if open {
                self.set_agent_status(run, &agent, AgentStatus::Closed, reason);
            }
        }
        self.emit(
            run,
            EventPayload::LoopStateChanged {
                state: LoopState::Done,
                builder_agent_id: None,
                attempt_no: 0,
                strikes: 0,
            },
        );
        self.emit(
            run,
            EventPayload::RunStatus_ {
                status,
                reason: Some(char_prefix(reason, MAX_SUMMARY_CHARS)),
            },
        );
    }
}

fn attempt_status_key(status: AttemptStatus) -> &'static str {
    match status {
        AttemptStatus::Running => "running",
        AttemptStatus::Succeeded => "succeeded",
        AttemptStatus::Failed => "failed",
        AttemptStatus::InvalidOutput => "invalid_output",
        AttemptStatus::Timeout => "timeout",
        AttemptStatus::Cancelled => "cancelled",
        AttemptStatus::Lost => "lost",
        AttemptStatus::SpawnFailed => "spawn_failed",
        AttemptStatus::NoSession => "no_session",
        AttemptStatus::Escalate => "escalate",
    }
}

/// `0700`: the debate directory is the debater's cwd inside the private state directory.
fn create_private_dir(path: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
}
