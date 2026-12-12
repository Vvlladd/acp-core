//! Remember exact provider admission outcomes across replay. Fresh account observations
//! apply only to this owner, for five minutes and only to the outcome the person saw.
//! Neither an observation nor a past success grants access, changes a team or approves a gate.
use super::policy::{PolicyCode, PolicyError};
use super::registry::State;
use super::team::{self, Assignment};
use super::types::{AttemptId, AttemptStatus, ErrorCode, Rate, RoleName, RunExecution, RunMode};
use super::{Command, Core, CoreError, CoreHandle};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Admission {
    attempt_id: AttemptId,
    started_at: String,
    finished_at: String,
    refused: bool,
}

impl Admission {
    // Only work started after a refusal can clear it. The exact admission time
    // falls between start and finish, so overlapping successes are inconclusive.
    fn order(&self) -> (&str, bool, &uuid::Uuid) {
        let time = if self.refused {
            &self.finished_at
        } else {
            &self.started_at
        };
        (time, self.refused, self.attempt_id.as_uuid())
    }
}

pub(super) type AdmissionHistory = HashMap<Assignment, Admission>;

/// Index the assignment at the time of the event. Recovery can subsequently change
/// the recorded builder. Cross-run replay order is unrelated to finish order.
pub(super) fn record_outcome(state: &mut State, id: AttemptId) {
    let attempt = &state.attempts[&id];
    let Some(agent) = state.agents.get(&attempt.agent_id) else {
        return;
    };
    let refused = attempt
        .error
        .as_ref()
        .is_some_and(|e| e.code == ErrorCode::ProviderModelUnavailable)
        && crate::providers::refusal_describes_account(agent.provider);
    if !refused && attempt.status != AttemptStatus::Succeeded {
        return;
    }
    let Some(assignment) = state
        .runs
        .get(&attempt.run_id)
        .and_then(|run| run.execution.as_ref())
        .and_then(|execution| execution.assignments.get(team::role_key(agent.role)))
    else {
        return;
    };
    if assignment.provider != agent.provider || assignment.model != agent.model {
        return;
    }
    let outcome = Admission {
        attempt_id: id,
        started_at: attempt.started_at.clone(),
        finished_at: attempt.finished_at.clone().unwrap_or_default(),
        refused,
    };
    // Prefer the refusal if two outcomes share a timestamp.
    if state
        .admissions
        .get(assignment)
        .is_none_or(|old| outcome.order() > old.order())
    {
        state.admissions.insert(assignment.clone(), outcome);
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum AuthMode {
    Subscription,
    ApiKey,
    Managed,
    Other,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Observation {
    Available,
    Unavailable,
    /// Human deliberately requests another attempt after changing account or entitlement.
    /// The report still presents current availability as unknown.
    RetryAfterChange,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccountObservation {
    assignment: Assignment,
    auth_mode: AuthMode,
    observed_at_unix: u64,
    status: Observation,
    #[serde(default)]
    refusal_attempt_id: Option<AttemptId>,
}

pub(super) type Observations = HashMap<Assignment, AccountObservation>;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl AccountObservation {
    fn applies(&self, refusal: Option<AttemptId>, time: u64) -> bool {
        self.refusal_attempt_id == refusal
            && time
                .checked_sub(self.observed_at_unix)
                .is_some_and(|age| age < 300)
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Worker {
    role: RoleName,
    pub(crate) assignment: Assignment,
    rate: Option<Rate>,
    latest_admission: Option<Admission>,
    host_observation: Option<AccountObservation>,
    account_availability: &'static str,
    pub(crate) issue: Option<&'static str>,
}

fn enabled(execution: &RunExecution) -> impl Iterator<Item = (RoleName, &Assignment)> {
    [
        (RoleName::Builder, execution.mode == RunMode::Build),
        (RoleName::Verifier, execution.steps.verify),
        (RoleName::Reviewer, execution.steps.review),
        (RoleName::Security, execution.steps.security),
        (RoleName::Debater, execution.mode == RunMode::Debate),
    ]
    .into_iter()
    .filter_map(move |(role, selected)| {
        if !selected || execution.mode == RunMode::Plan {
            return None;
        }
        execution
            .assignments
            .get(team::role_key(role))
            .map(|a| (role, a))
    })
}

/// Both the preflight receipt and the actor's admission guard cover exactly the
/// workers that can run. Keep disabled defaults and transient availability out.
pub(crate) fn expected_checks(execution: &RunExecution) -> team::ExpectedChecks {
    enabled(execution)
        .map(|(role, assignment)| (team::role_key(role).to_owned(), assignment.clone()))
        .collect()
}

fn invalid(reason: impl Into<String>) -> CoreError {
    PolicyError::new(PolicyCode::DelegationNotAllowed, reason.into()).into()
}

impl Core {
    fn latest_refusal(&self, assignment: &Assignment) -> Option<AttemptId> {
        self.registry
            .state()
            .admissions
            .get(assignment)
            .filter(|a| a.refused)
            .map(|a| a.attempt_id)
    }

    fn worker_preflight(&self, role: RoleName, assignment: &Assignment, time: u64) -> Worker {
        let refusal = self.latest_refusal(assignment);
        let observed = self.account_observations.get(assignment).filter(|o| {
            o.applies(refusal, time)
                || (o.status == Observation::Unavailable && o.applies(o.refusal_attempt_id, time))
        });
        let (account_availability, issue) = match observed.map(|o| o.status) {
            Some(Observation::Unavailable) => ("reportedUnavailable", Some("account_unavailable")),
            Some(Observation::Available) => ("reportedAvailable", None),
            Some(Observation::RetryAfterChange) => ("unknown", None),
            None if refusal.is_some() => ("unknown", Some("recheck_prior_model_refusal")),
            None => ("unknown", None),
        };
        Worker {
            role,
            assignment: assignment.clone(),
            rate: self.roles.rates.get(&assignment.model).copied(),
            latest_admission: self.registry.state().admissions.get(assignment).cloned(),
            host_observation: observed.cloned(),
            account_availability,
            issue,
        }
    }

    pub(super) fn preflight_workers(
        &mut self,
        execution: &RunExecution,
        observations: Vec<AccountObservation>,
    ) -> Result<Vec<Worker>, CoreError> {
        let time = now();
        let mut seen = HashSet::new();
        for observation in &observations {
            let assignment = &observation.assignment;
            if !enabled(execution).any(|(_, a)| a == assignment) || !seen.insert(assignment) {
                return Err(invalid("each account observation must match one distinct enabled provider/model/effort"));
            }
            let refusal = self.latest_refusal(assignment);
            if !observation.applies(refusal, time) {
                return Err(invalid("refresh the account observation within five minutes and match the latest refusalAttemptId"));
            }
            if observation.status == Observation::RetryAfterChange && refusal.is_none() {
                return Err(invalid("retryAfterChange requires a recorded refusal"));
            }
            if self
                .account_observations
                .get(assignment)
                .is_some_and(|old| old.observed_at_unix > observation.observed_at_unix)
            {
                return Err(invalid("a newer account observation exists"));
            }
        }
        self.account_observations.retain(|_, o| {
            time.checked_sub(o.observed_at_unix)
                .is_some_and(|age| age < 300)
        });
        for observation in observations {
            self.account_observations
                .insert(observation.assignment.clone(), observation);
        }
        Ok(enabled(execution)
            .map(|(role, a)| self.worker_preflight(role, a, time))
            .collect())
    }

    fn check_worker_admission(
        &self,
        role: RoleName,
        assignment: &Assignment,
        time: u64,
    ) -> Result<(), PolicyError> {
        if let Some(issue) = self.worker_preflight(role, assignment, time).issue {
            return Err(PolicyError::new(PolicyCode::DelegationNotAllowed, format!(
                "{issue} for {} model {}. Run acp team preflight and verify current account access or explicitly choose another supported assignment.",
                team::role_key(role), assignment.model
            )));
        }
        Ok(())
    }

    /// Check only the next worker. New evidence about a completed role must
    /// not prevent the remaining, independently authorized checks from running.
    pub(super) fn check_audit_admission(
        &self,
        execution: &RunExecution,
        role: RoleName,
    ) -> Result<(), PolicyError> {
        let (_, assignment) = enabled(execution)
            .find(|(selected, _)| *selected == role)
            .ok_or_else(|| {
                PolicyError::new(PolicyCode::RunBlocked, "missing recorded audit assignment")
            })?;
        self.check_worker_admission(role, assignment, now())
    }

    /// Recheck the actual assignments, including per-item overrides, before allocating work.
    pub(super) fn check_provider_admission(
        &self,
        execution: &RunExecution,
    ) -> Result<(), CoreError> {
        let time = now();
        for (role, assignment) in enabled(execution) {
            self.check_worker_admission(role, assignment, time)?;
        }
        Ok(())
    }
}

impl CoreHandle {
    pub(crate) async fn preflight_workers(
        &self,
        execution: RunExecution,
        observations: Vec<AccountObservation>,
    ) -> Result<Vec<Worker>, CoreError> {
        self.ask(|reply| Command::TeamPreflight {
            execution: Box::new(execution),
            observations,
            reply,
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::types::ProviderName;

    #[test]
    fn replay_keeps_a_refusal_when_earlier_work_finishes_later() {
        let admission = |start: &str, finish: &str, refused| Admission {
            attempt_id: AttemptId::new_v4(),
            started_at: start.into(),
            finished_at: finish.into(),
            refused,
        };
        let earlier = admission("01", "05", false);
        let refusal = admission("02", "03", true);
        let later = admission("04", "06", false);
        for outcomes in [[&earlier, &refusal], [&refusal, &earlier]] {
            assert!(
                outcomes
                    .into_iter()
                    .max_by(|a, b| a.order().cmp(&b.order()))
                    .unwrap()
                    .refused
            );
        }
        assert!(later.order() > refusal.order());
        assert!(admission("03", "07", false).order() < refusal.order());
    }

    #[test]
    fn a_retry_report_expires_and_cannot_cover_a_different_refusal() {
        let id = AttemptId::new_v4();
        let observation = AccountObservation {
            assignment: Assignment {
                provider: ProviderName::Codex,
                model: "fixture".into(),
                effort: None,
            },
            auth_mode: AuthMode::Managed,
            observed_at_unix: 1000,
            status: Observation::RetryAfterChange,
            refusal_attempt_id: Some(id),
        };
        assert!(observation.applies(Some(id), 1299));
        assert!(!observation.applies(Some(id), 1300));
        assert!(!observation.applies(Some(id), 999));
        assert!(!observation.applies(Some(AttemptId::new_v4()), 1000));
        assert!(!observation.applies(None, 1000));
    }
}
