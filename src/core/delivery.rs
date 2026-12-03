//! Human-attested external delivery. No integration receipt or worker grant is produced.
use super::{types::*, Actor, Command, Core, CoreError, CoreHandle};
use crate::{ipc::human_confirmation as human, workspace::git};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{path::PathBuf, sync::Arc};
use tokio::sync::Mutex;

fn refuse(reason: &'static str) -> CoreError {
    CoreError::Lifecycle {
        code: "delivery_refused",
        reason: reason.into(),
    }
}
fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn text(s: &str, limit: usize) -> bool {
    !s.trim().is_empty() && s.len() <= limit && human::preview(s, limit) == s
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    Recorded,
    Delivered,
    Superseded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Remaining {
    ManualQa,
    Merge,
    Review,
    Publish,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Target {
    pub repo_root: PathBuf,
    pub run_id: RunId,
    pub expected_seq: u64,
    pub lineage_id: Option<LineageId>,
    pub builder_attempt_id: Option<AttemptId>,
    pub diff_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frozen: Option<Frozen>,
    pub worktree: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Frozen {
    pub path: PathBuf,
    pub inventory: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Check {
    name: String,
    commit: String,
    outcome: ExternalCommandStatus,
    artifact: String,
    artifact_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Evidence {
    delivered_sha: String,
    provenance: String,
    relationship: String,
    checks: Vec<Check>,
    remaining: Vec<Remaining>,
}

impl Evidence {
    pub(super) fn matches_check(&self, commit: &str, name: &str, hash: &str) -> bool {
        self.delivered_sha == commit && self.validate().is_ok()
            && self.checks.iter().any(|c| c.name == name && c.artifact_sha256 == hash)
    }

    fn validate(&self) -> Result<(), CoreError> {
        let sha = &self.delivered_sha;
        if sha.len() != 40
            || !sha
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || !text(&self.provenance, 200)
            || !text(&self.relationship, 300)
            || self.checks.len() > 12
            || self.remaining.len() > 5
            || serde_json::to_vec(self).map_or(true, |v| v.len() > 32768)
        {
            return Err(refuse(
                "supply a full commit, provenance, draft relationship and bounded check evidence",
            ));
        }
        for (i, c) in self.checks.iter().enumerate() {
            if !text(&c.name, 80)
                || self.checks[..i].iter().any(|old| old.name == c.name)
                || c.commit != *sha
                || c.artifact.trim().is_empty()
                || c.artifact.len() > 8192
                || digest(c.artifact.as_bytes()) != c.artifact_sha256
            {
                return Err(refuse(
                    "each distinct check needs the delivered commit and a bounded artifact matching its SHA-256",
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Draft {
    pub head: String,
    pub inventory: String,
    pub clean: bool,
    pub patch_verified: bool,
    pub matches_frozen_inventory: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stale: bool,
    pub disposition: Disposition,
    pub delivered_sha: String,
    pub checks_passed: bool,
    pub remaining: Vec<Remaining>,
    pub target: Target,
    pub draft: Option<Draft>,
    pub evidence_hash: String,
    pub recorded_by: String,
    pub closed_by: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "action",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum Request {
    Record {
        target: Target,
        evidence: Evidence,
    },
    Close {
        target: Target,
        evidence_hash: String,
        disposition: Disposition,
    },
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct View {
    pub target: Target,
    pub summary: Option<Summary>,
    pub evidence: Option<Evidence>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Decision {
    summary: Summary,
    evidence: Evidence,
    expected_seq: u64,
}
impl Decision {
    fn prompt(&self) -> Result<human::Prompt, CoreError> {
        let s = &self.summary;
        let t = &s.target;
        let (title, button) = match s.disposition {
            Disposition::Recorded => ("Record host evidence?", "Record evidence"),
            Disposition::Delivered => ("Close as externally delivered?", "Close delivered"),
            Disposition::Superseded => ("End this obsolete run?", "Supersede"),
        };
        let checks = self
            .evidence
            .checks
            .iter()
            .map(|c| format!("{} {:?} [{}]", c.name, c.outcome, &c.artifact_sha256[..12]))
            .collect::<Vec<_>>()
            .join("\n");
        let effect = if s.disposition == Disposition::Recorded {
            "The run stays open."
        } else {
            "Ends this run. No more worker turns. Dependent work stays blocked. Files and session records stay on disk."
        };
        let draft = s.draft.as_ref().map_or_else(
            || {
                if t.worktree.is_some() {
                    "Recorded checkout missing. Only supersession is possible. No retirement."
                        .into()
                } else {
                    "No builder checkout. Only supersession is possible.".into()
                }
            },
            |d| {
                format!(
                    "Draft {} · {}. Frozen patch {}. Checkout vs frozen source {}.",
                    d.head,
                    if d.clean {
                        "clean"
                    } else {
                        "contains local files, keep on disk"
                    },
                    if d.patch_verified {
                        "verified"
                    } else {
                        "unavailable"
                    },
                    match d.matches_frozen_inventory {
                        Some(true) => "matches",
                        Some(false) => "differs",
                        None => "unknown",
                    }
                )
            },
        );
        let message = format!(
            "{}\nRun {} · sequence {}\nLineage {}\nBuilder {}\nFrozen patch {}\n{draft}\nDelivered {}\n{}\n{}\nChecks (human attestation) {}\nOutstanding {:?}\nEvidence {}\n{} No ACP commit, merge or cleanup.",
            human::preview(&t.repo_root.to_string_lossy(), 180),
            t.run_id,
            self.expected_seq,
            t.lineage_id.map_or("none".into(), |v| v.to_string()),
            t.builder_attempt_id
                .map_or("none".into(), |v| v.to_string()),
            t.diff_hash.as_deref().unwrap_or("unavailable"),
            s.delivered_sha,
            self.evidence.provenance,
            self.evidence.relationship,
            if checks.is_empty() { "none" } else { &checks },
            s.remaining,
            s.evidence_hash,
            effect
        );
        human::Prompt::new("delivery", self, title, message, button)
    }
}

pub type Lock = Arc<Mutex<()>>;
impl Core {
    pub(super) fn delivery_view(&self, id: RunId) -> Result<View, CoreError> {
        let run = self.registry.run(&id).ok_or(CoreError::UnknownRun(id))?;
        let lineage = run.lineages.last();
        let (attempt, frozen, evidence) = self
            .registry
            .delivery_inputs(id, lineage.map(|l| l.lineage_id));
        Ok(View {
            target: Target {
                repo_root: run.repo_root.clone(),
                run_id: id,
                expected_seq: run.last_seq,
                lineage_id: lineage.map(|l| l.lineage_id),
                worktree: lineage.map(|l| l.worktree.clone()),
                builder_attempt_id: attempt,
                diff_hash: frozen.as_ref().map(|v| v.0.clone()),
                frozen: frozen.map(|v| v.1),
            },
            summary: run.host_delivery.clone(),
            evidence,
        })
    }

    pub(super) fn delivery_start(
        &mut self,
        target: &Target,
    ) -> Result<(View, Option<Lock>), CoreError> {
        let view = self.delivery_view(target.run_id)?;
        if view.target != *target {
            return Err(refuse("stale delivery target, inspect the exact run again"));
        }
        let run = self
            .registry
            .run(&target.run_id)
            .expect("view verified run");
        if self.registry.skipped_event_lines() != 0 || self.repo_root != target.repo_root {
            return Err(refuse(
                "delivery needs complete readable history and the original repository",
            ));
        }
        if self.lifecycle.cancelling()
            || !matches!(run.status, RunStatus::Blocked | RunStatus::Failed)
            || run.integrated_sha.is_some()
            || self.retirement_run_busy(run)
            || self
                .pending_external_verification
                .values()
                .any(|capture| match capture {
                    super::ExternalCapture::Prepare { run_id, .. } => *run_id == target.run_id,
                    super::ExternalCapture::ApprovePending { gate, .. } => {
                        run.gate_ids.contains(gate)
                    }
                })
            || run.gate_ids.iter().any(|id| {
                self.registry
                    .gate(id)
                    .is_none_or(|g| matches!(g.status, GateStatus::Pending | GateStatus::Resolving))
            })
        {
            return Err(refuse(
                "only a settled blocked or failed run without live work, integration or pending decisions can record external delivery",
            ));
        }
        if let Some(plan) = self.registry.state().plans.get(&target.run_id) {
            if plan.items.values().any(|i| {
                i.run_id.is_some_and(|id| {
                    self.registry.run(&id).is_none_or(|r| {
                        !matches!(
                            r.status,
                            RunStatus::ExternallyClosed
                                | RunStatus::Integrated
                                | RunStatus::Cancelled
                                | RunStatus::Completed
                                | RunStatus::Failed
                        )
                    })
                })
            }) {
                return Err(refuse("settle the plan's outstanding child runs first"));
            }
        }
        Ok((
            view,
            target
                .worktree
                .as_ref()
                .map(|wt| self.supervisor.worktree_lock(wt)),
        ))
    }

    pub(super) fn delivery_finish(
        &mut self,
        target: Target,
        decision: Decision,
        proof: human::Proof,
    ) -> Result<Summary, CoreError> {
        let (view, _) = self.delivery_start(&target)?;
        let s = &decision.summary;
        if decision.expected_seq != target.expected_seq || s.target.run_id != target.run_id {
            return Err(refuse("delivery changed"));
        }
        if s.disposition != Disposition::Recorded
            && view
                .summary
                .as_ref()
                .is_none_or(|old| old.evidence_hash != s.evidence_hash || old.draft != s.draft)
        {
            return Err(refuse("host evidence changed"));
        }
        proof.validate(&decision.prompt()?)?;
        self.registry.append(
            &target.run_id,
            EventPayload::HostDeliveryUpdated {
                summary: Box::new(s.clone()),
                evidence: Some(Box::new(decision.evidence)),
            },
        )?;
        Ok(s.clone())
    }
}

/// Recheck the retained artifact without reading more than the existing freeze budget.
pub(super) async fn patch_verified(t: &Target) -> bool {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let (Some(frozen), Some(expected)) = (&t.frozen, &t.diff_hash) else {
        return false;
    };
    let path = frozen.path.clone();
    let expected = expected.clone();
    tokio::task::spawn_blocking(move || -> std::io::Result<bool> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        if !file.metadata()?.is_file() {
            return Ok(false);
        }
        let mut bytes = Vec::new();
        file.take(git::MAX_FROZEN_DIFF_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        Ok(bytes.len() <= git::MAX_FROZEN_DIFF_BYTES && digest(&bytes) == expected)
    })
    .await
    .is_ok_and(|r| r.unwrap_or(false))
}

async fn inspect_draft(t: &Target) -> Result<Option<Draft>, CoreError> {
    let Some(wt) = &t.worktree else {
        return Ok(None);
    };
    // Only a missing final directory under its original parent is evidence of absence.
    // A failed probe, dangling link or redirected parent must never imply a missing draft.
    let parent = wt.parent().ok_or_else(|| refuse("invalid checkout path"))?;
    if tokio::fs::canonicalize(parent).await.ok().as_deref() != Some(parent) {
        return Err(refuse("cannot verify the recorded checkout parent"));
    }
    match tokio::fs::symlink_metadata(wt).await {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Ok(m) if m.is_dir() => (),
        _ => return Err(refuse("cannot verify the recorded checkout directory")),
    }
    if !git::delivery_checkout(&t.repo_root, wt).await? {
        return Err(refuse("recorded checkout root changed"));
    }
    let head = git::head_sha(wt).await?;
    let inventory = git::source_inventory_hash(wt).await?;
    let clean = git::delivery_clean(wt).await?;
    let matches_frozen_inventory = t
        .frozen
        .as_ref()
        .and_then(|f| f.inventory.as_ref())
        .map(|h| h == &inventory);
    let patch_verified = patch_verified(t).await;
    Ok(Some(Draft {
        patch_verified,
        matches_frozen_inventory,
        head,
        inventory,
        clean,
    }))
}

fn prepare(
    view: View,
    request: Request,
    draft: Option<Draft>,
    by: &Actor,
) -> Result<Decision, CoreError> {
    let Actor::Socket { client_name } = by else {
        return Err(refuse("delivery requires a human socket decision"));
    };
    if !text(client_name, 100) {
        return Err(refuse("invalid host label"));
    }
    let expected_seq = view.target.expected_seq;
    let (summary, evidence) = match request {
        Request::Record { target, evidence } => {
            evidence.validate()?;
            let bytes = serde_json::to_vec(&(&target, &draft, &evidence))
                .map_err(|_| refuse("invalid evidence"))?;
            (
                Summary {
                    stale: false,
                    disposition: Disposition::Recorded,
                    delivered_sha: evidence.delivered_sha.clone(),
                    checks_passed: !evidence.checks.is_empty()
                        && evidence
                            .checks
                            .iter()
                            .all(|c| c.outcome == ExternalCommandStatus::Passed),
                    remaining: evidence.remaining.clone(),
                    target,
                    draft,
                    evidence_hash: digest(&bytes),
                    recorded_by: client_name.clone(),
                    closed_by: None,
                },
                evidence,
            )
        }
        Request::Close {
            target,
            evidence_hash,
            disposition,
        } => {
            let mut s = view
                .summary
                .ok_or_else(|| refuse("record host evidence before closing"))?;
            let evidence = view
                .evidence
                .ok_or_else(|| refuse("missing original evidence"))?;
            evidence.validate()?;
            let mut original = target;
            original.expected_seq = s.target.expected_seq;
            let bytes = serde_json::to_vec(&(&original, &draft, &evidence))
                .map_err(|_| refuse("invalid retained evidence"))?;
            let passed = !evidence.checks.is_empty()
                && evidence
                    .checks
                    .iter()
                    .all(|c| c.outcome == ExternalCommandStatus::Passed);
            if s.target != original
                || Some(expected_seq) != s.target.expected_seq.checked_add(1)
                || digest(&bytes) != s.evidence_hash
                || evidence.delivered_sha != s.delivered_sha
                || passed != s.checks_passed
                || evidence.remaining != s.remaining
                || s.stale
                || s.closed_by.is_some()
                || s.draft != draft
                || s.evidence_hash != evidence_hash
                || s.disposition != Disposition::Recorded
                || disposition == Disposition::Recorded
            {
                return Err(refuse(
                    "run, draft or evidence changed, inspect and record fresh evidence",
                ));
            }
            if disposition == Disposition::Delivered
                && (!s.checks_passed || !s.draft.as_ref().is_some_and(|d| d.patch_verified))
            {
                return Err(refuse(
                    "delivery needs a frozen candidate and passing host checks, otherwise keep open or explicitly supersede",
                ));
            }
            s.disposition = disposition;
            s.closed_by = Some(client_name.clone());
            (s, evidence)
        }
    };
    Ok(Decision {
        summary,
        evidence,
        expected_seq,
    })
}

impl CoreHandle {
    pub(crate) async fn delivery_view(&self, id: RunId) -> Result<View, CoreError> {
        self.ask(|reply| Command::DeliveryView { id, reply }).await
    }
    pub(crate) async fn delivery(&self, request: Request, by: Actor) -> Result<Summary, CoreError> {
        self.delivery_with(request, by, human::request).await
    }

    async fn delivery_with<F, Fut>(
        &self,
        request: Request,
        by: Actor,
        confirm: F,
    ) -> Result<Summary, CoreError>
    where
        F: FnOnce(human::Prompt) -> Fut,
        Fut: std::future::Future<Output = Result<human::Proof, CoreError>>,
    {
        let _admission = self.2.request().ok_or(CoreError::Unavailable)?;
        let target = match &request {
            Request::Record { target, .. } | Request::Close { target, .. } => target.clone(),
        };
        let (view, lock) = self
            .ask(|reply| Command::DeliveryStart {
                target: target.clone(),
                reply,
            })
            .await?;
        let guard = match &lock {
            Some(l) => Some(l.clone().lock_owned().await),
            None => None,
        };
        let draft = inspect_draft(&target).await?;
        drop(guard);
        let decision = prepare(view, request, draft, &by)?;
        git::delivery_commit(&target.repo_root, &decision.summary.delivered_sha, false).await?;
        let proof = confirm(decision.prompt()?).await?;
        let guard = match lock {
            Some(l) => Some(l.lock_owned().await),
            None => None,
        };
        if inspect_draft(&target).await? != decision.summary.draft {
            return Err(refuse("draft changed during confirmation"));
        }
        git::delivery_commit(&target.repo_root, &decision.summary.delivered_sha, true).await?;
        self.ask(|reply| Command::DeliveryFinish {
            target,
            decision: Box::new(decision),
            proof,
            guard,
            reply,
        })
        .await
    }
}

#[cfg(test)]
mod tests;
