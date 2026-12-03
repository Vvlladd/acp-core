use super::*;
use crate::core::{
    self,
    plan::{Plan, PlanItemStatus},
    registry::Registry,
    retention,
    supervisor::{PsProbe, Supervisor},
};
use std::{path::Path, process::Command as Process, time::Duration};
use tempfile::TempDir;

fn git_cmd(root: &Path, args: &[&str]) -> String {
    let out = Process::new("git")
        .current_dir(root)
        .args([
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn actor(root: &Path) -> (Core, tokio::sync::mpsc::Receiver<Command>) {
    let (tx, rx) = core::channel();
    let (signals, _) = tokio::sync::mpsc::channel(8);
    let state = root.join("state");
    let core = Core::new(
        Registry::open(&state).unwrap(),
        Supervisor::new(Duration::from_millis(25), Arc::new(PsProbe), signals),
        crate::roles::loader::load_roles(None).unwrap(),
        root.join("repo"),
        state,
        tx,
    );
    (core, rx)
}

fn serve(
    mut core: Core,
    mut rx: tokio::sync::mpsc::Receiver<Command>,
) -> (CoreHandle, tokio::task::JoinHandle<()>) {
    let handle = CoreHandle::new(core.tx.clone(), core.registry.event_sender());
    let task = tokio::spawn(async move {
        while let Some(cmd) = rx.recv().await {
            core.handle_command(cmd).await;
        }
    });
    (handle, task)
}

fn create(core: &mut Core) -> RunId {
    let id = RunId::new_v4();
    core.registry
        .append(
            &id,
            EventPayload::RunCreated {
                execution: None,
                repo_root: core.repo_root.clone(),
                state_dir: core.state_dir.clone(),
                base_ref: "HEAD".into(),
                base_sha: git_cmd(&core.repo_root, &["rev-parse", "HEAD"]),
                task: Task {
                    id: "draft".into(),
                    title: "Draft".into(),
                    description: "Fixture".into(),
                    files: vec![],
                    acceptance: vec![],
                    evidence: None,
                },
                version: 1,
                lead: None,
                team_name: None,
                steps: None,
                run_budget_usd: None,
            },
        )
        .unwrap();
    id
}

fn block(core: &mut Core, id: RunId) {
    core.registry
        .append(
            &id,
            EventPayload::RunStatus_ {
                status: RunStatus::Blocked,
                reason: Some("native check unavailable".into()),
            },
        )
        .unwrap();
}

async fn fixture() -> (
    TempDir,
    Core,
    tokio::sync::mpsc::Receiver<Command>,
    RunId,
    String,
) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let repo = root.join("repo");
    std::fs::create_dir(&repo).unwrap();
    std::fs::create_dir(root.join("state")).unwrap();
    git_cmd(&repo, &["init", "-q"]);
    std::fs::write(repo.join("tracked"), "original").unwrap();
    git_cmd(&repo, &["add", "tracked"]);
    git_cmd(&repo, &["commit", "-qm", "base"]);
    let base = git::head_sha(&repo).await.unwrap();
    let (mut c, _) = actor(&root);
    let id = create(&mut c);
    let lineage = LineageId::new_v4();
    let agent = AgentId::new_v4();
    let attempt = AttemptId::new_v4();
    let wt = repo.join(".acp/worktrees/draft");
    let branch = format!("acp/{id}/{lineage}");
    git::add_worktree(&repo, &wt, &branch, &base).await.unwrap();
    git::record_original_worktree(
        &repo,
        &wt,
        &c.state_dir,
        &id.to_string(),
        &lineage.to_string(),
    )
    .await
    .unwrap();
    std::fs::write(repo.join("tracked"), "separate host delivery").unwrap();
    git_cmd(&repo, &["commit", "-qam", "host"]);
    let delivered = git::head_sha(&repo).await.unwrap();
    let patch = c.state_dir.join("draft.diff");
    std::fs::write(&patch, "fixture patch").unwrap();
    for e in [
        EventPayload::AgentCreated {
            agent_id: agent,
            role: RoleName::Builder,
            provider: ProviderName::Claude,
            model: "sonnet".into(),
            lineage_id: Some(lineage),
            depth: 1,
            parent_agent_id: None,
            origin: Origin::Lead,
            writes: true,
            cwd: wt.clone(),
            worktree: Some(wt.clone()),
        },
        EventPayload::WorktreeCreated {
            agent_id: agent,
            lineage_id: lineage,
            path: wt.clone(),
            branch,
            base_sha: base.clone(),
            delegated_task: None,
        },
        EventPayload::AttemptStarted {
            attempt_id: attempt,
            agent_id: agent,
            attempt_kind: AttemptKind::Fresh,
            dir: c.state_dir.clone(),
            argv: vec![],
            cwd: wt,
            pid: 0,
            pgid: 0,
            start_time: String::new(),
            pre_sha: base,
            timeout_sec: 60,
            spawn_budget_usd: 0.5,
        },
        EventPayload::AttemptFinished {
            attempt_id: attempt,
            status: AttemptStatus::Failed,
            exit_code: Some(1),
            signal: None,
            post_sha: None,
            duration_ms: 1,
            error: None,
        },
        EventPayload::AgentStatusChanged {
            agent_id: agent,
            status: AgentStatus::Idle,
            reason: None,
        },
        EventPayload::DiffFrozen {
            attempt_id: attempt,
            diff_path: patch,
            diff_hash: digest(b"fixture patch"),
            source_inventory_hash: None,
            files: vec![],
            added: 0,
            deleted: 0,
        },
        EventPayload::LoopDispatched {
            attempt_id: attempt,
            branch: LoopBranch::Environment,
        },
    ] {
        c.registry.append(&id, e).unwrap();
    }
    block(&mut c, id);
    drop(c);
    let (c, rx) = actor(&root);
    (tmp, c, rx, id, delivered)
}
fn socket() -> Actor {
    Actor::Socket {
        client_name: "fixture".into(),
    }
}
async fn confirm(p: human::Prompt) -> Result<human::Proof, CoreError> {
    Ok(human::Proof::for_test(&p))
}
fn record(v: &View, sha: &str) -> Request {
    Request::Record {
        target: v.target.clone(),
        evidence: Evidence {
            delivered_sha: sha.into(),
            provenance: "host test".into(),
            relationship: "Separate revision, draft kept".into(),
            checks: vec![Check {
                name: "tests".into(),
                commit: sha.into(),
                outcome: ExternalCommandStatus::Passed,
                artifact: "fixture check result".into(),
                artifact_sha256: digest(b"fixture check result"),
            }],
            remaining: vec![Remaining::ManualQa, Remaining::Merge],
        },
    }
}
fn close(v: &View, disposition: Disposition) -> Request {
    Request::Close {
        target: v.target.clone(),
        evidence_hash: v.summary.as_ref().unwrap().evidence_hash.clone(),
        disposition,
    }
}
#[tokio::test]
async fn evidence_and_closure_are_separate_exact_replayable_decisions() {
    let (tmp, c, rx, id, sha) = fixture().await;
    assert!(!c.lifecycle_busy_reasons().is_empty());
    let (h, task) = serve(c, rx);
    let view = h.delivery_view(id).await.unwrap();
    let req = record(&view, &sha);
    assert!(h
        .delivery_with(req.clone(), Actor::Lead, confirm)
        .await
        .is_err());
    let mut bad = req.clone();
    if let Request::Record { evidence, .. } = &mut bad {
        evidence.checks[0].commit = "a".repeat(40);
    }
    assert!(h.delivery_with(bad, socket(), confirm).await.is_err());
    let mut bad = req.clone();
    if let Request::Record { evidence, .. } = &mut bad {
        evidence.checks[0].artifact.clear();
    }
    assert!(h.delivery_with(bad, socket(), confirm).await.is_err());
    h.delivery_with(req.clone(), socket(), confirm)
        .await
        .unwrap();
    assert!(h.delivery_with(req, socket(), confirm).await.is_err());
    let recorded = h.delivery_view(id).await.unwrap();
    let mut stale = recorded.clone();
    stale.evidence.as_mut().unwrap().checks[0].outcome = ExternalCommandStatus::Failed;
    assert!(prepare(
        stale,
        close(&recorded, Disposition::Delivered),
        recorded.summary.as_ref().unwrap().draft.clone(),
        &socket()
    )
    .is_err());
    assert_eq!(
        recorded.summary.as_ref().unwrap().disposition,
        Disposition::Recorded
    );
    assert_eq!(
        h.status(Default::default()).await.unwrap().runs[0].status,
        RunStatus::Blocked
    );
    let req = close(&recorded, Disposition::Delivered);
    let mut bad = req.clone();
    if let Request::Close { evidence_hash, .. } = &mut bad {
        evidence_hash.clear();
    }
    assert!(h.delivery_with(bad, socket(), confirm).await.is_err());
    let wt = recorded.target.worktree.as_ref().unwrap().clone();
    let path = wt.join("late");
    assert!(h
        .delivery_with(req.clone(), socket(), |p| {
            std::fs::write(&path, "changed").unwrap();
            confirm(p)
        })
        .await
        .is_err());
    std::fs::remove_file(path).unwrap();
    let closed = h
        .delivery_with(req.clone(), socket(), confirm)
        .await
        .unwrap();
    assert!(h.delivery_with(req, socket(), confirm).await.is_err());
    task.abort();
    let _ = task.await;
    let (mut reopened, _) = actor(&tmp.path().canonicalize().unwrap());
    reopened.reconcile_intents();
    let hash = digest(b"fixture check result");
    let matches = |commit: &str, check: &str, sha256: &str| {
        reopened.registry.recorded_host_check(id, commit, check, sha256)
    };
    assert!(matches(&sha, "tests", &hash));
    assert!(!matches(&"a".repeat(40), "tests", &hash));
    assert!(!matches(&sha, "build", &hash));
    assert!(!matches(&sha, "tests", &digest(b"different")));
    let run = reopened.registry.run(&id).unwrap();
    assert_eq!(run.status, RunStatus::ExternallyClosed);
    assert_eq!(run.host_delivery.as_ref(), Some(&closed));
    assert!(!run.lineages[0].closed);
    assert_eq!(run.integrated_sha, None);
    assert_eq!(
        closed.remaining,
        vec![Remaining::ManualQa, Remaining::Merge]
    );
    assert_eq!(
        reopened
            .registry
            .attempt(&closed.target.builder_attempt_id.unwrap())
            .unwrap()
            .status,
        AttemptStatus::Failed
    );
    assert_eq!(
        reopened.delivery_view(id).unwrap().evidence,
        recorded.evidence
    );
    assert!(reopened.lifecycle_busy_reasons().is_empty());
    assert!(reopened.registry.state().gates.is_empty());
    assert_eq!(
        git::resolve_ref(
            &closed.target.repo_root,
            &format!("refs/acp/delivered/{sha}")
        )
        .await
        .unwrap(),
        sha
    );
    let event = reopened.registry.events(&id, None, 100).pop().unwrap();
    assert!(
        !serde_json::to_string(&core::transcript::notification_event(&event))
            .unwrap()
            .contains("fixture check result")
    );
}

#[tokio::test]
async fn dirty_draft_stays_on_disk_and_failed_checks_only_allow_supersession() {
    let (_tmp, c, rx, id, sha) = fixture().await;
    let (h, task) = serve(c, rx);
    let v = h.delivery_view(id).await.unwrap();
    let draft = v.target.worktree.as_ref().unwrap().join("tracked");
    std::fs::write(&draft, "unmatched edits").unwrap();
    let mut req = record(&v, &sha);
    if let Request::Record { evidence, .. } = &mut req {
        evidence.checks[0].outcome = ExternalCommandStatus::Failed;
    }
    h.delivery_with(req, socket(), confirm).await.unwrap();
    let v = h.delivery_view(id).await.unwrap();
    assert!(h
        .delivery_with(close(&v, Disposition::Delivered), socket(), confirm)
        .await
        .is_err());
    h.delivery_with(close(&v, Disposition::Superseded), socket(), confirm)
        .await
        .unwrap();
    let item = h
        .retention_inventory(Default::default())
        .await
        .unwrap()
        .items
        .remove(0);
    assert_eq!(item.disposition, retention::Disposition::Retained);
    assert!(item.confirmation_token.is_none());
    assert_eq!(std::fs::read_to_string(draft).unwrap(), "unmatched edits");
    task.abort();
}

#[tokio::test]
async fn external_child_does_not_satisfy_a_dependency_or_close_its_parent() {
    let (tmp, mut c, rx, id, sha) = fixture().await;
    let parent = create(&mut c);
    let sibling = create(&mut c);
    let plan: Plan =
        serde_json::from_value(serde_json::json!({"version":1,"name":"fixture","items":[
            {"id":"build","kind":"work","task":c.registry.run(&id).unwrap().task},
            {"id":"parallel","kind":"work","task":c.registry.run(&id).unwrap().task},
            {"id":"review","kind":"human","summary":"Review","after":["build"]}
        ]}))
        .unwrap();
    c.registry
        .append(&parent, EventPayload::PlanCreated { plan })
        .unwrap();
    c.registry
        .append(
            &parent,
            EventPayload::PlanItem {
                item_id: "build".into(),
                status: PlanItemStatus::Started,
                run_id: Some(id),
                gate_id: None,
            },
        )
        .unwrap();
    c.registry
        .append(
            &parent,
            EventPayload::PlanItem {
                item_id: "parallel".into(),
                status: PlanItemStatus::Started,
                run_id: Some(sibling),
                gate_id: None,
            },
        )
        .unwrap();
    c.drive_plans();
    let (h, task) = serve(c, rx);
    h.delivery_with(
        record(&h.delivery_view(id).await.unwrap(), &sha),
        socket(),
        confirm,
    )
    .await
    .unwrap();
    h.delivery_with(
        close(&h.delivery_view(id).await.unwrap(), Disposition::Delivered),
        socket(),
        confirm,
    )
    .await
    .unwrap();
    task.abort();
    let _ = task.await;
    let (mut c, rx) = actor(&tmp.path().canonicalize().unwrap());
    c.reconcile_intents();
    let status = c.status(&Default::default());
    let p = status.runs.iter().find(|r| r.run_id == parent).unwrap();
    assert_eq!(p.status, RunStatus::Blocked);
    assert!(p
        .blocked_reason
        .as_ref()
        .unwrap()
        .contains("Externally closed"));
    assert_eq!(
        status
            .runs
            .iter()
            .find(|r| r.run_id == id)
            .unwrap()
            .plan_parent_id,
        Some(parent)
    );
    assert_eq!(
        c.registry.state().plans[&parent].items["review"].status,
        PlanItemStatus::Skipped
    );
    assert!(status.gates.is_empty());
    assert_eq!(c.registry.run(&sibling).unwrap().status, RunStatus::Running);
    let target = c.delivery_view(parent).unwrap().target;
    assert!(c.delivery_start(&target).is_err());
    c.registry
        .append(
            &sibling,
            EventPayload::RunStatus_ {
                status: RunStatus::Integrated,
                reason: None,
            },
        )
        .unwrap();
    c.drive_plans();
    let (h, task) = serve(c, rx);
    h.delivery_with(
        record(&h.delivery_view(parent).await.unwrap(), &sha),
        socket(),
        confirm,
    )
    .await
    .unwrap();
    let v = h.delivery_view(parent).await.unwrap();
    assert!(h
        .delivery_with(close(&v, Disposition::Delivered), socket(), confirm)
        .await
        .is_err());
    h.delivery_with(close(&v, Disposition::Superseded), socket(), confirm)
        .await
        .unwrap();
    task.abort();
    let _ = task.await;
    let (mut c, _) = actor(&tmp.path().canonicalize().unwrap());
    c.reconcile_intents();
    assert_eq!(
        c.registry.run(&parent).unwrap().status,
        RunStatus::ExternallyClosed
    );
    assert_eq!(
        c.registry.run(&sibling).unwrap().status,
        RunStatus::Integrated
    );
    assert_eq!(
        c.registry.state().plans[&parent].items["review"].status,
        PlanItemStatus::Skipped
    );
    assert!(c.lifecycle_busy_reasons().is_empty());
}

#[tokio::test]
async fn pending_gate_and_in_flight_attempt_prevent_handoff() {
    let (_tmp, mut c, _, id, _) = fixture().await;
    let t = c.delivery_view(id).unwrap().target;
    let a = t.builder_attempt_id.unwrap();
    c.in_flight.insert(a);
    assert!(c.delivery_start(&t).is_err());
    c.in_flight.remove(&a);
    core::gates::create_gate(
        &mut c.registry,
        &id,
        core::gates::NewGate {
            kind: GateKind::Plan,
            requested_by: Origin::ControlPlane,
            summary: "Still pending".into(),
            payload: Default::default(),
        },
    )
    .unwrap();
    block(&mut c, id);
    let current = c.delivery_view(id).unwrap().target;
    assert!(c.delivery_start(&current).is_err());
}

#[cfg(debug_assertions)]
#[tokio::test]
async fn retirement_requires_a_fresh_human_preview_and_preserves_both_commits() {
    // Scope the existing debug Trash fixture to a single isolated test process.
    if std::env::var_os("ACP_DELIVERY_TEST_CHILD").is_none() {
        let trash = tempfile::tempdir().unwrap();
        let out=Process::new(std::env::current_exe().unwrap())
            .args(["--exact","core::delivery::tests::retirement_requires_a_fresh_human_preview_and_preserves_both_commits","--nocapture"])
            .env("ACP_DELIVERY_TEST_CHILD","1")
            .env("ACP_FAKE_RETIREMENT_TRASH_DESTINATION",trash.path().canonicalize().unwrap().join("recoverable"))
            .output().unwrap();
        assert!(
            out.status.success(),
            "{} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(trash.path().join("recoverable/tracked").exists());
        return;
    }
    let destination =
        PathBuf::from(std::env::var_os("ACP_FAKE_RETIREMENT_TRASH_DESTINATION").unwrap());
    let (tmp, c, rx, id, sha) = fixture().await;
    let (h, task) = serve(c, rx);
    h.delivery_with(
        record(&h.delivery_view(id).await.unwrap(), &sha),
        socket(),
        confirm,
    )
    .await
    .unwrap();
    h.delivery_with(
        close(&h.delivery_view(id).await.unwrap(), Disposition::Delivered),
        socket(),
        confirm,
    )
    .await
    .unwrap();
    let item = h
        .retention_inventory(Default::default())
        .await
        .unwrap()
        .items
        .remove(0);
    assert_eq!(item.disposition, retention::Disposition::Eligible);
    assert!(item.integrated_sha.is_none());
    let request = retention::Request {
        request_id: uuid::Uuid::new_v4(),
        run_id: id,
        lineage_id: item.lineage_id,
        expected_seq: item.seq,
        worktree: item.worktree.clone(),
        branch: item.branch.unwrap(),
        integrated_sha: None,
        draft_sha: item.draft_sha,
        delivered_sha: item.delivered_sha,
        evidence_hash: item.evidence_hash,
        preview_token: item.confirmation_token.unwrap(),
    };
    let send = |request: retention::Request, proof| {
        h.ask(move |reply| Command::RetireWorktree {
            request,
            by: socket(),
            proof,
            reply,
        })
    };
    assert!(send(request.clone(), None).await.is_err());
    let sign = |r: &retention::Request| Some(human::Proof::for_test(&r.external_prompt().unwrap()));
    let mut stale = request.clone();
    stale.expected_seq -= 1;
    assert!(send(stale.clone(), sign(&stale)).await.is_err());
    let mut wrong = request.clone();
    wrong.delivered_sha = wrong.draft_sha.clone();
    assert!(send(wrong.clone(), sign(&wrong)).await.is_err());
    let summary = h.delivery_view(id).await.unwrap().summary.unwrap();
    let empty = item.worktree.join("untracked-empty-directory");
    std::fs::create_dir(&empty).unwrap();
    assert!(git::delivery_clean(&item.worktree).await.unwrap());
    assert!(retention::verify_external_draft(
        &item.repo_root,
        &tmp.path().canonicalize().unwrap().join("state"),
        &request,
        Some(&summary),
        true
    )
    .await
    .is_err());
    std::fs::remove_dir(&empty).unwrap();
    let extra = item.worktree.join("unmatched");
    std::fs::write(&extra, "keep").unwrap();
    assert!(send(request.clone(), sign(&request)).await.is_err());
    assert_eq!(std::fs::read_to_string(&extra).unwrap(), "keep");
    std::fs::remove_file(extra).unwrap();
    let result = send(request.clone(), sign(&request)).await.unwrap();
    assert!(!result.disk_space_reclaimed);
    assert_eq!(result.restore_path, destination);
    assert_eq!(
        std::fs::read_to_string(destination.join("tracked")).unwrap(),
        "original"
    );
    assert_eq!(
        git::resolve_ref(&item.repo_root, &result.preserved_ref)
            .await
            .unwrap(),
        request.draft_sha.unwrap()
    );
    assert_eq!(
        git::resolve_ref(&item.repo_root, &format!("refs/acp/delivered/{sha}"))
            .await
            .unwrap(),
        sha
    );
    task.abort();
    let _ = task.await;
    let (c, _) = actor(&tmp.path().canonicalize().unwrap());
    assert!(c.retention_inventory(&Default::default()).items[0].retired);
    assert_eq!(c.registry.run(&id).unwrap().integrated_sha, None);
}

#[tokio::test]
async fn changed_sequence_marks_host_evidence_historical_and_missing_patch_cannot_close_as_delivered(
) {
    let (tmp, c, rx, id, sha) = fixture().await;
    let (h, task) = serve(c, rx);
    let v = h.delivery_view(id).await.unwrap();
    let patch = v.target.frozen.as_ref().unwrap().path.clone();
    h.delivery_with(record(&v, &sha), socket(), confirm)
        .await
        .unwrap();
    let v = h.delivery_view(id).await.unwrap();
    std::fs::write(&patch, "changed after recording").unwrap();
    assert!(h
        .delivery_with(close(&v, Disposition::Delivered), socket(), confirm)
        .await
        .is_err());
    task.abort();
    let _ = task.await;
    let (mut c, rx) = actor(&tmp.path().canonicalize().unwrap());
    block(&mut c, id);
    let (h, task) = serve(c, rx);
    let stale = h.delivery_view(id).await.unwrap();
    assert!(stale.summary.as_ref().unwrap().stale);
    assert!(h
        .delivery_with(close(&stale, Disposition::Superseded), socket(), confirm)
        .await
        .is_err());
    h.delivery_with(record(&stale, &sha), socket(), confirm)
        .await
        .unwrap();
    let fresh = h.delivery_view(id).await.unwrap();
    assert!(!fresh.summary.as_ref().unwrap().stale);
    assert!(h
        .delivery_with(close(&fresh, Disposition::Delivered), socket(), confirm)
        .await
        .is_err());
    h.delivery_with(close(&fresh, Disposition::Superseded), socket(), confirm)
        .await
        .unwrap();
    assert_eq!(
        h.retention_inventory(Default::default())
            .await
            .unwrap()
            .items[0]
            .disposition,
        retention::Disposition::Retained
    );
    task.abort();
}

#[tokio::test]
async fn absent_checkout_only_allows_supersession_and_never_retirement() {
    let (tmp, c, rx, id, sha) = fixture().await;
    let (h, task) = serve(c, rx);
    let v = h.delivery_view(id).await.unwrap();
    let wt = v.target.worktree.as_ref().unwrap();
    let kept = wt.with_file_name("kept");
    std::fs::rename(wt, &kept).unwrap();
    std::os::unix::fs::symlink(&kept, wt).unwrap();
    assert!(h
        .delivery_with(record(&v, &sha), socket(), confirm)
        .await
        .is_err());
    std::fs::remove_file(wt).unwrap();
    let s = h
        .delivery_with(record(&v, &sha), socket(), confirm)
        .await
        .unwrap();
    assert!(s.draft.is_none());
    let v = h.delivery_view(id).await.unwrap();
    assert!(h
        .delivery_with(close(&v, Disposition::Delivered), socket(), confirm)
        .await
        .is_err());
    h.delivery_with(close(&v, Disposition::Superseded), socket(), confirm)
        .await
        .unwrap();
    task.abort();
    let _ = task.await;
    let (c, _) = actor(&tmp.path().canonicalize().unwrap());
    assert!(c.retention_inventory(&Default::default()).items[0]
        .confirmation_token
        .is_none());
    assert!(kept.join("tracked").exists());
}
