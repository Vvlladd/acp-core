//! A local builder through the real loop: `delegate{assignment: local}` runs `acp local-worker`
//! against the fake launcher, then the fake verifier and reviewer, and stops at a human gate
//! (`docs/design-local-workers.md`).
//!
//! The harness is `tests/common`: wrapper `claude`/`codex` on `PATH`, configured per repository.
//! This binary adds a `local-models` symlink to the fake launcher at the front of `PATH`, and names
//! the debug-built `acp` as the local worker program, once for the whole binary. Each test
//! configures the fake launcher with `.acp-fake-local.json` at its repository root, which is
//! outside every worktree.

mod common;

use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Once};
use std::time::Duration;

use agent_control_plane::core::team::{Assignment, Effort};
use agent_control_plane::core::types::{
    AttemptStatus, ErrorCode, Event, EventPayload, GateKind, ProviderName, RoleName, Task,
};
use serde_json::json;

use common::{delegate_builder, embedded_roles, pick, start_actor, wait_for_log, ActorOpts, LoopWorld};

static LOCAL: Once = Once::new();

/// Puts the fake launcher first on this process's `PATH` and names the worker executable.
fn install_local() {
    LOCAL.call_once(|| {
        let dir = tempfile::tempdir().expect("tempdir").keep();
        std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_fake-local-models"), dir.join("local-models"))
            .expect("symlink the fake launcher");
        let original = std::env::var_os("PATH").unwrap_or_default();
        let mut dirs = vec![dir];
        dirs.extend(std::env::split_paths(&original));
        std::env::set_var("PATH", std::env::join_paths(dirs).expect("join PATH"));
        std::env::set_var("ACP_FAKE_LOCAL_WORKER_EXE", env!("CARGO_BIN_EXE_acp"));
    });
}

/// A loop world whose repository holds one committed Python file and points the fake launcher at
/// `scenario`.
fn world(scenario: &str) -> LoopWorld {
    let world = LoopWorld::new("pass", &[]);
    install_local();
    let repo = world.repo_root();
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("src/calc.py"), "def add(a, b):\n    return a - b\n").unwrap();
    git(repo, &["add", "src/calc.py"]);
    git(repo, &["-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "calc"]);
    let config = json!({"scenario": scenario, "log": repo.join(".acp-fake-local.log")});
    std::fs::write(repo.join(".acp-fake-local.json"), config.to_string()).unwrap();
    world
}

fn git(dir: &Path, args: &[&str]) {
    assert!(Command::new("git").args(args).current_dir(dir).status().expect("git").success());
}

fn local(model: &str, effort: Option<Effort>) -> Assignment {
    Assignment { provider: ProviderName::Local, model: model.to_string(), effort }
}

fn task(id: &str) -> Task {
    Task {
        id: id.to_string(),
        title: "Fix add".to_string(),
        description: "add(a, b) must return the sum of its arguments.".to_string(),
        files: vec!["src/calc.py".to_string()],
        acceptance: vec!["add(1, 2) == 3".to_string()],
        evidence: None,
    }
}

fn integrate_gate(events: &[Arc<Event>]) -> bool {
    !pick(events, |payload| match payload {
        EventPayload::GateCreated { gate_kind: GateKind::Integrate, .. } => Some(()),
        _ => None,
    })
    .is_empty()
}

#[test]
fn a_local_proposal_is_verified_reviewed_and_waits_for_a_person() {
    common::with_shared_env(|| async {
        let world = world("good");
        let actor = start_actor(&world, embedded_roles(), ActorOpts::default());
        let handle = actor.handle.clone();
        let out = handle
            .delegate_assigned(delegate_builder(task("local-good")), Some(local("auto", None)))
            .await
            .expect("a local builder is a catalog choice");

        let events = wait_for_log(&world, &out.run_id, "gate.created{integrate}", |events| {
            integrate_gate(events)
        })
        .await;
        let created = pick(&events, |payload| match payload {
            EventPayload::AgentCreated { role, provider, model, .. } => Some((*role, *provider, model.clone())),
            _ => None,
        });
        assert!(created.contains(&(RoleName::Builder, ProviderName::Local, "auto".to_string())), "{created:?}");
        assert!(
            created.iter().any(|(role, provider, _)| *role == RoleName::Verifier && *provider != ProviderName::Local),
            "the usual verifier checks a local proposal: {created:?}"
        );
        let argv = pick(&events, |payload| match payload {
            EventPayload::AttemptStarted { agent_id, argv, .. } if *agent_id == out.agent_id => Some(argv.clone()),
            _ => None,
        });
        assert_eq!(argv[0][0], "local-worker", "{argv:?}");

        let result = handle.run_result(out.run_id, Duration::from_secs(30)).await.expect("run.result");
        assert_eq!(result.status, "awaiting_gate");
        let builder = result.agents.iter().find(|a| a.role == RoleName::Builder).expect("builder");
        assert!(
            builder.attempts.iter().all(|attempt| attempt.cost_usd == 0.0),
            "a local builder spends no provider money; the run's spend is its checks'"
        );
        let worktree = builder.worktree.as_ref().expect("the builder's worktree");
        let source = std::fs::read_to_string(worktree.join("src/calc.py")).unwrap();
        assert!(source.ends_with("# edited by the fake local model\n"), "{source}");
        assert!(!worktree.join(".acp-fake-local.json").exists(), "the fake's file stays outside the diff");
        let deliverable = result.result.expect("the builder's result");
        assert_eq!(deliverable.status, AttemptStatus::Succeeded);
        assert!(deliverable.structured_valid);
        actor.stop().await;

        // The history replays with the local agent.
        let registry = world.reopen();
        let agent = registry.agent(&out.agent_id).expect("the local builder replays");
        assert_eq!(agent.provider, ProviderName::Local);
    });
}

#[test]
fn a_declined_brief_blocks_the_run_without_a_replacement() {
    common::with_shared_env(|| async {
        let world = world("lead");
        let actor = start_actor(&world, embedded_roles(), ActorOpts::default());
        let handle = actor.handle.clone();
        let out = handle
            .delegate_assigned(delegate_builder(task("local-lead")), Some(local("qwen3.8-27b", None)))
            .await
            .expect("delegate");
        let result = loop {
            let result = handle.run_result(out.run_id, Duration::from_secs(5)).await.expect("run.result");
            if result.settled {
                break result;
            }
        };
        assert_eq!(result.status, "blocked", "{:?}", result.blocked_reason);
        let builders: Vec<_> = result.agents.iter().filter(|a| a.role == RoleName::Builder).collect();
        assert_eq!(builders.len(), 1, "no replacement builder for a declined brief");
        let attempts = &builders[0].attempts;
        assert_eq!(attempts.len(), 1, "{attempts:?}");
        assert_eq!(attempts[0].status, AttemptStatus::SpawnFailed);
        assert_eq!(
            attempts[0].error.as_ref().map(|e| e.code),
            Some(ErrorCode::ProviderModelUnavailable)
        );
        actor.stop().await;
    });
}

#[test]
fn local_is_refused_for_other_roles_and_with_an_effort() {
    common::with_shared_env(|| async {
        let world = world("good");
        let actor = start_actor(&world, embedded_roles(), ActorOpts::default());
        let handle = actor.handle.clone();
        let refused = handle
            .delegate_assigned(delegate_builder(task("local-effort")), Some(local("auto", Some(Effort::High))))
            .await
            .expect_err("a local model takes no effort");
        assert!(format!("{refused:?}").contains("effort"), "{refused:?}");
        let refused = handle
            .delegate_assigned(delegate_builder(task("local-unknown")), Some(local("gpt-6-luna", None)))
            .await
            .expect_err("a codex model is not a local model");
        assert!(format!("{refused:?}").contains("model_not_in_provider"), "{refused:?}");
        actor.stop().await;
    });
}
