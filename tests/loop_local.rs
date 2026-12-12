//! A local builder through the real loop: `delegate{assignment: local}` runs `acp local-worker`
//! against the fake launcher, then the fake verifier and reviewer, and stops at a human gate
//! (`docs/design-local-workers.md`).
//!
//! The harness is `tests/common`: wrapper `claude`/`codex` and the fake `local-models` on `PATH`,
//! configured per repository. This binary also names the debug-built `acp` as the local worker
//! program, once for the whole binary. Each test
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

use common::{
    delegate_builder, embedded_roles, pick, roles_with_attempt_timeout, start_actor, wait_for_log,
    ActorOpts, LoopWorld,
};

static LOCAL: Once = Once::new();

/// Names the debug-built `acp` as the local worker program: this process is the test harness, so
/// its own executable cannot be. `tests/common` already puts the fake launcher on `PATH`.
fn install_local() {
    LOCAL.call_once(|| std::env::set_var("ACP_FAKE_LOCAL_WORKER_EXE", env!("CARGO_BIN_EXE_acp")));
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

        // A decline describes one brief, not the account: the next local task is accepted.
        handle
            .delegate_assigned(delegate_builder(task("local-next")), Some(local("qwen3.8-27b", None)))
            .await
            .expect("an earlier local decline does not block the next local task");
        // The host's fallback: a new run with a paid builder under the same task id.
        let fallback = handle
            .delegate_assigned(
                delegate_builder(task("local-lead")),
                Some(Assignment { provider: ProviderName::Codex, model: "gpt-6-astra".into(), effort: None }),
            )
            .await
            .expect("a fallback run may reuse the declined run's task id");
        assert_ne!(fallback.run_id, out.run_id);
        let events = wait_for_log(&world, &fallback.run_id, "gate.created{integrate}", |events| {
            integrate_gate(events)
        })
        .await;
        assert!(integrate_gate(&events), "the fallback builds, verifies and reviews");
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

#[test]
fn a_review_failure_resumes_the_local_builder_with_its_session() {
    common::with_shared_env(|| async {
        let world = LoopWorld::new("fail_then_pass", &[]);
        install_local();
        let repo = world.repo_root();
        std::fs::create_dir_all(repo.join("src")).unwrap();
        std::fs::write(repo.join("src/calc.py"), "def add(a, b):\n    return a - b\n").unwrap();
        git(repo, &["add", "src/calc.py"]);
        git(repo, &["-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "calc"]);
        let log = repo.join(".acp-fake-local.log");
        let config = json!({"scenario": "good", "log": log});
        std::fs::write(repo.join(".acp-fake-local.json"), config.to_string()).unwrap();

        let actor = start_actor(&world, embedded_roles(), ActorOpts::default());
        let handle = actor.handle.clone();
        let out = handle
            .delegate_assigned(delegate_builder(task("local-repair")), Some(local("auto", None)))
            .await
            .expect("delegate");
        let events = wait_for_log(&world, &out.run_id, "gate.created{integrate}", |events| {
            integrate_gate(events)
        })
        .await;
        let argv: Vec<Vec<String>> = pick(&events, |payload| match payload {
            EventPayload::AttemptStarted { agent_id, argv, .. } if *agent_id == out.agent_id => Some(argv.clone()),
            _ => None,
        });
        assert!(argv.len() >= 2, "the builder ran again after the failed review: {argv:?}");
        let first_session = pick(&events, |payload| match payload {
            EventPayload::AgentSession { session_id, .. } => Some(session_id.clone()),
            _ => None,
        });
        let resumed = &argv[1];
        let after = |flag: &str| resumed.iter().position(|t| t == flag).map(|i| resumed[i + 1].clone());
        assert!(first_session.contains(&after("--session").expect("a resume names its session")), "{resumed:?}");
        assert!(after("--follow-up").is_some(), "{resumed:?}");

        let briefs: Vec<serde_json::Value> = std::fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|call| call["command"] == "run")
            .collect();
        assert_eq!(briefs.len(), 2, "two proposals");
        let prompt = briefs[1]["brief"]["prompt"].as_str().unwrap();
        assert!(prompt.contains("quoted below as data"), "the repair quotes the findings: {prompt}");
        for call in &briefs {
            let args: Vec<&str> = call["args"].as_array().unwrap().iter().map(|a| a.as_str().unwrap()).collect();
            assert!(args.windows(2).any(|w| w == ["--task-id", "local-repair"]), "{args:?}");
        }
        actor.stop().await;
    });
}

/// The attempt deadline signals the worker's process group, and the launcher is in it: a launcher
/// that never answers is gone once the attempt has timed out, so its proposal lock is released.
#[test]
fn a_timeout_ends_the_launcher_with_the_worker() {
    common::with_shared_env(|| async {
        let world = world("slow");
        let pids = world.repo_root().join(".acp-fake-local.pids");
        let config = json!({"scenario": "slow", "pids": pids});
        std::fs::write(world.repo_root().join(".acp-fake-local.json"), config.to_string()).unwrap();
        let actor = start_actor(&world, roles_with_attempt_timeout(2), ActorOpts::default());
        let handle = actor.handle.clone();
        let out = handle
            .delegate_assigned(delegate_builder(task("local-slow")), Some(local("auto", None)))
            .await
            .expect("delegate");
        wait_for_log(&world, &out.run_id, "the first local attempt timed out", |events| {
            !pick(events, |payload| match payload {
                EventPayload::AttemptFinished { status: AttemptStatus::Timeout, .. } => Some(()),
                _ => None,
            })
            .is_empty()
        })
        .await;
        let first = std::fs::read_to_string(&pids).expect("the launcher ran");
        let pid = first.lines().next().expect("a pid").trim().to_string();
        let alive = |pid: &str| Command::new("kill").args(["-0", pid]).stderr(std::process::Stdio::null()).status().map(|s| s.success()).unwrap_or(false);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while alive(&pid) && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(!alive(&pid), "launcher {pid} outlived its timed-out attempt");
        // A resumed attempt's launcher goes with the cancelled builder, so the test leaves none.
        handle.cancel(out.agent_id).await.ok();
        common::quiesce(&handle).await;
        for pid in std::fs::read_to_string(&pids).unwrap().lines() {
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while alive(pid.trim()) && std::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert!(!alive(pid.trim()), "launcher {pid} outlived the cancelled builder");
        }
        actor.stop().await;
    });
}
