//! A per-run worker choice (`delegate{assignment}`) and the one-call run result (`run.result`),
//! through the real loop and the fake CLIs (`docs/design-per-run-workers.md`).
//!
//! Same harness rules as `tests/loop_pass.rs`: a temp state dir, a scratch repository, the wrapper
//! CLIs on `PATH`, and waits on the durable log rather than on a timer.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use agent_control_plane::core::plan::{Plan, PlanItem, PlanItemKind, PlanItemStatus, PLAN_VERSION};
use agent_control_plane::core::policy::PolicyCode;
use agent_control_plane::core::team::{
    capture_execution, save_team, team_path, Assignment, Effort, Team,
};
use agent_control_plane::core::types::{
    AgentId, AssignmentOverride, AttemptStatus, Event, EventPayload, GateKind, GateStatus,
    ProviderName, RoleName, RunExecution, RunId, RunStatus,
};
use agent_control_plane::core::{CoreError, GateResolution, StatusQuery};
use serde_json::{json, Value};

use common::{
    cli_actor, delegate_builder, embedded_roles, loop_task, pick, quiesce, start_actor,
    wait_for_log, wait_for_status, ActorOpts, LoopWorld,
};

fn choice(provider: ProviderName, model: &str, effort: Option<Effort>) -> Assignment {
    Assignment {
        provider,
        model: model.to_string(),
        effort,
    }
}

/// A v1 team that names only the builder, so every other role keeps `roles.json`'s default.
fn builder_team(provider: ProviderName, model: &str) -> Team {
    let mut roles = BTreeMap::new();
    roles.insert("builder".to_string(), choice(provider, model, None));
    Team {
        mode: None,
        version: 1,
        name: "Saved builder".to_string(),
        lead: None,
        roles,
    }
}

/// `(role, provider, model)` of every `agent.created`, in log order.
fn created(events: &[Arc<Event>]) -> Vec<(AgentId, RoleName, ProviderName, String)> {
    pick(events, |payload| match payload {
        EventPayload::AgentCreated {
            agent_id,
            role,
            provider,
            model,
            ..
        } => Some((*agent_id, *role, *provider, model.clone())),
        _ => None,
    })
}

/// The argv of the first attempt `agent` started.
fn argv_of(events: &[Arc<Event>], agent: AgentId) -> Vec<String> {
    pick(events, |payload| match payload {
        EventPayload::AttemptStarted { agent_id, argv, .. } if *agent_id == agent => {
            Some(argv.clone())
        }
        _ => None,
    })
    .into_iter()
    .next()
    .expect("the agent's attempt started")
}

/// The token after `flag` in an argv, if it is there.
fn after<'a>(argv: &'a [String], flag: &str) -> Option<&'a str> {
    argv.iter()
        .position(|token| token == flag)
        .and_then(|at| argv.get(at + 1))
        .map(String::as_str)
}

/// The execution `run.created` recorded, and the event's own JSON.
fn recorded_execution(events: &[Arc<Event>]) -> (RunExecution, Value) {
    let event = events
        .iter()
        .find(|event| matches!(event.payload, EventPayload::RunCreated { .. }))
        .expect("run.created");
    let EventPayload::RunCreated { execution, .. } = &event.payload else {
        unreachable!("matched above")
    };
    (
        execution.clone().expect("a run records its execution"),
        serde_json::to_value(&**event).expect("an event is JSON"),
    )
}

fn integrate_gate(events: &[Arc<Event>]) -> Option<agent_control_plane::core::types::GateId> {
    pick(events, |payload| match payload {
        EventPayload::GateCreated {
            gate_kind: GateKind::Integrate,
            gate_id,
            ..
        } => Some(*gate_id),
        _ => None,
    })
    .into_iter()
    .next()
}

/// The refusal a rejected `delegate` carries: its code, its reason and its structured detail.
fn refusal(err: CoreError) -> (PolicyCode, String, Option<Value>) {
    match err {
        CoreError::Policy(policy) => (policy.code, policy.reason, policy.detail),
        other => panic!("expected a policy refusal, got {other}"),
    }
}

/// The whole claim, end to end. The saved team keeps its Claude builder; one run asks for a Codex
/// builder; that run's builder is Codex with the chosen model and effort in its argv, the run's
/// record says so and names what was replaced, every other role is untouched, and `team.json` is
/// byte-for-byte what it was. The same run then answers `run.result` with a pending gate, and
/// after a person's approval as a finished run.
#[test]
fn a_per_run_choice_decides_the_builder_is_recorded_and_leaves_the_team_alone() {
    common::with_shared_env(|| async {
        let world = LoopWorld::new("pass", &[]);
        save_team(
            world.state_dir(),
            &builder_team(ProviderName::Claude, "haiku"),
        )
        .expect("save the team");
        let team_bytes = std::fs::read(team_path(world.state_dir())).expect("team.json");
        let actor = start_actor(&world, embedded_roles(), ActorOpts::default());
        let handle = actor.handle.clone();

        let chosen = choice(ProviderName::Codex, "gpt-6-astra", Some(Effort::Low));
        let out = handle
            .delegate_assigned(
                delegate_builder(loop_task("per-run-choice")),
                Some(chosen.clone()),
            )
            .await
            .expect("a catalog choice is accepted");
        let run = out.run_id;

        let events = wait_for_log(&world, &run, "gate.created{integrate}", |events| {
            integrate_gate(events).is_some()
        })
        .await;

        // The spawn: provider and model on `agent.created`, model and effort in the argv.
        let agents = created(&events);
        let (builder, _, provider, model) = agents
            .iter()
            .find(|(_, role, _, _)| *role == RoleName::Builder)
            .expect("a builder was created")
            .clone();
        assert_eq!(builder, out.agent_id);
        assert_eq!((provider, model.as_str()), (ProviderName::Codex, "gpt-6-astra"));
        let argv = argv_of(&events, builder);
        assert_eq!(after(&argv, "-m"), Some("gpt-6-astra"));
        assert!(
            argv.iter()
                .any(|token| token == r#"model_reasoning_effort="low""#),
            "the chosen effort reaches the worker's argv"
        );
        // The choice is the builder's alone: the checks keep roles.json's defaults.
        for (_, role, provider, model) in &agents {
            match role {
                RoleName::Verifier => {
                    assert_eq!((*provider, model.as_str()), (ProviderName::Claude, "haiku"));
                }
                RoleName::Reviewer => assert_eq!(*provider, ProviderName::Codex),
                _ => {}
            }
        }

        // The record: the choice in `assignments`, and the mark naming what it replaced.
        let (execution, raw) = recorded_execution(&events);
        assert_eq!(execution.assignments["builder"], chosen);
        assert_eq!(
            execution.assignment_override,
            Some(AssignmentOverride {
                role: RoleName::Builder,
                replaced: choice(ProviderName::Claude, "haiku", None),
            })
        );
        assert_eq!(
            raw["execution"]["assignmentOverride"],
            json!({ "role": "builder",
                    "replaced": { "provider": "claude", "model": "haiku" } })
        );
        // The run is still labelled with the saved team it was started under.
        assert_eq!(raw["teamName"], json!("Saved builder"), "{raw}");

        // The saved team was read, never written.
        assert_eq!(
            std::fs::read(team_path(world.state_dir())).expect("team.json"),
            team_bytes,
            "a per-run choice must not change team.json"
        );

        // `run.result` with a gate waiting: settled, the gate listed and still pending.
        let gate = integrate_gate(&events).expect("the integrate gate");
        let waiting = handle
            .run_result(run, Duration::from_secs(30))
            .await
            .expect("run.result");
        assert!(waiting.settled, "a waiting gate settles the answer");
        assert!(!waiting.timed_out);
        assert_eq!(waiting.status, "awaiting_gate");
        assert_eq!(waiting.gates.len(), 1);
        assert_eq!(waiting.gates[0].gate_id, gate);
        assert_eq!(waiting.gates[0].kind, GateKind::Integrate);
        assert_eq!(waiting.gates[0].status, GateStatus::Pending);
        assert!(waiting.gates[0].human_action.contains(&gate.to_string()));
        assert_eq!(
            waiting.assignment_override, execution.assignment_override,
            "the result says the run chose its own worker"
        );
        let deliverable = waiting.result.as_ref().expect("the builder's result");
        assert_eq!(deliverable.agent_id, builder);
        assert_eq!(deliverable.role, RoleName::Builder);
        assert_eq!(deliverable.status, AttemptStatus::Succeeded);
        assert!(deliverable.structured_valid);
        assert!(!deliverable.preview.is_empty(), "a bounded head of the result");
        assert!(deliverable.preview.len() <= 4096);
        assert!(deliverable.result_path.as_ref().is_some_and(|p| p.exists()));
        assert_eq!(deliverable.worktree.as_ref(), Some(&out.worktree));
        assert!(
            deliverable
                .branch
                .as_ref()
                .is_some_and(|branch| branch.starts_with("acp/")),
            "the branch a person reviews: {:?}",
            deliverable.branch
        );
        let listed = waiting
            .agents
            .iter()
            .find(|agent| agent.agent_id == builder)
            .expect("the builder is listed");
        assert_eq!(
            (listed.provider, listed.model.as_str()),
            (ProviderName::Codex, "gpt-6-astra")
        );
        assert_eq!(listed.attempts.len(), 1);
        assert_eq!(listed.attempts[0].status, AttemptStatus::Succeeded);
        assert_eq!(listed.branch, deliverable.branch);
        // Reading the result decided nothing.
        let status = handle
            .status(StatusQuery {
                run_id: Some(run),
                ..StatusQuery::default()
            })
            .await
            .expect("status");
        assert_eq!(status.gates[0].status, GateStatus::Pending);

        // A person approves; the same call now describes a finished run.
        let resolution = handle
            .resolve_gate(gate, true, None, cli_actor())
            .await
            .expect("the approval is answered");
        let GateResolution::Approved { sha: Some(sha) } = resolution else {
            panic!("the gate resolved as {resolution:?}");
        };
        let finished = handle
            .run_result(run, Duration::ZERO)
            .await
            .expect("run.result");
        assert!(finished.settled && !finished.timed_out);
        assert_eq!(finished.status, "integrated");
        assert_eq!(finished.integrated_sha.as_deref(), Some(sha.as_str()));
        assert!(finished.gates.is_empty(), "nothing is waiting any more");
        assert_eq!(
            serde_json::to_value(&finished).expect("JSON")["untrusted"],
            json!(true)
        );

        quiesce(&handle).await;
        actor.stop().await;
    });
}

/// Without a choice nothing changes: the run records exactly the execution it recorded before
/// this field existed, with no override mark anywhere in the event. The same run, whose builder
/// never finishes, is also the waiting case of `run.result`.
#[test]
fn without_a_choice_the_record_is_unchanged_and_a_running_run_times_out() {
    common::with_shared_env(|| async {
        let world = LoopWorld::new("hang", &[]);
        let roles = embedded_roles();
        let actor = start_actor(&world, Arc::clone(&roles), ActorOpts::default());
        let handle = actor.handle.clone();

        let out = handle
            .delegate(delegate_builder(loop_task("no-choice")))
            .await
            .expect("delegate");
        let run = out.run_id;

        // Before `run.created` is durable the run is known only as a worktree being prepared, or
        // already as a running run. Either way it is not an unknown run and not settled.
        let early = handle
            .run_result(run, Duration::ZERO)
            .await
            .expect("a run being prepared is not unknown");
        assert!(matches!(early.status.as_str(), "starting" | "running"));
        assert!(!early.settled && !early.timed_out);

        let events = wait_for_log(&world, &run, "the builder's attempt started", |events| {
            events
                .iter()
                .any(|event| matches!(event.payload, EventPayload::AttemptStarted { .. }))
        })
        .await;
        let (execution, raw) = recorded_execution(&events);
        assert_eq!(
            execution,
            capture_execution(&roles, None),
            "the default record, field for field"
        );
        assert_eq!(execution.assignment_override, None);
        assert!(
            raw["execution"].get("assignmentOverride").is_none(),
            "no new key reaches the log of a run that chose nothing: {raw}"
        );
        let agents = created(&events);
        assert_eq!(
            (agents[0].2, agents[0].3.as_str()),
            (ProviderName::Claude, "sonnet"),
            "roles.json's builder default"
        );

        // The waiting case: the builder hangs, so a bounded wait ends as `timedOut`.
        let waited = handle
            .run_result(run, Duration::from_secs(1))
            .await
            .expect("run.result");
        assert_eq!(waited.status, "running");
        assert!(!waited.settled);
        assert!(waited.timed_out, "the wait ran out; that is an answer");
        assert!(waited.result.is_none(), "no attempt has finished");
        assert!(waited.gates.is_empty());
        assert_eq!(waited.agents.len(), 1);
        assert_eq!(waited.agents[0].attempts[0].status, AttemptStatus::Running);
        assert_eq!(waited.assignment_override, None);
        // A read without a wait never claims a timeout.
        let now = handle
            .run_result(run, Duration::ZERO)
            .await
            .expect("run.result");
        assert!(!now.timed_out && !now.settled);

        // A run this state directory has never seen is an error, not an empty answer.
        let nobody = RunId::new_v4();
        match handle.run_result(nobody, Duration::ZERO).await {
            Err(CoreError::UnknownRun(id)) => assert_eq!(id, nobody),
            other => panic!("an unknown run answered {other:?}"),
        }

        // A task keeps its recorded choices: a second worker for this run may not pick another.
        let mut again = delegate_builder(loop_task("no-choice"));
        again.run_id = Some(run);
        let err = handle
            .delegate_assigned(
                again,
                Some(choice(ProviderName::Codex, "gpt-6-astra", None)),
            )
            .await
            .expect_err("an existing run keeps its assignment");
        let (code, reason, _) = refusal(err);
        assert_eq!(code, PolicyCode::UnknownModel);
        assert!(reason.contains("start a new run"), "{reason}");

        quiesce(&handle).await;
        actor.stop().await;
    });
}

/// Every refusal the daemon owns. None of them prepares a worktree, starts a process, records a
/// run or touches `team.json`.
#[test]
fn a_choice_outside_the_catalog_or_the_role_is_refused_before_anything_starts() {
    common::with_shared_env(|| async {
        let world = LoopWorld::new("pass", &[]);
        save_team(
            world.state_dir(),
            &builder_team(ProviderName::Claude, "haiku"),
        )
        .expect("save the team");
        let team_bytes = std::fs::read(team_path(world.state_dir())).expect("team.json");

        // The shipped roles let every role use every model, so the role's own allowlist is
        // exercised with a builder narrowed to the Claude models.
        let mut narrowed = (*embedded_roles()).clone();
        narrowed
            .roles
            .get_mut(&RoleName::Builder)
            .expect("a builder role")
            .models = vec!["sonnet".into(), "haiku".into()];
        let actor = start_actor(&world, Arc::new(narrowed), ActorOpts::default());
        let handle = actor.handle.clone();

        let cases = [
            // A model no provider offers.
            (
                choice(ProviderName::Claude, "no-such-model", None),
                "model_not_in_provider",
            ),
            // A real model named under the wrong provider.
            (
                choice(ProviderName::Claude, "gpt-6-astra", None),
                "model_not_in_provider",
            ),
            // A provider and model the catalog knows, which this role does not allow.
            (
                choice(ProviderName::Codex, "gpt-6-astra", None),
                "model_not_allowed_for_role",
            ),
            // An effort the model does not accept (`minimal` is codex's, never claude's).
            (
                choice(ProviderName::Claude, "sonnet", Some(Effort::Minimal)),
                "effort_not_allowed",
            ),
        ];
        for (index, (asked, issue)) in cases.into_iter().enumerate() {
            let err = handle
                .delegate_assigned(
                    delegate_builder(loop_task(&format!("refused-{index}"))),
                    Some(asked.clone()),
                )
                .await
                .expect_err("the daemon refuses the choice");
            let (code, reason, detail) = refusal(err);
            assert_eq!(code, PolicyCode::TeamInvalid, "{asked:?}: {reason}");
            assert!(
                reason.starts_with("the per-run assignment is not allowed: builder "),
                "the refusal names the role: {reason}"
            );
            assert!(reason.contains(issue), "{asked:?} should be {issue}: {reason}");
            let issues = detail.expect("the issues travel as data")["issues"].clone();
            assert_eq!(issues[0]["role"], json!("builder"), "{issues}");
            assert_eq!(issues[0]["code"], json!(issue), "{issues}");
        }

        let status = handle
            .status(StatusQuery::default())
            .await
            .expect("status");
        assert!(status.runs.is_empty(), "a refused choice records no run");
        assert!(status.agents.is_empty() && status.attempts.is_empty());
        assert_eq!(
            std::fs::read(team_path(world.state_dir())).expect("team.json"),
            team_bytes
        );

        // The same narrowed role still accepts a model it does list, on its own provider.
        let out = handle
            .delegate_assigned(
                delegate_builder(loop_task("allowed")),
                Some(choice(ProviderName::Claude, "sonnet", None)),
            )
            .await
            .expect("a listed model is accepted");
        let status = wait_for_status(
            &handle,
            StatusQuery {
                run_id: Some(out.run_id),
                ..StatusQuery::default()
            },
            "the accepted run is recorded",
            |status| !status.agents.is_empty(),
        )
        .await;
        assert_eq!(status.runs[0].status, RunStatus::Running);
        assert_eq!(status.agents[0].model, "sonnet");
        let execution = status.runs[0].execution.as_ref().expect("the record");
        assert_eq!(
            execution.assignment_override.as_ref().map(|mark| &mark.replaced),
            Some(&choice(ProviderName::Claude, "haiku", None)),
            "the saved team's builder is what the choice replaced"
        );

        quiesce(&handle).await;
        actor.stop().await;
    });
}

/// A plan's container run answers with where every item stands, and lists the gate of a started
/// work item's own run: the one place a person looks to learn what is waiting on them.
#[test]
fn a_plan_run_reports_each_item_and_the_gates_of_its_work_items() {
    common::with_shared_env(|| async {
        let world = LoopWorld::new("pass", &[]);
        let actor = start_actor(&world, embedded_roles(), ActorOpts::default());
        let handle = actor.handle.clone();

        let item = |id: &str, kind, after: &[&str]| PlanItem {
            id: id.to_string(),
            kind,
            task: (kind == PlanItemKind::Work).then(|| loop_task("plan-result")),
            summary: (kind == PlanItemKind::Human).then(|| "look at the branch".to_string()),
            after: after.iter().map(|s| (*s).to_string()).collect(),
            verify: None,
            review: None,
        };
        let started = handle
            .start_plan(
                Plan {
                    version: PLAN_VERSION,
                    name: "build then sign".to_string(),
                    items: vec![
                        item("build", PlanItemKind::Work, &[]),
                        item("sign", PlanItemKind::Human, &["build"]),
                    ],
                },
                None,
            )
            .await
            .expect("the plan starts");
        let container = started.run_id;

        let events = wait_for_log(&world, &container, "the work item started", |events| {
            events.iter().any(|event| {
                matches!(
                    &event.payload,
                    EventPayload::PlanItem { item_id, run_id: Some(_), .. } if item_id == "build"
                )
            })
        })
        .await;
        let item_run = pick(&events, |payload| match payload {
            EventPayload::PlanItem {
                item_id, run_id, ..
            } if item_id == "build" => *run_id,
            _ => None,
        })[0];
        let item_events = wait_for_log(&world, &item_run, "gate.created{integrate}", |events| {
            integrate_gate(events).is_some()
        })
        .await;
        let gate = integrate_gate(&item_events).expect("the item's gate");

        let out = handle
            .run_result(container, Duration::from_secs(30))
            .await
            .expect("run.result");
        let plan = out.plan.as_ref().expect("a plan run carries its items");
        assert_eq!(plan.name, "build then sign");
        assert_eq!(plan.items.len(), 2);
        assert_eq!(
            (plan.items[0].id.as_str(), plan.items[0].kind, plan.items[0].status),
            ("build", PlanItemKind::Work, PlanItemStatus::Started)
        );
        assert_eq!(plan.items[0].run_id, Some(item_run));
        assert_eq!(plan.items[0].run_status, Some(RunStatus::AwaitingGate));
        assert_eq!(
            (plan.items[1].id.as_str(), plan.items[1].kind, plan.items[1].status),
            ("sign", PlanItemKind::Human, PlanItemStatus::Pending)
        );
        assert_eq!(plan.items[1].run_id, None);
        assert!(out.settled, "the item's gate is waiting on a person");
        assert_eq!(out.gates.len(), 1);
        assert_eq!((out.gates[0].gate_id, out.gates[0].run_id), (gate, item_run));
        assert_eq!(out.gates[0].status, GateStatus::Pending);

        quiesce(&handle).await;
        actor.stop().await;
    });
}
