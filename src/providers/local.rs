//! The local builder: a LocalModels proposal that ACP applies itself (`docs/design-local-workers.md`).
//!
//! [`LocalAdapter`] is the pure adapter the supervisor spawns from. Its plan runs this same `acp`
//! executable as `acp local-worker`, never a program named by a task, a team or `PATH`. That
//! subcommand ([`worker`]) asks the `local-models` launcher for one proposal, refuses any patch
//! outside the task's named files, applies the rest with `git apply` and reports a `build-result`.
//! The model returns text and executes nothing. No model process runs in the worktree.
//!
//! The provider is closed to every role but the builder. The checks a person relies on (the
//! verifier, the reviewer and the integration gate) run exactly as they do for a paid builder.

#[path = "local_worker.rs"]
pub mod worker;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use super::{
    base_env, find_on_path, NormalizedEvent, ProviderAdapter, RawResult, ResultCtx, SpawnPlan,
    SpawnRequest,
};
use crate::core::handoff::{ADVISORY_CLOSE, ADVISORY_OPEN};
use crate::core::policy::{PolicyCode, PolicyError};
use crate::core::types::{AttemptError, ErrorCode, ProviderName};

/// The hidden subcommand a local attempt runs.
pub const SUBCOMMAND: &str = "local-worker";
/// The LocalModels launcher the worker calls, resolved on the worker's absolute `PATH` entries.
pub const LAUNCHER: &str = "local-models";
/// The catalog model that lets the launcher choose. Every other local model id is sent as `model`.
pub const MODEL_AUTO: &str = "auto";
/// The task file the supervisor writes into the attempt directory before the spawn.
pub const TASK_FILE: &str = "local-task.json";
/// The follow-up file a resumed attempt carries: findings or a host message, quoted as data.
pub const FOLLOW_UP_FILE: &str = "local-follow-up.txt";

/// The largest follow-up the adapter writes. The launcher's whole prompt is capped at 8 KiB.
const MAX_FOLLOW_UP_BYTES: usize = 6 * 1024;
/// The longest session id the adapter accepts from the worker's own stream.
const MAX_SESSION_ID: usize = 128;

/// The program a local attempt runs: this daemon's own executable, the same fail-closed source
/// the lead's MCP proxy uses. Debug builds accept `ACP_FAKE_LOCAL_WORKER_EXE`, because an
/// in-process test's own executable is the test harness, not `acp`. Release builds compile the
/// override out.
#[must_use]
pub fn worker_program() -> Option<PathBuf> {
    #[cfg(debug_assertions)]
    if let Some(path) = std::env::var_os("ACP_FAKE_LOCAL_WORKER_EXE").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(path)).filter(|path| path.is_absolute());
    }
    std::env::current_exe().ok().filter(|path| path.is_absolute())
}

#[derive(Clone, Copy, Debug, Default)]
pub struct LocalAdapter;

impl LocalAdapter {
    fn plan(req: &SpawnRequest<'_>, resume: bool) -> SpawnPlan {
        let task_path = req.attempt_dir.join(TASK_FILE);
        let mut argv = vec![
            SUBCOMMAND.to_string(),
            "--worktree".to_string(),
            req.cwd.display().to_string(),
            "--model".to_string(),
            req.model.to_string(),
            "--task".to_string(),
            task_path.display().to_string(),
        ];
        let mut write_files = vec![(task_path, task_document(req))];
        if resume {
            let follow_up = req.attempt_dir.join(FOLLOW_UP_FILE);
            argv.extend([
                "--session".to_string(),
                req.session_id.unwrap_or_default().to_string(),
                "--follow-up".to_string(),
                follow_up.display().to_string(),
            ]);
            write_files.push((follow_up, follow_up_text(req.prompt)));
        }
        SpawnPlan {
            required_version: None,
            // An empty path fails the chokepoint's program resolution, which is the honest
            // outcome when this process cannot name its own executable.
            file: worker_program().unwrap_or_default(),
            argv,
            cwd: req.cwd.to_path_buf(),
            env: base_env(),
            write_files,
        }
    }
}

/// The task as the worker reads it. Only fields the launcher brief uses travel.
fn task_document(req: &SpawnRequest<'_>) -> String {
    let value = match req.task {
        Some(task) => json!({
            "id": task.id,
            "title": task.title,
            "description": task.description,
            "files": task.files,
            "acceptance": task.acceptance,
        }),
        // The worker declines a task without files, so a missing task fails closed.
        None => json!({"id": "", "title": "", "description": "", "files": [], "acceptance": []}),
    };
    value.to_string()
}

/// The text a resumed local attempt adds to its brief. A repair prompt quotes the findings in
/// one advisory block, and only that block is useful to a model that edits one file. A host
/// message has no block and travels whole. Either way the worker quotes it as data again.
fn follow_up_text(prompt: &str) -> String {
    let inner = prompt
        .split_once(ADVISORY_OPEN)
        .and_then(|(_, rest)| rest.split_once(ADVISORY_CLOSE))
        .map_or(prompt, |(inner, _)| inner)
        .trim();
    clip(inner, MAX_FOLLOW_UP_BYTES)
}

fn clip(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_string();
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

impl ProviderAdapter for LocalAdapter {
    fn name(&self) -> ProviderName {
        ProviderName::Local
    }

    fn build_fresh(&self, req: &SpawnRequest<'_>) -> SpawnPlan {
        Self::plan(req, false)
    }

    fn build_resume(&self, req: &SpawnRequest<'_>) -> SpawnPlan {
        Self::plan(req, true)
    }

    /// The task travels in a file, so no argv position holds caller-authored text.
    fn prompt_index(&self, _plan: &SpawnPlan) -> Option<usize> {
        None
    }

    fn preflight(&self, req: &SpawnRequest<'_>) -> Option<AttemptError> {
        if worker_program().is_none() {
            return Some(AttemptError {
                code: ErrorCode::ProviderMissing,
                message: "the daemon cannot name its own acp executable to run the local worker"
                    .to_string(),
            });
        }
        if find_on_path(LAUNCHER).is_none() {
            return Some(AttemptError {
                code: ErrorCode::ProviderMissing,
                message: format!(
                    "`{LAUNCHER}` was not found on PATH — install LocalModels or choose another \
                     builder"
                ),
            });
        }
        if req.session_id.is_some() && !req.cwd.is_dir() {
            return Some(AttemptError {
                code: ErrorCode::ResumeTargetMissing,
                message: "the local builder's worktree is gone".to_string(),
            });
        }
        None
    }

    fn parse_line(&self, line: &str) -> Vec<NormalizedEvent> {
        let Ok(value) = serde_json::from_str::<Value>(line.trim()) else {
            return Vec::new();
        };
        let text = |key: &str| value.get(key).and_then(Value::as_str).map(str::to_string);
        match value.get("type").and_then(Value::as_str) {
            Some("session") => text("sessionId")
                .filter(|id| valid_session_id(id))
                .map(|session_id| vec![NormalizedEvent::Session { session_id }])
                .unwrap_or_default(),
            Some("phase") => text("phase")
                .map(|phase| {
                    vec![NormalizedEvent::Phase {
                        phase: clip(&phase, 64),
                        note: text("note").map(|note| clip(&note, 1024)),
                    }]
                })
                .unwrap_or_default(),
            Some("final") => {
                let ok = value.get("ok").and_then(Value::as_bool).unwrap_or(false);
                let error_code = (!ok).then(|| error_code(value.get("errorCode")));
                vec![NormalizedEvent::Final {
                    ok,
                    text: text("text").map(|text| clip(&text, 4096)),
                    structured: value.get("structured").filter(|v| v.is_object()).cloned(),
                    stop_reason: None,
                    cost_usd: None,
                    tokens: None,
                    error_code,
                }]
            }
            _ => Vec::new(),
        }
    }

    fn extract_result(&self, ctx: &ResultCtx<'_>) -> RawResult {
        let session_id = ctx.events.iter().rev().find_map(|event| match event {
            NormalizedEvent::Session { session_id } => Some(session_id.clone()),
            _ => None,
        });
        let Some(session_id) = session_id else {
            return RawResult::default();
        };
        match ctx
            .events
            .iter()
            .rev()
            .find(|event| matches!(event, NormalizedEvent::Final { .. }))
        {
            Some(NormalizedEvent::Final {
                ok,
                text,
                structured,
                error_code,
                ..
            }) => RawResult {
                ok: *ok,
                text: text.clone(),
                structured: structured.clone(),
                error_code: *error_code,
                session_id: Some(session_id),
            },
            _ => RawResult {
                ok: false,
                text: Some("the local worker ended without a result".to_string()),
                structured: None,
                error_code: Some(ErrorCode::ProviderError),
                session_id: Some(session_id),
            },
        }
    }
}

/// Only the three outcomes the design names can leave the worker. Anything else is a failed turn.
fn error_code(value: Option<&Value>) -> ErrorCode {
    match value.and_then(Value::as_str) {
        Some("provider_model_unavailable") => ErrorCode::ProviderModelUnavailable,
        Some("provider_usage_limit") => ErrorCode::ProviderUsageLimit,
        _ => ErrorCode::ProviderError,
    }
}

fn valid_session_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_SESSION_ID
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The spawn chokepoint's rule for `local` (design, § What confines a local builder).
///
/// The program must be this daemon's own executable, the working directory the worktree, and the
/// argv exactly `local-worker --worktree <worktree> --model <id> --task <attempt>/local-task.json`,
/// optionally followed by `--session <id> --follow-up <attempt>/local-follow-up.txt`. The files it
/// writes are only those two. `check_paths` separately keeps every absolute token inside the state
/// directory or the worktree.
///
/// # Errors
/// [`PolicyCode::UnsafeArgv`] for any other shape.
pub(crate) fn check_plan(plan: &SpawnPlan, worktree: &Path) -> Result<(), PolicyError> {
    let refuse = |why: &str| {
        Err(PolicyError::new(
            PolicyCode::UnsafeArgv,
            format!("the local builder requires its exact worker profile: {why}"),
        ))
    };
    match worker_program() {
        Some(program) if plan.file == program => {}
        _ => return refuse("the program is not this daemon's own acp executable"),
    }
    if plan.cwd != worktree {
        return refuse("the working directory is not the attempt's worktree");
    }
    let argv: Vec<&str> = plan.argv.iter().map(String::as_str).collect();
    let (fresh, resume) = match argv.as_slice() {
        [SUBCOMMAND, "--worktree", tree, "--model", model, "--task", task] => {
            ((*tree, *model, *task), None)
        }
        [SUBCOMMAND, "--worktree", tree, "--model", model, "--task", task, "--session", session, "--follow-up", follow] => {
            ((*tree, *model, *task), Some((*session, *follow)))
        }
        _ => return refuse("unexpected arguments"),
    };
    let (tree, model, task) = fresh;
    if Path::new(tree) != worktree {
        return refuse("--worktree is not the attempt's worktree");
    }
    if model.is_empty() || model.starts_with('-') || model.len() > 80 {
        return refuse("the model id is not a catalog id");
    }
    let named = |path: &str, file: &str| Path::new(path).file_name() == Some(file.as_ref());
    if !named(task, TASK_FILE) {
        return refuse("--task does not name the attempt's task file");
    }
    if let Some((session, follow)) = resume {
        if !valid_session_id(session) || !named(follow, FOLLOW_UP_FILE) {
            return refuse("the resume arguments are not the worker's own");
        }
    }
    let allowed: BTreeMap<&str, ()> = [(TASK_FILE, ()), (FOLLOW_UP_FILE, ())].into();
    if plan.write_files.iter().any(|(path, _)| {
        path.file_name()
            .and_then(|name| name.to_str())
            .is_none_or(|name| !allowed.contains_key(name))
    }) {
        return refuse("it writes a file other than its task and follow-up");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_repair_prompt_reduces_to_its_quoted_findings() {
        let prompt = format!("You are the builder.\n\n{ADVISORY_OPEN}\nfix the bound\n{ADVISORY_CLOSE}\n\n### Task");
        assert_eq!(follow_up_text(&prompt), "fix the bound");
        assert_eq!(follow_up_text("please also handle zero"), "please also handle zero");
    }

    #[test]
    fn only_the_named_outcomes_leave_the_worker() {
        let adapter = LocalAdapter;
        let events = adapter.parse_line(
            r#"{"type":"final","ok":false,"errorCode":"provider_unauthenticated","text":"x"}"#,
        );
        let [NormalizedEvent::Final { error_code, .. }] = events.as_slice() else { panic!("final") };
        assert_eq!(*error_code, Some(ErrorCode::ProviderError));
        assert!(adapter.parse_line(r#"{"type":"session","sessionId":"../x"}"#).is_empty());
        assert!(adapter.parse_line("not json").is_empty());
    }

    fn plan_for(worktree: &Path, attempt: &Path, resume: bool) -> SpawnPlan {
        let cfg = crate::roles::loader::load_roles(None).expect("roles");
        let role = crate::roles::loader::role_spec(&cfg, crate::core::types::RoleName::Builder)
            .expect("builder");
        let schema = json!({});
        let req = SpawnRequest {
            role,
            model: "auto",
            prompt: "fix it",
            role_prompt: "body",
            cwd: worktree,
            attempt_dir: attempt,
            state_dir: attempt,
            lead_run_id: None,
            schema: ("build-result", &schema),
            max_turns: 40,
            spawn_budget_usd: 2.0,
            sandbox: Some(super::super::SandboxSpec { worktree }),
            session_id: resume.then_some("local-abc"),
            effort: None,
            task: None,
        };
        if resume { LocalAdapter.build_resume(&req) } else { LocalAdapter.build_fresh(&req) }
    }

    #[test]
    fn the_chokepoint_takes_only_the_exact_worker_profile() {
        let (tree, attempt) = (Path::new("/w/tree"), Path::new("/s/attempt"));
        for resume in [false, true] {
            let plan = plan_for(tree, attempt, resume);
            assert!(check_plan(&plan, tree).is_ok(), "{:?}", plan.argv);
            assert!(check_plan(&plan, Path::new("/w/other")).is_err(), "another worktree");

            let mut other = plan.clone();
            other.file = PathBuf::from("/bin/sh");
            assert!(check_plan(&other, tree).is_err(), "another program");
            let mut extra = plan.clone();
            extra.argv.push("--check".to_string());
            assert!(check_plan(&extra, tree).is_err(), "an extra argument");
            let mut model = plan.clone();
            model.argv[4] = "--evil".to_string();
            assert!(check_plan(&model, tree).is_err(), "a flag as the model");
            let mut writes = plan.clone();
            writes.write_files.push((attempt.join("hook.sh"), String::new()));
            assert!(check_plan(&writes, tree).is_err(), "an extra file");
        }
        assert_eq!(plan_for(tree, attempt, false).argv[0], SUBCOMMAND);
    }

    #[test]
    fn a_stream_without_a_session_reports_none() {
        let ctx = ResultCtx {
            events: &[],
            exit_code: Some(0),
            signal: None,
            last_message: None,
            stderr_head: None,
        };
        assert_eq!(LocalAdapter.extract_result(&ctx), RawResult::default());
    }
}
