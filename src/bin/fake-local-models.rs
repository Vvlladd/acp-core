//! Fake `local-models` launcher, so no test starts a model or the real LocalModels daemon.
//!
//! Tests put a symlink named `local-models` on `PATH`. The fake reads its configuration from the
//! first `.acp-fake-local.json` found by walking up from `--workspace` (or the current directory),
//! which a test writes outside every worktree. Keys:
//!   `scenario` — `good` (default), `busy`, `bad_version`, `lead`, `route_error`, `outside`,
//!                `no_patch`, `failed`, `mode` or `slow`
//!   `pids`     — with `slow`, a file that receives the `run` process's pid, one per line
//!   `log`      — a file that receives one `{command, args, brief}` JSON line per call
//!
//! `status` answers with the launcher's version-1 report. `route` reads the brief and answers with
//! a route. `run` answers with a coding receipt whose `result.patch` appends one line to the first
//! named file, or a scenario's malformed variant of it.
//!
//! Uses only `std` + `serde_json`; `cargo install --bin acp` does not ship it.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde_json::{json, Value};

const CONFIG: &str = ".acp-fake-local.json";
const ADDED_LINE: &str = "# edited by the fake local model";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = args.first().cloned().unwrap_or_default();
    let workspace = flag(&args, "--workspace")
        .map(PathBuf::from)
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_default();
    let config = config(&workspace);
    let scenario = config.get("scenario").and_then(Value::as_str).unwrap_or("good").to_string();

    let mut brief_text = String::new();
    if command == "route" || command == "run" {
        let _ = io::stdin().read_to_string(&mut brief_text);
    }
    let brief: Value = serde_json::from_str(&brief_text).unwrap_or(Value::Null);
    if let Some(log) = config.get("log").and_then(Value::as_str) {
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(log) {
            let _ = writeln!(file, "{}", json!({"command": command, "args": args, "brief": brief}));
        }
    }

    match command.as_str() {
        "status" => {
            let version = if scenario == "bad_version" { 2 } else { 1 };
            let busy = scenario == "busy";
            print(&json!({"version": version, "server": {"reachable": false}, "models": [],
                "gpu": {"gpu_busy": busy, "proposal_busy": false, "waiting": false}}));
            ExitCode::SUCCESS
        }
        "route" => match scenario.as_str() {
            "lead" => {
                print(&json!({"route": "lead", "reason": "The supervised handoff supports one or two existing Python, Rust or Swift files.", "lead_step": "prepare"}));
                ExitCode::SUCCESS
            }
            "route_error" => {
                eprintln!("{}", json!({"error": "invalid or excluded source path"}));
                ExitCode::FAILURE
            }
            _ => {
                print(&json!({"route": "plain_qwen", "reason": "fake route", "model_key": "qwen3.8-27b"}));
                ExitCode::SUCCESS
            }
        },
        "run" if scenario == "slow" => {
            // Stands in for a model that never answers: only a signal ends it.
            if let Some(pids) = config.get("pids").and_then(Value::as_str) {
                if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(pids) {
                    let _ = writeln!(file, "{}", std::process::id());
                }
            }
            std::thread::sleep(std::time::Duration::from_secs(600));
            ExitCode::FAILURE
        }
        "run" => run(&scenario, &workspace, &brief),
        _ => {
            eprintln!("fake local-models: unsupported command {command:?}");
            ExitCode::from(2)
        }
    }
}

fn run(scenario: &str, workspace: &Path, brief: &Value) -> ExitCode {
    let first = brief["paths"][0].as_str().unwrap_or("missing.py").to_string();
    let receipt = |status: &str, result: Value| {
        json!({"route": "plain_qwen", "model": "plain_qwen", "model_key": "qwen3.8-27b",
               "job_id": "fakejob1", "status": status, "result": result})
    };
    let out = match scenario {
        "failed" => json!({"route": "plain_qwen", "job_id": "fakejob1", "status": "failed",
                           "error": "invalid model output"}),
        "no_patch" => receipt("succeeded", json!({})),
        "outside" => receipt("succeeded", json!({"patch": append_patch(workspace, &first, "elsewhere.py"), "paths": ["elsewhere.py"]})),
        "mode" => {
            let patch = append_patch(workspace, &first, &first)
                .replacen('\n', "\nold mode 100644\nnew mode 100755\n", 1);
            receipt("succeeded", json!({"patch": patch, "paths": [first]}))
        }
        _ => receipt("succeeded", json!({"patch": append_patch(workspace, &first, &first), "paths": [first]})),
    };
    print(&out);
    if out["status"] == "succeeded" { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

/// A git-style patch that keeps every line of `source` and appends [`ADDED_LINE`], named `target`.
fn append_patch(workspace: &Path, source: &str, target: &str) -> String {
    let text = fs::read_to_string(workspace.join(source)).unwrap_or_default();
    let lines: Vec<&str> = text.lines().collect();
    let mut patch = format!(
        "diff --git a/{target} b/{target}\n--- a/{target}\n+++ b/{target}\n@@ -1,{} +1,{} @@\n",
        lines.len(),
        lines.len() + 1
    );
    for line in &lines {
        patch.push(' ');
        patch.push_str(line);
        patch.push('\n');
    }
    patch.push('+');
    patch.push_str(ADDED_LINE);
    patch.push('\n');
    patch
}

fn config(start: &Path) -> Value {
    let mut dir = Some(start);
    while let Some(current) = dir {
        if let Ok(text) = fs::read_to_string(current.join(CONFIG)) {
            return serde_json::from_str(&text).unwrap_or(Value::Null);
        }
        dir = current.parent();
    }
    Value::Null
}

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|arg| arg == name).and_then(|i| args.get(i + 1)).cloned()
}

fn print(value: &Value) {
    println!("{value}");
}
