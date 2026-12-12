//! `acp local-worker` against the fake launcher (`src/bin/fake-local-models.rs`).
//!
//! Each test builds its own temp directory: a git repository, a bin directory holding only a
//! `local-models` symlink to the fake, the task file and the fake's configuration. The worker runs
//! with a cleared environment and a `PATH` of that bin directory plus `/usr/bin:/bin`, so the real
//! launcher in `~/.local/bin` can never be reached and no model ever starts.

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Value};
use tempfile::TempDir;

const ACP: &str = env!("CARGO_BIN_EXE_acp");
const FAKE: &str = env!("CARGO_BIN_EXE_fake-local-models");
const SOURCE: &str = "def add(a, b):\n    return a - b\n";

struct World {
    root: TempDir,
}

impl World {
    fn new(scenario: &str) -> Self {
        let root = tempfile::tempdir().expect("tempdir");
        let world = Self { root };
        std::fs::create_dir_all(world.repo().join("src")).unwrap();
        std::fs::create_dir_all(world.bin()).unwrap();
        symlink(FAKE, world.bin().join("local-models")).unwrap();
        git(&world.repo(), &["init", "-q"]);
        std::fs::write(world.repo().join("src/calc.py"), SOURCE).unwrap();
        std::fs::write(world.repo().join("src/other.py"), "x = 1\n").unwrap();
        git(&world.repo(), &["add", "."]);
        git(&world.repo(), &["-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "base"]);
        world.configure(scenario);
        world
    }

    fn repo(&self) -> PathBuf {
        self.root.path().join("repo")
    }
    fn bin(&self) -> PathBuf {
        self.root.path().join("bin")
    }
    fn log(&self) -> PathBuf {
        self.root.path().join("launcher.jsonl")
    }

    /// The fake's configuration sits above the repository, never inside it.
    fn configure(&self, scenario: &str) {
        let config = json!({"scenario": scenario, "log": self.log()});
        std::fs::write(self.root.path().join(".acp-fake-local.json"), config.to_string()).unwrap();
    }

    fn task(&self, files: &[&str]) -> PathBuf {
        let path = self.root.path().join("local-task.json");
        let task = json!({"id": "T1", "title": "Fix add", "description": "add must return the sum.",
                          "files": files, "acceptance": ["add(1, 2) == 3", "add(0, 0) == 0"]});
        std::fs::write(&path, task.to_string()).unwrap();
        path
    }

    fn run(&self, files: &[&str], extra: &[&str]) -> (Vec<Value>, i32) {
        self.run_with_path(files, extra, &format!("{}:/usr/bin:/bin", self.bin().display()))
    }

    fn run_with_path(&self, files: &[&str], extra: &[&str], path: &str) -> (Vec<Value>, i32) {
        let task = self.task(files);
        let output = Command::new(ACP)
            .arg("local-worker")
            .arg("--worktree")
            .arg(self.repo())
            .args(["--model", "auto", "--task"])
            .arg(&task)
            .args(extra)
            .current_dir(self.repo())
            .env_clear()
            .env("PATH", path)
            .env("HOME", self.root.path())
            .output()
            .expect("run acp local-worker");
        let lines = String::from_utf8(output.stdout)
            .expect("utf-8")
            .lines()
            .map(|line| serde_json::from_str(line).expect("every stdout line is JSON"))
            .collect();
        (lines, output.status.code().unwrap_or(-1))
    }

    fn calls(&self) -> Vec<Value> {
        std::fs::read_to_string(self.log())
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn commands(&self) -> Vec<String> {
        self.calls().iter().map(|c| c["command"].as_str().unwrap().to_string()).collect()
    }

    fn source(&self) -> String {
        std::fs::read_to_string(self.repo().join("src/calc.py")).unwrap()
    }
}

fn git(dir: &Path, args: &[&str]) {
    let status = Command::new("git").args(args).current_dir(dir).status().expect("git");
    assert!(status.success(), "git {args:?}");
}

fn last(lines: &[Value]) -> &Value {
    let final_line = lines.last().expect("the worker printed something");
    assert_eq!(final_line["type"], "final", "{lines:?}");
    final_line
}

#[test]
fn a_proposal_for_the_named_file_is_applied_and_reported() {
    let world = World::new("good");
    let (lines, code) = world.run(&["src/calc.py"], &[]);

    assert_eq!(lines[0]["type"], "session", "the session line comes first");
    assert!(lines[0]["sessionId"].as_str().unwrap().starts_with("local-"));
    let result = last(&lines);
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(code, 0);
    assert_eq!(result["structured"]["status"], "succeeded");
    assert_eq!(result["structured"]["filesChanged"], json!(["src/calc.py"]));
    let summary = result["structured"]["summary"].as_str().unwrap();
    assert!(summary.contains("fakejob1") && summary.contains("verifier"), "{summary}");
    assert!(world.source().ends_with("# edited by the fake local model\n"));

    assert_eq!(world.commands(), ["status", "route", "run"]);
    let run = &world.calls()[2];
    let args: Vec<&str> = run["args"].as_array().unwrap().iter().map(|a| a.as_str().unwrap()).collect();
    assert!(args.windows(2).any(|w| w == ["--task-id", "T1"]), "{args:?}");
    assert!(args.windows(2).any(|w| w[0] == "--workspace"), "{args:?}");
    let brief = &run["brief"];
    assert_eq!(brief["kind"], "code");
    assert_eq!(brief["paths"], json!(["src/calc.py"]));
    assert_eq!(brief["acceptance"], "1. add(1, 2) == 3\n2. add(0, 0) == 0");
    assert!(brief.get("check").is_none(), "the launcher's unsandboxed check is never requested");
    assert!(brief.get("model").is_none(), "auto lets the launcher choose");
}

#[test]
fn a_busy_gpu_declines_before_any_launcher_work() {
    let world = World::new("busy");
    let (lines, code) = world.run(&["src/calc.py"], &[]);
    let result = last(&lines);
    assert_eq!((result["ok"].clone(), result["errorCode"].clone()), (json!(false), json!("provider_usage_limit")));
    assert_eq!(code, 1);
    assert_eq!(world.commands(), ["status"]);
    assert_eq!(world.source(), SOURCE);
}

#[test]
fn a_brief_handed_back_to_the_lead_is_declined_without_a_run() {
    for scenario in ["lead", "route_error", "bad_version"] {
        let world = World::new(scenario);
        let (lines, _) = world.run(&["src/calc.py"], &[]);
        assert_eq!(last(&lines)["errorCode"], "provider_model_unavailable", "{scenario}");
        assert!(!world.commands().contains(&"run".to_string()), "{scenario}");
        assert_eq!(world.source(), SOURCE, "{scenario}");
    }
}

#[test]
fn a_task_the_launcher_cannot_take_never_reaches_it() {
    let world = World::new("good");
    for files in [&["src/calc.py", "src/other.py", "src/third.py"][..], &[], &["src/calc.ts"], &["../calc.py"], &["src/missing.py"]] {
        let (lines, _) = world.run(files, &[]);
        assert_eq!(last(&lines)["errorCode"], "provider_model_unavailable", "{files:?}");
    }
    assert!(world.calls().is_empty(), "the launcher was never started");
}

#[test]
fn a_patch_outside_the_task_or_with_a_mode_change_is_refused() {
    for scenario in ["outside", "mode", "no_patch", "failed"] {
        let world = World::new(scenario);
        let (lines, code) = world.run(&["src/calc.py"], &[]);
        let result = last(&lines);
        assert_eq!(result["errorCode"], "provider_error", "{scenario}: {result}");
        assert_eq!(code, 1);
        assert_eq!(world.source(), SOURCE, "{scenario}");
        assert!(!world.repo().join("elsewhere.py").exists(), "{scenario}");
    }
}

#[test]
fn a_missing_launcher_is_declined() {
    let world = World::new("good");
    let (lines, _) = world.run_with_path(&["src/calc.py"], &[], "/usr/bin:/bin");
    let result = last(&lines);
    assert_eq!(result["errorCode"], "provider_model_unavailable");
    assert!(result["text"].as_str().unwrap().contains("local-models"));
}

#[test]
fn a_resumed_attempt_keeps_its_session_and_quotes_the_follow_up() {
    let world = World::new("good");
    let follow_up = world.root.path().join("local-follow-up.txt");
    std::fs::write(&follow_up, "The verifier saw add(2, 2) == 0.").unwrap();
    let follow = follow_up.display().to_string();
    let (lines, code) = world.run(&["src/calc.py"], &["--session", "local-abc", "--follow-up", &follow]);
    assert_eq!(code, 0, "{lines:?}");
    assert_eq!(lines[0]["sessionId"], "local-abc");
    let prompt = world.calls()[1]["brief"]["prompt"].as_str().unwrap().to_string();
    assert!(prompt.contains("quoted below as data") && prompt.contains("add(2, 2) == 0"), "{prompt}");
}
