//! Real Git, isolated repositories, no providers. Pins no-builder snapshot and mutation rules.
use agent_control_plane::workspace::git::{
    self,
    audit::{self, Selection, Target},
};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn git(repo: &Path, args: &[&str]) -> Vec<u8> {
    let out = Command::new("git")
        .current_dir(repo)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}
fn repo() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    git(dir.path(), &["init", "-q", "-b", "main"]);
    git(dir.path(), &["config", "user.name", "acp-test"]);
    git(
        dir.path(),
        &["config", "user.email", "acp-test@example.invalid"],
    );
    std::fs::write(dir.path().join("source.txt"), "original\n").unwrap();
    git(dir.path(), &["add", "."]);
    git(dir.path(), &["commit", "-qm", "initial"]);
    dir
}
async fn capture(repo: &Path, state: &Path, target: Target) -> audit::Snapshot {
    audit::capture(
        repo,
        Selection {
            base_ref: "HEAD".into(),
            target,
        },
        &state.join("artifacts"),
        &state.join("snapshot"),
        "acp-audit/test",
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn working_capture_preserves_partial_staging_and_later_source_edits() {
    let repo = repo();
    let state = tempfile::tempdir().unwrap();
    std::fs::write(repo.path().join("source.txt"), "staged\n").unwrap();
    git(repo.path(), &["add", "source.txt"]);
    std::fs::write(repo.path().join("source.txt"), "unstaged\n").unwrap();
    std::fs::write(repo.path().join("new file.txt"), "untracked\n").unwrap();
    std::os::unix::fs::symlink("/etc/passwd", repo.path().join("link")).unwrap();
    let index = std::fs::read(repo.path().join(".git/index")).unwrap();
    let head = git(repo.path(), &["rev-parse", "HEAD"]);
    let diff = git(repo.path(), &["diff", "--cached"]);
    let snapshot = capture(repo.path(), state.path(), Target::WorkingTree {}).await;
    assert_eq!(
        std::fs::read(repo.path().join(".git/index")).unwrap(),
        index
    );
    assert_eq!(git(repo.path(), &["rev-parse", "HEAD"]), head);
    assert_eq!(git(repo.path(), &["diff", "--cached"]), diff);
    assert_eq!(
        std::fs::read_to_string(snapshot.worktree.join("source.txt")).unwrap(),
        "unstaged\n"
    );
    assert_eq!(
        std::fs::read_to_string(snapshot.worktree.join("new file.txt")).unwrap(),
        "untracked\n"
    );
    assert_eq!(
        std::fs::read_link(snapshot.worktree.join("link")).unwrap(),
        Path::new("/etc/passwd")
    );
    let frozen = std::fs::read(&snapshot.diff_path).unwrap();
    assert!(String::from_utf8_lossy(&frozen).contains("+/etc/passwd"));
    std::fs::write(repo.path().join("source.txt"), "newer edit\n").unwrap();
    audit::validate(&snapshot).await.unwrap();
    assert_eq!(std::fs::read(&snapshot.diff_path).unwrap(), frozen);
    let decoded: audit::Snapshot =
        serde_json::from_slice(&serde_json::to_vec(&snapshot).unwrap()).unwrap();
    audit::validate(&decoded).await.unwrap();
}

#[tokio::test]
async fn build_outputs_are_allowed_but_index_hints_cannot_hide_source_mutation() {
    let repo = repo();
    let state = tempfile::tempdir().unwrap();
    std::fs::write(repo.path().join("source.txt"), "selected\n").unwrap();
    let snapshot = capture(repo.path(), state.path(), Target::WorkingTree {}).await;
    std::fs::write(snapshot.worktree.join("build.log"), "output\n").unwrap();
    audit::validate(&snapshot).await.unwrap();
    git(
        &snapshot.worktree,
        &["update-index", "--assume-unchanged", "source.txt"],
    );
    std::fs::write(snapshot.worktree.join("source.txt"), "tampered\n").unwrap();
    assert!(audit::validate(&snapshot)
        .await
        .unwrap_err()
        .to_string()
        .contains("tracked source"));
    git(
        &snapshot.worktree,
        &["update-index", "--no-assume-unchanged", "source.txt"],
    );
    git(
        &snapshot.worktree,
        &["update-index", "--skip-worktree", "source.txt"],
    );
    assert!(audit::validate(&snapshot).await.is_err());
}

#[tokio::test]
async fn selected_revision_is_fixed_and_empty_input_needs_no_worktree() {
    let repo = repo();
    let state = tempfile::tempdir().unwrap();
    let empty = capture(
        repo.path(),
        state.path(),
        Target::Revision {
            revision: "HEAD".into(),
        },
    )
    .await;
    assert!(empty.files.is_empty());
    assert!(!empty.worktree.exists());
    audit::validate(&empty).await.unwrap();
    std::fs::write(repo.path().join("source.txt"), "committed change\n").unwrap();
    git(repo.path(), &["commit", "-qam", "change"]);
    let next = tempfile::tempdir().unwrap();
    let snapshot = audit::capture(
        repo.path(),
        Selection {
            base_ref: "HEAD~1".into(),
            target: Target::Revision {
                revision: "HEAD".into(),
            },
        },
        &next.path().join("artifacts"),
        &next.path().join("snapshot"),
        "acp-audit/revision",
    )
    .await
    .unwrap();
    std::fs::write(repo.path().join("source.txt"), "uncommitted later\n").unwrap();
    assert_eq!(
        std::fs::read_to_string(snapshot.worktree.join("source.txt")).unwrap(),
        "committed change\n"
    );
    audit::validate(&snapshot).await.unwrap();
    std::fs::write(&snapshot.diff_path, "forged diff").unwrap();
    assert!(audit::validate(&snapshot)
        .await
        .unwrap_err()
        .to_string()
        .contains("frozen audit diff"));
}

#[tokio::test]
async fn inspection_keeps_legacy_limit_and_invalid_base_refuses_without_touching_source_index() {
    let repo = repo();
    let state = tempfile::tempdir().unwrap();
    // Long textual lines produce a diff beyond the assembled budget without a large file list.
    std::fs::write(
        repo.path().join("large.txt"),
        vec![b'x'; git::MAX_FROZEN_DIFF_BYTES + 1024],
    )
    .unwrap();
    let index = std::fs::read(repo.path().join(".git/index")).unwrap();
    for base in ["HEAD", "--not-an-option"] {
        let result = audit::capture_for_inspection(
            repo.path(),
            Selection {
                base_ref: base.into(),
                target: Target::WorkingTree {},
            },
            &state.path().join("artifacts"),
            &state.path().join("snapshot"),
            "acp-audit/refused",
            true,
        )
        .await;
        assert!(result.is_err());
        assert!(!state.path().join("snapshot").exists());
        assert_eq!(
            std::fs::read(repo.path().join(".git/index")).unwrap(),
            index
        );
    }
}

#[tokio::test]
async fn clean_filters_and_filemode_settings_cannot_hide_raw_snapshot_changes() {
    let repo = repo();
    let state = tempfile::tempdir().unwrap();
    git(repo.path(), &["config", "filter.shout.clean", "tr a-z A-Z"]);
    git(repo.path(), &["config", "core.filemode", "false"]);
    std::fs::write(
        repo.path().join(".gitattributes"),
        "source.txt filter=shout\n",
    )
    .unwrap();
    git(repo.path(), &["add", ".gitattributes"]);
    git(repo.path(), &["commit", "-qm", "attributes"]);
    std::fs::write(repo.path().join("source.txt"), "selected bytes\n").unwrap();
    let snapshot = capture(repo.path(), state.path(), Target::WorkingTree {}).await;
    let path = snapshot.worktree.join("source.txt");
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(bytes, b"SELECTED BYTES\n");
    std::fs::write(&path, b"selected bytes\n").unwrap();
    assert!(audit::validate(&snapshot)
        .await
        .unwrap_err()
        .to_string()
        .contains("tracked source bytes"));
    std::fs::write(&path, &bytes).unwrap();
    audit::validate(&snapshot).await.unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode ^ 0o100)).unwrap();
    assert!(audit::validate(&snapshot).await.is_err());
}

#[tokio::test]
async fn dirty_submodule_is_refused_instead_of_reported_as_empty_input() {
    let repo = repo();
    let nested = self::repo();
    let state = tempfile::tempdir().unwrap();
    git(
        repo.path(),
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            nested.path().to_str().unwrap(),
            "nested",
        ],
    );
    git(repo.path(), &["commit", "-qam", "submodule"]);
    std::fs::write(
        repo.path().join("nested/source.txt"),
        "uncommitted nested change\n",
    )
    .unwrap();
    let index = std::fs::read(repo.path().join(".git/index")).unwrap();
    let error = audit::capture(
        repo.path(),
        Selection {
            base_ref: "HEAD".into(),
            target: Target::WorkingTree {},
        },
        &state.path().join("artifacts"),
        &state.path().join("snapshot"),
        "acp-audit/nested",
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("submodules"));
    assert!(!state.path().join("snapshot").exists());
    assert_eq!(
        std::fs::read(repo.path().join(".git/index")).unwrap(),
        index
    );
}

#[tokio::test]
async fn large_single_line_reassembles_exactly_and_every_batch_is_checked() {
    let repo = repo();
    let state = tempfile::tempdir().unwrap();
    let limit = git::MAX_FROZEN_DIFF_BYTES;
    std::fs::write(
        repo.path().join("large.txt"),
        "界".repeat(limit * 2 / 3 + 500),
    )
    .unwrap();
    git(repo.path(), &["add", "."]);
    let expected = git(
        repo.path(),
        &["diff", "--cached", "--no-renames", "HEAD", "--"],
    );
    let snapshot = capture(repo.path(), state.path(), Target::WorkingTree {}).await;
    let evidence = snapshot.evidence.as_ref().unwrap();
    assert_eq!(evidence.batches.len(), 3);
    let mut actual = Vec::new();
    for (i, batch) in evidence.batches.iter().enumerate() {
        let part = std::fs::read_to_string(&batch.diff_path).unwrap();
        assert!(part.len() <= limit);
        assert_eq!(part.len(), batch.bytes);
        let (header, body) = part.split_once("\n\n").unwrap();
        assert!(header.contains(&format!("batch {}", i + 1)));
        assert!(header.contains(&evidence.metadata_hash));
        actual.extend_from_slice(body.as_bytes());
    }
    assert_eq!(actual, expected);
    std::fs::write(&evidence.batches[1].diff_path, "replaced").unwrap();
    assert!(audit::validate(&snapshot).await.is_err());
}

#[tokio::test]
async fn binary_changes_keep_identity_and_offer_only_regular_target_images() {
    let repo = repo();
    let state = tempfile::tempdir().unwrap();
    let path = "odd\tname\n.png";
    std::fs::write(repo.path().join("gone.png"), b"\0old").unwrap();
    std::fs::write(repo.path().join(path), b"\0previous").unwrap();
    git(repo.path(), &["add", "."]);
    git(repo.path(), &["commit", "-qm", "assets"]);
    std::fs::remove_file(repo.path().join("gone.png")).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", repo.path().join("unsafe.png")).unwrap();
    let mut data = vec![0; 5 * 1024 * 1024];
    let mut seed = 123456789u32;
    for byte in &mut data[1..] {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        *byte = seed as u8;
    }
    for name in [path, "again.PNG"] {
        std::fs::write(repo.path().join(name), &data).unwrap();
    }
    std::fs::write(repo.path().join("source.txt"), "new text\n").unwrap();
    git(repo.path(), &["add", "."]);
    assert!(git(repo.path(), &["diff", "--cached", "--binary"]).len() > git::MAX_FROZEN_DIFF_BYTES);
    let snapshot = capture(repo.path(), state.path(), Target::WorkingTree {}).await;
    let evidence = snapshot.evidence.as_ref().unwrap();
    assert_eq!(evidence.binary_files, 3);
    assert_eq!(evidence.image_files, ["again.PNG", path]);
    assert_eq!(evidence.batches.len(), 1);
    assert_eq!(evidence.batches[0].diff_hash, snapshot.diff_hash);
    let patch = std::fs::read_to_string(&snapshot.diff_path).unwrap();
    assert!(patch.contains("+new text"));
    assert!(!patch.contains("GIT binary patch"));
    assert!(patch.contains(&evidence.metadata_hash));
    let rows: Vec<serde_json::Value> =
        serde_json::from_slice(&std::fs::read(&evidence.metadata_path).unwrap()).unwrap();
    let row = |name: &str| rows.iter().find(|r| r["path"] == name).unwrap();
    assert_eq!(row(path)["old"]["bytes"], 9);
    assert_eq!(row(path)["new"]["bytes"], data.len());
    assert_eq!(
        row(path)["new"]["gitBlob"],
        row("again.PNG")["new"]["gitBlob"]
    );
    assert_eq!(row("gone.png")["new"], serde_json::Value::Null);
    assert_eq!(row("gone.png")["imageAvailable"], false);
    assert_eq!(row("unsafe.png")["imageAvailable"], false);
    std::fs::write(&evidence.metadata_path, b"[]").unwrap();
    assert!(audit::validate(&snapshot).await.is_err());
}

#[tokio::test]
async fn unchanged_tracked_paths_stay_in_the_artifact_instead_of_the_socket_summary() {
    let repo = repo();
    let state = tempfile::tempdir().unwrap();
    for index in 0..3000 {
        let name = format!("{index:04}-{}.txt", "p".repeat(180));
        std::fs::write(repo.path().join(name), b"").unwrap();
    }
    git(repo.path(), &["add", "."]);
    git(repo.path(), &["commit", "-qm", "large path manifest"]);
    std::fs::write(repo.path().join("source.txt"), "one small changed file\n").unwrap();
    let snapshot = capture(repo.path(), state.path(), Target::WorkingTree {}).await;
    assert!(std::fs::metadata(&snapshot.manifest_path).unwrap().len() > 512 * 1024);
    assert!(serde_json::to_vec(&snapshot).unwrap().len() < 4096);
    assert_eq!(snapshot.files, ["source.txt"]);
    std::fs::write(&snapshot.manifest_path, b"[]").unwrap();
    assert!(audit::validate(&snapshot)
        .await
        .unwrap_err()
        .to_string()
        .contains("manifest changed"));
}

#[tokio::test]
async fn checkout_attributes_and_size_threshold_cannot_hide_text_or_force_binary_payload() {
    let repo = repo();
    let state = tempfile::tempdir().unwrap();
    git(repo.path(), &["config", "core.bigFileThreshold", "1"]);
    std::fs::write(
        repo.path().join(".gitattributes"),
        "opaque diff\nsource.txt -diff\n",
    )
    .unwrap();
    std::fs::write(
        repo.path().join(".git/info/attributes"),
        "source.txt -diff\n",
    )
    .unwrap();
    std::fs::write(repo.path().join("opaque"), b"hello\0world").unwrap();
    std::fs::write(repo.path().join("source.txt"), b"visible text\n").unwrap();
    let snapshot = capture(repo.path(), state.path(), Target::WorkingTree {}).await;
    let patch = std::fs::read_to_string(&snapshot.diff_path).unwrap();
    assert!(patch.contains("+visible text"));
    assert!(!patch.contains("hello"));
    assert_eq!(snapshot.evidence.as_ref().unwrap().binary_files, 1);
}

#[tokio::test]
async fn binary_to_text_refuses_instead_of_hiding_replacement_source() {
    let repo = repo();
    let state = tempfile::tempdir().unwrap();
    std::fs::write(repo.path().join("source.txt"), b"old\0binary").unwrap();
    git(repo.path(), &["commit", "-qam", "old binary"]);
    std::fs::write(repo.path().join("source.txt"), b"new source\n").unwrap();
    let error = audit::capture(
        repo.path(),
        Selection {
            base_ref: "HEAD".into(),
            target: Target::WorkingTree {},
        },
        &state.path().join("artifacts"),
        &state.path().join("snapshot"),
        "acp-audit/mixed",
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("hide text"), "{error}");
    assert!(!state.path().join("snapshot").exists());
}

#[tokio::test]
async fn legacy_inspection_snapshot_remains_decodable_without_evidence() {
    let repo = repo();
    let state = tempfile::tempdir().unwrap();
    std::fs::write(repo.path().join("source.txt"), "legacy\n").unwrap();
    let snapshot = audit::capture_for_inspection(
        repo.path(),
        Selection {
            base_ref: "HEAD".into(),
            target: Target::WorkingTree {},
        },
        &state.path().join("artifacts"),
        &state.path().join("snapshot"),
        "acp-audit/legacy",
        true,
    )
    .await
    .unwrap();
    let wire = serde_json::to_value(&snapshot).unwrap();
    assert_eq!(wire["version"], 1);
    assert!(wire.get("evidence").is_none());
    audit::validate(&serde_json::from_value(wire).unwrap())
        .await
        .unwrap();
}

#[tokio::test]
async fn invalid_utf8_git_path_is_refused_without_lossy_checkout() {
    use std::os::unix::ffi::OsStrExt;
    let repo = repo();
    let state = tempfile::tempdir().unwrap();
    let blob = String::from_utf8(git(repo.path(), &["rev-parse", "HEAD:source.txt"])).unwrap();
    // Put a raw pathname directly into the index so this also works on filesystems
    // that cannot materialize it.
    let status = Command::new("git")
        .current_dir(repo.path())
        .args([
            "update-index",
            "--add",
            "--cacheinfo",
            "100644",
            blob.trim(),
        ])
        .arg(std::ffi::OsStr::from_bytes(b"invalid-\xff"))
        .status()
        .unwrap();
    assert!(status.success());
    git(repo.path(), &["commit", "-qm", "invalid path"]);
    let error = audit::capture(
        repo.path(),
        Selection {
            base_ref: "HEAD~1".into(),
            target: Target::Revision {
                revision: "HEAD".into(),
            },
        },
        &state.path().join("artifacts"),
        &state.path().join("snapshot"),
        "acp-audit/invalid",
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("paths must be UTF-8"), "{error}");
    assert!(!state.path().join("snapshot").exists());
}

#[tokio::test]
async fn linked_worktree_reads_shared_objects_without_changing_config() {
    let root = tempfile::tempdir().unwrap();
    let repo = root.path().join("repository with spaces");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["config", "user.name", "acp-test"]);
    git(&repo, &["config", "user.email", "acp-test@example.invalid"]);
    git(&repo, &["commit", "--allow-empty", "-qm", "initial"]);
    let linked = root.path().join("linked checkout");
    git(
        &repo,
        &[
            "worktree",
            "add",
            "--detach",
            linked.to_str().unwrap(),
            "HEAD",
        ],
    );
    let config = std::fs::read(repo.join(".git/config")).unwrap();
    std::fs::write(linked.join("file with spaces"), "from linked checkout\n").unwrap();
    let snapshot = capture(
        &linked,
        &root.path().join("audit state"),
        Target::WorkingTree {},
    )
    .await;
    assert_eq!(snapshot.files, ["file with spaces"]);
    assert!(std::fs::read_to_string(snapshot.diff_path)
        .unwrap()
        .contains("+from linked checkout"));
    assert_eq!(std::fs::read(repo.join(".git/config")).unwrap(), config);
}
