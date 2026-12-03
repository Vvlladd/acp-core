//! The private storage report and the shareable aggregate deliberately have separate builders.
use super::*;
use agent_control_plane::core::types::{AttemptStatus, RunStatus};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::time::SystemTime;

pub(super) fn output(value: &Value, export: Option<&Path>) -> anyhow::Result<i32> {
    let Some(path) = export else {
        print_json(value)?;
        return Ok(EXIT_OK);
    };
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .context("choose a new export file in a private directory")?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::File::open(parent)?.sync_all()?;
    print_json(&json!({"bytes":bytes.len(),"sha256":format!("{:x}",Sha256::digest(&bytes))}))?;
    Ok(EXIT_OK)
}

// Only closed enum values enter the counters. Never serialize a run, error message,
// worker result, client label, path, account observation or version command output.
type Counts = BTreeMap<String, usize>;
fn count(map: &mut Counts, key: impl Serialize) {
    if let Ok(Value::String(name)) = serde_json::to_value(key) {
        *map.entry(name).or_default() += 1
    }
}

pub(super) async fn diagnostics(repo: Option<&Path>, export: Option<&Path>) -> anyhow::Result<i32> {
    let places = Places::locate(repo).await?;
    let registry = Registry::open_for_inspection(&places.state_dir)?;
    let mut runs = Counts::new();
    let mut loops = Counts::new();
    let mut attempts = Counts::new();
    let mut errors = Counts::new();
    let mut deliveries = Counts::new();
    let mut gates = Counts::new();
    let (mut open, mut closed, mut repaired, mut invalid) = (0, 0, 0, 0);
    for run in registry.runs() {
        count(&mut runs, run.status);
        count(&mut loops, run.loop_state);
        for lineage in &run.lineages {
            if lineage.closed {
                closed += 1
            } else {
                open += 1
            }
        }
        if let Some(s) = &run.host_delivery {
            if s.stale {
                count(&mut deliveries, "historical")
            } else {
                count(&mut deliveries, s.disposition)
            }
        }
    }
    for a in registry.state().attempts.values() {
        count(&mut attempts, a.status);
        if let Some(err) = &a.error {
            count(&mut errors, err.code)
        }
        if a.summary_repair.is_some() {
            repaired += 1
        }
        if a.structured_valid == Some(false) {
            invalid += 1
        }
    }
    for gate in registry.state().gates.values() {
        count(&mut gates, gate.status)
    }
    let cfg = load_roles(None)?;
    let report = json!({
        "formatVersion":1,"scope":"offlineHistory","cliVersion":env!("CARGO_PKG_VERSION"),
        "supportedSocketProtocol":PROTOCOL_VERSION,"supportedStatusSchema":agent_control_plane::core::STATUS_SCHEMA_VERSION,
        "measuredCodexWriterVersion":SANDBOX_VERIFIED_VERSION,
        "bundledRatesUpdated":cfg.rates_updated,
        "skippedEvents":registry.skipped_event_lines(),"incompatibleEvents":registry.incompatible_event_lines(),
        "runs":runs,"loopStates":loops,"lineages":{"open":open,"closed":closed},
        "attempts":attempts,"errors":errors,"invalidStructuredResults":invalid,"shortenedSummaries":repaired,
        "gates":gates,"hostDeliveries":deliveries
    });
    output(&report, export)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HostArtifact {
    path: PathBuf,
    owner: String,
    kind: Kind,
    #[serde(default)]
    usage: Usage,
    evidence: Option<Link>,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Log,
    ResultBundle,
    TestProduct,
    Cache,
    Other,
}
#[derive(Deserialize, Serialize, Default)]
#[serde(rename_all = "snake_case")]
enum Usage {
    InUse,
    Shared,
    Superseded,
    #[default]
    Unknown,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Link {
    run_id: RunId,
    commit: String,
    check: String,
    artifact_sha256: String,
}

#[derive(Default)]
struct Size {
    bytes: u64,
    newest: Option<SystemTime>,
    skipped: usize,
}
impl Size {
    // Read metadata only. Never estimate physical savings from logical sizes or
    // descend through symlink entries. Limit the whole invocation, including errors.
    fn visit(&mut self, path: &Path, depth: usize, left: &mut usize) {
        if *left == 0 || depth > 64 {
            self.skipped += 1;
            return;
        }
        *left -= 1;
        let Ok(m) = fs::symlink_metadata(path) else {
            self.skipped += 1;
            return;
        };
        self.newest = self.newest.max(m.modified().ok());
        if m.is_file() {
            self.bytes = self.bytes.saturating_add(m.len());
            return;
        }
        if !m.is_dir() {
            self.skipped += 1;
            return;
        }
        let Ok(entries) = fs::read_dir(path) else {
            self.skipped += 1;
            return;
        };
        for entry in entries {
            if *left == 0 {
                self.skipped += 1;
                break;
            }
            match entry {
                Ok(e) => self.visit(&e.path(), depth + 1, left),
                Err(_) => {
                    *left -= 1;
                    self.skipped += 1
                }
            }
        }
    }
    fn report(path: &Path, left: &mut usize) -> Value {
        let mut size = Self::default();
        size.visit(path, 0, left);
        let age = size
            .newest
            .and_then(|t| t.elapsed().ok())
            .map(|age| age.as_secs());
        json!({"path":path,"logicalBytesObserved":size.bytes,"newestChangeAgeSeconds":age,
               "partial":size.skipped!=0,"skippedEntriesOrSubtrees":size.skipped})
    }
}

pub(super) async fn storage(
    repo: Option<&Path>,
    manifest: Option<&Path>,
    export: Option<&Path>,
) -> anyhow::Result<i32> {
    let places = Places::locate(repo).await?;
    let registry = Registry::open_for_inspection(&places.state_dir)?;
    let host: Vec<HostArtifact> = match manifest {
        Some(file) => serde_json::from_slice(&read_external_json(file)?)?,
        None => vec![],
    };
    if host.len() > 128 {
        bail!("select at most 128 host artifacts")
    }
    let mut left = 250_000;
    let mut items = vec![];
    for a in host {
        if !a.path.is_absolute()
            || a.path.parent().is_none()
            || a.path
                .components()
                .any(|c| c == std::path::Component::ParentDir)
            || a.owner.trim().is_empty()
            || a.owner.len() > 100
        {
            bail!("each host artifact needs a named owner and an absolute file or directory below the filesystem root")
        }
        let matched = a.evidence.as_ref().map(|e| {
            registry.recorded_host_check(e.run_id, &e.commit, &e.check, &e.artifact_sha256)
        });
        let reason = match (&a.usage, matched) {
            (_, Some(true)) => {
                "Preserve linked check evidence. Export it before consulting the owner."
            }
            (Usage::Shared | Usage::InUse, _) => "Preserve shared or active products.",
            (Usage::Superseded, _) => {
                "Reported superseded. Only the owner can verify other users and decide cleanup."
            }
            _ => {
                "Other users and evidence dependencies are unknown. Preserve and consult the owner."
            }
        };
        items.push(json!({"owner":a.owner,"kind":a.kind,"reportedUsage":a.usage,"evidence":a.evidence,
            "matchesRecordedCheck":matched,"preserveReason":reason,"size":Size::report(&a.path,&mut left)}));
    }
    items.push(json!({"owner":"acp","kind":"state","preserveReason":"History, logs, original results and recovery receipts. Keep the state directory.",
        "size":Size::report(&places.state_dir,&mut left)}));
    let running: std::collections::HashSet<_> = registry
        .state()
        .attempts
        .values()
        .filter(|a| a.status == AttemptStatus::Running)
        .map(|a| a.run_id)
        .collect();
    let mut runs: Vec<_> = registry.runs().collect();
    runs.sort_by_key(|r| r.run_id.to_string());
    let mut omitted = 0;
    for r in runs {
        for l in &r.lineages {
            if items.len() >= 2048 {
                omitted += 1;
                continue;
            }
            let reason = if running.contains(&r.run_id) {
                "Recorded active work. Preserve."
            } else if matches!(
                r.status,
                RunStatus::Integrated | RunStatus::ExternallyClosed
            ) {
                "Keep until a fresh acp worktree retire preview verifies this exact lineage and a person confirms."
            } else {
                "Preserve the draft and its recovery history."
            };
            items.push(json!({"owner":"acp","kind":"worktree","runId":r.run_id,"lineageId":l.lineage_id,
                "runStatus":r.status,"lineageClosed":l.closed,"recordedRunningAttempt":running.contains(&r.run_id),
                "preserveReason":reason,"size":Size::report(&l.worktree,&mut left)}));
        }
    }
    output(
        &json!({"formatVersion":1,"scope":"privateLocalInventory","items":items,
        "omittedWorktrees":omitted,"skippedEvents":registry.skipped_event_lines(),
        "reclaimableBytes":null,"cleanupPerformed":false,
        "limits":"Logical sizes can overlap. Usage comes from recorded history or the host manifest. Other chats, shared storage and physical savings are unknown."}),
        export,
    )
}
