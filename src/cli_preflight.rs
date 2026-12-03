//! Optional checks in the invoking host. Only the local report sees paths and
//! simulator selection. Worker permissions and project trust cannot be inferred here.
use anyhow::{bail, Context};
use serde::Deserialize;
use serde_json::{json, Value};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(8);
const MAX_OUTPUT: u64 = 1024 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct HostProbe {
    workspace: Option<PathBuf>,
    package_cache: Option<PathBuf>,
    result_directory: Option<PathBuf>,
    #[serde(default)]
    xcode: bool,
    simulator_id: Option<uuid::Uuid>,
}

impl HostProbe {
    pub(super) fn parse(value: Value) -> anyhow::Result<Self> {
        let probe: Self = serde_json::from_value(value).context("invalid hostProbe")?;
        let paths = [
            &probe.workspace,
            &probe.package_cache,
            &probe.result_directory,
        ];
        if paths.iter().all(|p| p.is_none()) && !probe.xcode && probe.simulator_id.is_none() {
            bail!("hostProbe requires at least one selected check");
        }
        for path in paths.into_iter().flatten() {
            if !path.is_absolute() || path.as_os_str().len() > 4096 {
                bail!("host probe paths must be absolute and at most 4096 bytes");
            }
        }
        Ok(probe)
    }

    pub(super) async fn inspect(self, repo: &Path, report: &mut Value) {
        let mut checks = json!({});
        if let Some(workspace) = self.workspace {
            checks["workspaceManifestPresent"] = outcome(
                bounded(move || {
                    workspace
                        .extension()
                        .is_some_and(|ext| ext == "xcworkspace")
                        && workspace.join("contents.xcworkspacedata").is_file()
                })
                .await,
            );
        }
        for (name, path) in [
            ("packageCacheWritableOutsideCheckout", self.package_cache),
            (
                "resultDirectoryWritableOutsideCheckout",
                self.result_directory,
            ),
        ] {
            if let Some(path) = path {
                let repo = repo.to_owned();
                checks[name] = outcome(bounded(move || writable_outside(&repo, &path)).await);
            }
        }
        if self.xcode {
            let found = xcrun(&["--find", "xcodebuild"]).await;
            checks["xcodebuildLocated"] = outcome(found.map(|bytes| {
                let path = String::from_utf8_lossy(&bytes);
                Path::new(path.trim()).is_absolute()
            }));
        }
        if let Some(id) = self.simulator_id {
            let result = xcrun(&["simctl", "list", "devices", "available", "--json"]).await;
            checks["simulatorListedAvailable"] =
                outcome(result.and_then(|bytes| simulator(&bytes, id)));
        }
        if checks.as_object().unwrap().values().any(|v| v != "passed") {
            report["blocked"] = json!(true);
        }
        report["hostProbe"] = checks;
    }
}

fn outcome(result: Option<bool>) -> Value {
    match result {
        Some(true) => "passed",
        Some(false) => "failed",
        None => "unknown",
    }
    .into()
}

async fn bounded(check: impl FnOnce() -> bool + Send + 'static) -> Option<bool> {
    // A stalled filesystem can outlive our deadline. The CLI's Tokio runtime
    // waits for its blocking pool at shutdown, so keep this read on its own thread.
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .spawn(move || {
            let _ = tx.send(check());
        })
        .ok()?;
    timeout(LIMIT, rx).await.ok()?.ok()
}

fn writable_outside(repo: &Path, path: &Path) -> bool {
    let (Ok(repo), Ok(path)) = (repo.canonicalize(), path.canonicalize()) else {
        return false;
    };
    if path.starts_with(repo) || !path.is_dir() {
        return false;
    }
    let Ok(path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: CString owns the NUL-terminated path until access returns.
    unsafe { libc::access(path.as_ptr(), libc::W_OK | libc::X_OK) == 0 }
}

fn simulator(bytes: &[u8], id: uuid::Uuid) -> Option<bool> {
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let devices = value.get("devices")?.as_object()?;
    for group in devices.values() {
        for device in group.as_array()? {
            let actual = uuid::Uuid::parse_str(device.get("udid")?.as_str()?).ok()?;
            if actual == id {
                return device.get("isAvailable")?.as_bool();
            }
        }
    }
    Some(false)
}

/// Both invocations have fixed arguments and run outside the project. Read stdout
/// before waiting so the PID stays ours if a descendant holds the pipe open.
async fn xcrun(args: &[&'static str]) -> Option<Vec<u8>> {
    let mut child = tokio::process::Command::new("/usr/bin/xcrun")
        .args(args)
        .current_dir("/")
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .kill_on_drop(true)
        .spawn()
        .ok()?;
    let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id()?).ok()?);
    let mut out = child.stdout.take()?.take(MAX_OUTPUT + 1);
    let mut bytes = Vec::new();
    let result = timeout(LIMIT, async {
        out.read_to_end(&mut bytes).await?;
        if bytes.len() as u64 > MAX_OUTPUT {
            return Err(std::io::Error::other(
                "host probe response exceeded its limit",
            ));
        }
        child.wait().await
    })
    .await;
    match result {
        Ok(Ok(status)) if status.success() => Some(bytes),
        Ok(Ok(_)) => None,
        _ => {
            let _ = nix::sys::signal::killpg(pid, nix::sys::signal::Signal::SIGKILL);
            let _ = timeout(Duration::from_secs(1), child.wait()).await;
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simulator_evidence_must_name_the_selected_available_device() {
        let id = uuid::Uuid::new_v4();
        let fixture = json!({"devices":{"runtime":[{"udid":id,"isAvailable":true}]}}).to_string();
        assert_eq!(simulator(fixture.as_bytes(), id), Some(true));
        assert_eq!(
            simulator(fixture.as_bytes(), uuid::Uuid::new_v4()),
            Some(false)
        );
        assert_eq!(simulator(b"{}", id), None);
    }
}
