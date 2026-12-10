//! Host setup diagnostics. Filesystem and executable inspection run outside the actor.
use super::{find_on_path, provider_program, team, to_value, Connection, RpcError};
use crate::core::{preflight::AccountObservation, types::{RoleName, RunMode}};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Request {
    repo_root: Option<std::path::PathBuf>,
    native: Option<bool>,
    #[serde(default)]
    host_checks: BTreeMap<Capability, HostCheck>,
    #[serde(default)]
    accounts: Vec<AccountObservation>,
    /// Retired from the documentation, still accepted: swaps the model inside the saved builder's
    /// provider. `builder` is the form `delegate{assignment}` consumes.
    builder_model: Option<String>,
    /// The per-run builder a following `delegate{assignment}` would name.
    #[serde(default, deserialize_with = "team::present_choice")]
    builder: Option<team::Assignment>,
    #[serde(default, deserialize_with = "team::present_choice")]
    reviewer: Option<team::Assignment>,
    verify: Option<bool>,
    review: Option<bool>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
enum Capability {
    Simulator,
    GeneratedWorkspace,
    ToolchainTrust,
    PackageCache,
    ResultDirectory,
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum HostCheck {
    Available,
    Unavailable,
    Unknown,
    NotRequired,
}

/// Root names are a hint for routing only. No workspace configuration or credentials are read.
fn native_project(root: &Path) -> Option<bool> {
    let entries = std::fs::read_dir(root).ok()?;
    for (index, entry) in entries.enumerate() {
        if index == 512 {
            return None;
        }
        let name = entry.ok()?.file_name();
        let name = name.to_string_lossy();
        if name == "Project.swift" || name.ends_with(".xcodeproj") || name.ends_with(".xcworkspace")
        {
            return Some(true);
        }
    }
    Some(false)
}

fn native_checks(host: &BTreeMap<Capability, HostCheck>) -> Vec<Value> {
    use Capability::*;
    [
        (Simulator, "Confirm the selected simulator service and destination respond in the intended host."),
        (GeneratedWorkspace, "Generate the workspace when required and check scheme and test membership."),
        (ToolchainTrust, "Check the selected toolchain and project trust. Ask the person to resolve missing trust."),
        (PackageCache, "Verify package resolution and cache access for the selected host."),
        (ResultDirectory, "Use a writable output directory outside the checkout and keep the resulting evidence."),
    ].into_iter().map(|(capability, check)| json!({
        "capability": capability,
        "worker": "unknown",
        "hostReported": host.get(&capability).copied().unwrap_or(HostCheck::Unknown),
        "check": check
    })).collect()
}

impl Connection {
    pub(super) async fn team_preflight(&self, request: Request) -> Result<Value, RpcError> {
        let cfg = self.team_layer()?;
        if request
            .repo_root
            .as_ref()
            .is_some_and(|root| root != &self.identity.repo_root)
        {
            return Err(RpcError::invalid_params(
                "the connected owner serves a different repository".into(),
            ));
        }
        if request.accounts.len() > 4
            || (request.native == Some(false) && !request.host_checks.is_empty())
        {
            return Err(RpcError::invalid_params(
                "supply at most four accounts and enable native checks when reporting host results"
                    .into(),
            ));
        }
        let state = self.identity.state_dir.clone();
        let repo = self.identity.repo_root.clone();
        let providers: Vec<_> = cfg.providers.keys().copied().collect();
        let (saved, detected, binaries) = tokio::task::spawn_blocking(move || {
            let binaries: BTreeMap<_, _> = providers
                .into_iter()
                .map(|p| (p, find_on_path(provider_program(p)).is_some()))
                .collect();
            (team::load_team(&state), native_project(&repo), binaries)
        })
        .await
        .map_err(|e| RpcError::new(-32000, e.to_string()))?;
        let saved = saved.map_err(RpcError::from_team)?;
        let valid = saved
            .as_ref()
            .map(|t| team::validate_team(cfg, t))
            .transpose()
            .map_err(RpcError::team_invalid)?;
        if request.builder.is_some()
            && (request.builder_model.is_some() || request.reviewer.is_some())
        {
            return Err(RpcError::invalid_params(
                "builder is one run's build choice; it cannot be combined with builderModel or an \
                 audit reviewer"
                    .into(),
            ));
        }
        let (mut execution, selection) = match (request.reviewer, request.builder) {
            (Some(choice), _) => (
                team::capture_audit_reviewer(cfg, valid.as_ref(), choice),
                "auditReviewer",
            ),
            // The execution a `delegate{assignment}` would record, built by the same function.
            (None, Some(choice)) => {
                if valid.as_ref().is_some_and(|t| t.mode() != RunMode::Build) {
                    return Err(RpcError::invalid_params(
                        "a per-run builder requires build mode".into(),
                    ));
                }
                (
                    team::capture_assignment(cfg, valid.as_ref(), RoleName::Builder, choice),
                    "builderAssignment",
                )
            }
            (None, None) => (
                team::capture_execution(cfg, valid.as_ref()),
                if saved.is_some() {
                    "savedTeam"
                } else {
                    "defaults"
                },
            ),
        };
        if request.verify.is_some() || request.review.is_some() || request.builder_model.is_some() {
            if execution.mode != RunMode::Build {
                return Err(RpcError::invalid_params(
                    "model and per-item check overrides require build mode".into(),
                ));
            }
            execution.steps.verify = request.verify.unwrap_or(execution.steps.verify);
            execution.steps.review = request.review.unwrap_or(execution.steps.review);
            if let Some(model) = request.builder_model {
                let builder = execution
                    .assignments
                    .get_mut("builder")
                    .ok_or_else(|| RpcError::invalid_params("the owner has no builder".into()))?;
                builder.model = model;
            }
        }
        team::from_execution(cfg, &execution).map_err(RpcError::team_invalid)?;
        let mode = execution.mode;
        let expected_checks =
            (mode == RunMode::Audit).then(|| crate::core::preflight::expected_checks(&execution));
        let native = request
            .native
            .unwrap_or(detected != Some(false) || !request.host_checks.is_empty())
            && mode != RunMode::Plan;
        let mut blocked = native
            && request
                .host_checks
                .values()
                .any(|s| *s == HostCheck::Unavailable);
        let selected = self
            .core
            .preflight_workers(execution, request.accounts)
            .await
            .map_err(RpcError::from_core)?;
        let mut workers = Vec::new();
        for worker in selected {
            let found = binaries.get(&worker.assignment.provider) == Some(&true);
            blocked |= !found || worker.issue.is_some();
            let mut row = to_value(&worker)?;
            row["executableAvailable"] = json!(found);
            if !found && worker.issue.is_none() {
                row["issue"] = json!("provider_missing");
            }
            row["catalogSupported"] = json!(true);
            row["pricing"] = json!(if row["rate"].is_null() {
                "unknown"
            } else {
                "datedEstimate"
            });
            workers.push(row);
        }
        let route = if mode == RunMode::Plan {
            "discussion"
        } else if native {
            "hostVerification"
        } else {
            "selectedChecks"
        };
        let mut report = json!({
            "preflightVersion": 1, "ownerVersion": self.identity.server_version,
            "auditOptionsVersion": 1, "selection": selection,
            "mode": mode, "workers": workers, "ratesUpdated": cfg.rates_updated,
            "nativeProjectHint": detected, "nativeChecks": if native { native_checks(&request.host_checks) } else { vec![] },
            "verificationRoute": route, "blocked": blocked,
        });
        if let Some(checks) = expected_checks {
            report["expectedChecks"] = json!(checks);
        }
        Ok(report)
    }
}
