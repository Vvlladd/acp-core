//! A formatting-only correction at finalization. Never dispatch another worker to shorten text.

use super::{RESULT_JSON_FILE, RESULT_TEXT_FILE};
use crate::core::r#loop::valid_verify_report_shape;
use crate::core::types::{SchemaName, SummaryRepair, VerifyReport, VerifyStatus};
use crate::providers::RawResult;
use jsonschema::error::ValidationErrorKind;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

const ORIGINAL: &str = "result.original.json";
const MAX_CHARS: usize = 65_536;
const MAX_BYTES: usize = 1024 * 1024;

struct Candidate {
    value: Value,
    original: Vec<u8>,
    record: SummaryRepair,
}

/// The one top-level prose field a schema may have shortened, and that field's schema cap.
/// Provider CLIs do not reliably enforce `maxLength`; without this a long but otherwise valid
/// answer would be lost.
fn repairable_field(name: SchemaName) -> Option<(&'static str, usize)> {
    match name {
        SchemaName::BuildResult | SchemaName::VerifyReport => Some(("summary", 4_000)),
        SchemaName::DebateTurn => Some(("argument", 2_400)),
        _ => None,
    }
}

fn candidate(name: SchemaName, schema: &Value, value: &Value) -> io::Result<Option<Candidate>> {
    let Some((field, cap)) = repairable_field(name) else {
        return Ok(None);
    };
    let Some(text) = value.get(field).and_then(Value::as_str) else {
        return Ok(None);
    };
    let Ok(validator) = jsonschema::validator_for(schema) else {
        return Ok(None);
    };
    let mut errors = validator.iter_errors(value);
    let Some(error) = errors.next() else {
        return Ok(None);
    };
    if error.instance_path().as_str().strip_prefix('/') != Some(field) || errors.next().is_some() {
        return Ok(None);
    }
    let ValidationErrorKind::MaxLength { limit } = error.kind() else {
        return Ok(None);
    };
    if *limit != cap as u64 {
        return Ok(None);
    }

    let chars = text.chars().count();
    if chars > MAX_CHARS {
        return Err(io::Error::other(format!("{field} exceeds the repair limit")));
    }
    // The unchanged fields have already passed the closed, bounded role schema.
    let original = serde_json::to_vec(value)?;
    if original.len() > MAX_BYTES {
        return Err(io::Error::other("original result exceeds the repair limit"));
    }
    let prefix = format!("[ACP shortened {chars} characters. Full result in {ORIGINAL}] ");
    let mut shortened = prefix;
    shortened.extend(text.chars().take(cap - shortened.chars().count() - 1));
    shortened.push('…');
    let mut repaired = value.clone();
    repaired[field] = Value::String(shortened);
    if !validator.is_valid(&repaired) {
        return Ok(None);
    }
    if name == SchemaName::VerifyReport {
        let Ok(report) = serde_json::from_value::<VerifyReport>(repaired.clone()) else {
            return Ok(None);
        };
        // Never turn a malformed report into a pass without a recorded command.
        // The loop still checks the diff hash against the frozen builder attempt.
        if !valid_verify_report_shape(&report)
            || (report.status == VerifyStatus::Pass
                && !report.commands.iter().any(|cmd| !cmd.trim().is_empty()))
        {
            return Ok(None);
        }
    }
    let record = SummaryRepair {
        original_chars: chars as u64,
        original_sha256: format!("{:x}", Sha256::digest(&original)),
    };
    Ok(Some(Candidate {
        value: repaired,
        original,
        record,
    }))
}

// A restart can repeat finalization before attempt.result is recorded. Accept only
// byte-identical files from the interrupted write. Never overwrite conflicting evidence.
fn preserve(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(mut file) => {
            file.write_all(bytes)?;
            file
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)?;
            let mut existing = Vec::new();
            if !file.metadata()?.is_file() {
                return Err(io::Error::other("expected an ordinary result file"));
            }
            (&file)
                .take(bytes.len() as u64 + 1)
                .read_to_end(&mut existing)?;
            if existing != bytes {
                return Err(io::Error::other(
                    "existing result differs from the attempted repair",
                ));
            }
            file
        }
        Err(e) => return Err(e),
    };
    file.sync_all()
}

/// Publish the replacement only after preserving the original structured document,
/// the provider's usual free text, and the revalidated result in this attempt directory.
pub(super) async fn repair(
    dir: &Path,
    name: SchemaName,
    schema: &Value,
    raw: &mut RawResult,
) -> io::Result<Option<SummaryRepair>> {
    let Some(value) = &raw.structured else {
        return Ok(None);
    };
    let Some(candidate) = candidate(name, schema, value)? else {
        return Ok(None);
    };
    let text = raw.text.as_deref().unwrap_or_default();
    if text.len() > MAX_BYTES {
        return Err(io::Error::other("result text exceeds the repair limit"));
    }
    let text = text.to_owned();
    let dir = dir.to_owned();
    let candidate = tokio::task::spawn_blocking(move || -> io::Result<Candidate> {
        preserve(&dir.join(ORIGINAL), &candidate.original)?;
        preserve(&dir.join(RESULT_TEXT_FILE), text.as_bytes())?;
        preserve(
            &dir.join(RESULT_JSON_FILE),
            &serde_json::to_vec_pretty(&candidate.value)?,
        )?;
        File::open(&dir)?.sync_all()?;
        Ok(candidate)
    })
    .await??;
    raw.structured = Some(candidate.value);
    Ok(Some(candidate.record))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn build_schema() -> Value {
        serde_json::from_str(include_str!("../../../schemas/build-result.json")).unwrap()
    }

    fn build(length: usize) -> Value {
        json!({"status": "failed", "filesChanged": [], "summary": "🙂".repeat(length)})
    }

    #[test]
    fn only_the_single_summary_length_error_is_repairable() {
        let schema = build_schema();
        let check = |value: &Value| candidate(SchemaName::BuildResult, &schema, value);
        assert!(check(&build(4_000)).unwrap().is_none());
        let fixed = check(&build(4_001)).unwrap().unwrap();
        assert_eq!(fixed.record.original_chars, 4_001);
        assert_eq!(fixed.value["status"], "failed");
        assert_eq!(fixed.value["filesChanged"], json!([]));
        assert_eq!(
            fixed.value["summary"].as_str().unwrap().chars().count(),
            4_000
        );
        assert!(check(&fixed.value).unwrap().is_none());
        assert!(check(&build(MAX_CHARS)).unwrap().is_some());
        assert!(check(&build(MAX_CHARS + 1)).is_err());

        let mut bad = build(4_800);
        bad.as_object_mut().unwrap().remove("status");
        assert!(check(&bad).unwrap().is_none());
        bad["status"] = json!("succeeded");
        bad["summaryRepair"] = json!({"originalChars": 4_800});
        assert!(check(&bad).unwrap().is_none());
        assert!(candidate(SchemaName::FreeText, &schema, &build(4_800))
            .unwrap()
            .is_none());
    }

    #[test]
    fn a_long_debate_argument_is_shortened_and_nothing_else_changes() {
        let schema: Value =
            serde_json::from_str(include_str!("../../../schemas/debate-turn.json")).unwrap();
        let turn = |length: usize| {
            json!({"position": "One sentence.", "argument": "a".repeat(length),
                   "concessions": ["a point"], "converged": false})
        };
        let check = |value: &Value| candidate(SchemaName::DebateTurn, &schema, value);
        assert!(check(&turn(2_400)).unwrap().is_none());
        // The live failure: Opus returned a 2 685-character argument.
        let fixed = check(&turn(2_685)).unwrap().unwrap();
        assert_eq!(fixed.record.original_chars, 2_685);
        let argument = fixed.value["argument"].as_str().unwrap();
        assert_eq!(argument.chars().count(), 2_400);
        assert!(argument.starts_with("[ACP shortened 2685 characters."));
        for key in ["position", "concessions", "converged"] {
            assert_eq!(fixed.value[key], turn(2_685)[key]);
        }
        // A second violation is never repaired: only a long argument is a formatting error.
        let mut bad = turn(2_685);
        bad["position"] = json!("p".repeat(301));
        assert!(check(&bad).unwrap().is_none());
        // A long debate `position` or a long review is still an ordinary invalid result.
        let mut long_position = turn(10);
        long_position["position"] = json!("p".repeat(301));
        assert!(check(&long_position).unwrap().is_none());
        assert!(candidate(SchemaName::ReviewVerdict, &schema, &turn(2_685))
            .unwrap()
            .is_none());
    }

    #[test]
    fn verifier_repair_keeps_verdict_failed_checks_and_exact_source_identity() {
        let schema: Value =
            serde_json::from_str(include_str!("../../../schemas/verify-report.json")).unwrap();
        for status in [
            "pass",
            "fail",
            "blocked",
            "nothing-to-run",
            "native-permission-required",
        ] {
            let failures = if status == "fail" {
                vec!["broken check"]
            } else {
                vec![]
            };
            let blockers = if status == "blocked" {
                vec!["missing tool"]
            } else {
                vec![]
            };
            let commands = if status == "nothing-to-run" {
                vec![]
            } else {
                vec!["test"]
            };
            let mut original = json!({
                "status": status, "commands": commands, "failures": failures, "blockers": blockers,
                "diffHash": "a".repeat(64), "summary": "x".repeat(4_800)
            });
            let fixed = candidate(SchemaName::VerifyReport, &schema, &original)
                .unwrap()
                .unwrap();
            original["summary"] = fixed.value["summary"].clone();
            assert_eq!(original, fixed.value);
            original["summary"] = json!("x".repeat(4_800));
            original["diffHash"] = json!("unavailable");
            assert!(candidate(SchemaName::VerifyReport, &schema, &original)
                .unwrap()
                .is_none());
        }
    }

    #[tokio::test]
    async fn inconsistent_verifier_results_are_never_published_as_repaired() {
        let schema: Value =
            serde_json::from_str(include_str!("../../../schemas/verify-report.json")).unwrap();
        let dir = tempfile::tempdir().unwrap();
        for (status, commands, failures) in [
            ("pass", vec!["test"], vec!["failed test"]),
            ("pass", vec![], vec![]),
            ("pass", vec!["   "], vec![]),
            ("blocked", vec!["test"], vec![]),
        ] {
            let mut raw = RawResult {
                structured: Some(json!({
                    "status": status, "commands": commands, "failures": failures,
                    "blockers": [], "diffHash": "a".repeat(64), "summary": "x".repeat(4_800)
                })),
                ..Default::default()
            };
            let original = raw.clone();
            assert!(
                repair(dir.path(), SchemaName::VerifyReport, &schema, &mut raw)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert_eq!(raw, original);
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        }
    }

    #[tokio::test]
    async fn interrupted_writes_can_repeat_only_with_the_same_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let schema = build_schema();
        let raw = RawResult {
            structured: Some(build(4_800)),
            text: Some("provider text".into()),
            ..Default::default()
        };
        let mut first = raw.clone();
        let receipt = repair(dir.path(), SchemaName::BuildResult, &schema, &mut first)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.path().join(RESULT_TEXT_FILE)).unwrap(),
            "provider text"
        );
        let mut retry = raw.clone();
        let repeated = repair(dir.path(), SchemaName::BuildResult, &schema, &mut retry)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(repeated, receipt);
        assert_eq!(retry, first);
        std::fs::write(dir.path().join(RESULT_JSON_FILE), "different").unwrap();
        let mut conflict = raw.clone();
        assert!(
            repair(dir.path(), SchemaName::BuildResult, &schema, &mut conflict)
                .await
                .is_err()
        );
        assert_eq!(conflict, raw);
    }

    #[tokio::test]
    async fn oversized_free_text_stops_before_publishing_a_repair() {
        let dir = tempfile::tempdir().unwrap();
        let mut raw = RawResult {
            structured: Some(build(4_800)),
            text: Some("x".repeat(MAX_BYTES + 1)),
            ..Default::default()
        };
        assert!(repair(
            dir.path(),
            SchemaName::BuildResult,
            &build_schema(),
            &mut raw
        )
        .await
        .is_err());
        assert_eq!(raw.structured, Some(build(4_800)));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
