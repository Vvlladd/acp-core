//! Private per-verifier scratch, owned by a single ACP attempt.
use serde::{Deserialize, Serialize};
use std::os::fd::AsFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};
use uuid::Uuid;

const PREFIX: &str = ".acp-v-";
const RECEIPT: &str = "verifier-temp.json";
const QUARANTINED: &str = "verifier-temp.quarantined.json";

#[derive(Serialize, Deserialize)]
struct Receipt {
    uuid: Uuid,
    device: u64,
    inode: u64,
}

fn receipt_path(attempt_dir: &Path) -> PathBuf {
    attempt_dir.join(RECEIPT)
}

pub(super) fn scratch_path(worktree: &Path, uuid: Uuid) -> PathBuf {
    worktree.join(format!("{PREFIX}{uuid}"))
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Writes the receipt to a unique staging file in `attempt_dir`, fsyncs it, then
/// hard-links it into place. An earlier receipt makes the link fail
/// with `AlreadyExists`. The staging file is removed on both success and error.
fn publish_receipt(attempt_dir: &Path, receipt: &Receipt) -> io::Result<()> {
    let staging = attempt_dir.join(format!(".{RECEIPT}.{}.staging", Uuid::new_v4()));
    let file = fs::File::create_new(&staging)?;

    let outcome = (|| -> io::Result<()> {
        serde_json::to_writer(&file, receipt)?;
        file.sync_all()?;
        fs::hard_link(&staging, receipt_path(attempt_dir))?;
        Ok(())
    })();

    let _ = fs::remove_file(&staging);
    outcome
}

fn open_parent(path: &Path) -> io::Result<fs::File> {
    if !path.is_absolute() {
        return Err(invalid(&format!(
            "path must be absolute, got {}",
            path.display()
        )));
    }
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(path)
}

/// Keep staging in the trusted ACP state directory, outside the writable checkout.
fn parents(worktree: &Path, attempt_dir: &Path) -> io::Result<(fs::File, fs::File)> {
    let checkout = open_parent(worktree)?;
    let private = open_parent(attempt_dir)?;
    if attempt_dir
        .canonicalize()?
        .starts_with(worktree.canonicalize()?)
    {
        return Err(invalid("attempt directory must live outside the checkout"));
    }

    check_storage(
        cfg!(target_os = "macos"),
        checkout.metadata()?.dev(),
        private.metadata()?.dev(),
    )?;

    Ok((checkout, private))
}

/// Refuse to stage scratch or delete anything unless both fds are on one device.
fn check_storage(macos: bool, checkout: u64, private: u64) -> io::Result<()> {
    if !macos || checkout != private {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "verifier scratch requires private staging on the same macOS volume as the checkout",
        ));
    }
    Ok(())
}

fn move_exclusive(from: &fs::File, to: &fs::File, uuid: Uuid) -> io::Result<()> {
    let leaf = format!("{PREFIX}{uuid}");
    let name = std::ffi::OsStr::new(&leaf);
    crate::workspace::git::rename_exclusive_at(
        from.as_fd(),
        name,
        to.as_fd(),
        name,
        "move verifier scratch",
    )
    .map_err(io::Error::other)
}

pub(super) fn create(worktree: &Path, attempt_dir: &Path, uuid: Uuid) -> io::Result<()> {
    let (worktree_fd, attempt_fd) = parents(worktree, attempt_dir)?;
    if read_receipt(&attempt_dir.join(QUARANTINED))?.is_some() {
        return Err(invalid("previous verifier quarantine still pending"));
    }
    let dir = scratch_path(attempt_dir, uuid);
    fs::DirBuilder::new().mode(0o700).create(&dir)?;

    let meta = match fs::symlink_metadata(&dir) {
        Ok(meta) => meta,
        Err(e) => {
            let _ = fs::remove_dir(&dir);
            return Err(e);
        }
    };
    if !meta.is_dir() {
        let _ = fs::remove_dir(&dir);
        return Err(invalid("scratch was replaced during setup"));
    }
    let receipt = Receipt {
        uuid,
        device: meta.dev(),
        inode: meta.ino(),
    };

    if let Err(e) = publish_receipt(attempt_dir, &receipt) {
        let _ = fs::remove_dir(&dir);
        return Err(e);
    }
    if let Err(error) = move_exclusive(&attempt_fd, &worktree_fd, uuid) {
        // A pre-existing checkout entry is never ours to clear.
        fs::remove_dir(&dir)?;
        fs::remove_file(receipt_path(attempt_dir))?;
        return Err(error);
    }
    Ok(())
}

fn owned_directory_present(path: &Path, r: &Receipt) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(md) if md.is_dir() && md.dev() == r.device && md.ino() == r.inode => Ok(true),
        Ok(_) => Err(invalid("verifier scratch type, device or inode changed")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn read_receipt(path: &Path) -> io::Result<Option<Receipt>> {
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };

    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > 512 {
        return Err(invalid("invalid scratch receipt"));
    }
    let mut raw = Vec::new();
    file.take(512).read_to_end(&mut raw)?;

    serde_json::from_slice(&raw)
        .map(Some)
        .map_err(|e| invalid(&e.to_string()))
}

pub(super) fn cleanup(worktree: &Path, attempt_dir: &Path) -> io::Result<()> {
    let active = read_receipt(&receipt_path(attempt_dir))?;
    let marker = attempt_dir.join(QUARANTINED);
    let (r, quarantined) = match (active, read_receipt(&marker)?) {
        (None, None) => return Ok(()),
        (Some(_), Some(_)) => return Err(invalid("conflicting verifier receipts")),
        (Some(r), None) => (r, false),
        (None, Some(r)) => (r, true),
    };
    let (checkout, private) = parents(worktree, attempt_dir)?;
    let public_path = scratch_path(worktree, r.uuid);
    let private_path = scratch_path(attempt_dir, r.uuid);
    if owned_directory_present(&public_path, &r)? {
        if quarantined {
            return Err(invalid("quarantined scratch reappeared in checkout"));
        }
        move_exclusive(&checkout, &private, r.uuid)?;
    }
    // A worker can move scratch away or swap it during the rename. Only the
    // identity check in private storage authorizes a durable quarantine record.
    let present = owned_directory_present(&private_path, &r)?;
    if !quarantined {
        if !present {
            return Err(invalid("verifier scratch disappeared before quarantine"));
        }
        crate::workspace::git::rename_exclusive_at(
            private.as_fd(),
            std::ffi::OsStr::new(RECEIPT),
            private.as_fd(),
            std::ffi::OsStr::new(QUARANTINED),
            "record verifier quarantine",
        )
        .map_err(io::Error::other)?;
    }
    // On replay, absence is conclusive only after the receipt transition.
    private.sync_all()?;
    if present {
        fs::remove_dir_all(&private_path)?;
        private.sync_all()?;
    }
    fs::remove_file(marker)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scratch_requires_supported_same_volume_rename() {
        assert_eq!(
            check_storage(true, 1, 2).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            check_storage(false, 1, 1).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        check_storage(true, 1, 1).unwrap();
    }

    #[test]
    fn scratch_swap_during_quarantine_never_deletes_the_substitute() {
        let worktree = tempfile::tempdir().unwrap();
        let attempt = tempfile::tempdir().unwrap();
        let id = Uuid::new_v4();
        create(worktree.path(), attempt.path(), id).unwrap();
        let dir = scratch_path(worktree.path(), id);
        let receipt = receipt_path(attempt.path());
        let owner: Receipt = serde_json::from_slice(&fs::read(&receipt).unwrap()).unwrap();
        let (checkout, private) = parents(worktree.path(), attempt.path()).unwrap();
        assert!(owned_directory_present(&dir, &owner).unwrap());
        // Replay the state after a checkout writer swaps a validated directory and
        // the atomic rename captures the replacement, before deletion begins.
        let original = worktree.path().join("original");
        fs::rename(&dir, &original).unwrap();
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("keep"), "user data").unwrap();
        move_exclusive(&checkout, &private, id).unwrap();
        assert!(cleanup(worktree.path(), attempt.path()).is_err());
        let kept = scratch_path(attempt.path(), id).join("keep");
        assert_eq!(fs::read_to_string(kept).unwrap(), "user data");
        assert!(receipt.is_file());
        assert!(original.is_dir());
    }

    #[test]
    fn scratch_rejects_an_attempt_directory_inside_the_checkout() {
        let worktree = tempfile::tempdir().unwrap();
        let private = worktree.path().join("attempt");
        fs::create_dir(&private).unwrap();
        let id = Uuid::new_v4();
        assert!(create(worktree.path(), &private, id).is_err());
        assert!(!scratch_path(worktree.path(), id).exists());
        assert!(fs::read_dir(private).unwrap().next().is_none());
    }

    #[test]
    fn scratch_replays_interrupted_private_removal_without_following_links() {
        let worktree = tempfile::tempdir().unwrap();
        let attempt = tempfile::tempdir().unwrap();
        let id = Uuid::new_v4();
        create(worktree.path(), attempt.path(), id).unwrap();
        let dir = scratch_path(worktree.path(), id);
        let private = scratch_path(attempt.path(), id);
        let keep = worktree.path().join("keep");
        fs::write(&keep, "outside").unwrap();
        std::os::unix::fs::symlink(&keep, dir.join("link")).unwrap();
        fs::write(dir.join("partial"), "unfinished").unwrap();
        fs::rename(&dir, &private).unwrap();
        cleanup(worktree.path(), attempt.path()).unwrap();
        assert!(!private.exists());
        assert!(!receipt_path(attempt.path()).exists());
        assert_eq!(fs::read_to_string(keep).unwrap(), "outside");
    }

    #[test]
    fn scratch_collision_in_private_storage_preserves_both_directories() {
        let worktree = tempfile::tempdir().unwrap();
        let attempt = tempfile::tempdir().unwrap();
        let id = Uuid::new_v4();
        create(worktree.path(), attempt.path(), id).unwrap();
        let dir = scratch_path(worktree.path(), id);
        let private = scratch_path(attempt.path(), id);
        fs::create_dir(&private).unwrap();
        fs::write(private.join("keep"), "original").unwrap();
        assert!(cleanup(worktree.path(), attempt.path()).is_err());
        assert_eq!(
            fs::read_to_string(private.join("keep")).unwrap(),
            "original"
        );
        assert!(receipt_path(attempt.path()).is_file());
        assert!(dir.is_dir());
    }

    #[test]
    fn scratch_renamed_by_worker_blocks_and_preserves_receipt() {
        let worktree = tempfile::tempdir().unwrap();
        let attempt = tempfile::tempdir().unwrap();
        let id = Uuid::new_v4();
        create(worktree.path(), attempt.path(), id).unwrap();
        let dir = scratch_path(worktree.path(), id);
        let moved = worktree.path().join("moved");
        fs::write(dir.join("evidence"), "keep").unwrap();
        fs::rename(&dir, &moved).unwrap();
        assert!(cleanup(worktree.path(), attempt.path()).is_err());
        assert_eq!(fs::read_to_string(moved.join("evidence")).unwrap(), "keep");
        assert!(receipt_path(attempt.path()).is_file());
        fs::rename(&moved, &dir).unwrap();
        cleanup(worktree.path(), attempt.path()).unwrap();
        assert!(fs::read_dir(attempt.path()).unwrap().next().is_none());
    }

    #[test]
    fn scratch_rejects_conflicting_receipts_and_replays_private_removal() {
        let worktree = tempfile::tempdir().unwrap();
        let attempt = tempfile::tempdir().unwrap();
        let id = Uuid::new_v4();
        create(worktree.path(), attempt.path(), id).unwrap();
        let active = receipt_path(attempt.path());
        let marker = attempt.path().join(QUARANTINED);
        fs::copy(&active, &marker).unwrap();
        let dir = scratch_path(worktree.path(), id);
        assert!(cleanup(worktree.path(), attempt.path()).is_err());
        assert!(active.is_file() && marker.is_file() && dir.is_dir());
        fs::remove_file(&active).unwrap();
        assert!(cleanup(worktree.path(), attempt.path()).is_err());
        assert!(dir.is_dir() && marker.is_file());
        assert!(create(worktree.path(), attempt.path(), Uuid::new_v4()).is_err());
        fs::write(dir.join("partial"), "unfinished").unwrap();
        fs::rename(dir, scratch_path(attempt.path(), id)).unwrap();
        cleanup(worktree.path(), attempt.path()).unwrap();
        assert!(fs::read_dir(attempt.path()).unwrap().next().is_none());
    }

    #[test]
    fn cleanup_replays_after_scratch_removal_before_receipt_removal() {
        let worktree = tempfile::tempdir().unwrap();
        let attempt = tempfile::tempdir().unwrap();
        let id = Uuid::new_v4();
        create(worktree.path(), attempt.path(), id).unwrap();
        let dir = scratch_path(attempt.path(), id);
        fs::rename(scratch_path(worktree.path(), id), &dir).unwrap();
        fs::rename(
            receipt_path(attempt.path()),
            attempt.path().join(QUARANTINED),
        )
        .unwrap();
        fs::remove_dir(dir).unwrap();
        cleanup(worktree.path(), attempt.path()).unwrap();
        assert!(fs::read_dir(attempt.path()).unwrap().next().is_none());
        cleanup(worktree.path(), attempt.path()).unwrap();
    }

    #[test]
    fn missing_worktree_does_not_count_as_completed_cleanup() {
        let worktree = tempfile::tempdir().unwrap();
        let attempt = tempfile::tempdir().unwrap();
        let root = worktree.path().join("checkout");
        fs::create_dir(&root).unwrap();
        create(&root, attempt.path(), Uuid::new_v4()).unwrap();
        let moved = worktree.path().join("moved");
        fs::rename(&root, &moved).unwrap();
        assert!(cleanup(&root, attempt.path()).is_err());
        assert!(receipt_path(attempt.path()).is_file());
        fs::rename(&moved, &root).unwrap();
        cleanup(&root, attempt.path()).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn interruption_before_publication_leaves_no_unowned_checkout_directory() {
        let worktree = tempfile::tempdir().unwrap();
        let attempt = tempfile::tempdir().unwrap();
        let id = Uuid::new_v4();
        let staging = scratch_path(attempt.path(), id);
        fs::create_dir(&staging).unwrap();
        let meta = fs::symlink_metadata(&staging).unwrap();
        publish_receipt(
            attempt.path(),
            &Receipt {
                uuid: id,
                device: meta.dev(),
                inode: meta.ino(),
            },
        )
        .unwrap();
        cleanup(worktree.path(), attempt.path()).unwrap();
        assert!(fs::read_dir(attempt.path()).unwrap().next().is_none());
        assert!(fs::read_dir(worktree.path()).unwrap().next().is_none());
    }

    #[test]
    fn existing_scratch_name_is_never_replaced_or_claimed() {
        let worktree = tempfile::tempdir().unwrap();
        let attempt = tempfile::tempdir().unwrap();
        let id = Uuid::new_v4();
        let path = scratch_path(worktree.path(), id);
        fs::create_dir(&path).unwrap();
        let original = fs::symlink_metadata(&path).unwrap();
        assert!(create(worktree.path(), attempt.path(), id).is_err());
        assert_eq!(fs::symlink_metadata(&path).unwrap().ino(), original.ino());
        assert!(fs::read_dir(attempt.path()).unwrap().next().is_none());
    }

    #[test]
    fn receipt_collision_preserves_the_original_scratch_only() {
        let worktree = tempfile::tempdir().unwrap();
        let attempt = tempfile::tempdir().unwrap();
        let first = Uuid::new_v4();
        let other = Uuid::new_v4();
        create(worktree.path(), attempt.path(), first).unwrap();
        let err = create(worktree.path(), attempt.path(), other).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert!(!scratch_path(worktree.path(), other).exists());
        assert_eq!(fs::read_dir(attempt.path()).unwrap().count(), 1);
        cleanup(worktree.path(), attempt.path()).unwrap();
        assert!(!scratch_path(worktree.path(), first).exists());
    }

    #[test]
    fn malformed_or_symlinked_receipts_preserve_the_scratch_and_external_data() {
        let worktree = tempfile::tempdir().unwrap();
        let attempt = tempfile::tempdir().unwrap();
        let root = worktree.path();
        let owner = attempt.path();
        let id = Uuid::new_v4();
        create(root, owner, id).unwrap();
        let data = scratch_path(root, id).join("data");
        fs::write(&data, "payload").unwrap();
        let receipt = receipt_path(owner);
        let external = owner.join("external.receipt");
        fs::rename(&receipt, &external).unwrap();
        let original = fs::read(&external).unwrap();

        let mut malformed: serde_json::Value = serde_json::from_slice(&original).unwrap();
        malformed["uuid"] = serde_json::json!("not-a-uuid");
        fs::write(&receipt, malformed.to_string()).unwrap();
        assert!(cleanup(root, owner).is_err());
        assert_eq!(fs::read_to_string(&data).unwrap(), "payload");

        fs::remove_file(&receipt).unwrap();
        std::os::unix::fs::symlink(&external, &receipt).unwrap();
        assert!(cleanup(root, owner).is_err());
        assert!(receipt.is_symlink());
        assert_eq!(fs::read_to_string(&data).unwrap(), "payload");
        assert_eq!(fs::read(&external).unwrap(), original);
    }

    #[test]
    fn cleanup_preserves_replacements_and_symlink_targets() {
        let worktree = tempfile::tempdir().unwrap();
        let attempt = tempfile::tempdir().unwrap();
        let root = worktree.path();
        let id = Uuid::new_v4();
        let path = scratch_path(root, id);
        create(root, attempt.path(), id).unwrap();
        let original = root.join("original");
        fs::rename(&path, &original).unwrap();
        let replacement = root.join("replacement");
        fs::create_dir(&replacement).unwrap();
        fs::write(replacement.join("keep"), "user data").unwrap();
        std::os::unix::fs::symlink(&replacement, &path).unwrap();
        assert!(cleanup(root, attempt.path()).is_err());
        assert!(path.is_symlink());
        fs::remove_file(&path).unwrap();
        fs::rename(&replacement, &path).unwrap();
        assert!(cleanup(root, attempt.path()).is_err());
        assert!(path.join("keep").exists());
        fs::rename(&path, &replacement).unwrap();
        fs::rename(&original, &path).unwrap();
        std::os::unix::fs::symlink(&replacement, path.join("link")).unwrap();
        cleanup(root, attempt.path()).unwrap();
        assert!(replacement.join("keep").exists());
        assert!(!path.try_exists().unwrap());
        assert!(!receipt_path(attempt.path()).exists());
    }
}
