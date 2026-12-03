//! Keep the exact worktree in a journaled sibling until Foundation accepts it.
//! Directly opening the Trash directory can be disallowed even when trashItem succeeds.
use super::*;
use uuid::Uuid;

pub(super) fn present(path: &Path) -> Result<bool, GitError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(GitError::Io {
            op: "retirement_check_path",
            source,
        }),
    }
}

pub(super) fn staged_path(worktree: &Path, id: Uuid) -> PathBuf {
    worktree.with_file_name(format!("acp-retired-{id}"))
}

fn verify_root(path: &Path, ticket: &RetirementTicket) -> Result<(), GitError> {
    let m = std::fs::symlink_metadata(path).map_err(|e| {
        retirement_invalid(format!(
            "cannot verify the retirement item at {} ({e}). Git registration preserved",
            path.display()
        ))
    })?;
    if !m.is_dir() || (m.dev(), m.ino()) != (ticket.root_dev, ticket.root_ino) {
        return Err(retirement_invalid(format!(
            "retirement item identity changed at {}. Git registration preserved",
            path.display()
        )));
    }
    Ok(())
}

fn restore(stage: &Path, tree: &Path, ticket: &RetirementTicket) -> Result<(), GitError> {
    verify_root(stage, ticket)?;
    move_bound_tree(stage, tree, ticket.root_dev, ticket.root_ino).map_err(|e|
        retirement_invalid(format!("could not restore the staged checkout at {} ({e}). Preserve it and its Git registration",stage.display())))
}

pub(super) fn recover_interruption(
    tree: &Path,
    ticket: &RetirementTicket,
    planned: &Path,
) -> Result<(), GitError> {
    let Some(id) = ticket.system_stage else {
        return Ok(());
    };
    let stage = staged_path(tree, id);
    if present(&stage)? {
        restore(&stage, tree, ticket)?;
        return Err(retirement_invalid("interrupted before the system Trash handoff. Restored the original checkout. Request a fresh preview"));
    }
    // A crash between the OS move and saving its returned URL may leave only the
    // planned unique name. Never guess a collision suffix or retire an unverified registration.
    verify_root(planned, ticket).map_err(|e| {
        retirement_invalid(format!(
            "interrupted system Trash handoff. Check Trash for acp-retired-{id}. {e}"
        ))
    })
}

pub(super) async fn handoff(
    tree: &Path,
    store: &Path,
    run: &str,
    lineage: &str,
    ticket: &mut RetirementTicket,
) -> Result<PathBuf, GitError> {
    // This also upgrades a refused v2 direct-rename plan, only after the caller
    // revalidated the original registered checkout and retained commit.
    let id = Uuid::new_v4();
    let stage = staged_path(tree, id);
    let expected = native::directory(tree)?.join(stage.file_name().expect("generated sibling"));
    ticket.system_stage = Some(id);
    ticket.trash_path = Some(expected);
    save_retirement_identity(store, run, lineage, ticket).await?;
    let actual = move_via(tree, &stage, ticket, native::trash)?;
    ticket.trash_path = Some(actual.clone());
    ticket.system_stage = None;
    save_retirement_identity(store,run,lineage,ticket).await.map_err(|e|
        retirement_invalid(format!("macOS returned {} but the receipt could not be saved ({e}). Keep the Git registration",actual.display())))?;
    verify_root(&actual, ticket)?;
    Ok(actual)
}

pub(super) fn move_via(
    tree: &Path,
    stage: &Path,
    ticket: &RetirementTicket,
    trash: impl FnOnce(&Path, &RetirementTicket) -> Result<PathBuf, GitError>,
) -> Result<PathBuf, GitError> {
    move_bound_tree(tree, stage, ticket.root_dev, ticket.root_ino).map_err(|e| {
        retirement_invalid(format!(
            "staging the checkout for Trash at {} failed ({e})",
            stage.display()
        ))
    })?;
    match trash(stage, ticket) {
        Ok(path) if path.is_absolute() => Ok(path),
        result => {
            let error = result
                .err()
                .unwrap_or_else(|| retirement_invalid("macOS returned no absolute Trash location"));
            if present(stage)? {
                restore(stage, tree, ticket)
                    .map_err(|e| retirement_invalid(format!("{error}. {e}")))?;
                return Err(retirement_invalid(format!("{error}. Restored the original checkout and kept its Git registration. Request a fresh preview")));
            }
            Err(retirement_invalid(format!(
                "{error}. The move is unconfirmed. Check Trash for {}. Git registration preserved",
                stage.display()
            )))
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod native {
    use super::*;
    pub(super) fn directory(_: &Path) -> Result<PathBuf, GitError> {
        Err(retirement_invalid(
            "system Trash requires macOS. The checkout was preserved",
        ))
    }
    pub(super) fn trash(path: &Path, _: &RetirementTicket) -> Result<PathBuf, GitError> {
        directory(path)
    }
}

#[cfg(target_os = "macos")]
mod native {
    use super::*;
    use std::ffi::{c_char, c_void, CStr};
    use std::ptr::null_mut;
    type Id = *mut c_void;
    type Sel = *mut c_void;
    #[link(name = "Foundation", kind = "framework")]
    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> Id;
        fn sel_registerName(name: *const c_char) -> Sel;
        fn objc_msgSend();
    }
    fn sel(name: &'static CStr) -> Sel {
        unsafe { sel_registerName(name.as_ptr()) }
    }
    struct Pool(Id);
    impl Drop for Pool {
        fn drop(&mut self) {
            unsafe {
                let call: unsafe extern "C" fn(Id, Sel) =
                    std::mem::transmute(objc_msgSend as *const ());
                call(self.0, sel(c"drain"));
            }
        }
    }
    unsafe fn object(receiver: Id, name: &'static CStr) -> Id {
        unsafe {
            let call: unsafe extern "C" fn(Id, Sel) -> Id =
                std::mem::transmute(objc_msgSend as *const ());
            call(receiver, sel(name))
        }
    }
    unsafe fn path(url: Id) -> Result<PathBuf, GitError> {
        unsafe {
            let call: unsafe extern "C" fn(Id, Sel) -> *const c_char =
                std::mem::transmute(objc_msgSend as *const ());
            let p = call(url, sel(c"fileSystemRepresentation"));
            if !p.is_null() {
                let value = PathBuf::from(OsStr::from_bytes(CStr::from_ptr(p).to_bytes()));
                if value.is_absolute() {
                    return Ok(value);
                }
            }
        }
        Err(retirement_invalid(
            "Foundation returned no usable filesystem URL",
        ))
    }
    unsafe fn failure(stage: &str, error: Id) -> GitError {
        unsafe {
            let desc = object(error, c"localizedDescription");
            let call: unsafe extern "C" fn(Id, Sel) -> *const c_char =
                std::mem::transmute(objc_msgSend as *const ());
            let p = call(desc, sel(c"UTF8String"));
            let detail = if p.is_null() {
                "system refused the operation".into()
            } else {
                CStr::from_ptr(p)
                    .to_string_lossy()
                    .chars()
                    .take(512)
                    .collect::<String>()
            };
            retirement_invalid(format!("macOS {stage} failed ({detail})"))
        }
    }
    fn with_url(
        source: &Path,
        f: impl FnOnce(Id, Id) -> Result<PathBuf, GitError>,
    ) -> Result<PathBuf, GitError> {
        let raw = CString::new(source.as_os_str().as_bytes())
            .map_err(|_| retirement_invalid("invalid checkout path"))?;
        // SAFETY: Each call uses its Foundation selector's ABI. All returned objects
        // stay inside the thread-local autorelease pool. Only copied paths escape.
        unsafe {
            let _pool = Pool(object(objc_getClass(c"NSAutoreleasePool".as_ptr()), c"new"));
            let manager = object(objc_getClass(c"NSFileManager".as_ptr()), c"defaultManager");
            let call: unsafe extern "C" fn(Id, Sel, *const c_char, bool, Id) -> Id =
                std::mem::transmute(objc_msgSend as *const ());
            let url = call(
                objc_getClass(c"NSURL".as_ptr()),
                sel(c"fileURLWithFileSystemRepresentation:isDirectory:relativeToURL:"),
                raw.as_ptr(),
                true,
                null_mut(),
            );
            if manager.is_null() || url.is_null() {
                return Err(retirement_invalid("macOS Trash service unavailable"));
            }
            f(manager, url)
        }
    }
    pub(super) fn directory(source: &Path) -> Result<PathBuf, GitError> {
        with_url(source, |manager, url| unsafe {
            let mut err = null_mut();
            let call: unsafe extern "C" fn(Id, Sel, usize, usize, Id, bool, *mut Id) -> Id =
                std::mem::transmute(objc_msgSend as *const ());
            // NSTrashDirectory, NSUserDomainMask, on the worktree's volume.
            let result = call(
                manager,
                sel(c"URLForDirectory:inDomain:appropriateForURL:create:error:"),
                102,
                1,
                url,
                true,
                &mut err,
            );
            if result.is_null() {
                return Err(failure("Trash location lookup", err));
            }
            path(result)
        })
    }
    pub(super) fn trash(source: &Path, ticket: &RetirementTicket) -> Result<PathBuf, GitError> {
        with_url(source, |manager, url| unsafe {
            // Bind the API request to the staged file reference. Check its resolved
            // directory identity before moving and check the returned item again.
            let reference = object(url, c"fileReferenceURL");
            let resolved = path(object(reference, c"filePathURL"))?;
            verify_root(&resolved, ticket)?;
            let mut result = null_mut();
            let mut err = null_mut();
            let call: unsafe extern "C" fn(Id, Sel, Id, *mut Id, *mut Id) -> bool =
                std::mem::transmute(objc_msgSend as *const ());
            if !call(
                manager,
                sel(c"trashItemAtURL:resultingItemURL:error:"),
                reference,
                &mut result,
                &mut err,
            ) {
                return Err(failure("Trash handoff", err));
            }
            path(result)
        })
    }
}
