use super::*;
use crate::protocol::{RepositoryCreateReply, RepositoryCreateRequest};

#[cfg(target_os = "linux")]
fn publish(staging: &Path, destination: &Path) -> Result<(), String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let from = CString::new(staging.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    let to = CString::new(destination.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    // Both path buffers outlive the system call. RENAME_NOREPLACE protects even an empty existing directory.
    if unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } != 0
    {
        return Err(io::Error::last_os_error().to_string());
    }
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn publish(_: &Path, _: &Path) -> Result<(), String> {
    Err("atomic hosted repository creation requires Linux".into())
}

pub(super) fn read_bounded(path: &Path) -> Result<Vec<u8>, String> {
    let path = real_path(path, false)?;
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(|e| e.to_string())?
        .take(1_048_577)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > 1_048_576 {
        return Err("creation evidence exceeds limit".into());
    }
    Ok(bytes)
}
fn discard_stage(stage: &Path) -> Result<(), String> {
    if stage.try_exists().map_err(|e| e.to_string())? {
        real_path(stage, true)?;
        fs::remove_dir_all(stage).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn protect_stage(stage: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let root = real_path(stage, true)?;
    let metadata = real_path(&root.join(".wasm-git"), true)?;
    for directory in [&root, &metadata] {
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn protect_stage(_: &Path) -> Result<(), String> {
    Err("atomic hosted repository creation requires Linux".into())
}

pub(super) fn run(
    root: &Path,
    request: &RepositoryCreateRequest,
    create: bool,
) -> Result<RepositoryCreateReply, String> {
    request.validate()?;
    admin_identity::authorize_recovery_root(root)?;
    let guard = policy::namespace_guard(root)?;
    if !guard.operation_credentials || !guard.chunk_receipts {
        return Err("repository creation requires a strict holder".into());
    }
    let intent = root.join(format!(".repository-create-{}.json", request.operation_id));
    let destination = root.join(&request.repository);
    let reserved = intent.try_exists().map_err(|e| e.to_string())?;
    if reserved
        && serde_json::from_slice::<RepositoryCreateRequest>(&read_bounded(&intent)?)
            .map_err(|e| e.to_string())?
            != *request
    {
        return Err("repository creation operation already bound".into());
    }
    let closed = root.join(format!(
        ".repository-create-closed-{}",
        request.operation_id
    ));
    let stage = root.join(format!(".repository-staging-{}", request.operation_id));
    let absent = |closed| RepositoryCreateReply {
        version: 1,
        original: request.clone(),
        created: false,
        closed,
        initial_state: None,
    };
    if closed.try_exists().map_err(|e| e.to_string())? {
        if !reserved {
            return Err("creation tombstone missing its original request".into());
        }
        discard_stage(&stage)?;
        return Ok(absent(true));
    }
    if destination.try_exists().map_err(|e| e.to_string())? {
        let evidence = destination.join(".wasm-git").join("host-creation.json");
        if !reserved || !evidence.try_exists().map_err(|e| e.to_string())? {
            return Err("repository destination is already occupied".into());
        }
        let reply: RepositoryCreateReply =
            serde_json::from_slice(&read_bounded(&evidence)?).map_err(|e| e.to_string())?;
        reply.validate_for(request)?;
        crate::output::sync_directory(destination.parent().ok_or("missing destination parent")?)?;
        return Ok(reply);
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    if now >= request.expires_at {
        if !reserved {
            crate::output::write_new_file(
                &intent,
                &serde_json::to_vec(request).map_err(|e| e.to_string())?,
            )?;
        }
        crate::output::write_new_file(&closed, b"closed\n")?;
        discard_stage(&stage)?;
        return Ok(absent(true));
    }
    if !create {
        return Ok(absent(false));
    }
    if guard.generation != request.policy_generation {
        return Err("repository creation policy changed".into());
    }
    let policy = guard.policy.as_ref().ok_or("missing holder policy")?;
    let mut limit = policy
        .authorization_limit(&request.actor, &request.repository, None, false, true)?
        .intersect(policy.authorization_limit(
            &request.actor,
            &request.repository,
            None,
            false,
            false,
        )?)
        .intersect(policy::AuthorizationLimit::until(request.expires_at));
    if let Some(source) = &request.source {
        limit = limit.intersect(policy.authorization_limit(
            &request.actor,
            &source.repository,
            None,
            false,
            false,
        )?);
    }
    limit.require_current()?;
    if !reserved {
        crate::output::write_new_file(
            &intent,
            &serde_json::to_vec(request).map_err(|e| e.to_string())?,
        )?;
    }
    let parent = repository_parent_in(root, &request.repository, true)?;
    // This private name is reserved by the exact intent above. All creators hold the exclusive namespace gate.
    discard_stage(&stage)?;
    let result = (|| {
        let repo = if let Some(source) = &request.source {
            let source_repo = Repository::open(repository_path_in(root, &source.repository)?)?;
            let bytes = source_repo.published_fork_bundle(&source.generation)?;
            if bytes.len() > 256 * 1024 * 1024 {
                return Err("fork exceeds transfer limit".into());
            }
            Repository::clone_bundle_bytes(&bytes, &stage)?
        } else {
            Repository::init(&stage)?
        };
        // Default ACLs can make newly created directories group-writable even
        // with a restrictive umask. Secure the unpublished stage explicitly.
        protect_stage(&stage)?;
        let reply = RepositoryCreateReply {
            version: 1,
            original: request.clone(),
            created: true,
            closed: false,
            initial_state: Some(repo.state()?),
        };
        reply.validate_for(request)?;
        let encoded = serde_json::to_vec(&reply).map_err(|e| e.to_string())?;
        if encoded.len() > 1_048_576 {
            return Err("creation evidence exceeds limit".into());
        }
        crate::output::write_new_file(
            &stage.join(".wasm-git").join("host-creation.json"),
            &encoded,
        )?;
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::PermissionsExt;
            let credential = stage.join(".wasm-git").join("host-creation.json");
            fs::set_permissions(&credential, fs::Permissions::from_mode(0o600))
                .map_err(|e| e.to_string())?;
            fs::File::open(&credential)
                .and_then(|file| file.sync_all())
                .map_err(|e| e.to_string())?;
            crate::output::sync_directory(&stage.join(".wasm-git"))?;
        }
        limit.require_current()?;
        publish(&stage, &destination)?;
        crate::output::sync_directory(&parent)?;
        Ok(reply)
    })();
    discard_stage(&stage)?;
    result
}
