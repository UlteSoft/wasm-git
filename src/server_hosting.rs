use super::*;
use crate::protocol::{
    HostingChange as Change, HostingOutcome as Outcome, HostingReply, HostingRequest,
    HostingState as State,
};

/// An operator's initial binding belongs to this exact repository directory and
/// metadata directory. A replacement, copy, or move requires a new review.
#[derive(serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    version: u32,
    repository: String,
    actor: String,
    path_sha256: String,
    directory_device: u64,
    directory_inode: u64,
    metadata_device: u64,
    metadata_inode: u64,
}

#[cfg(target_os = "linux")]
fn enrollment(path: &Path, request: &HostingRequest) -> Result<Enrollment, String> {
    use sha2::{Digest, Sha256};
    use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
    let metadata = real_path(&path.join(".wasm-git"), true)?;
    let directory = fs::metadata(path).map_err(|e| e.to_string())?;
    let internal = fs::metadata(metadata).map_err(|e| e.to_string())?;
    Ok(Enrollment {
        version: 1,
        repository: request.repository.clone(),
        actor: request.actor.clone(),
        path_sha256: format!("{:x}", Sha256::digest(path.as_os_str().as_bytes())),
        directory_device: directory.dev(),
        directory_inode: directory.ino(),
        metadata_device: internal.dev(),
        metadata_inode: internal.ino(),
    })
}
#[cfg(not(target_os = "linux"))]
fn enrollment(_: &Path, _: &HostingRequest) -> Result<Enrollment, String> {
    Err("operator enrollment requires Linux".into())
}

#[cfg(target_os = "linux")]
fn protected(root: &Path, path: &Path, file: bool) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    if !path.starts_with(root) {
        return Err("host enrollment path leaves the holder root".into());
    }
    let owner = fs::metadata(root).map_err(|e| e.to_string())?.uid();
    for item in path.ancestors().take_while(|item| *item != root) {
        let metadata = fs::symlink_metadata(item).map_err(|e| e.to_string())?;
        if metadata.file_type().is_symlink()
            || (metadata.uid() != 0 && metadata.uid() != owner)
            || metadata.mode() & 0o022 != 0
            || (item == path && file && (!metadata.is_file() || metadata.nlink() != 1))
            || ((item != path || !file) && !metadata.is_dir())
        {
            return Err(format!(
                "untrusted host enrollment path {} (uid {}, mode {:o}, links {})",
                item.display(),
                metadata.uid(),
                metadata.mode() & 0o7777,
                metadata.nlink()
            ));
        }
    }
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn protected(_: &Path, _: &Path, _: bool) -> Result<(), String> {
    Err("operator enrollment requires Linux".into())
}

#[cfg(target_os = "linux")]
fn publish_enrollment(path: &Path, request: &HostingRequest) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let directory = path.join(".wasm-git");
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_nanos();
    let temporary = directory.join(format!(
        ".host-enrollment-{}-{}-{suffix}.tmp",
        &request.operation_id[..16],
        std::process::id()
    ));
    let result = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|e| e.to_string())?;
        file.write_all(
            &serde_json::to_vec(&enrollment(path, request)?).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        fs::hard_link(&temporary, directory.join("host-enrollment.json"))
            .map_err(|e| e.to_string())?;
        fs::remove_file(&temporary).map_err(|e| e.to_string())?;
        crate::output::sync_directory(&directory)
    })();
    if temporary.exists() {
        fs::remove_file(&temporary).map_err(|e| e.to_string())?;
    }
    result
}
#[cfg(not(target_os = "linux"))]
fn publish_enrollment(_: &Path, _: &HostingRequest) -> Result<(), String> {
    Err("operator enrollment requires Linux".into())
}

fn enrollment_record(
    root: &Path,
    path: &Path,
    request: &HostingRequest,
) -> Result<Option<Enrollment>, String> {
    let directory = real_path(&path.join(".wasm-git"), true)?;
    protected(root, &directory, false)?;
    let stored = directory.join("host-enrollment.json");
    if !stored.try_exists().map_err(|e| e.to_string())? {
        return Ok(None);
    }
    protected(root, &stored, true)?;
    let actual: Enrollment = serde_json::from_slice(&repository_create::read_bounded(&stored)?)
        .map_err(|e| e.to_string())?;
    let mut expected = enrollment(path, request)?;
    expected.actor = actual.actor.clone();
    protocol::repository_component(&actual.actor)?;
    if actual != expected {
        return Err("host enrollment does not match this repository directory".into());
    }
    Ok(Some(actual))
}

fn custodian(root: &Path, path: &Path, request: &HostingRequest) -> Result<Option<String>, String> {
    let directory = real_path(&path.join(".wasm-git"), true)?;
    let creation = directory.join("host-creation.json");
    if creation.try_exists().map_err(|e| e.to_string())? {
        if matches!(&request.change, Change::Enroll) {
            protected(root, &creation, true)?;
        }
        let origin: protocol::RepositoryCreateReply =
            serde_json::from_slice(&repository_create::read_bounded(&creation)?)
                .map_err(|e| e.to_string())?;
        origin.validate_for(&origin.original)?;
        if !origin.created || origin.original.repository != request.repository {
            return Err("invalid hosted repository creation evidence".into());
        }
        return Ok(Some(origin.original.actor));
    }
    Ok(enrollment_record(root, path, request)?.map(|value| value.actor))
}

pub(super) fn run(
    root: &Path,
    request: &HostingRequest,
    mutate: bool,
) -> Result<HostingReply, String> {
    request.validate()?;
    admin_identity::authorize_recovery_root(root)?;
    let guard = policy::namespace_guard(root)?;
    if !guard.operation_credentials || !guard.chunk_receipts {
        return Err("hosting management requires a strict holder".into());
    }
    let reply = hosting_store::decide(root, request, |mut current, grants| {
        let reply = |outcome, settings| HostingReply {
            version: 1,
            original: request.clone(),
            outcome,
            settings,
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs();
        if now >= request.expires_at {
            return Ok(reply(Outcome::Closed, None));
        }
        if !mutate {
            return Ok(reply(Outcome::Pending, None));
        }
        if current.state == State::Deleted {
            return Ok(reply(Outcome::Unavailable, None));
        }
        let parent = repository_parent_in(root, &request.repository, false)?;
        let path = real_path(
            &parent.join(
                request
                    .repository
                    .rsplit('/')
                    .next()
                    .ok_or("missing repository name")?,
            ),
            true,
        )?;
        let owner = custodian(root, &path, request)?;
        let custodian = owner.as_deref() == Some(request.actor.as_str());
        let enrolling = matches!(&request.change, Change::Enroll);
        if guard.generation != request.policy_generation
            || !(enrolling || custodian || grants.managers.contains(&request.actor))
            || (enrolling && owner.is_some() && !custodian)
        {
            return Ok(reply(Outcome::Forbidden, None));
        }
        let Some(limit) = guard.policy.as_ref().and_then(|p| {
            p.authorization_limit(&request.actor, &request.repository, None, false, false)
                .ok()
        }) else {
            return Ok(reply(Outcome::Forbidden, None));
        };
        if current.revision != request.expected_revision {
            return Ok(reply(Outcome::RevisionConflict, None));
        }
        let repo = Repository::open_for_recovery(&path, None)?;
        let _service = repo.service_lock(TIMEOUT)?;
        match &request.change {
            Change::Enroll if current.state == State::Active => {
                limit
                    .intersect(policy::AuthorizationLimit::until(request.expires_at))
                    .require_current()?;
                match enrollment_record(root, &path, request)? {
                    Some(existing) if existing.actor != request.actor => {
                        return Ok(reply(Outcome::Forbidden, None))
                    }
                    Some(_) => (),
                    None => publish_enrollment(&path, request)?,
                }
            }
            Change::Delegate(_) if !custodian => return Ok(reply(Outcome::Forbidden, None)),
            Change::Delegate(_) if current.state == State::Active => (),
            Change::Archive if current.state == State::Active => current.state = State::Archived,
            Change::Protect(rules) if current.state == State::Active => {
                pulls::Protection::with_hosted(None, &request.repository, rules.clone())?;
                current.rules = rules.clone();
            }
            Change::Delete => {
                if repo.capacity_status()?.scoped.active_records > 0
                    || !repo.can_retire_hosted_repository()?
                {
                    return Ok(reply(Outcome::Retained, None));
                }
                current.state = State::Deleted;
            }
            _ => return Ok(reply(Outcome::Unavailable, None)),
        }
        limit
            .intersect(policy::AuthorizationLimit::until(request.expires_at))
            .require_current()?;
        if !enrolling {
            current.revision += 1;
        }
        Ok(reply(Outcome::Applied, Some(current)))
    })?;
    // Cached receipts cannot authorize a replacement directory after a crash.
    if matches!(&request.change, Change::Enroll) && reply.outcome == Outcome::Applied {
        let parent = repository_parent_in(root, &request.repository, false)?;
        let path = real_path(
            &parent.join(
                request
                    .repository
                    .rsplit('/')
                    .next()
                    .ok_or("missing repository name")?,
            ),
            true,
        )?;
        let repo = Repository::open_for_recovery(&path, None)?;
        let _service = repo.service_lock(TIMEOUT)?;
        if custodian(root, &path, request)?.as_deref() != Some(request.actor.as_str())
            || enrollment_record(root, &path, request)?
                .map(|value| value.actor)
                .as_deref()
                != Some(request.actor.as_str())
        {
            return Err("host enrollment evidence changed".into());
        }
    }
    Ok(reply)
}

// Called under the holder's namespace guard before copying a frozen source graph.
pub(super) fn may_share(
    root: &Path,
    source: &str,
    target: &str,
    actor: &str,
) -> Result<bool, String> {
    if source == target || hosting_store::current(root, source)?.state != State::Active {
        return Ok(false);
    }
    Ok(hosting_store::delegations(root, source)?
        .shares
        .iter()
        .any(|s| s.repository == target && s.actor == actor))
}

pub(super) fn for_request(
    settings: &Settings,
    request: &Request,
    payload: &[u8],
) -> Result<Option<Settings>, String> {
    let current = hosting_store::current(&settings.root, &request.repository)?;
    if current.state == State::Deleted {
        return Err("repository is unavailable".into());
    }
    if current.state == State::Archived {
        let allowed = match &request.operation {
            Operation::Advertise {}
            | Operation::RepositoryRead { .. }
            | Operation::Fetch {}
            | Operation::FetchSlice { .. }
            | Operation::RefsPage { .. }
            | Operation::ObjectSlice { .. }
            | Operation::Fork { .. }
            | Operation::ReleaseRetention { .. }
            | Operation::QueryScopedUpload { .. }
            | Operation::QueryChunk { .. }
            | Operation::CheckBatch {}
            | Operation::PublishPartial { dry_run: true } => true,
            Operation::PullRequest {} => {
                !crate::binary::decode::<crate::pull::PullCommand>(payload)?.mutates()
            }
            _ => false,
        };
        if !allowed {
            return Err("repository is archived".into());
        }
    }
    if current.rules.is_empty() {
        return Ok(None);
    }
    let mut scoped = settings.clone();
    scoped.protection = Some(Arc::new(pulls::Protection::with_hosted(
        settings.protection.as_deref(),
        &request.repository,
        current.rules,
    )?));
    Ok(Some(scoped))
}
