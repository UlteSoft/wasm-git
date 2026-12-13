//! Recoverable single-ref Hub SSH publication. Every retry retains its UUID.
use super::*;
use crate::ssh_push_bridge::{self, PushReply, PushState};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    version: u32,
    remote: Remote,
    operation_id: String,
    binding: protocol::UploadBinding,
    tip: String,
    payload: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Completed {
    version: u32,
    remote: Remote,
    operation_id: String,
    binding: protocol::UploadBinding,
    tip: String,
}

pub(super) fn is_hub_remote(remote: &Remote) -> RepositoryResult<bool> {
    match parse_url(&remote.url)? {
        Endpoint::Ssh {
            root, repository, ..
        } => Ok(root == "/wasmros-hub-v1" && ssh_push_bridge::repository_uuid(&repository)),
        _ => Ok(false),
    }
}

pub(super) struct PushLock {
    _guard: crate::platform_fs::ResourceLock,
    remote: Remote,
    state: PathBuf,
    apply_marker: PathBuf,
    completed: PathBuf,
    directory: PathBuf,
    staging: PathBuf,
}

impl PushLock {
    pub(super) fn acquire(repo: &Repository, remote: &Remote) -> RepositoryResult<Self> {
        name(&remote.name)?;
        let directory = repo.common_metadata().join("hub-push");
        super::directory(&directory)?;
        let staging = repo.common_metadata().join("tmp");
        let guard = crate::platform_fs::acquire_lock(
            &directory.join(format!("{}.lock", remote.name)),
            &staging,
        )?;
        Ok(Self {
            _guard: guard,
            remote: remote.clone(),
            state: directory.join(format!("{}.bin", remote.name)),
            apply_marker: directory.join(format!("{}.apply", remote.name)),
            completed: directory.join(format!("{}.done", remote.name)),
            directory,
            staging,
        })
    }

    fn load(&self) -> RepositoryResult<Option<Pending>> {
        let meta = match fs::symlink_metadata(&self.state) {
            Ok(value) => value,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if self.apply_marker.try_exists().map_err(|e| e.to_string())?
                    && !self.completed.try_exists().map_err(|e| e.to_string())?
                {
                    return Err("Hub push apply marker has no recoverable record".into());
                }
                return Ok(None);
            }
            Err(error) => return Err(error.to_string()),
        };
        if !meta.is_file()
            || meta.file_type().is_symlink()
            || meta.len() > ssh_push_bridge::MAX_BUNDLE + 1024 * 1024
        {
            return Err("invalid pending Hub push record".into());
        }
        let mut options = OpenOptions::new();
        options.read(true);
        crate::platform_fs::protect_lock_open(&mut options);
        let file = options.open(&self.state).map_err(|e| e.to_string())?;
        if !file.metadata().map_err(|e| e.to_string())?.is_file() {
            return Err("pending Hub push is not a file".into());
        }
        let mut bytes = Vec::new();
        file.take(ssh_push_bridge::MAX_BUNDLE + 1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        if bytes.len() as u64 > ssh_push_bridge::MAX_BUNDLE + 1024 * 1024 {
            return Err("pending Hub push exceeds its bound".into());
        }
        let pending: Pending = crate::binary::decode(&bytes)?;
        if pending.version != 1 || pending.remote != self.remote {
            return Err("pending Hub push remote identity changed".into());
        }
        pending.binding.validate_payload(&pending.payload)?;
        ssh_push_bridge::validate_binding(&pending.binding)?;
        crate::binary::oid(&pending.tip)?;
        let repository = parse_url(&self.remote.url)?.repository().to_owned();
        let probe = Request {
            version: 1,
            repository,
            operation: Operation::HubPushInspect {
                operation_id: pending.operation_id.clone(),
            },
        };
        ssh_push_bridge::identify(&probe, &[])?;
        Ok(Some(pending))
    }

    fn persist_record<T: Serialize>(&self, path: &Path, value: &T) -> RepositoryResult<()> {
        let temp = self.staging.join(unique("hub-push"));
        let result: RepositoryResult<()> = (|| {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options
                .open(&temp)
                .map_err(|e| format!("create pending Hub push: {e}"))?;
            crate::binary::write(&mut file, value)?;
            file.sync_all()
                .map_err(|e| format!("sync pending Hub push: {e}"))?;
            fs::hard_link(&temp, path).map_err(|e| format!("publish Hub push record: {e}"))?;
            crate::output::sync_directory(&self.directory)
        })();
        let cleanup = fs::remove_file(&temp);
        result?;
        cleanup.map_err(|e| format!("remove pending Hub push staging file: {e}"))
    }

    fn persist(&self, pending: &Pending) -> RepositoryResult<()> {
        self.persist_record(&self.state, pending)
    }

    fn load_completed(&self) -> RepositoryResult<Option<Completed>> {
        let bytes = match fs::symlink_metadata(&self.completed) {
            Ok(_) => regular(&self.completed)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.to_string()),
        };
        let completed: Completed = crate::binary::decode(&bytes)?;
        if completed.version != 1 || completed.remote != self.remote {
            return Err("completed Hub push remote identity changed".into());
        }
        ssh_push_bridge::validate_binding(&completed.binding)?;
        crate::binary::oid(&completed.tip)?;
        let repository = parse_url(&self.remote.url)?.repository().to_owned();
        let probe = Request {
            version: 1,
            repository,
            operation: Operation::HubPushInspect {
                operation_id: completed.operation_id.clone(),
            },
        };
        ssh_push_bridge::identify(&probe, &[])?;
        if let Some(pending) = self.load()? {
            if pending.operation_id != completed.operation_id
                || pending.tip != completed.tip
                || crate::binary::encode(&pending.binding)?
                    != crate::binary::encode(&completed.binding)?
            {
                return Err("pending and completed Hub push records disagree".into());
            }
            self.clear_pending()?;
        } else if self.apply_marker.try_exists().map_err(|e| e.to_string())? {
            fs::remove_file(&self.apply_marker).map_err(|e| e.to_string())?;
            crate::output::sync_directory(&self.directory)?;
        }
        Ok(Some(completed))
    }

    fn complete(&self, pending: &Pending) -> RepositoryResult<()> {
        let record = Completed {
            version: 1,
            remote: pending.remote.clone(),
            operation_id: pending.operation_id.clone(),
            binding: pending.binding.clone(),
            tip: pending.tip.clone(),
        };
        self.persist_record(&self.completed, &record)?;
        self.clear_pending()
    }

    fn clear_completed(&self) -> RepositoryResult<()> {
        fs::remove_file(&self.completed)
            .map_err(|e| format!("remove completed Hub push receipt: {e}"))?;
        crate::output::sync_directory(&self.directory)
    }

    fn mark_apply(&self, operation_id: &str) -> RepositoryResult<()> {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&self.apply_marker)
        {
            Ok(mut file) => {
                file.write_all(operation_id.as_bytes())
                    .and_then(|()| file.sync_all())
                    .map_err(|e| e.to_string())?;
                crate::output::sync_directory(&self.directory)
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let meta = fs::symlink_metadata(&self.apply_marker).map_err(|e| e.to_string())?;
                if !meta.is_file()
                    || meta.file_type().is_symlink()
                    || meta.len() != 36
                    || fs::read(&self.apply_marker).map_err(|e| e.to_string())?
                        != operation_id.as_bytes()
                {
                    return Err("invalid Hub push apply marker".into());
                }
                Ok(())
            }
            Err(error) => Err(error.to_string()),
        }
    }

    fn clear_pending(&self) -> RepositoryResult<()> {
        fs::remove_file(&self.state).map_err(|e| format!("remove terminal Hub push: {e}"))?;
        crate::output::sync_directory(&self.directory)?;
        match fs::remove_file(&self.apply_marker) {
            Ok(()) => crate::output::sync_directory(&self.directory),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(format!("remove terminal Hub push marker: {error}")),
        }
    }

    fn send(&self, operation: Operation, payload: &[u8]) -> RepositoryResult<PushReply> {
        let Endpoint::Ssh {
            host,
            port,
            repository,
            ..
        } = parse_url(&self.remote.url)?
        else {
            return Err("Hub push requires SSH".into());
        };
        let request = Request {
            version: 1,
            repository,
            operation,
        };
        ssh_push_bridge::identify(&request, payload)?;
        let mut frame = Vec::new();
        protocol::write_packet(&mut frame, &request, payload)?;
        let mut command =
            Command::new(std::env::var_os("WASM_GIT_SSH_PROGRAM").unwrap_or_else(|| "ssh".into()));
        command.args(["-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]);
        if let Some(port) = port {
            command.arg("-p").arg(port.to_string());
        }
        command
            .arg("--")
            .arg(host)
            .arg("wasmros-hub-push-v1")
            .env_remove("WASM_GIT_REMOTE_TOKEN");
        let timeout_text = std::env::var("WASM_GIT_RPC_TIMEOUT_SECONDS").ok();
        let timeout = rpc_timeout(timeout_text.as_deref())?;
        let bytes = subprocess(command, frame.clone(), "Hub SSH push", timeout)?;
        ssh_push_bridge::bounded_frame(&bytes, 0)?;
        let (reply, body): (PushReply, Vec<u8>) = protocol::read_complete_packet(&bytes)?;
        if !body.is_empty() {
            return Err("Hub push reply has an unexpected payload".into());
        }
        reply.validate_for(&request, payload, &frame)?;
        Ok(reply)
    }

    fn interpret(&self, pending: &Pending, reply: PushReply) -> RepositoryResult<bool> {
        match reply.state {
            PushState::Ready => Ok(false),
            PushState::Applied if reply.tip.as_deref() == Some(&pending.tip) => {
                self.complete(pending).map_err(|e| {
                    format!(
                        "Hub push committed at {}; local receipt failed: {e}",
                        pending.tip
                    )
                })?;
                Ok(true)
            }
            PushState::Applied => {
                Err("Hub push acknowledgement has a different tip; outcome is unknown".into())
            }
            PushState::Rejected => {
                self.clear_pending()?;
                Err(format!(
                    "Hub rejected push: {}",
                    reply.error.as_deref().unwrap_or("unspecified error")
                ))
            }
            PushState::Closed => {
                self.clear_pending()?;
                Err("Hub push was closed".into())
            }
            PushState::Missing | PushState::Unknown => Err("Hub push outcome is unknown".into()),
        }
    }

    fn drive(&self, pending: &Pending) -> RepositoryResult<()> {
        self.drive_with(pending, |operation, payload| self.send(operation, payload))
    }

    fn drive_with(
        &self,
        pending: &Pending,
        mut send: impl FnMut(Operation, &[u8]) -> RepositoryResult<PushReply>,
    ) -> RepositoryResult<()> {
        let id = &pending.operation_id;
        let result: RepositoryResult<()> = (|| {
            let inspected = send(
                Operation::HubPushInspect {
                    operation_id: id.clone(),
                },
                &[],
            )?;
            match inspected.state {
                PushState::Missing => {
                    if self.apply_marker.try_exists().map_err(|e| e.to_string())? {
                        return Err("Hub lost an operation that may already have applied".into());
                    }
                }
                _ if self.interpret(pending, inspected)? => return Ok(()),
                _ => (),
            }
            if self.interpret(
                pending,
                send(
                    Operation::HubPushBegin {
                        operation_id: id.clone(),
                        binding: pending.binding.clone(),
                    },
                    &[],
                )?,
            )? {
                return Ok(());
            }
            for (index, chunk) in pending.payload.chunks(protocol::TRANSFER_CHUNK).enumerate() {
                let offset = (index * protocol::TRANSFER_CHUNK) as u64;
                if self.interpret(
                    pending,
                    send(
                        Operation::HubPushChunk {
                            operation_id: id.clone(),
                            offset,
                        },
                        chunk,
                    )?,
                )? {
                    return Ok(());
                }
            }
            self.mark_apply(id)?;
            let reply = send(
                Operation::HubPushApply {
                    operation_id: id.clone(),
                },
                &[],
            )?;
            if self.interpret(pending, reply)? {
                Ok(())
            } else {
                Err("Hub has not confirmed the apply".into())
            }
        })();
        result.map_err(|error| if self.state.exists() {
            format!("{error}; original Hub push operation {id}; retry the same push or use hub-push-recover")
        } else { error })
    }

    pub(super) fn resume_matching(
        &self,
        branch: &str,
        tip: &str,
        force: bool,
        lease: Option<&Option<String>>,
    ) -> RepositoryResult<bool> {
        if let Some(completed) = self.load_completed()? {
            let Operation::Push {
                branch: original,
                expected,
                force: original_force,
            } = completed.binding.operation.as_ref()
            else {
                return Err("invalid completed Hub push".into());
            };
            let same = original == branch
                && completed.tip == tip
                && *original_force == force
                && lease.is_none_or(|value| value == expected);
            if same {
                let (advertisement, payload) = advertise(&self.remote, false)?;
                if !payload.is_empty() {
                    return Err("advertisement unexpectedly contains a bundle".into());
                }
                let state = advertisement
                    .state
                    .ok_or("advertisement lacks repository state")?;
                validate_state(&state)?;
                if remote_tip(&state, &RefNamespace::Branch, branch).as_deref() == Some(tip) {
                    return Ok(true);
                }
            }
            self.clear_completed()?;
        }
        let Some(pending) = self.load()? else {
            return Ok(false);
        };
        let Operation::Push {
            branch: original,
            expected,
            force: original_force,
        } = pending.binding.operation.as_ref()
        else {
            return Err("invalid saved Hub push".into());
        };
        if original != branch
            || pending.tip != tip
            || *original_force != force
            || lease.is_some_and(|value| value != expected)
        {
            let observed = self.send(
                Operation::HubPushInspect {
                    operation_id: pending.operation_id.clone(),
                },
                &[],
            )?;
            match observed.state {
                PushState::Applied if observed.tip.as_deref() == Some(&pending.tip) => {
                    self.complete(&pending)?;
                    self.clear_completed()?;
                    return Ok(false);
                }
                PushState::Rejected | PushState::Closed => {
                    self.clear_pending()?;
                    return Ok(false);
                }
                _ => {
                    return Err(format!(
                        "another Hub push {} is pending; recover or close it first",
                        pending.operation_id
                    ))
                }
            }
        }
        self.drive(&pending)?;
        self.resume_matching(branch, tip, force, lease)
    }

    pub(super) fn start(
        &self,
        operation: Operation,
        payload: &[u8],
        tip: &str,
    ) -> RepositoryResult<()> {
        if self.load()?.is_some() {
            return Err("another Hub push is pending".into());
        }
        let binding = protocol::UploadBinding::for_payload(operation, payload)?;
        ssh_push_bridge::validate_binding(&binding)?;
        crate::binary::oid(tip)?;
        let mut id = [0u8; 16];
        getrandom::fill(&mut id).map_err(|e| e.to_string())?;
        id[6] = (id[6] & 0x0f) | 0x40;
        id[8] = (id[8] & 0x3f) | 0x80;
        let hex = crate::binary::hex(&id);
        let operation_id = format!(
            "{}-{}-{}-{}-{}",
            &hex[..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..]
        );
        let pending = Pending {
            version: 1,
            remote: self.remote.clone(),
            operation_id,
            binding,
            tip: tip.into(),
            payload: payload.to_vec(),
        };
        let capability = self
            .send(
                Operation::HubPushInspect {
                    operation_id: pending.operation_id.clone(),
                },
                &[],
            )
            .map_err(|error| format!("Hub SSH push capability could not be confirmed: {error}"))?;
        if capability.state != PushState::Missing {
            return Err("Hub SSH push negotiation found an existing operation identity".into());
        }
        self.persist(&pending)?;
        self.drive(&pending)
    }

    fn recover(&self, close: bool) -> RepositoryResult<String> {
        if self.load_completed()?.is_some() {
            return Ok("applied".into());
        }
        let pending = self.load()?.ok_or("no pending Hub push")?;
        if close {
            let reply = self.send(
                Operation::HubPushClose {
                    operation_id: pending.operation_id.clone(),
                },
                &[],
            )?;
            match reply.state {
                PushState::Closed => {
                    self.clear_pending()?;
                    return Ok("closed".into());
                }
                PushState::Applied => {
                    self.interpret(&pending, reply)?;
                    return Ok("applied".into());
                }
                _ => {
                    return Err(format!(
                        "close outcome is unknown; retain original operation {}",
                        pending.operation_id
                    ))
                }
            }
        }
        self.drive(&pending)?;
        Ok("applied".into())
    }
}

pub(super) fn recover_cli(root: &str, remote_name: &str, close: bool) -> RepositoryResult<String> {
    let repo = Repository::open(root)?;
    let remote = {
        let _lock = config_lock(&repo)?;
        load(&repo, remote_name)?
    };
    if !is_hub_remote(&remote)? {
        return Err("recovery requires a Hub SSH remote".into());
    }
    let state = PushLock::acquire(&repo, &remote)?.recover(close)?;
    pretty(&serde_json::json!({"remote":remote_name,"state":state}))
}

#[cfg(test)]
mod tests {
    use super::*;
    const ID: &str = "00000000-0000-4000-8000-000000000002";
    struct Fixture(PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn fixture() -> (Fixture, Repository, Remote) {
        let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join(".tmp");
        fs::create_dir_all(&parent).unwrap();
        let path = parent.join(unique("hub-push-test"));
        fs::create_dir(&path).unwrap();
        let repo = Repository::init(&path).unwrap();
        let remote = Remote {
            version: 1,
            name: "origin".into(),
            url: "ssh://test@localhost/wasmros-hub-v1/00000000-0000-4000-8000-000000000001".into(),
            allow_insecure_http: false,
        };
        (Fixture(path), repo, remote)
    }
    fn pending(remote: &Remote, payload: Vec<u8>) -> Pending {
        let binding = protocol::UploadBinding::for_payload(
            Operation::Push {
                branch: "main".into(),
                expected: None,
                force: false,
            },
            &payload,
        )
        .unwrap();
        Pending {
            version: 1,
            remote: remote.clone(),
            operation_id: ID.into(),
            binding,
            tip: "a".repeat(64),
            payload,
        }
    }
    fn reply(state: PushState, tip: Option<&str>) -> PushReply {
        PushReply {
            version: 1,
            repository_id: String::new(),
            operation_id: ID.into(),
            kind: String::new(),
            frame_sha256: String::new(),
            state,
            tip: tip.map(str::to_owned),
            error: None,
        }
    }
    fn id(operation: &Operation) -> &str {
        match operation {
            Operation::HubPushInspect { operation_id }
            | Operation::HubPushBegin { operation_id, .. }
            | Operation::HubPushChunk { operation_id, .. }
            | Operation::HubPushApply { operation_id }
            | Operation::HubPushClose { operation_id } => operation_id,
            _ => panic!("unexpected operation"),
        }
    }
    #[test]
    fn hub_marker_does_not_change_ordinary_uuid_ssh_remotes() {
        let (_fixture, _repo, mut remote) = fixture();
        assert!(is_hub_remote(&remote).unwrap());
        remote.url = "ssh://test@localhost/ordinary/00000000-0000-4000-8000-000000000001".into();
        assert!(!is_hub_remote(&remote).unwrap());
        remote.url = "ssh://test@localhost/wasmros-hub-v1/ordinary".into();
        assert!(!is_hub_remote(&remote).unwrap());
    }
    #[test]
    fn lost_apply_never_becomes_a_new_operation_and_requires_the_original_result() {
        let (_fixture, repo, remote) = fixture();
        let guard = PushLock::acquire(&repo, &remote).unwrap();
        let pending = pending(&remote, b"test bundle".to_vec());
        guard.persist(&pending).unwrap();
        let first = guard.drive_with(&pending, |op, _| {
            assert_eq!(id(&op), ID);
            match op {
                Operation::HubPushInspect { .. } => Ok(reply(PushState::Missing, None)),
                Operation::HubPushBegin { .. } | Operation::HubPushChunk { .. } => {
                    Ok(reply(PushState::Ready, None))
                }
                Operation::HubPushApply { .. } => Err("reply lost".into()),
                _ => unreachable!(),
            }
        });
        assert!(first.unwrap_err().contains("reply lost"));
        assert!(guard.apply_marker.exists());
        let mut calls = 0;
        let unknown = guard.drive_with(&pending, |op, _| {
            calls += 1;
            assert!(matches!(op, Operation::HubPushInspect { .. }));
            Ok(reply(PushState::Missing, None))
        });
        assert!(unknown.unwrap_err().contains("may already have applied"));
        assert_eq!(calls, 1);
        assert!(guard.state.exists());
        guard
            .drive_with(&pending, |op, _| {
                assert_eq!(id(&op), ID);
                Ok(reply(PushState::Applied, Some(&pending.tip)))
            })
            .unwrap();
        assert!(!guard.state.exists());
        assert!(!guard.apply_marker.exists());
        assert_eq!(guard.load_completed().unwrap().unwrap().operation_id, ID);
    }
    #[test]
    fn lost_chunk_is_replayed_with_the_same_id_and_exact_offsets() {
        let (_fixture, repo, remote) = fixture();
        let guard = PushLock::acquire(&repo, &remote).unwrap();
        let pending = pending(&remote, vec![42; protocol::TRANSFER_CHUNK + 3]);
        guard.persist(&pending).unwrap();
        let first = guard.drive_with(&pending, |op, _| match op {
            Operation::HubPushInspect { .. } => Ok(reply(PushState::Missing, None)),
            Operation::HubPushBegin { .. } => Ok(reply(PushState::Ready, None)),
            Operation::HubPushChunk { .. } => Err("chunk reply lost".into()),
            _ => unreachable!(),
        });
        assert!(first.is_err());
        assert!(!guard.apply_marker.exists());
        let mut chunks = Vec::new();
        guard
            .drive_with(&pending, |op, bytes| {
                assert_eq!(id(&op), ID);
                match op {
                    Operation::HubPushInspect { .. } | Operation::HubPushBegin { .. } => {
                        Ok(reply(PushState::Ready, None))
                    }
                    Operation::HubPushChunk { offset, .. } => {
                        chunks.push((offset, bytes.len()));
                        Ok(reply(PushState::Ready, None))
                    }
                    Operation::HubPushApply { .. } => {
                        Ok(reply(PushState::Applied, Some(&pending.tip)))
                    }
                    _ => unreachable!(),
                }
            })
            .unwrap();
        assert_eq!(
            chunks,
            vec![
                (0, protocol::TRANSFER_CHUNK),
                (protocol::TRANSFER_CHUNK as u64, 3)
            ]
        );
        assert!(!guard.state.exists());
        assert_eq!(guard.load_completed().unwrap().unwrap().operation_id, ID);
    }

    #[test]
    fn completed_receipt_survives_a_crash_before_payload_cleanup() {
        let (_fixture, repo, remote) = fixture();
        let guard = PushLock::acquire(&repo, &remote).unwrap();
        let pending = pending(&remote, b"original bundle".to_vec());
        guard.persist(&pending).unwrap();
        guard.mark_apply(ID).unwrap();
        let completed = Completed {
            version: 1,
            remote: remote.clone(),
            operation_id: ID.into(),
            binding: pending.binding.clone(),
            tip: pending.tip.clone(),
        };
        guard.persist_record(&guard.completed, &completed).unwrap();
        drop(guard);
        let recovered = PushLock::acquire(&repo, &remote).unwrap();
        assert_eq!(
            recovered.load_completed().unwrap().unwrap().operation_id,
            ID
        );
        assert!(!recovered.state.exists());
        assert!(!recovered.apply_marker.exists());
        assert!(!recovered
            .resume_matching("main", &"b".repeat(64), false, None)
            .unwrap());
        assert!(!recovered.completed.exists());
    }
}
