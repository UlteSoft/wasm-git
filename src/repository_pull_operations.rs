//! Durable, fenced operation identities for strict same-repository PR edits.
use super::*;
use crate::protocol::{PullMutationReceipt, PullMutationState, PullMutationStatus};
use crate::pull::PullEventKind;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PullOperationScope {
    pub operation_id: String,
    pub request_sha256: String,
    pub actor: String,
    pub repository: String,
}
impl PullOperationScope {
    fn validate(&self) -> RepositoryResult<()> {
        require_id(&self.operation_id)?;
        require_id(&self.request_sha256)?;
        crate::protocol::repository_component(&self.actor)?;
        crate::protocol::repository_name(&self.repository)
    }
    fn status(&self, state: PullMutationState) -> PullMutationStatus {
        PullMutationStatus {
            version: 1,
            operation_id: self.operation_id.clone(),
            request_sha256: self.request_sha256.clone(),
            actor: self.actor.clone(),
            repository: self.repository.clone(),
            state,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Marker {
    pub(super) version: u32,
    pub(super) scope: PullOperationScope,
    pub(super) create: bool,
    pub(super) number: Option<u64>,
    pub(super) closed: bool,
}
impl Marker {
    fn validate(&self) -> RepositoryResult<()> {
        self.scope.validate()?;
        if self.version != 1
            || (!self.create && self.number.is_none())
            || self
                .number
                .is_some_and(|n| n == 0 || n > crate::protocol::NODE_SAFE_INTEGER_MAX)
        {
            return Err("invalid pull operation marker".into());
        }
        Ok(())
    }
}

impl Repository {
    fn pull_operation_directory(&self, create: bool) -> RepositoryResult<PathBuf> {
        let path = self.common_metadata.join("pull-operations");
        if create {
            match fs::create_dir(&path) {
                Ok(()) => sync_directory(&self.common_metadata)?,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(error) => return Err(error.to_string()),
            }
        }
        match fs::symlink_metadata(&path) {
            Ok(_) => require_directory(&path)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && !create => (),
            Err(error) => return Err(error.to_string()),
        }
        Ok(path)
    }
    pub(super) fn read_pull_marker(
        &self,
        scope: &PullOperationScope,
    ) -> RepositoryResult<Option<Marker>> {
        scope.validate()?;
        let path = self
            .pull_operation_directory(false)?
            .join(format!("{}.bin", scope.operation_id));
        match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if metadata.len() > 65_536 {
                    return Err("pull operation marker exceeds bound".into());
                }
                let marker: Marker = crate::binary::decode(&read_regular(&path)?)?;
                marker.validate()?;
                if marker.scope != *scope {
                    return Err("pull operation identity conflict".into());
                }
                Ok(Some(marker))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.to_string()),
        }
    }
    pub(super) fn save_pull_marker(&self, marker: &Marker) -> RepositoryResult<()> {
        marker.validate()?;
        let path = self
            .pull_operation_directory(true)?
            .join(format!("{}.bin", marker.scope.operation_id));
        self.atomic_write(&path, &crate::binary::encode(marker)?)
    }
    fn pull_status_locked(
        &self,
        scope: &PullOperationScope,
        marker: Option<&Marker>,
    ) -> RepositoryResult<PullMutationStatus> {
        let Some(marker) = marker else {
            return Ok(scope.status(PullMutationState::Unobserved));
        };
        if let Some(number) = marker.number {
            let path = self.pulls_directory(false)?.join(format!("{number}.bin"));
            match fs::symlink_metadata(&path) {
                Ok(_) => {
                    let record = self.read_pull(number)?;
                    for (index, event) in record.events.iter().enumerate() {
                        if let PullEventKind::MutationApplied {
                            operation_id,
                            request_sha256,
                            revision,
                        } = &event.kind
                        {
                            if operation_id == &scope.operation_id {
                                if marker.closed
                                    || request_sha256 != &scope.request_sha256
                                    || event.actor != scope.actor
                                {
                                    return Err(
                                        "pull operation receipt conflicts with its marker".into()
                                    );
                                }
                                let receipt = PullMutationReceipt {
                                    operation_id: scope.operation_id.clone(),
                                    request_sha256: scope.request_sha256.clone(),
                                    actor: scope.actor.clone(),
                                    repository: scope.repository.clone(),
                                    number,
                                    revision: *revision,
                                    head: event.head.clone(),
                                    base: event.base.clone(),
                                    merged_commit: if index > 0
                                        && matches!(
                                            record.events[index - 1].kind,
                                            PullEventKind::Merged
                                        ) {
                                        Some(
                                            record
                                                .merge
                                                .as_ref()
                                                .ok_or("missing merged commit")?
                                                .commit
                                                .clone(),
                                        )
                                    } else {
                                        None
                                    },
                                };
                                receipt.validate()?;
                                return Ok(scope.status(PullMutationState::Applied { receipt }));
                            }
                        }
                    }
                    if marker.create {
                        return Err("reserved pull number belongs to another operation".into());
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                Err(error) => return Err(error.to_string()),
            }
        }
        Ok(scope.status(if marker.closed {
            PullMutationState::Closed
        } else {
            PullMutationState::Unobserved
        }))
    }
    pub(super) fn pull_operation_guard(&self, gate: &ServiceGuard) -> RepositoryResult<()> {
        if gate.common_metadata != self.common_metadata {
            return Err("pull operation gate does not match repository".into());
        }
        Ok(())
    }
    pub(crate) fn pull_operation_status(
        &self,
        gate: &ServiceGuard,
        scope: &PullOperationScope,
    ) -> RepositoryResult<PullMutationStatus> {
        self.pull_operation_guard(gate)?;
        let _lock = self.lock()?;
        let marker = self.read_pull_marker(scope)?;
        self.pull_status_locked(scope, marker.as_ref())
    }
    pub(crate) fn reserve_pull_operation(
        &self,
        gate: &ServiceGuard,
        scope: &PullOperationScope,
        number: Option<u64>,
    ) -> RepositoryResult<PullMutationStatus> {
        self.pull_operation_guard(gate)?;
        let _lock = self.lock()?;
        let marker = match self.read_pull_marker(scope)? {
            Some(marker) => {
                if marker.create != number.is_none() || (!marker.create && marker.number != number)
                {
                    return Err("pull operation resource conflict".into());
                }
                marker
            }
            None => {
                let marker = Marker {
                    version: 1,
                    scope: scope.clone(),
                    create: number.is_none(),
                    number,
                    closed: false,
                };
                self.save_pull_marker(&marker)?;
                marker
            }
        };
        self.pull_status_locked(scope, Some(&marker))
    }
    pub(crate) fn close_pull_operation(
        &self,
        gate: &ServiceGuard,
        scope: &PullOperationScope,
        number: Option<u64>,
    ) -> RepositoryResult<PullMutationStatus> {
        self.pull_operation_guard(gate)?;
        let _lock = self.lock()?;
        let mut marker = self.read_pull_marker(scope)?.unwrap_or(Marker {
            version: 1,
            scope: scope.clone(),
            create: number.is_none(),
            number,
            closed: false,
        });
        if marker.create != number.is_none() || (!marker.create && marker.number != number) {
            return Err("pull operation resource conflict".into());
        }
        let status = self.pull_status_locked(scope, Some(&marker))?;
        if matches!(
            status.state,
            PullMutationState::Applied { .. } | PullMutationState::Closed
        ) {
            return Ok(status);
        }
        marker.closed = true;
        self.save_pull_marker(&marker)?;
        self.pull_status_locked(scope, Some(&marker))
    }
}

pub(super) fn append_receipt(
    record: &mut crate::pull::PullRecord,
    scope: &PullOperationScope,
) -> RepositoryResult<()> {
    if record.version == 0 {
        return Err("pull receipt scope mismatch".into());
    }
    record.events.push(crate::pull::PullEvent {
        actor: scope.actor.clone(),
        timestamp: reflog_storage::reflog_timestamp()?,
        base: record.base.clone(),
        head: record.head.clone(),
        kind: PullEventKind::MutationApplied {
            operation_id: scope.operation_id.clone(),
            request_sha256: scope.request_sha256.clone(),
            revision: record.version,
        },
    });
    if !super::shared_pulls::captured_for_target(record, &scope.repository) {
        return Err("pull receipt scope mismatch".into());
    }
    Ok(())
}
