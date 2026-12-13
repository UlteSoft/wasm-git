//! Strict same-repository PR mutations carry their immutable operation identity.
use super::*;
use crate::pull::{CheckState, ReviewDecision};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PullMutation {
    pub version: u32,
    pub operation_id: String,
    pub command: PullMutationCommand,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PullMutationCommand {
    Create {
        source_branch: String,
        base_branch: String,
        head: String,
        base: String,
        title: String,
        body: String,
        draft: bool,
    },
    Refresh {
        number: u64,
        revision: u64,
        head: String,
        base: String,
        new_head: String,
        new_base: String,
    },
    Review {
        number: u64,
        revision: u64,
        head: String,
        base: String,
        decision: ReviewDecision,
        body: String,
    },
    Comment {
        number: u64,
        revision: u64,
        head: String,
        base: String,
        body: String,
    },
    Update {
        number: u64,
        revision: u64,
        head: String,
        base: String,
        title: Option<String>,
        body: Option<String>,
    },
    Close {
        number: u64,
        revision: u64,
        head: String,
        base: String,
    },
    Reopen {
        number: u64,
        revision: u64,
        head: String,
        base: String,
    },
    Ready {
        number: u64,
        revision: u64,
        head: String,
        base: String,
    },
    Draft {
        number: u64,
        revision: u64,
        head: String,
        base: String,
    },
    Check {
        number: u64,
        revision: u64,
        head: String,
        base: String,
        context: String,
        state: CheckState,
        description: String,
    },
    Merge {
        number: u64,
        revision: u64,
        head: String,
        base: String,
        method: crate::pull::MergeMethod,
        message: String,
    },
    CreateShared {
        source_repository: String,
        source_branch: String,
        base_branch: String,
        head: String,
        base: String,
        title: String,
        body: String,
        draft: bool,
    },
    RefreshShared {
        source_repository: String,
        number: u64,
        revision: u64,
        head: String,
        base: String,
        new_head: String,
        new_base: String,
    },
}
impl PullMutationCommand {
    pub fn number(&self) -> Option<u64> {
        match self {
            Self::Create { .. } | Self::CreateShared { .. } => None,
            Self::Refresh { number, .. }
            | Self::Review { number, .. }
            | Self::Comment { number, .. }
            | Self::Update { number, .. }
            | Self::Close { number, .. }
            | Self::Reopen { number, .. }
            | Self::Ready { number, .. }
            | Self::Draft { number, .. }
            | Self::Check { number, .. }
            | Self::Merge { number, .. }
            | Self::RefreshShared { number, .. } => Some(*number),
        }
    }
}

fn bounded_text(value: &str, limit: usize, empty: bool) -> Result<(), String> {
    if value.len() > limit || value.contains('\0') || (!empty && value.trim().is_empty()) {
        return Err("invalid pull mutation text".into());
    }
    Ok(())
}
fn pair(head: &str, base: &str) -> Result<(), String> {
    crate::binary::oid(head)?;
    crate::binary::oid(base)?;
    Ok(())
}
fn record(number: u64, revision: u64) -> Result<(), String> {
    if number == 0
        || number > NODE_SAFE_INTEGER_MAX
        || revision == 0
        || revision > NODE_SAFE_INTEGER_MAX
    {
        return Err("invalid pull mutation record version".into());
    }
    Ok(())
}
fn mutable_record(number: u64, revision: u64) -> Result<(), String> {
    record(number, revision)?;
    if revision == NODE_SAFE_INTEGER_MAX {
        return Err("pull mutation revision exceeds bound".into());
    }
    Ok(())
}
impl PullMutation {
    pub fn validate(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err("invalid pull mutation version".into());
        }
        crate::binary::oid(&self.operation_id)?;
        match &self.command {
            PullMutationCommand::Create {
                source_branch,
                base_branch,
                head,
                base,
                title,
                body,
                ..
            } => {
                crate::repository::validate_ref_name(source_branch)?;
                crate::repository::validate_ref_name(base_branch)?;
                if source_branch == base_branch {
                    return Err("pull source and target must differ".into());
                }
                pair(head, base)?;
                bounded_text(title, 256, false)?;
                bounded_text(body, 60_000, true)?;
            }
            PullMutationCommand::CreateShared {
                source_repository,
                source_branch,
                base_branch,
                head,
                base,
                title,
                body,
                ..
            } => {
                repository_name(source_repository)?;
                crate::repository::validate_ref_name(source_branch)?;
                crate::repository::validate_ref_name(base_branch)?;
                pair(head, base)?;
                bounded_text(title, 256, false)?;
                bounded_text(body, 60_000, true)?;
            }
            PullMutationCommand::Refresh {
                number,
                revision,
                head,
                base,
                new_head,
                new_base,
            } => {
                mutable_record(*number, *revision)?;
                pair(head, base)?;
                pair(new_head, new_base)?;
            }
            PullMutationCommand::RefreshShared {
                source_repository,
                number,
                revision,
                head,
                base,
                new_head,
                new_base,
            } => {
                repository_name(source_repository)?;
                mutable_record(*number, *revision)?;
                pair(head, base)?;
                pair(new_head, new_base)?;
            }
            PullMutationCommand::Review {
                number,
                revision,
                head,
                base,
                body,
                ..
            }
            | PullMutationCommand::Comment {
                number,
                revision,
                head,
                base,
                body,
            } => {
                mutable_record(*number, *revision)?;
                pair(head, base)?;
                bounded_text(body, 60_000, true)?;
            }
            PullMutationCommand::Update {
                number,
                revision,
                head,
                base,
                title,
                body,
            } => {
                mutable_record(*number, *revision)?;
                pair(head, base)?;
                if title.is_none() && body.is_none() {
                    return Err("pull update is empty".into());
                }
                if let Some(title) = title {
                    bounded_text(title, 256, false)?;
                }
                if let Some(body) = body {
                    bounded_text(body, 60_000, true)?;
                }
            }
            PullMutationCommand::Close {
                number,
                revision,
                head,
                base,
            }
            | PullMutationCommand::Reopen {
                number,
                revision,
                head,
                base,
            }
            | PullMutationCommand::Ready {
                number,
                revision,
                head,
                base,
            }
            | PullMutationCommand::Draft {
                number,
                revision,
                head,
                base,
            } => {
                mutable_record(*number, *revision)?;
                pair(head, base)?;
            }
            PullMutationCommand::Check {
                number,
                revision,
                head,
                base,
                context,
                description,
                ..
            } => {
                mutable_record(*number, *revision)?;
                pair(head, base)?;
                bounded_text(context, 128, false)?;
                bounded_text(description, 4096, true)?;
            }
            PullMutationCommand::Merge {
                number,
                revision,
                head,
                base,
                message,
                ..
            } => {
                mutable_record(*number, *revision)?;
                pair(head, base)?;
                bounded_text(message, 60_000, false)?;
                if *revision >= NODE_SAFE_INTEGER_MAX - 1 {
                    return Err("merge revision exceeds bounds".into());
                }
            }
        }
        Ok(())
    }
    pub fn validate_status(&self, status: &PullMutationStatus) -> Result<(), String> {
        self.validate()?;
        status.validate()?;
        if self.operation_id != status.operation_id {
            return Err("pull status operation mismatch".into());
        }
        if let PullMutationState::Applied { receipt: applied } = &status.state {
            let matches = match &self.command {
                PullMutationCommand::Merge {
                    number,
                    revision,
                    head,
                    base,
                    method,
                    ..
                } => {
                    applied.number == *number
                        && applied.revision == revision + 2
                        && &applied.head == head
                        && &applied.base == base
                        && applied.merged_commit.as_ref().is_some_and(|c| {
                            *method != crate::pull::MergeMethod::FastForward || c == head
                        })
                }
                PullMutationCommand::Create { head, base, .. }
                | PullMutationCommand::CreateShared { head, base, .. } => {
                    applied.revision == 1 && &applied.head == head && &applied.base == base
                }
                PullMutationCommand::Refresh {
                    number,
                    revision,
                    new_head,
                    new_base,
                    ..
                }
                | PullMutationCommand::RefreshShared {
                    number,
                    revision,
                    new_head,
                    new_base,
                    ..
                } => {
                    applied.number == *number
                        && applied.revision == revision + 1
                        && &applied.head == new_head
                        && &applied.base == new_base
                }
                PullMutationCommand::Review {
                    number,
                    revision,
                    head,
                    base,
                    ..
                }
                | PullMutationCommand::Comment {
                    number,
                    revision,
                    head,
                    base,
                    ..
                } => {
                    applied.number == *number
                        && applied.revision == revision + 1
                        && &applied.head == head
                        && &applied.base == base
                }
                PullMutationCommand::Update {
                    number,
                    revision,
                    head,
                    base,
                    ..
                }
                | PullMutationCommand::Close {
                    number,
                    revision,
                    head,
                    base,
                }
                | PullMutationCommand::Reopen {
                    number,
                    revision,
                    head,
                    base,
                }
                | PullMutationCommand::Ready {
                    number,
                    revision,
                    head,
                    base,
                }
                | PullMutationCommand::Draft {
                    number,
                    revision,
                    head,
                    base,
                }
                | PullMutationCommand::Check {
                    number,
                    revision,
                    head,
                    base,
                    ..
                } => {
                    applied.number == *number
                        && applied.revision == revision + 1
                        && &applied.head == head
                        && &applied.base == base
                }
            };
            if !matches
                || applied.merged_commit.is_some()
                    != matches!(self.command, PullMutationCommand::Merge { .. })
            {
                return Err("pull receipt does not match the original mutation".into());
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PullMutationReceipt {
    pub operation_id: String,
    pub request_sha256: String,
    pub actor: String,
    pub repository: String,
    pub number: u64,
    pub revision: u64,
    pub head: String,
    pub base: String,
    pub merged_commit: Option<String>,
}
impl PullMutationReceipt {
    pub fn validate(&self) -> Result<(), String> {
        crate::binary::oid(&self.operation_id)?;
        crate::binary::oid(&self.request_sha256)?;
        repository_component(&self.actor)?;
        repository_name(&self.repository)?;
        record(self.number, self.revision)?;
        if let Some(commit) = &self.merged_commit {
            crate::binary::oid(commit)?;
        }
        pair(&self.head, &self.base)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PullMutationState {
    Unobserved,
    Applied { receipt: PullMutationReceipt },
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PullMutationStatus {
    pub version: u32,
    pub operation_id: String,
    pub request_sha256: String,
    pub actor: String,
    pub repository: String,
    pub state: PullMutationState,
}
impl PullMutationStatus {
    pub fn validate(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err("invalid pull operation status version".into());
        }
        crate::binary::oid(&self.operation_id)?;
        crate::binary::oid(&self.request_sha256)?;
        repository_component(&self.actor)?;
        repository_name(&self.repository)?;
        if let PullMutationState::Applied { receipt } = &self.state {
            receipt.validate()?;
            if receipt.operation_id != self.operation_id
                || receipt.request_sha256 != self.request_sha256
                || receipt.actor != self.actor
                || receipt.repository != self.repository
            {
                return Err("pull receipt scope mismatch".into());
            }
        }
        Ok(())
    }
    pub fn validate_scope(&self, original: &OperationCredentialRequest) -> Result<(), String> {
        self.validate()?;
        original.validate()?;
        let receipt = original.receipt()?;
        let Operation::PullMutation { mutation } = &original.request.operation else {
            return Err("original operation is not a pull mutation".into());
        };
        if self.version != 1
            || self.operation_id != original.operation_id
            || self.request_sha256 != receipt.request_sha256
            || self.actor != original.actor
            || self.repository != original.request.repository
        {
            return Err("pull operation status scope mismatch".into());
        }
        mutation.validate_status(self)
    }
}
