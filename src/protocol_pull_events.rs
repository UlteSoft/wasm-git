//! Bounded, revision-pinned public pull discussion events.
use crate::pull::{PullEvent, PullEventKind};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryPullEvent {
    pub position: u64,
    pub event: PullEvent,
}

fn text(value: &str, limit: usize, empty: bool) -> Result<(), String> {
    if value.len() > limit || value.contains('\0') || (!empty && value.trim().is_empty()) {
        return Err("invalid pull event text".into());
    }
    Ok(())
}
impl RepositoryPullEvent {
    pub(super) fn validate(&self) -> Result<(), String> {
        if self.position == 0 || self.position > 4096 || self.event.timestamp > 253_402_300_799 {
            return Err("invalid pull event position or timestamp".into());
        }
        text(&self.event.actor, 128, false)?;
        crate::binary::oid(&self.event.base)?;
        crate::binary::oid(&self.event.head)?;
        match &self.event.kind {
            PullEventKind::Created { title, body }
            | PullEventKind::Updated { title, body }
            | PullEventKind::Refreshed { title, body } => {
                text(title, 256, false)?;
                text(body, 65_536, true)?;
            }
            PullEventKind::Comment { body } | PullEventKind::Review { body, .. } => {
                text(body, 65_536, true)?
            }
            PullEventKind::Check {
                context,
                description,
                ..
            } => {
                text(context, 128, false)?;
                text(description, 4096, true)?;
            }
            PullEventKind::MutationApplied { .. }
            | PullEventKind::HostedMergeStarted { .. }
            | PullEventKind::SharedCapture { .. } => {
                return Err("internal pull operation is not a public event".into())
            }
            _ => (),
        }
        Ok(())
    }
}
