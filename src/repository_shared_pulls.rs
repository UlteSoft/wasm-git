//! Capture-time sharing proofs, stored atomically with each pull revision.
use super::*;
use crate::pull::{PullEventKind, PullRecord};

pub(crate) fn captured_for_target(record: &PullRecord, target: &str) -> bool {
    if record.source_repository == target {
        return true;
    }
    let mut captures = 0usize;
    for (index, event) in record.events.iter().enumerate() {
        if matches!(
            event.kind,
            PullEventKind::Created { .. } | PullEventKind::Refreshed { .. }
        ) {
            let Some(revision) = record.revisions.get(captures) else {
                return false;
            };
            let Some(proof) = record.events.get(index + 1) else {
                return false;
            };
            let Some(receipt) = record.events.get(index + 2) else {
                return false;
            };
            if revision.head != event.head
                || revision.base != event.base
                || proof.actor != event.actor
                || proof.head != event.head
                || proof.base != event.base
                || !matches!(&proof.kind,
                    PullEventKind::SharedCapture { source_repository, target_repository }
                    if source_repository == &record.source_repository && target_repository == target)
                || receipt.actor != event.actor
                || receipt.head != event.head
                || receipt.base != event.base
                || !matches!(receipt.kind, PullEventKind::MutationApplied { .. })
            {
                return false;
            }
            captures += 1;
        }
    }
    captures > 0 && captures == record.revisions.len()
}

pub(super) fn append(record: &mut PullRecord, actor: &str, target: &str) -> RepositoryResult<()> {
    if record.source_repository == target {
        return Err("same-repository capture cannot be marked shared".into());
    }
    crate::protocol::repository_name(target)?;
    record.events.push(crate::pull::PullEvent {
        actor: actor.into(),
        timestamp: reflog_storage::reflog_timestamp()?,
        base: record.base.clone(),
        head: record.head.clone(),
        kind: PullEventKind::SharedCapture {
            source_repository: record.source_repository.clone(),
            target_repository: target.into(),
        },
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pull::{PullEvent, PullRevision, PullState};
    #[test]
    fn sharing_requires_each_capture_and_its_receipt_for_exact_target() {
        let head = "a".repeat(64);
        let base = "b".repeat(64);
        let event = |kind| PullEvent {
            actor: "alice".into(),
            timestamp: 1,
            head: head.clone(),
            base: base.clone(),
            kind,
        };
        let created = event(PullEventKind::Created {
            title: "change".into(),
            body: String::new(),
        });
        let proof = event(PullEventKind::SharedCapture {
            source_repository: "source".into(),
            target_repository: "target".into(),
        });
        let receipt = event(PullEventKind::MutationApplied {
            operation_id: "c".repeat(64),
            request_sha256: "d".repeat(64),
            revision: 1,
        });
        let mut record = PullRecord {
            schema: 1,
            number: 1,
            version: 1,
            source_repository: "source".into(),
            source_branch: "main".into(),
            base_branch: "main".into(),
            author: "alice".into(),
            title: "change".into(),
            body: String::new(),
            state: PullState::Open,
            head: head.clone(),
            base: base.clone(),
            revisions: vec![PullRevision { head, base }],
            events: vec![created, proof],
            merge: None,
        };
        assert!(!captured_for_target(&record, "target"));
        record.events.push(receipt);
        assert!(captured_for_target(&record, "target"));
        assert!(!captured_for_target(&record, "other"));
        record.revisions.push(record.revisions[0].clone());
        assert!(!captured_for_target(&record, "target"));
    }
}
