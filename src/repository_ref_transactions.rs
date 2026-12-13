//! Shared-lock reference transactions. A durable commit decision is rolled
//! forward before any later locked operation can observe the repository.
use super::*;
#[path = "repository_ref_head.rs"]
mod head_transaction;
use head_transaction::{ReferenceHead, ResolvedHeadEdit};

const JOURNAL: &str = "ref-transaction.bin";
const SCOPED_JOURNAL_MAGIC: &[u8; 8] = b"WGTREF04";
const MAX_TRANSACTION_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_REFERENCE_EDITS: usize = 4096;

#[derive(Clone, Copy)]
pub enum ReferenceEditKind {
    Update,
    Create,
    Delete,
    Verify,
    SymrefUpdate,
    SymrefVerify,
}

pub enum ReferenceExpectation {
    Oid(String),
    Target(String),
}

pub struct ReferenceEdit {
    pub kind: ReferenceEditKind,
    pub reference: String,
    pub new: Option<String>,
    pub expected: Option<ReferenceExpectation>,
    pub no_deref: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RejectionReason {
    Missing,
    Exists,
    IncorrectOld,
    InvalidNew,
    NameConflict,
    CheckedOut,
    ExpectedSymbolic,
    RequiredHead,
}

impl std::fmt::Display for RejectionReason {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Missing => "reference does not exist",
            Self::Exists => "reference already exists",
            Self::IncorrectOld => "incorrect old value provided",
            Self::InvalidNew => "invalid new value provided",
            Self::NameConflict => "refname conflict",
            Self::CheckedOut => "reference is checked out in a worktree",
            Self::ExpectedSymbolic => "expected symref but found regular ref",
            Self::RequiredHead => "native HEAD cannot be deleted",
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReferenceRejection {
    pub reference: String,
    pub new: Option<String>,
    pub old: Option<String>,
    reason: RejectionReason,
}

impl std::fmt::Display for ReferenceRejection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";
        write!(
            formatter,
            "rejected {} {} {} {}",
            self.reference,
            self.new.as_deref().unwrap_or(ZERO),
            self.old.as_deref().unwrap_or(ZERO),
            self.reason
        )
    }
}

pub struct ReferenceCommitOutcome {
    pub updates: Vec<Value>,
    pub rejections: Vec<ReferenceRejection>,
}

struct ResolvedEdit {
    change: ReferenceChange,
    expected: Option<Option<String>>,
    requested_new: Option<String>,
}

impl ResolvedEdit {
    fn reject(&self, reason: RejectionReason) -> ReferenceRejection {
        ReferenceRejection {
            reference: self.change.reference.clone(),
            new: self.requested_new.clone(),
            old: self.expected.clone().flatten(),
            reason,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReferenceState {
    pub(super) refs: BTreeMap<String, String>,
    pub(super) tags: BTreeMap<String, String>,
    pub(super) upstreams: Option<Vec<u8>>,
    pub(super) reflog: Option<Vec<u8>>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReferenceChange {
    reference: String,
    old: Option<String>,
    new: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReferencePlan {
    unix_seconds: u64,
    version: u32,
    message: String,
    before: ReferenceState,
    changes: Vec<ReferenceChange>,
    head: Option<ReferenceHead>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopedReferenceJournal {
    version: u32,
    plan: ReferencePlan,
    receipt: ScopedReceipt,
}

impl ScopedReferenceJournal {
    fn bytes(&self) -> RepositoryResult<Vec<u8>> {
        if self.version != 4 {
            return Err("invalid scoped reference journal version".into());
        }
        self.plan.after()?;
        self.receipt.validate()?;
        let accepted: Vec<_> = if self.receipt.response.ok && !self.receipt.dry_run {
            self.receipt
                .updates
                .iter()
                .zip(&self.receipt.rejections)
                .filter(|(_, reason)| reason.is_none())
                .map(|(update, _)| update)
                .collect()
        } else {
            Vec::new()
        };
        if accepted.len() != self.plan.changes.len() {
            return Err("scoped journal reference count mismatch".into());
        }
        for (update, change) in accepted.into_iter().zip(&self.plan.changes) {
            let reference = format!(
                "refs/{}/{}",
                if matches!(update.namespace, crate::protocol::RefNamespace::Branch) {
                    "heads"
                } else {
                    "tags"
                },
                update.name
            );
            if reference != change.reference
                || update.expected != change.old
                || update.new != change.new
            {
                return Err("scoped journal reference image mismatch".into());
            }
        }
        if self.plan.head.is_some() {
            return Err("scoped receive cannot change HEAD directly".into());
        }
        let mut bytes = SCOPED_JOURNAL_MAGIC.to_vec();
        bytes.extend(crate::binary::encode(self)?);
        if bytes.len() as u64 > MAX_TRANSACTION_BYTES {
            return Err("scoped reference transaction exceeds 64 MiB".into());
        }
        Ok(bytes)
    }
}

pub struct PreparedReferences<'a> {
    repo: &'a Repository,
    _lock: WriteLock,
    plan: ReferencePlan,
    rejections: Vec<ReferenceRejection>,
    scoped: Option<ScopedReceipt>,
}

fn reference_parts(reference: &str) -> RepositoryResult<(&str, &str)> {
    let (namespace, name) = reference
        .strip_prefix("refs/heads/")
        .map(|name| ("refs", name))
        .or_else(|| {
            reference
                .strip_prefix("refs/tags/")
                .map(|name| ("tags", name))
        })
        .ok_or("update-ref requires refs/heads/NAME or refs/tags/NAME")?;
    validate_ref_name(name)?;
    Ok((namespace, name))
}

fn resolve_reference_oid(snapshot: &Snapshot, value: &str) -> RepositoryResult<Option<String>> {
    if value.is_empty() || (value.len() == 64 && value.bytes().all(|byte| byte == b'0')) {
        return Ok(None);
    }
    if valid_id(value) {
        return Ok(Some(value.into()));
    }
    snapshot_revision(snapshot, value).map(Some)
}

fn resolve_reference_edit(
    snapshot: &Snapshot,
    edit: &ReferenceEdit,
) -> RepositoryResult<ResolvedEdit> {
    let (namespace, name) = reference_parts(&edit.reference)?;
    let refs = if namespace == "refs" {
        &snapshot.manifest.refs
    } else {
        &snapshot.manifest.tags
    };
    let old = refs.get(name).cloned();
    let resolve = |value: &str| resolve_reference_oid(snapshot, value);
    let mut expected = edit
        .expected
        .as_ref()
        .map(|expected| match expected {
            ReferenceExpectation::Oid(value) => resolve(value),
            ReferenceExpectation::Target(_) => {
                Err("direct references require an old object ID".into())
            }
        })
        .transpose()?;
    let requested_new = match edit.kind {
        ReferenceEditKind::Update | ReferenceEditKind::Create => resolve(
            edit.new
                .as_deref()
                .ok_or("reference update needs a new value")?,
        )?,
        _ => None,
    };
    match edit.kind {
        ReferenceEditKind::Create => {
            if requested_new.is_none() {
                return Err("create requires a nonzero new value".into());
            }
            expected = Some(None);
        }
        ReferenceEditKind::Delete if expected == Some(None) => {
            return Err("delete old value must not be zero".into())
        }
        ReferenceEditKind::Verify if expected.is_none() => expected = Some(None),
        _ => {}
    }
    let new = if matches!(edit.kind, ReferenceEditKind::Verify) {
        old.clone()
    } else {
        requested_new.clone()
    };
    Ok(ResolvedEdit {
        change: ReferenceChange {
            reference: edit.reference.clone(),
            old,
            new,
        },
        expected,
        requested_new,
    })
}

fn conflicting_creations(
    snapshot: &Snapshot,
    edits: &[ResolvedEdit],
    reasons: &[Option<RejectionReason>],
) -> RepositoryResult<BTreeSet<usize>> {
    let mut refs = snapshot.manifest.refs.clone();
    let mut tags = snapshot.manifest.tags.clone();
    validate_prefixes(&refs)?;
    validate_prefixes(&tags)?;
    let mut created = BTreeMap::new();
    for (index, edit) in edits.iter().enumerate() {
        if reasons[index].is_some() {
            continue;
        }
        let (namespace, name) = reference_parts(&edit.change.reference)?;
        let target = if namespace == "refs" {
            &mut refs
        } else {
            &mut tags
        };
        if let Some(new) = &edit.change.new {
            target.insert(name.into(), new.clone());
            if edit.change.old.is_none() {
                created.insert(edit.change.reference.as_str(), index);
            }
        } else {
            target.remove(name);
        }
    }
    let mut conflicts = BTreeSet::new();
    for (namespace, refs) in [("heads", refs), ("tags", tags)] {
        for name in refs.keys() {
            for (offset, _) in name.match_indices('/') {
                let ancestor = &name[..offset];
                if !refs.contains_key(ancestor) {
                    continue;
                }
                for conflicted in [name.as_str(), ancestor] {
                    if let Some(index) =
                        created.get(format!("refs/{namespace}/{conflicted}").as_str())
                    {
                        conflicts.insert(*index);
                    }
                }
            }
        }
    }
    Ok(conflicts)
}

fn optional_file(path: &Path) -> RepositoryResult<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Ok(_) => read_regular(path).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(io_error(
            "inspect reference transaction metadata",
            path,
            error,
        )),
    }
}

fn validate_prefixes(refs: &BTreeMap<String, String>) -> RepositoryResult<()> {
    for name in refs.keys() {
        validate_ref_name(name)?;
        for (offset, _) in name.match_indices('/') {
            if refs.contains_key(&name[..offset]) {
                return Err(format!("reference file/directory collision: {name}"));
            }
        }
    }
    Ok(())
}

impl ReferenceState {
    fn map(&self, namespace: &str) -> &BTreeMap<String, String> {
        if namespace == "refs" {
            &self.refs
        } else {
            &self.tags
        }
    }

    fn map_mut(&mut self, namespace: &str) -> &mut BTreeMap<String, String> {
        if namespace == "refs" {
            &mut self.refs
        } else {
            &mut self.tags
        }
    }
}

impl ReferencePlan {
    fn after(&self) -> RepositoryResult<ReferenceState> {
        if !(self.version == if self.head.is_some() { 2 } else { 1 }
            || self.version == 3 && self.head.is_none())
            || self.message.is_empty()
            || self.changes.len() + usize::from(self.head.is_some()) > MAX_REFERENCE_EDITS
        {
            return Err("invalid reference transaction version, message or size".into());
        }
        validate_prefixes(&self.before.refs)?;
        validate_prefixes(&self.before.tags)?;
        let mut after = self.before.clone();
        let mut seen = BTreeSet::new();
        let mut upstreams =
            decode_upstreams_optional(self.before.upstreams.as_deref(), &self.before.refs)?;
        let mut reflog = self
            .before
            .reflog
            .as_deref()
            .map(decode_reflog)
            .transpose()?
            .unwrap_or_default();
        let mut changed = false;
        for change in &self.changes {
            let (namespace, name) = reference_parts(&change.reference)?;
            if !seen.insert(&change.reference)
                || self.before.map(namespace).get(name) != change.old.as_ref()
            {
                return Err("duplicate reference or inconsistent old value in transaction".into());
            }
            for id in change.old.iter().chain(&change.new) {
                require_id(id)?;
            }
            if change.old == change.new {
                continue;
            }
            changed = true;
            if let Some(new) = &change.new {
                after.map_mut(namespace).insert(name.into(), new.clone());
            } else {
                after.map_mut(namespace).remove(name);
                if namespace == "refs" {
                    upstreams.remove(name);
                }
            }
            let sequence = reflog
                .last()
                .map_or(Some(1), |entry| entry.sequence.checked_add(1))
                .ok_or("reflog sequence overflow")?;
            reflog.push(ReflogEntry {
                unix_seconds: self.unix_seconds,
                sequence,
                reference: change.reference.clone(),
                old: change.old.clone(),
                new: change.new.clone(),
                operation: self.message.clone(),
            });
        }
        validate_prefixes(&after.refs)?;
        validate_prefixes(&after.tags)?;
        if let Some(head) = &self.head {
            head.validate_images(&self.before, &after, &self.message)?;
            if head.changed() {
                let sequence = reflog
                    .last()
                    .map_or(Some(1), |entry| entry.sequence.checked_add(1))
                    .ok_or("reflog sequence overflow")?;
                reflog.push(head.event(&self.before, &after, &self.message, sequence));
                changed = true;
            }
        }
        if upstreams
            != decode_upstreams_optional(self.before.upstreams.as_deref(), &self.before.refs)?
        {
            after.upstreams = Some(encode_upstreams(&upstreams)?);
        }
        if changed {
            let bytes = crate::binary::encode(&reflog)?;
            after.reflog = Some(bytes);
        }
        Ok(after)
    }

    fn bytes(&self) -> RepositoryResult<Vec<u8>> {
        self.after()?;
        let bytes = crate::binary::encode(self).map_err(|error| error.to_string())?;
        if bytes.len() as u64 > MAX_TRANSACTION_BYTES {
            return Err("reference transaction exceeds 64 MiB".into());
        }
        Ok(bytes)
    }
}

impl Repository {
    pub fn prepare_reference_edits<'a>(
        &'a self,
        edits: &[ReferenceEdit],
        message: &str,
    ) -> RepositoryResult<PreparedReferences<'a>> {
        self.prepare_reference_batch(edits, message, false)
    }

    pub fn prepare_reference_batch<'a>(
        &'a self,
        edits: &[ReferenceEdit],
        message: &str,
        allow_failures: bool,
    ) -> RepositoryResult<PreparedReferences<'a>> {
        if edits.len() > MAX_REFERENCE_EDITS || message.is_empty() {
            return Err("reference transaction needs a message and at most 4096 edits".into());
        }
        let lock = self.lock()?;
        let snapshot = self.snapshot()?;
        // Metadata damage is fatal even if every requested branch is rejected.
        linked_worktrees::has_entries(&self.common_metadata)?;
        let mut names = BTreeSet::new();
        let mut physical_names = BTreeSet::new();
        let mut resolved = Vec::new();
        let mut resolved_head = None;
        for edit in edits {
            if !names.insert(&edit.reference) {
                return Err("duplicate reference in transaction".into());
            }
            let physical = if edit.reference == "HEAD"
                && !edit.no_deref
                && !valid_id(&snapshot.manifest.head)
                && !matches!(
                    edit.kind,
                    ReferenceEditKind::SymrefUpdate | ReferenceEditKind::SymrefVerify
                ) {
                format!("refs/heads/{}", snapshot.manifest.head)
            } else {
                edit.reference.clone()
            };
            if !physical_names.insert(physical) {
                return Err("duplicate reference after HEAD dereference".into());
            }
            if edit.reference == "HEAD"
                || matches!(
                    edit.kind,
                    ReferenceEditKind::SymrefUpdate | ReferenceEditKind::SymrefVerify
                )
            {
                resolved_head = Some(ResolvedHeadEdit::resolve(self, &snapshot, edit)?);
            } else {
                resolved.push(resolve_reference_edit(&snapshot, edit)?);
            }
        }
        let mut reasons = Vec::new();
        for edit in &resolved {
            reasons.push(self.reference_rejection_reason(&snapshot, edit)?);
        }
        // Resolve final namespace conflicts after dropping failed leases and
        // protected branches. Both mutually conflicting new names are rejected;
        // an existing reference keeps its valid update and wins over a new name.
        for index in conflicting_creations(&snapshot, &resolved, &reasons)? {
            reasons[index] = Some(RejectionReason::NameConflict);
        }
        let mut changes = Vec::new();
        let mut rejections = Vec::new();
        for (edit, reason) in resolved.into_iter().zip(reasons) {
            if let Some(reason) = reason {
                let rejection = edit.reject(reason);
                if !allow_failures {
                    return Err(rejection.to_string());
                }
                rejections.push(rejection);
            } else {
                changes.push(edit.change);
            }
        }
        let head = if let Some(head) = resolved_head {
            if let Some(rejection) = head.rejection {
                if !allow_failures {
                    return Err(rejection.to_string());
                }
                rejections.push(rejection);
                None
            } else {
                Some(ReferenceHead::capture(self, &snapshot, head.after)?)
            }
        } else {
            None
        };
        rejections.sort_by(|left, right| left.reference.cmp(&right.reference));
        let plan = ReferencePlan {
            unix_seconds: reflog_timestamp()?,
            version: if head.is_some() { 2 } else { 1 },
            message: message.into(),
            before: ReferenceState {
                refs: snapshot.manifest.refs,
                tags: snapshot.manifest.tags,
                upstreams: optional_file(&self.common_metadata.join("upstreams.bin"))?,
                reflog: optional_file(&self.common_metadata.join("reflog"))?,
            },
            changes,
            head,
        };
        self.validate_reference_plan(&plan)?;
        plan.bytes()?;
        Ok(PreparedReferences {
            repo: self,
            _lock: lock,
            plan,
            rejections,
            scoped: None,
        })
    }

    fn reference_rejection_reason(
        &self,
        snapshot: &Snapshot,
        edit: &ResolvedEdit,
    ) -> RepositoryResult<Option<RejectionReason>> {
        if let Some(expected) = &edit.expected {
            if expected != &edit.change.old {
                return Ok(Some(if edit.change.old.is_none() {
                    RejectionReason::Missing
                } else if expected.is_none() {
                    RejectionReason::Exists
                } else {
                    RejectionReason::IncorrectOld
                }));
            }
        }
        if edit
            .requested_new
            .as_ref()
            .is_some_and(|new| !matches!(snapshot.objects.get(new), Some(Object::Commit(_))))
        {
            return Ok(Some(RejectionReason::InvalidNew));
        }
        let (namespace, name) = reference_parts(&edit.change.reference)?;
        if edit.change.old != edit.change.new
            && namespace == "refs"
            && (name == snapshot.manifest.head || self.branch_unavailable_reason(name)?.is_some())
        {
            return Ok(Some(RejectionReason::CheckedOut));
        }
        Ok(None)
    }

    fn validate_reference_plan(&self, plan: &ReferencePlan) -> RepositoryResult<ReferenceState> {
        let after = plan.after()?;
        // Disk refs/upstreams/reflog may be between writes during recovery.
        // Verify the complete immutable store and other metadata using the saved
        // preimage, then independently verify the resulting reference graph.
        let origin = plan
            .head
            .as_ref()
            .map(|head| head.origin(self))
            .transpose()?;
        let repository = origin.as_ref().unwrap_or(self);
        let snapshot = repository.snapshot_with_reference_state(
            Some(&plan.before),
            plan.head
                .as_ref()
                .map(|head| (head.before.as_str(), head.head_reflog.as_deref())),
        )?;
        let after_head = plan
            .head
            .as_ref()
            .map_or_else(|| snapshot.manifest.head.clone(), |head| head.after.clone());
        let manifest = Manifest {
            shallow: self.partial_state()?.shallow,
            promised: self.partial_state()?.promised,
            format: manifest_format(&after_head, &after.tags, &snapshot.objects),
            head: after_head,
            refs: after.refs.clone(),
            tags: after.tags.clone(),
        };
        validate_snapshot(&manifest, &snapshot.objects)?;
        for change in &plan.changes {
            let (namespace, name) = reference_parts(&change.reference)?;
            if change.old != change.new && namespace == "refs" {
                if name == snapshot.manifest.head
                    && !(plan.version == 3
                        && change.new.is_some()
                        && optional_file(&self.metadata.join("index"))?.is_none())
                {
                    return Err(
                        "update-ref refuses the checked-out branch; use commit or reset".into(),
                    );
                }
                repository.assert_branch_available(name)?;
            }
        }
        if let Some(head) = &plan.head {
            if head.changed() && !valid_id(&head.after) {
                repository.assert_branch_available(&head.after)?;
            }
        }
        Ok(after)
    }

    fn check_reference_preimages(
        &self,
        plan: &ReferencePlan,
        after: &ReferenceState,
    ) -> RepositoryResult<()> {
        for namespace in ["refs", "tags"] {
            let current = self.read_named_refs(namespace, namespace == "tags")?;
            let before = plan.before.map(namespace);
            let after = after.map(namespace);
            for name in before.keys().chain(after.keys()).chain(current.keys()) {
                let actual = current.get(name);
                if actual != before.get(name) && actual != after.get(name) {
                    return Err(format!("reference {namespace}/{name} differs from both transaction images; restore it before recovery"));
                }
            }
        }
        for (name, before, after) in [
            ("upstreams.bin", &plan.before.upstreams, &after.upstreams),
            ("reflog", &plan.before.reflog, &after.reflog),
        ] {
            let actual = optional_file(&self.common_metadata.join(name))?;
            if &actual != before && &actual != after {
                return Err(format!(
                    "{name} differs from both transaction images; restore it before recovery"
                ));
            }
        }
        if let Some(head) = &plan.head {
            head.check_preimages(self, &plan.before, after, &plan.message)?;
        }
        Ok(())
    }

    fn apply_reference_plan(
        &self,
        plan: &ReferencePlan,
        after: &ReferenceState,
        mut checkpoint: impl FnMut() -> RepositoryResult<()>,
    ) -> RepositoryResult<()> {
        // Check every preimage before changing anything, including unrelated
        // refs and the exact shared log/config bytes.
        self.check_reference_preimages(plan, after)?;
        if after.upstreams != plan.before.upstreams {
            self.atomic_write(
                &self.common_metadata.join("upstreams.bin"),
                after
                    .upstreams
                    .as_deref()
                    .ok_or("missing resulting upstream metadata")?,
            )?;
            checkpoint()?;
        }
        // Remove deletions first, allowing atomic rename-like a -> a/b batches.
        for change in &plan.changes {
            if change.new.is_some() || change.old == change.new {
                continue;
            }
            let (namespace, name) = reference_parts(&change.reference)?;
            let root = self.common_metadata.join(namespace);
            let path = root.join(name);
            match fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.is_dir() => {} // a/b already published
                Ok(_) => {
                    fs::remove_file(&path)
                        .map_err(|error| io_error("delete transaction reference", &path, error))?;
                    sync_directory(path.parent().ok_or("reference has no parent")?)?;
                }
                Err(error)
                    if error.kind() == std::io::ErrorKind::NotFound
                        || error.kind() == std::io::ErrorKind::NotADirectory => {}
                Err(error) => return Err(io_error("inspect transaction deletion", &path, error)),
            }
            let mut parent = path
                .parent()
                .ok_or("reference has no parent")?
                .to_path_buf();
            while parent != root {
                match fs::remove_dir(&parent) {
                    Ok(()) => {
                        parent = parent
                            .parent()
                            .ok_or("reference cleanup escaped namespace")?
                            .to_path_buf();
                        sync_directory(&parent)?;
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::NotFound
                                | std::io::ErrorKind::NotADirectory
                                | std::io::ErrorKind::DirectoryNotEmpty
                        ) =>
                    {
                        break
                    }
                    Err(error) => {
                        return Err(io_error("clean transaction directory", &parent, error))
                    }
                }
            }
            checkpoint()?;
        }
        for change in &plan.changes {
            let Some(new) = &change.new else {
                continue;
            };
            if change.old == change.new {
                continue;
            }
            let (namespace, name) = reference_parts(&change.reference)?;
            let mut parent = self.common_metadata.clone();
            for component in
                std::iter::once(namespace).chain(name.split('/').take(name.split('/').count() - 1))
            {
                let next = parent.join(component);
                match fs::create_dir(&next) {
                    Ok(()) => sync_directory(&parent)?,
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        require_directory(&next)?
                    }
                    Err(error) => {
                        return Err(io_error(
                            "create transaction reference directory",
                            &next,
                            error,
                        ))
                    }
                }
                parent = next;
            }
            self.atomic_write(
                &self.common_metadata.join(namespace).join(name),
                &encode_reference(new, false)?,
            )?;
            checkpoint()?;
        }
        if let Some(head) = &plan.head {
            head.apply(self, &plan.before, after, &plan.message, &mut checkpoint)?;
        }
        if after.reflog != plan.before.reflog {
            self.atomic_write(
                &self.common_metadata.join("reflog"),
                after.reflog.as_deref().ok_or("missing resulting reflog")?,
            )?;
            checkpoint()?;
        }
        Ok(())
    }

    fn clear_reference_transaction(&self) -> RepositoryResult<()> {
        fs::remove_file(self.common_metadata.join(JOURNAL)).map_err(|error| error.to_string())?;
        sync_directory(&self.common_metadata)
    }

    pub(super) fn recover_reference_transaction_on_open(&self) -> RepositoryResult<()> {
        match fs::symlink_metadata(self.common_metadata.join(JOURNAL)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.to_string()),
            Ok(_) => {
                let _lock = self.lock()?;
                Ok(())
            }
        }
    }

    pub(super) fn recover_reference_transaction(&self) -> RepositoryResult<()> {
        let path = self.common_metadata.join(JOURNAL);
        let metadata = match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(io_error("inspect reference transaction", &path, error)),
            Ok(metadata) => metadata,
        };
        if !metadata.is_file()
            || metadata.file_type().is_symlink()
            || metadata.len() > MAX_TRANSACTION_BYTES
        {
            return Err("reference transaction must be a bounded regular file".into());
        }
        let bytes = read_regular(&path)?;
        let (plan, scoped) = if let Some(body) = bytes.strip_prefix(SCOPED_JOURNAL_MAGIC) {
            let journal: ScopedReferenceJournal = crate::binary::decode(body)
                .map_err(|error| format!("invalid scoped reference transaction: {error}"))?;
            if journal.bytes()? != bytes {
                return Err("noncanonical scoped reference transaction".into());
            }
            (journal.plan, Some(journal.receipt))
        } else {
            let plan: ReferencePlan = crate::binary::decode(&bytes)
                .map_err(|error| format!("invalid reference transaction: {error}"))?;
            if plan.bytes()? != bytes {
                return Err("noncanonical reference transaction".into());
            }
            (plan, None)
        };
        if let ReferenceRecovery::Scoped(expected) = &self.reference_recovery {
            match (expected, &scoped) {
                (Some(expected), Some(receipt))
                    if crate::binary::encode(expected)?
                        == crate::binary::encode(&receipt.scope)? => {}
                _ => {
                    return Err(
                        "pending reference transaction requires recovery of its original scope"
                            .into(),
                    )
                }
            }
        }
        let result = (|| {
            let after = self.validate_reference_plan(&plan)?;
            if let Some(receipt) = &scoped {
                self.scoped_check_journal(receipt)?;
            }
            self.apply_reference_plan(&plan, &after, || Ok(()))?;
            if let Some(receipt) = &scoped {
                self.scoped_finish_from_journal(receipt)?;
            }
            self.clear_reference_transaction()
        })();
        result.map_err(|error| format!("committed reference transaction requires recovery; no later operation may proceed: {error}"))
    }
}

impl PreparedReferences<'_> {
    pub fn commit(self) -> RepositoryResult<ReferenceCommitOutcome> {
        self.commit_checked(|| Ok(()))
    }

    fn commit_checked(
        self,
        before_publish: impl FnOnce() -> RepositoryResult<()>,
    ) -> RepositoryResult<ReferenceCommitOutcome> {
        let after = self.plan.after()?;
        let mut reports: Vec<Value> = self.plan.changes.iter().map(|change| json!({"reference":change.reference,"old":change.old,"new":change.new,"updated":change.old != change.new})).collect();
        if let Some(head) = &self.plan.head {
            reports.push(head.report(&self.plan.before, &after));
        }
        if self.scoped.is_none()
            && !self.plan.head.as_ref().is_some_and(ReferenceHead::changed)
            && self
                .plan
                .changes
                .iter()
                .all(|change| change.old == change.new)
        {
            return Ok(ReferenceCommitOutcome {
                updates: reports,
                rejections: self.rejections,
            });
        }
        self.repo.check_reference_preimages(&self.plan, &after)?;
        if let Some(receipt) = &self.scoped {
            self.repo.scoped_check_journal(receipt)?;
        }
        let journal = if let Some(receipt) = &self.scoped {
            ScopedReferenceJournal {
                version: 4,
                plan: self.plan.clone(),
                receipt: receipt.clone(),
            }
            .bytes()?
        } else {
            self.plan.bytes()?
        };
        let mut passed = false;
        let result = self.repo.atomic_write_checked(
            &self.repo.common_metadata.join(JOURNAL),
            &journal,
            || {
                before_publish()?;
                passed = true;
                Ok(())
            },
        );
        if let Err(error) = result {
            return Err(if passed {
                format!("reference commit decision may be durable; inspect or retry a locked query to recover: {error}")
            } else {
                error
            });
        }
        self.repo.apply_reference_plan(&self.plan, &after, || Ok(())).and_then(|()| {
            if let Some(receipt) = &self.scoped { self.repo.scoped_finish_from_journal(receipt)?; }
            self.repo.clear_reference_transaction()
        }).map_err(|error| format!("reference transaction is committed and may be partially installed; a locked query will finish recovery: {error}"))?;
        Ok(ReferenceCommitOutcome {
            updates: reports,
            rejections: self.rejections,
        })
    }
}

impl Repository {
    pub(super) fn scoped_record_receipt_locked(
        &self,
        _lock: WriteLock,
        receipt: ScopedReceipt,
    ) -> RepositoryResult<(crate::protocol::Response, Vec<u8>)> {
        if let Some(result) = self.scoped_finished_under_writer(&receipt.scope)? {
            return Ok(result);
        }
        let result = (receipt.response.clone(), receipt.payload.clone());
        // No reference decision is being made. The writer lock has already
        // rolled forward a prior committed journal; one record rename is the
        // durable decision and does not require a full reference snapshot.
        self.scoped_finish_from_journal(&receipt)?;
        Ok(result)
    }

    pub(crate) fn scoped_record_failure(
        &self,
        gate: &ServiceGuard,
        scope: &ScopedExecution,
        mut response: crate::protocol::Response,
    ) -> RepositoryResult<(crate::protocol::Response, Vec<u8>)> {
        if gate.common_metadata != self.common_metadata {
            return Err("service guard belongs to another repository".into());
        }
        let lock = self.lock()?;
        if let Some(message) = &mut response.error {
            if message.len() > 32 * 1024 {
                crate::cli_error(&format!("scoped operation diagnostic: {message}"));
                let mut end = 32 * 1024;
                while !message.is_char_boundary(end) {
                    end -= 1;
                }
                message.truncate(end);
                message.push('…');
            }
        }
        let receipt = ScopedReceipt::failure(scope, response)?;
        self.scoped_record_receipt_locked(lock, receipt)
    }

    /// One durable decision publishes the whole leased receive batch. Hook
    /// rejection precedes installation; the hook sees a verified quarantine
    /// bundle, never an unverified object in the repository's public store.
    pub fn receive_batch_checked(
        &self,
        bytes: &[u8],
        updates: &[crate::protocol::RefUpdate],
        before_receive: impl FnOnce(&[u8]) -> RepositoryResult<()>,
    ) -> Result<(), ReceiveError> {
        self.receive_batch_checked_scoped(bytes, updates, None, None, before_receive, || Ok(()))
    }

    pub(crate) fn receive_batch_checked_scoped(
        &self,
        bytes: &[u8],
        updates: &[crate::protocol::RefUpdate],
        scope: Option<&ScopedExecution>,
        merge_operation: Option<&str>,
        before_receive: impl FnOnce(&[u8]) -> RepositoryResult<()>,
        before_commit: impl FnOnce() -> RepositoryResult<()>,
    ) -> Result<(), ReceiveError> {
        self.receive_batch_mode(
            bytes,
            updates,
            true,
            false,
            scope,
            merge_operation,
            |bundle, _| {
                before_receive(bundle)?;
                Ok(vec![None; updates.len()])
            },
            |_| before_commit(),
        )
        .map(|_| ())
    }

    /// Decode the graph once and keep individual semantic rejections separate
    /// from corruption or I/O failure. All accepted refs share one durable
    /// decision; the result remains in the original request order.
    pub fn receive_batch_selective(
        &self,
        bytes: &[u8],
        updates: &[crate::protocol::RefUpdate],
        dry_run: bool,
        check: impl FnOnce(&[u8], &[Option<String>]) -> RepositoryResult<Vec<Option<String>>>,
    ) -> Result<Vec<Option<String>>, ReceiveError> {
        self.receive_batch_selective_scoped(bytes, updates, dry_run, None, check, |_| Ok(()))
    }

    pub(crate) fn receive_batch_selective_scoped(
        &self,
        bytes: &[u8],
        updates: &[crate::protocol::RefUpdate],
        dry_run: bool,
        scope: Option<&ScopedExecution>,
        check: impl FnOnce(&[u8], &[Option<String>]) -> RepositoryResult<Vec<Option<String>>>,
        before_commit: impl FnOnce(&[Option<String>]) -> RepositoryResult<()>,
    ) -> Result<Vec<Option<String>>, ReceiveError> {
        self.receive_batch_mode(
            bytes,
            updates,
            false,
            dry_run,
            scope,
            None,
            check,
            before_commit,
        )
    }

    #[allow(clippy::too_many_arguments)] // Distinct authorization and publication hooks share one transaction.
    fn receive_batch_mode(
        &self,
        bytes: &[u8],
        updates: &[crate::protocol::RefUpdate],
        atomic: bool,
        dry_run: bool,
        scope: Option<&ScopedExecution>,
        merge_operation: Option<&str>,
        before_receive: impl FnOnce(&[u8], &[Option<String>]) -> RepositoryResult<Vec<Option<String>>>,
        before_commit: impl FnOnce(&[Option<String>]) -> RepositoryResult<()>,
    ) -> Result<Vec<Option<String>>, ReceiveError> {
        let mut publishing = false;
        let result = (|| {
            if updates.is_empty() || updates.len() > MAX_REFERENCE_EDITS {
                return Err("receive requires 1..=4096 updates".into());
            }
            let _index = self.lock_named("index.lock")?;
            let lock = self.lock()?;
            let current = self.snapshot()?;
            linked_worktrees::has_entries(&self.common_metadata)?;
            let incoming = if bytes.is_empty() {
                None
            } else {
                let incoming = if network_storage::compressed(bytes) {
                    network_storage::decode_transfer(bytes, Some(&current))?
                } else {
                    decode_bundle(bytes)?
                };
                if !incoming.manifest.shallow.is_empty() || !incoming.manifest.promised.is_empty() {
                    return Err(
                        "receive needs a complete graph; deepen or materialize missing objects"
                            .into(),
                    );
                }
                check_collisions(&current, &incoming)?;
                Some(incoming)
            };
            let mut resolved = Vec::new();
            let mut reasons = Vec::new();
            let mut names = BTreeSet::new();
            for update in updates {
                let (namespace, refs) = match update.namespace {
                    crate::protocol::RefNamespace::Branch => ("heads", &current.manifest.refs),
                    crate::protocol::RefNamespace::Tag => ("tags", &current.manifest.tags),
                };
                validate_ref_name(&update.name)?;
                let reference = format!("refs/{namespace}/{}", update.name);
                if !names.insert(reference.clone()) {
                    return Err("duplicate receive reference".into());
                }
                for id in update.expected.iter().chain(&update.new) {
                    require_id(id)?;
                }
                let old = refs.get(&update.name);
                let mut rejection = check_expected(old, update.expected.as_deref()).err();
                if namespace == "heads" {
                    if self.branch_unavailable_reason(&update.name)?.is_some() {
                        rejection = Some("cannot receive into a linked worktree branch".into());
                    }
                    if update.name == current.manifest.head
                        && (update.new.is_none()
                            || optional_file(&self.metadata.join("index"))?.is_some())
                    {
                        rejection = Some("cannot delete HEAD or receive into the checked-out branch of a tracked worktree".into());
                    }
                }
                if let Some(new) = &update.new {
                    require_id(new)?;
                    let objects = incoming.as_ref().map_or(&current.objects, |s| &s.objects);
                    if !matches!(objects.get(new), Some(Object::Commit(_))) {
                        rejection = Some(format!("incoming bundle lacks requested commit {new}"));
                    } else if let Some(old) = old {
                        if !update.force
                            && old != new
                            && (namespace == "tags" || !is_ancestor(old, new, objects)?)
                        {
                            rejection = Some(format!(
                                "refusing non-fast-forward or tag replacement: {reference}"
                            ));
                        }
                    }
                } else if old.is_none() {
                    rejection = Some(format!("cannot delete missing reference {reference}"));
                }
                if atomic {
                    if let Some(error) = rejection {
                        return Err(error);
                    }
                } else {
                    reasons.push(rejection);
                }
                resolved.push(ResolvedEdit {
                    change: ReferenceChange {
                        reference,
                        old: old.cloned(),
                        new: update.new.clone(),
                    },
                    expected: Some(update.expected.clone()),
                    requested_new: update.new.clone(),
                });
            }
            if atomic {
                reasons.resize(updates.len(), None);
            }
            let conflicts = |reasons: &mut Vec<Option<String>>| -> RepositoryResult<()> {
                let rejected: Vec<_> = reasons
                    .iter()
                    .map(|r| r.as_ref().map(|_| RejectionReason::NameConflict))
                    .collect();
                for index in conflicting_creations(&current, &resolved, &rejected)? {
                    reasons[index] = Some("refname conflict".into());
                }
                Ok(())
            };
            conflicts(&mut reasons)?;
            if atomic {
                if let Some(error) = reasons.iter().flatten().next() {
                    return Err(error.clone());
                }
            }
            let quarantine = incoming
                .as_ref()
                .map(encode_bundle)
                .transpose()?
                .unwrap_or_default();
            let hook_rejections = before_receive(&quarantine, &reasons)?;
            if hook_rejections.len() != updates.len() {
                return Err("receive validator returned an invalid result count".into());
            }
            for (reason, hook) in reasons.iter_mut().zip(hook_rejections) {
                if reason.is_none() {
                    *reason = hook;
                }
            }
            conflicts(&mut reasons)?;
            if atomic {
                if let Some(error) = reasons.iter().flatten().next() {
                    return Err(error.clone());
                }
            }
            let mut plan = ReferencePlan {
                unix_seconds: reflog_timestamp()?,
                version: 3,
                message: match merge_operation {
                    Some(id) => {
                        require_id(id)?;
                        format!("pr-merge-{id}")
                    }
                    None => if atomic { "receive-atomic" } else { "receive" }.into(),
                },
                head: None,
                changes: resolved
                    .into_iter()
                    .zip(&reasons)
                    .filter(|(_, r)| r.is_none())
                    .map(|(edit, _)| edit.change)
                    .collect(),
                before: ReferenceState {
                    refs: current.manifest.refs.clone(),
                    tags: current.manifest.tags.clone(),
                    upstreams: optional_file(&self.common_metadata.join("upstreams.bin"))?,
                    reflog: optional_file(&self.common_metadata.join("reflog"))?,
                },
            };
            plan.after()?;
            plan.bytes()?;
            if (dry_run || plan.changes.is_empty()) && scope.is_none() {
                before_commit(&reasons)?;
                return Ok(reasons);
            }
            let receipt = scope
                .map(|scope| ScopedReceipt::success(scope, updates, &reasons, dry_run))
                .transpose()?;
            if dry_run {
                plan.changes.clear();
            }
            if !dry_run && !plan.changes.is_empty() {
                if let Some(incoming) = &incoming {
                    self.install_snapshot_objects(incoming)?;
                }
            }
            self.validate_reference_plan(&plan)?;
            PreparedReferences {
                repo: self,
                _lock: lock,
                plan,
                rejections: Vec::new(),
                scoped: receipt,
            }
            .commit_checked(|| {
                before_commit(&reasons)?;
                publishing = true;
                Ok(())
            })?;
            Ok(reasons)
        })();
        receive_result(result, publishing)
    }

    /// Validate the exact receive graph and leases, then stop before installing
    /// objects or writing the reference journal. Validation hooks supplied by
    /// the caller must be read-only; notification hooks are not run here.
    pub fn check_receive_batch(
        &self,
        bytes: &[u8],
        updates: &[crate::protocol::RefUpdate],
        check: impl FnOnce(&[u8]) -> RepositoryResult<()>,
    ) -> Result<(), ReceiveError> {
        self.check_receive_batch_scoped(bytes, updates, None, check)
    }

    pub(crate) fn check_receive_batch_scoped(
        &self,
        bytes: &[u8],
        updates: &[crate::protocol::RefUpdate],
        scope: Option<&ScopedExecution>,
        check: impl FnOnce(&[u8]) -> RepositoryResult<()>,
    ) -> Result<(), ReceiveError> {
        self.receive_batch_mode(
            bytes,
            updates,
            true,
            true,
            scope,
            None,
            |quarantine, _| {
                check(quarantine)?;
                Ok(vec![None; updates.len()])
            },
            |_| Ok(()),
        )
        .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let path = std::env::temp_dir().join(unique_name("wasm-git-ref-recovery"));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn edit(kind: ReferenceEditKind, reference: &str, new: Option<&str>) -> ReferenceEdit {
        ReferenceEdit {
            kind,
            reference: reference.into(),
            new: new.map(str::to_owned),
            expected: None,
            no_deref: false,
        }
    }
    fn fixture(temp: &Temp) -> (Repository, ReferencePlan, ReferenceState) {
        let repo = Repository::init(temp.0.join("repo")).unwrap();
        let first = repo.commit(WASM_HEADER, "first").unwrap();
        let second = repo
            .commit(&[WASM_HEADER.as_slice(), &[0, 2, 0, 1]].concat(), "second")
            .unwrap();
        repo.create_branch("topic", &first).unwrap();
        repo.create_branch("nested/old", &first).unwrap();
        // A deleted branch must not leave an orphaned upstream association,
        // even when a crash occurs between config and reference publication.
        repo.atomic_write(
            &repo.common_metadata.join("upstreams.bin"),
            &encode_upstreams(&BTreeMap::from([(
                "topic".into(),
                Upstream {
                    remote: "origin".into(),
                    branch: "topic".into(),
                },
            )]))
            .unwrap(),
        )
        .unwrap();
        let prepared = repo
            .prepare_reference_edits(
                &[
                    edit(
                        ReferenceEditKind::Create,
                        "refs/heads/topic/child",
                        Some(&second),
                    ),
                    edit(ReferenceEditKind::Delete, "refs/heads/topic", None),
                    edit(
                        ReferenceEditKind::Create,
                        "refs/heads/nested",
                        Some(&second),
                    ),
                    edit(ReferenceEditKind::Delete, "refs/heads/nested/old", None),
                    edit(
                        ReferenceEditKind::Create,
                        "refs/tags/release/v1",
                        Some(&first),
                    ),
                ],
                "recover atomic batch",
            )
            .unwrap();
        let plan = prepared.plan.clone();
        let after = plan.after().unwrap();
        drop(prepared);
        (repo, plan, after)
    }
    fn persist(repo: &Repository, plan: &ReferencePlan) {
        repo.atomic_write(&repo.common_metadata.join(JOURNAL), &plan.bytes().unwrap())
            .unwrap();
    }

    #[test]
    fn restricted_recovery_checks_journal_scope_on_open_and_every_later_lock() {
        use crate::protocol::{Operation, ScopedUploadState, UploadBinding};
        let temp = Temp::new();
        let (repo, mut plan, after) = fixture(&temp);
        let unscoped = plan.clone();
        let payload = b"frozen scoped upload";
        let binding = UploadBinding::for_payload(
            Operation::Push {
                branch: "main".into(),
                expected: None,
                force: false,
            },
            payload,
        )
        .unwrap();
        let scope = ScopedExecution {
            actor: "alice".into(),
            repository: "repo".into(),
            session: "a".repeat(64),
            binding: binding.clone(),
        };
        repo.scoped_upload_slice(
            &scope.repository,
            &scope.actor,
            &scope.session,
            &binding,
            0,
            payload,
        )
        .unwrap();
        let gate = repo.service_lock(std::time::Duration::ZERO).unwrap();
        repo.scoped_upload_applying(
            &gate,
            &scope.repository,
            &scope.actor,
            &scope.session,
            &binding,
        )
        .unwrap();
        drop(gate);
        let mut wrong_actor = scope.clone();
        wrong_actor.actor = "bob".into();
        let mut wrong_repository = scope.clone();
        wrong_repository.repository = "other".into();
        let mut wrong_session = scope.clone();
        wrong_session.session = "b".repeat(64);
        let mut wrong_binding = scope.clone();
        wrong_binding.binding = UploadBinding::for_payload(
            Operation::Push {
                branch: "other".into(),
                expected: None,
                force: false,
            },
            payload,
        )
        .unwrap();
        let foreign = [wrong_actor, wrong_repository, wrong_session, wrong_binding];
        let no_scope = Repository::open_for_recovery(&repo.root, None).unwrap();
        let wrong_scopes: Vec<_> = foreign
            .iter()
            .map(|scope| Repository::open_for_recovery(&repo.root, Some(scope)).unwrap())
            .collect();
        plan.version = 3;
        plan.message = "receive-atomic".into();
        plan.changes.clear();
        let journal = ScopedReferenceJournal {
            version: 4,
            plan,
            receipt: ScopedReceipt::aborted(&scope),
        };
        repo.atomic_write(
            &repo.common_metadata.join(JOURNAL),
            &journal.bytes().unwrap(),
        )
        .unwrap();

        assert!(no_scope.lock().is_err());
        assert!(Repository::open_for_recovery(&repo.root, None).is_err());
        for (expected, reopened) in foreign.iter().zip(&wrong_scopes) {
            assert!(reopened.lock().is_err());
            assert!(Repository::open_for_recovery(&repo.root, Some(expected)).is_err());
        }
        assert!(matches!(
            repo.scoped_record(&scope.session).unwrap().unwrap().state,
            ScopedUploadState::ApplyingV4 { .. }
        ));
        assert!(repo.common_metadata.join(JOURNAL).exists());
        let recovered = Repository::open_for_recovery(&repo.root, Some(&scope)).unwrap();
        assert!(matches!(
            recovered
                .scoped_record(&scope.session)
                .unwrap()
                .unwrap()
                .state,
            ScopedUploadState::Aborted { .. }
        ));

        persist(&repo, &unscoped);
        assert!(no_scope.lock().is_err());
        assert!(recovered.lock().is_err());
        assert!(Repository::open_for_recovery(&repo.root, Some(&scope)).is_err());
        let ordinary = Repository::open(&repo.root).unwrap();
        assert_eq!(ordinary.snapshot().unwrap().manifest.refs, after.refs);
    }

    #[test]
    fn scoped_receipt_recovers_every_commit_and_receipt_boundary() {
        use crate::protocol::{
            BatchPublication, Operation, RefNamespace, RefUpdate, ScopedUploadState, UploadBinding,
        };
        for stop in 0..=5 {
            let temp = Temp::new();
            let (repo, mut plan, _) = fixture(&temp);
            plan.version = 3;
            plan.message = "receive-atomic".into();
            let updates: Vec<_> = plan
                .changes
                .iter()
                .map(|change| {
                    let (namespace, name) =
                        if let Some(name) = change.reference.strip_prefix("refs/heads/") {
                            (RefNamespace::Branch, name)
                        } else {
                            (
                                RefNamespace::Tag,
                                change.reference.strip_prefix("refs/tags/").unwrap(),
                            )
                        };
                    RefUpdate {
                        namespace,
                        name: name.into(),
                        expected: change.old.clone(),
                        new: change.new.clone(),
                        force: false,
                    }
                })
                .collect();
            let payload = crate::binary::encode(&BatchPublication {
                updates: updates.clone(),
                bundle: Vec::new(),
            })
            .unwrap();
            let binding = UploadBinding::for_payload(Operation::PublishBatch {}, &payload).unwrap();
            let session = "7".repeat(64);
            let scope = ScopedExecution {
                actor: "alice".into(),
                repository: "repo".into(),
                session: session.clone(),
                binding: binding.clone(),
            };
            #[cfg(feature = "server")]
            let install_policy = |generation: u64, digit: &str, alice: bool| {
                let grant = serde_json::json!({"repository":"repo","read":true,"write":["refs/heads/*","refs/tags/*"],"force":true,"create":false});
                let policy = serde_json::json!({"version":3,"principals":[
                    {"name":"alice","token_sha256":null,"grants":if alice { vec![grant.clone()] } else { vec![] }},
                    {"name":"bob","token_sha256":null,"grants":[grant]}
                ]});
                let request = serde_json::json!({"version":1,"operation_id":digit.repeat(64),"expected_generation":generation,"policy":policy});
                let input = temp.0.join("policy-request.json");
                fs::write(&input, serde_json::to_vec(&request).unwrap()).unwrap();
                crate::server::run(&[
                    "server".into(),
                    "policy-set".into(),
                    temp.0.to_str().unwrap().into(),
                    input.to_str().unwrap().into(),
                ])
                .unwrap();
            };
            #[cfg(feature = "server")]
            install_policy(0, "a", true);
            repo.scoped_upload_slice(
                &scope.repository,
                &scope.actor,
                &session,
                &binding,
                0,
                &payload,
            )
            .unwrap();
            let gate = repo.service_lock(std::time::Duration::ZERO).unwrap();
            repo.scoped_upload_applying(&gate, &scope.repository, &scope.actor, &session, &binding)
                .unwrap();
            drop(gate);
            let receipt =
                ScopedReceipt::success(&scope, &updates, &vec![None; updates.len()], false)
                    .unwrap();
            let journal = ScopedReferenceJournal {
                version: 4,
                plan: plan.clone(),
                receipt: receipt.clone(),
            };
            let after = plan.after().unwrap();
            if stop > 0 {
                let _writer = repo.lock_named("write.lock").unwrap();
                repo.atomic_write(
                    &repo.common_metadata.join(JOURNAL),
                    &journal.bytes().unwrap(),
                )
                .unwrap();
                if stop == 1 {
                    // A committed old journal must remain recoverable while
                    // the old single-file ledger is first migrated.
                    let record = repo.scoped_record(&session).unwrap().unwrap();
                    let old = super::super::scoped_transfer_storage::ScopedLedger {
                        version: 3,
                        records: BTreeMap::from([(session.clone(), record)]),
                    };
                    repo.atomic_write(
                        &repo.common_metadata.join("scoped-uploads.bin"),
                        &crate::binary::encode(&old).unwrap(),
                    )
                    .unwrap();
                }
                if stop == 2 {
                    let mut writes = 0;
                    assert!(repo
                        .apply_reference_plan(&plan, &after, || {
                            writes += 1;
                            if writes == 1 {
                                Err("power loss".into())
                            } else {
                                Ok(())
                            }
                        })
                        .is_err());
                }
                if stop >= 3 {
                    repo.apply_reference_plan(&plan, &after, || Ok(())).unwrap();
                }
                if stop >= 4 {
                    repo.scoped_finish_from_journal(&receipt).unwrap();
                }
                if stop >= 5 {
                    repo.clear_reference_transaction().unwrap();
                }
            }
            #[cfg(feature = "server")]
            {
                install_policy(1, "b", false);
                let request = |operation| crate::protocol::Request {
                    version: 1,
                    repository: scope.repository.clone(),
                    operation,
                };
                // A different authorized actor opens the repository after the
                // fence. Only an existing journal may be rolled forward.
                crate::server::test_authorized_process(
                    &temp.0,
                    "bob",
                    request(Operation::Advertise {}),
                    &[],
                )
                .unwrap();
                assert!(crate::server::test_authorized_process(
                    &temp.0,
                    "alice",
                    request(Operation::ApplyScopedUpload {
                        session: session.clone(),
                        binding: binding.clone()
                    }),
                    &[]
                )
                .is_err());
                assert!(crate::server::test_authorized_process(
                    &temp.0,
                    "bob",
                    request(Operation::QueryScopedUpload {
                        session: session.clone(),
                        binding: binding.clone()
                    }),
                    &[]
                )
                .is_err());
                install_policy(2, "c", true);
                let (response, bytes) = crate::server::test_authorized_process(
                    &temp.0,
                    "alice",
                    request(Operation::QueryScopedUpload {
                        session: session.clone(),
                        binding: binding.clone(),
                    }),
                    &[],
                )
                .unwrap();
                assert!(response.ok);
                let checked: crate::protocol::ScopedUploadStatus =
                    crate::binary::decode(&bytes).unwrap();
                if stop == 0 {
                    assert!(matches!(
                        checked.state,
                        Some(ScopedUploadState::Aborted { .. })
                    ));
                } else {
                    assert!(matches!(
                        checked.state,
                        Some(ScopedUploadState::FinishedV4 { .. })
                    ));
                }
            }
            let reopened = Repository::open(&repo.root).unwrap();
            let gate = reopened.service_lock(std::time::Duration::ZERO).unwrap();
            let status = reopened
                .scoped_upload_status(&gate, &scope.repository, &scope.actor, &session, &binding)
                .unwrap();
            if stop == 0 {
                assert!(matches!(
                    status.state,
                    Some(ScopedUploadState::Aborted { .. })
                ));
                assert_eq!(reopened.snapshot().unwrap().manifest.refs, plan.before.refs);
            } else {
                assert!(
                    matches!(status.state, Some(ScopedUploadState::FinishedV4 { receipt }) if receipt.response.ok)
                );
                let snapshot = reopened.snapshot().unwrap();
                assert_eq!(snapshot.manifest.refs, after.refs);
                assert_eq!(snapshot.manifest.tags, after.tags);
                assert!(!reopened.common_metadata.join(JOURNAL).exists());
            }
        }
    }

    #[test]
    fn old_near_full_ledger_recovers_committed_receipt_growth() {
        use super::super::scoped_transfer_storage::{ScopedLedger, ScopedRecord};
        use crate::protocol::{
            BatchPublication, Operation, RefNamespace, RefUpdate, Response, ScopedUploadState,
            UploadBinding,
        };

        let temp = Temp::new();
        let (repo, mut plan, _) = fixture(&temp);
        let change = plan.changes.first().unwrap().clone();
        let (namespace, name) = if let Some(name) = change.reference.strip_prefix("refs/heads/") {
            (RefNamespace::Branch, name)
        } else {
            (
                RefNamespace::Tag,
                change.reference.strip_prefix("refs/tags/").unwrap(),
            )
        };
        let update = RefUpdate {
            namespace,
            name: name.into(),
            expected: change.old,
            new: change.new,
            force: false,
        };
        let payload = crate::binary::encode(&crate::protocol::OptionsPublication {
            publication: BatchPublication {
                updates: vec![update.clone()],
                bundle: Vec::new(),
            },
            options: Vec::new(),
        })
        .unwrap();
        let binding =
            UploadBinding::for_payload(Operation::PublishPartial { dry_run: false }, &payload)
                .unwrap();
        let session = "7".repeat(64);
        let scope = ScopedExecution {
            actor: "alice".into(),
            repository: "repo".into(),
            session: session.clone(),
            binding: binding.clone(),
        };
        let receipt =
            ScopedReceipt::success(&scope, &[update], &[Some("r".repeat(65_536))], false).unwrap();
        let applying = ScopedRecord {
            actor: scope.actor.clone(),
            binding: binding.clone(),
            state: ScopedUploadState::ApplyingV4 {
                repository: scope.repository.clone(),
            },
            repository: Some(scope.repository.clone()),
        };
        let previous = "8".repeat(64);
        let previous_record = ScopedRecord {
            actor: scope.actor.clone(),
            binding,
            state: ScopedUploadState::Finished {
                response: Response {
                    version: 1,
                    ok: true,
                    publication_unknown: false,
                    error: None,
                    state: None,
                    tip: None,
                },
                payload: vec![0x5a; MAX_TRANSACTION_BYTES as usize - 8192],
            },
            repository: Some(scope.repository.clone()),
        };
        let before_record = crate::binary::encode(&applying).unwrap().len();
        let mut finished = applying.clone();
        finished.state = ScopedUploadState::FinishedV4 {
            receipt: Box::new(receipt.clone()),
        };
        let after_record = crate::binary::encode(&finished).unwrap().len();
        let old = ScopedLedger {
            version: 3,
            records: BTreeMap::from([
                (session.clone(), applying),
                (previous.clone(), previous_record),
            ]),
        };
        let old_bytes = crate::binary::encode(&old).unwrap();
        assert!(old_bytes.len() < MAX_TRANSACTION_BYTES as usize);
        assert!(old_bytes.len() - before_record + after_record > MAX_TRANSACTION_BYTES as usize);
        repo.atomic_write(&repo.common_metadata.join("scoped-uploads.bin"), &old_bytes)
            .unwrap();
        drop(old_bytes);
        drop(old);
        plan.version = 3;
        plan.message = "receive-atomic".into();
        plan.changes.clear();
        let journal = ScopedReferenceJournal {
            version: 4,
            plan,
            receipt,
        };
        repo.atomic_write(
            &repo.common_metadata.join(JOURNAL),
            &journal.bytes().unwrap(),
        )
        .unwrap();
        let reopened = Repository::open(&repo.root).unwrap();
        assert!(matches!(
            reopened.scoped_record(&session).unwrap().unwrap().state,
            ScopedUploadState::FinishedV4 { .. }
        ));
        assert!(
            matches!(reopened.scoped_record(&previous).unwrap().unwrap().state,
            ScopedUploadState::Finished { payload, .. } if payload.len() == MAX_TRANSACTION_BYTES as usize - 8192)
        );
        assert!(!reopened.common_metadata.join(JOURNAL).exists());
    }

    #[test]
    fn scoped_recovery_refuses_foreign_identity_before_installing_refs() {
        use crate::protocol::{
            BatchPublication, Operation, RefNamespace, RefUpdate, UploadBinding,
        };
        let temp = Temp::new();
        let (repo, mut plan, _) = fixture(&temp);
        plan.version = 3;
        plan.message = "receive-atomic".into();
        let updates: Vec<_> = plan
            .changes
            .iter()
            .map(|change| {
                let (namespace, name) =
                    if let Some(name) = change.reference.strip_prefix("refs/heads/") {
                        (RefNamespace::Branch, name)
                    } else {
                        (
                            RefNamespace::Tag,
                            change.reference.strip_prefix("refs/tags/").unwrap(),
                        )
                    };
                RefUpdate {
                    namespace,
                    name: name.into(),
                    expected: change.old.clone(),
                    new: change.new.clone(),
                    force: false,
                }
            })
            .collect();
        let payload = crate::binary::encode(&BatchPublication {
            updates: updates.clone(),
            bundle: Vec::new(),
        })
        .unwrap();
        let binding = UploadBinding::for_payload(Operation::PublishBatch {}, &payload).unwrap();
        let session = "8".repeat(64);
        repo.scoped_upload_slice("project", "alice", &session, &binding, 0, &payload)
            .unwrap();
        let gate = repo.service_lock(std::time::Duration::ZERO).unwrap();
        repo.scoped_upload_applying(&gate, "project", "alice", &session, &binding)
            .unwrap();
        drop(gate);
        let scope = ScopedExecution {
            actor: "bob".into(),
            repository: "project".into(),
            session,
            binding,
        };
        let receipt =
            ScopedReceipt::success(&scope, &updates, &vec![None; updates.len()], false).unwrap();
        let journal = ScopedReferenceJournal {
            version: 4,
            plan: plan.clone(),
            receipt,
        };
        repo.atomic_write(
            &repo.common_metadata.join(JOURNAL),
            &journal.bytes().unwrap(),
        )
        .unwrap();
        assert!(Repository::open(&repo.root).is_err());
        assert_eq!(
            repo.read_named_refs("refs", false).unwrap(),
            plan.before.refs
        );
        assert_eq!(
            repo.read_named_refs("tags", true).unwrap(),
            plan.before.tags
        );
    }

    #[test]
    fn bare_receive_recovers_each_durable_publication_prefix_including_head() {
        for stop in 0..=3 {
            let temp = Temp::new();
            let (repo, mut plan, _) = fixture(&temp);
            let old = plan.before.refs["main"].clone();
            let new = plan.before.refs["topic"].clone();
            plan.version = 3;
            plan.message = "receive-atomic".into();
            plan.changes = vec![
                ReferenceChange {
                    reference: "refs/heads/main".into(),
                    old: Some(old),
                    new: Some(new.clone()),
                },
                ReferenceChange {
                    reference: "refs/tags/received".into(),
                    old: None,
                    new: Some(new.clone()),
                },
            ];
            let after = repo.validate_reference_plan(&plan).unwrap();
            persist(&repo, &plan);
            if stop > 0 {
                let mut writes = 0;
                let interrupted = repo.apply_reference_plan(&plan, &after, || {
                    writes += 1;
                    if writes == stop {
                        Err("power loss".into())
                    } else {
                        Ok(())
                    }
                });
                assert!(interrupted.is_err(), "missing receive checkpoint {stop}");
            }
            let reopened = Repository::open(&repo.root).unwrap();
            assert_eq!(reopened.state().unwrap().tip(), Some(&new));
            assert_eq!(reopened.tags().unwrap().get("received"), Some(&new));
            let log = reopened.reflog().unwrap();
            persist(&repo, &plan);
            reopened.state().unwrap();
            assert_eq!(reopened.reflog().unwrap(), log);
            reopened.fsck().unwrap();
        }
    }

    #[test]
    fn every_write_prefix_recovers_before_queries_and_records_each_change_once() {
        // Config, two deletions, three writes, and the final shared reflog.
        for stop in 0..=7 {
            let temp = Temp::new();
            let (repo, plan, after) = fixture(&temp);
            persist(&repo, &plan);
            if stop > 0 {
                let mut writes = 0;
                let result = repo.apply_reference_plan(&plan, &after, || {
                    writes += 1;
                    if writes == stop {
                        Err("injected interruption".into())
                    } else {
                        Ok(())
                    }
                });
                assert!(result.is_err(), "missing write prefix {stop}");
            }
            // A normal reader takes the shared lock and must finish recovery.
            let refs = repo.branches().unwrap();
            assert_eq!(refs, after.refs);
            assert_eq!(repo.read_named_refs("tags", true).unwrap(), after.tags);
            assert_eq!(
                optional_file(&repo.common_metadata.join("upstreams.bin")).unwrap(),
                after.upstreams
            );
            assert_eq!(
                optional_file(&repo.common_metadata.join("reflog")).unwrap(),
                after.reflog
            );
            assert!(!repo.common_metadata.join(JOURNAL).exists());
            let before_count = decode_reflog(plan.before.reflog.as_deref().unwrap())
                .unwrap()
                .len();
            assert_eq!(
                repo.read_reflog().unwrap().len(),
                before_count + plan.changes.len()
            );
            // Recreating the same durable decision after full publication is
            // idempotent and cannot append the generation a second time.
            persist(&repo, &plan);
            repo.branches().unwrap();
            assert_eq!(
                optional_file(&repo.common_metadata.join("reflog")).unwrap(),
                after.reflog
            );
        }
    }

    #[test]
    fn later_third_images_are_rejected_before_any_recovery_write() {
        for target in ["ref", "reflog", "upstreams", "unrelated"] {
            let temp = Temp::new();
            let (repo, plan, after) = fixture(&temp);
            persist(&repo, &plan);
            let second = plan.before.refs["main"].clone();
            let path = match target {
                "ref" => repo.common_metadata.join("refs/topic"),
                "reflog" => repo.common_metadata.join("reflog"),
                "upstreams" => repo.common_metadata.join("upstreams.bin"),
                _ => repo.common_metadata.join("refs/later"),
            };
            let bytes = match target {
                "reflog" => b"later log bytes".to_vec(),
                "upstreams" => b"later config bytes".to_vec(),
                _ => encode_reference(&second, false).unwrap(),
            };
            fs::write(&path, &bytes).unwrap();
            assert!(repo.branches().is_err());
            assert_eq!(fs::read(&path).unwrap(), bytes);
            assert!(!repo.common_metadata.join("refs/topic/child").exists());
            assert!(!repo.common_metadata.join("tags/release/v1").exists());
            assert_eq!(
                fs::read(repo.common_metadata.join(JOURNAL)).unwrap(),
                plan.bytes().unwrap()
            );
            assert!(repo.check_reference_preimages(&plan, &after).is_err());
        }
    }

    #[test]
    fn malformed_duplicate_and_missing_object_decisions_fail_closed() {
        for mutation in ["duplicate", "old", "target", "noncanonical", "object"] {
            let temp = Temp::new();
            let (repo, mut plan, _) = fixture(&temp);
            match mutation {
                "duplicate" => plan.changes.push(plan.changes[0].clone()),
                "old" => plan.changes[0].old = Some(plan.before.refs["main"].clone()),
                "target" => plan.changes[0].new = Some("f".repeat(64)),
                "object" => {
                    fs::write(
                        repo.common_metadata
                            .join("objects")
                            .join(&plan.before.refs["main"]),
                        b"corrupt object",
                    )
                    .unwrap();
                }
                _ => {}
            }
            let mut bytes = crate::binary::encode(&plan).unwrap();
            if mutation == "noncanonical" {
                bytes.push(b'\n');
            }
            repo.atomic_write(&repo.common_metadata.join(JOURNAL), &bytes)
                .unwrap();
            let refs = repo.read_refs().unwrap();
            let log = optional_file(&repo.common_metadata.join("reflog")).unwrap();
            assert!(repo.branches().is_err(), "{mutation}");
            assert_eq!(repo.read_refs().unwrap(), refs);
            assert_eq!(
                optional_file(&repo.common_metadata.join("reflog")).unwrap(),
                log
            );
            assert!(repo.common_metadata.join(JOURNAL).exists());
        }
    }

    #[test]
    fn unprepared_and_aborted_guards_have_no_durable_decision() {
        let temp = Temp::new();
        let (repo, plan, _) = fixture(&temp);
        let prepared = repo
            .prepare_reference_edits(
                &[edit(
                    ReferenceEditKind::Create,
                    "refs/tags/uncommitted",
                    Some(&plan.before.refs["main"]),
                )],
                "abort me",
            )
            .unwrap();
        assert!(repo.lock_named("write.lock").is_err());
        assert!(!repo.common_metadata.join(JOURNAL).exists());
        drop(prepared);
        assert!(repo.lock_named("write.lock").is_ok());
        assert!(!repo
            .read_named_refs("tags", true)
            .unwrap()
            .contains_key("uncommitted"));
    }

    #[test]
    fn interrupted_partial_batch_recovers_only_the_frozen_accepted_subset() {
        // Upstream cleanup, one deletion, two writes, and the shared log.
        for stop in 0..=5 {
            let temp = Temp::new();
            let (repo, original, _) = fixture(&temp);
            let first = &original.before.refs["topic"];
            let second = &original.before.refs["main"];
            let mut missing = edit(ReferenceEditKind::Update, "refs/heads/missing", Some(first));
            missing.expected = Some(ReferenceExpectation::Oid(second.clone()));
            let prepared = repo
                .prepare_reference_batch(
                    &[
                        edit(ReferenceEditKind::Delete, "refs/heads/topic", None),
                        edit(
                            ReferenceEditKind::Create,
                            "refs/heads/topic/child",
                            Some(second),
                        ),
                        edit(
                            ReferenceEditKind::Create,
                            "refs/tags/release/partial",
                            Some(first),
                        ),
                        edit(ReferenceEditKind::Update, "refs/heads/main", Some(first)),
                        missing,
                    ],
                    "recover partial batch",
                    true,
                )
                .unwrap();
            assert_eq!(prepared.rejections.len(), 2);
            assert_eq!(prepared.plan.changes.len(), 3);
            let plan = prepared.plan.clone();
            let after = plan.after().unwrap();
            drop(prepared);
            persist(&repo, &plan);
            if stop > 0 {
                let mut count = 0;
                assert!(repo
                    .apply_reference_plan(&plan, &after, || {
                        count += 1;
                        if count == stop {
                            Err("injected interrupted partial publication".into())
                        } else {
                            Ok(())
                        }
                    })
                    .is_err());
            }
            assert_eq!(repo.branches().unwrap(), after.refs);
            assert_eq!(repo.read_named_refs("tags", true).unwrap(), after.tags);
            assert_eq!(repo.read_refs().unwrap().get("main"), Some(second));
            assert!(!repo.read_refs().unwrap().contains_key("missing"));
            let before = decode_reflog(plan.before.reflog.as_deref().unwrap()).unwrap();
            let log = repo.read_reflog().unwrap();
            assert_eq!(log.len(), before.len() + 3);
            assert!(log[before.len()..].iter().all(|entry| !matches!(
                entry.reference.as_str(),
                "refs/heads/main" | "refs/heads/missing"
            )));
            persist(&repo, &plan);
            repo.branches().unwrap();
            assert_eq!(repo.read_reflog().unwrap(), log);
        }
    }

    fn head_fixture(
        temp: &Temp,
        linked: bool,
    ) -> (
        Repository,
        Repository,
        Repository,
        ReferencePlan,
        ReferenceState,
    ) {
        let primary = Repository::init(temp.0.join("primary")).unwrap();
        let first = primary.commit(WASM_HEADER, "head first").unwrap();
        let second = primary
            .commit(
                &[WASM_HEADER.as_slice(), &[0, 2, 0, 1]].concat(),
                "head second",
            )
            .unwrap();
        primary.create_branch("peer", &first).unwrap();
        primary.create_branch("retired", &first).unwrap();
        primary
            .atomic_write(
                &primary.common_metadata.join("upstreams.bin"),
                &encode_upstreams(&BTreeMap::from([(
                    "retired".into(),
                    Upstream {
                        remote: "origin".into(),
                        branch: "retired".into(),
                    },
                )]))
                .unwrap(),
            )
            .unwrap();
        primary
            .add_linked_worktree(&temp.0.join("peer"), "peer", None, Some("a.wasm"))
            .unwrap();
        let peer = Repository::open(temp.0.join("peer")).unwrap();
        let origin = Repository::open(if linked { &peer.root } else { &primary.root }).unwrap();
        let mut head = edit(
            ReferenceEditKind::SymrefUpdate,
            "HEAD",
            Some("refs/heads/reviewed"),
        );
        head.no_deref = true;
        head.expected = Some(ReferenceExpectation::Target(format!(
            "refs/heads/{}",
            origin.current_branch().unwrap()
        )));
        let prepared = origin
            .prepare_reference_edits(
                &[
                    edit(ReferenceEditKind::Delete, "refs/heads/retired", None),
                    edit(
                        ReferenceEditKind::Create,
                        "refs/heads/reviewed",
                        Some(&second),
                    ),
                    edit(ReferenceEditKind::Create, "refs/tags/release", Some(&first)),
                    head,
                ],
                "recover HEAD batch",
            )
            .unwrap();
        let plan = prepared.plan.clone();
        let after = plan.after().unwrap();
        drop(prepared);
        (primary, peer, origin, plan, after)
    }

    #[test]
    fn every_head_publication_prefix_reopens_and_recovers_from_either_worktree() {
        for linked in [false, true] {
            for open_origin in [false, true] {
                let writes = if linked { 8 } else { 7 };
                for stop in 0..=writes {
                    let temp = Temp::new();
                    let (primary, peer, origin, plan, after) = head_fixture(&temp, linked);
                    assert_eq!(plan.version, 2);
                    let head = plan.head.as_ref().unwrap();
                    let other = if linked { &primary } else { &peer };
                    let other_log = optional_file(&other.metadata.join("head-reflog.bin")).unwrap();
                    let work = optional_file(&origin.root.join("a.wasm")).unwrap();
                    let index = optional_file(&origin.metadata.join("index")).unwrap();
                    persist(&primary, &plan);
                    if stop > 0 {
                        let mut count = 0;
                        assert!(origin
                            .apply_reference_plan(&plan, &after, || {
                                count += 1;
                                if count == stop {
                                    Err("injected HEAD publication interruption".into())
                                } else {
                                    Ok(())
                                }
                            })
                            .is_err());
                    }
                    let entry = if open_origin {
                        &origin.root
                    } else {
                        &other.root
                    };
                    Repository::open(entry).unwrap().state().unwrap();
                    let recovered = Repository::open(&origin.root).unwrap();
                    assert_eq!(recovered.current_branch().unwrap(), "reviewed");
                    assert_eq!(primary.read_refs().unwrap(), after.refs);
                    assert_eq!(primary.read_named_refs("tags", true).unwrap(), after.tags);
                    assert_eq!(
                        optional_file(&primary.common_metadata.join("reflog")).unwrap(),
                        after.reflog
                    );
                    assert_eq!(
                        optional_file(&primary.common_metadata.join("upstreams.bin")).unwrap(),
                        after.upstreams
                    );
                    let old =
                        head_storage::decode_head_reflog(head.head_reflog.as_deref()).unwrap();
                    let events = recovered.read_head_reflog().unwrap();
                    assert_eq!(events.len(), old.len() + 1);
                    assert_eq!(events.last().unwrap().operation, "recover HEAD batch");
                    assert_eq!(
                        optional_file(&other.metadata.join("head-reflog.bin")).unwrap(),
                        other_log
                    );
                    assert_eq!(optional_file(&origin.root.join("a.wasm")).unwrap(), work);
                    assert_eq!(
                        optional_file(&origin.metadata.join("index")).unwrap(),
                        index
                    );
                    assert!(!primary.common_metadata.join(JOURNAL).exists());
                    recovered.validate_registered_head().unwrap();
                    Repository::open(&primary.root).unwrap().state().unwrap();
                    Repository::open(&peer.root).unwrap().state().unwrap();
                    persist(&primary, &plan);
                    Repository::open(&other.root).unwrap();
                    assert_eq!(recovered.read_head_reflog().unwrap(), events);
                    assert_eq!(
                        optional_file(&primary.common_metadata.join("reflog")).unwrap(),
                        after.reflog
                    );
                }
            }
        }
    }

    #[test]
    fn detached_and_symbolic_manifest_transitions_recover_each_publication_prefix() {
        for linked in [false, true] {
            for attach in [false, true] {
                for stop in 0..=if linked { 5 } else { 4 } {
                    let temp = Temp::new();
                    let (primary, _peer, origin, original, _) = head_fixture(&temp, linked);
                    let selected = original.before.refs["main"].clone();
                    let original_branch = origin.current_branch().unwrap();
                    if attach {
                        origin
                            .update_reference(
                                "HEAD",
                                Some(&selected),
                                None,
                                "prepare detached fixture",
                                true,
                            )
                            .unwrap();
                    }
                    let mut change = if attach {
                        let mut change = edit(
                            ReferenceEditKind::SymrefUpdate,
                            "HEAD",
                            Some(&format!("refs/heads/{original_branch}")),
                        );
                        change.expected = Some(ReferenceExpectation::Oid(selected.clone()));
                        change
                    } else {
                        let mut change = edit(ReferenceEditKind::Update, "HEAD", Some(&selected));
                        change.expected = Some(ReferenceExpectation::Oid(
                            origin.state().unwrap().tip().unwrap().clone(),
                        ));
                        change
                    };
                    change.no_deref = true;
                    let prepared = origin
                        .prepare_reference_edits(
                            &[
                                edit(
                                    ReferenceEditKind::Create,
                                    "refs/tags/format-transition",
                                    Some(&selected),
                                ),
                                change,
                            ],
                            "recover HEAD format transition",
                        )
                        .unwrap();
                    let plan = prepared.plan.clone();
                    let after = plan.after().unwrap();
                    drop(prepared);
                    persist(&primary, &plan);
                    if stop > 0 {
                        let mut count = 0;
                        assert!(origin
                            .apply_reference_plan(&plan, &after, || {
                                count += 1;
                                if count == stop {
                                    Err("injected HEAD format interruption".into())
                                } else {
                                    Ok(())
                                }
                            })
                            .is_err());
                    }
                    let recovered = Repository::open(&origin.root).unwrap();
                    let state = recovered.state().unwrap();
                    assert_eq!(state.detached(), !attach);
                    assert_eq!(
                        state.head,
                        if attach {
                            original_branch.clone()
                        } else {
                            selected.clone()
                        }
                    );
                    assert_eq!(
                        optional_file(&primary.common_metadata.join("reflog")).unwrap(),
                        after.reflog
                    );
                    let events = recovered.read_head_reflog().unwrap();
                    persist(&primary, &plan);
                    Repository::open(&primary.root).unwrap();
                    assert_eq!(recovered.read_head_reflog().unwrap(), events);
                }
            }
        }
    }

    #[test]
    fn third_head_registry_log_or_marker_images_block_recovery_before_ref_writes() {
        for damage in ["head", "head-log", "registry", "ref", "marker"] {
            let temp = Temp::new();
            let (primary, _peer, origin, plan, _) = head_fixture(&temp, true);
            let head = plan.head.as_ref().unwrap();
            persist(&primary, &plan);
            let path = match damage {
                "head" => origin.metadata.join("HEAD"),
                "head-log" => origin.metadata.join("head-reflog.bin"),
                "registry" => primary.common_metadata.join("worktrees.bin"),
                "marker" => origin.metadata.join("worktree-id"),
                _ => primary.common_metadata.join("refs/later"),
            };
            let bytes = match damage {
                "head" | "ref" => encode_reference(&plan.before.refs["main"], false).unwrap(),
                "head-log" => b"later HEAD log bytes".to_vec(),
                "marker" => encode_reference(&"f".repeat(64), true).unwrap(),
                _ => {
                    let mut bytes = head.worktrees.as_ref().unwrap().clone();
                    bytes.push(0);
                    bytes
                }
            };
            fs::write(&path, &bytes).unwrap();
            if damage == "registry" {
                assert!(linked_worktrees::has_entries(&primary.common_metadata).is_err());
            }
            assert!(Repository::open(&primary.root).is_err(), "{damage}");
            assert_eq!(fs::read(&path).unwrap(), bytes);
            assert!(!primary.common_metadata.join("refs/reviewed").exists());
            assert!(primary.common_metadata.join("refs/retired").is_file());
            assert_eq!(
                optional_file(&primary.common_metadata.join("reflog")).unwrap(),
                plan.before.reflog
            );
            assert_eq!(
                optional_file(&primary.common_metadata.join("upstreams.bin")).unwrap(),
                plan.before.upstreams
            );
            assert_eq!(
                fs::read(primary.common_metadata.join(JOURNAL)).unwrap(),
                plan.bytes().unwrap()
            );
            assert!(primary.lock_named("write.lock").is_ok());
        }
    }

    #[test]
    fn legacy_writer_lock_is_preserved_until_controlled_removal_before_head_recovery() {
        let temp = Temp::new();
        let (primary, peer, origin, plan, _) = head_fixture(&temp, true);
        persist(&primary, &plan);
        let lock = primary.common_metadata.join("write.lock");
        fs::write(&lock, b"crashed writer marker\n").unwrap();
        assert!(Repository::open(&peer.root).is_err());
        assert_eq!(fs::read(&lock).unwrap(), b"crashed writer marker\n");
        assert_eq!(
            origin.current_branch().unwrap(),
            plan.head.as_ref().unwrap().before
        );
        fs::remove_file(lock).unwrap();
        Repository::open(&peer.root).unwrap();
        assert_eq!(origin.current_branch().unwrap(), "reviewed");
    }

    #[test]
    fn binary_ref_journals_recover_and_invalid_head_versions_or_origins_fail_closed() {
        let temp = Temp::new();
        let (repo, legacy, after) = fixture(&temp);
        assert_eq!(legacy.version, 1);
        let decoded: ReferencePlan = crate::binary::decode(&legacy.bytes().unwrap()).unwrap();
        assert!(decoded.head.is_none());
        persist(&repo, &legacy);
        Repository::open(&repo.root).unwrap();
        assert_eq!(repo.read_refs().unwrap(), after.refs);
        for damage in ["version", "origin", "unknown-field"] {
            let temp = Temp::new();
            let (primary, _peer, _origin, mut plan, _) = head_fixture(&temp, true);
            if damage == "version" {
                plan.version = 1;
            } else if damage == "origin" {
                plan.head.as_mut().unwrap().worktree = Some("f".repeat(64));
            }
            let mut bytes = crate::binary::encode(&plan).unwrap();
            if damage == "unknown-field" {
                bytes.push(0);
            }
            primary
                .atomic_write(&primary.common_metadata.join(JOURNAL), &bytes)
                .unwrap();
            assert!(Repository::open(&primary.root).is_err(), "{damage}");
            assert_eq!(primary.read_refs().unwrap(), plan.before.refs);
            assert_eq!(
                optional_file(&primary.common_metadata.join("reflog")).unwrap(),
                plan.before.reflog
            );
        }
    }
}
