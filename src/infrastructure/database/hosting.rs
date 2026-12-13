//! Holder-owned hosting state and immutable decisions. The caller serializes
//! policy changes with HTTP and SSH through the existing root authorization gate.
use super::*;
use crate::protocol::{
    HostingChange, HostingDelegations, HostingReply, HostingRequest, HostingRule, HostingSettings,
};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use std::collections::BTreeSet;

fn db_error(error: rusqlite::Error) -> String {
    format!("hosting database: {error}")
}
fn path(root: &Path) -> PathBuf {
    root.join(".wasm-git-hosting.sqlite3")
}
fn open(root: &Path, writing: bool) -> Result<Option<Connection>, String> {
    let file = path(root);
    if !file.try_exists().map_err(|e| e.to_string())? {
        if !writing {
            return Ok(None);
        }
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options
            .open(&file)
            .map_err(|e| e.to_string())?
            .sync_all()
            .map_err(|e| e.to_string())?;
        crate::output::sync_directory(root)?;
    }
    let flags = if writing {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    } else {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    };
    let conn = Connection::open_with_flags(
        real_path(&file, false)?,
        flags | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(db_error)?;
    conn.execute_batch("PRAGMA trusted_schema=OFF;")
        .map_err(db_error)?;
    if writing {
        conn.execute_batch("PRAGMA synchronous=FULL;
          BEGIN IMMEDIATE;
          CREATE TABLE IF NOT EXISTS repository_settings(repository TEXT PRIMARY KEY, value BLOB NOT NULL);
          CREATE TABLE IF NOT EXISTS repository_delegation(repository TEXT PRIMARY KEY, value BLOB NOT NULL);
          CREATE TABLE IF NOT EXISTS repository_check_cutoff(
            repository TEXT NOT NULL, reference TEXT NOT NULL,
            sequence INTEGER NOT NULL CHECK(sequence BETWEEN 1 AND 9007199254740991),
            PRIMARY KEY(repository,reference)) WITHOUT ROWID;
          CREATE TABLE IF NOT EXISTS hosting_operation(id TEXT PRIMARY KEY, reply BLOB NOT NULL);
          COMMIT;").map_err(db_error)?;
    }
    Ok(Some(conn))
}
fn read(conn: &Connection, repository: &str) -> Result<HostingSettings, String> {
    let bytes: Option<Vec<u8>> = conn
        .query_row(
            "SELECT value FROM repository_settings WHERE repository=?1",
            [repository],
            |row| row.get(0),
        )
        .optional()
        .map_err(db_error)?;
    let value: HostingSettings = match bytes {
        Some(bytes) => crate::binary::decode(&bytes)?,
        None => HostingSettings::default(),
    };
    value.validate()?;
    Ok(value)
}
pub(super) fn current(root: &Path, repository: &str) -> Result<HostingSettings, String> {
    match open(root, false)? {
        Some(conn) => read(&conn, repository),
        None => Ok(HostingSettings::default()),
    }
}
fn read_delegations(conn: &Connection, repository: &str) -> Result<HostingDelegations, String> {
    let exists: bool = conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='repository_delegation')", [], |r|r.get(0)).map_err(db_error)?;
    if !exists {
        return Ok(HostingDelegations::default());
    }
    let value: Option<Vec<u8>> = conn
        .query_row(
            "SELECT value FROM repository_delegation WHERE repository=?1",
            [repository],
            |r| r.get(0),
        )
        .optional()
        .map_err(db_error)?;
    let grants: HostingDelegations = match value {
        Some(bytes) => crate::binary::decode(&bytes)?,
        None => HostingDelegations::default(),
    };
    grants.validate(repository)?;
    Ok(grants)
}
pub(super) fn delegations(root: &Path, repository: &str) -> Result<HostingDelegations, String> {
    match open(root, false)? {
        Some(conn) => read_delegations(&conn, repository),
        None => Ok(HostingDelegations::default()),
    }
}

// Rules, methods and principal lists are sets. Reordering them must not
// invalidate a check for an unchanged branch pattern.
fn same_rule(a: &HostingRule, b: &HostingRule) -> bool {
    a.required_reviews == b.required_reviews
        && a.methods.len() == b.methods.len()
        && a.methods.iter().all(|method| b.methods.contains(method))
        && a.check_issuers.len() == b.check_issuers.len()
        && a.check_issuers.iter().all(|(context, actors)| {
            b.check_issuers.get(context).is_some_and(|other| {
                actors.len() == other.len() && actors.iter().all(|actor| other.contains(actor))
            })
        })
}

fn changed_branches(previous: &[HostingRule], next: &[HostingRule]) -> BTreeSet<String> {
    let mut old: BTreeMap<_, _> = previous
        .iter()
        .filter(|rule| rule.reference.starts_with("refs/heads/"))
        .map(|rule| (&rule.reference, rule))
        .collect();
    let mut changed = BTreeSet::new();
    for rule in next
        .iter()
        .filter(|rule| rule.reference.starts_with("refs/heads/"))
    {
        if !old
            .remove(&rule.reference)
            .is_some_and(|prior| same_rule(prior, rule))
        {
            changed.insert(rule.reference.clone());
        }
    }
    // Removed patterns still constrain overlapping static or wildcard rules.
    changed.extend(old.into_keys().cloned());
    changed
}

fn check_boundaries(
    conn: &Connection,
    repository: &str,
    applies: impl Fn(&str) -> bool,
) -> Result<(u64, BTreeSet<String>), String> {
    let mut missing: BTreeSet<_> = read(conn, repository)?
        .rules
        .into_iter()
        .map(|rule| rule.reference)
        .filter(|pattern| pattern.starts_with("refs/heads/") && applies(pattern))
        .collect();
    let exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='repository_check_cutoff')",
        [], |row| row.get(0)).map_err(db_error)?;
    let mut cutoff = 0;
    if exists {
        let mut query = conn
            .prepare("SELECT reference,sequence FROM repository_check_cutoff WHERE repository=?1")
            .map_err(db_error)?;
        let mut rows = query.query([repository]).map_err(db_error)?;
        while let Some(row) = rows.next().map_err(db_error)? {
            let pattern: String = row.get(0).map_err(db_error)?;
            if applies(&pattern) {
                let sequence = u64::try_from(row.get::<_, i64>(1).map_err(db_error)?)
                    .map_err(|_| "invalid protection audit sequence")?;
                if sequence == 0 || sequence > protocol::NODE_SAFE_INTEGER_MAX {
                    return Err("invalid protection audit sequence".into());
                }
                missing.remove(&pattern);
                cutoff = cutoff.max(sequence);
            }
        }
    }
    Ok((cutoff, missing))
}

pub(super) fn check_cutoff(root: &Path, repository: &str, reference: &str) -> Result<u64, String> {
    let Some(conn) = open(root, false)? else {
        return Ok(0);
    };
    let (cutoff, missing) = check_boundaries(&conn, repository, |pattern| {
        policy::matches(pattern, reference)
    })?;
    if !missing.is_empty() {
        return Err("hosted branch protection requires a newly issued check".into());
    }
    Ok(cutoff)
}

fn save_cutoffs(
    conn: &Connection,
    repository: &str,
    patterns: &BTreeSet<String>,
    cutoff: u64,
) -> Result<(), String> {
    let cutoff = i64::try_from(cutoff).map_err(|_| "invalid protection audit sequence")?;
    for pattern in patterns {
        let count = conn.execute(
            "INSERT INTO repository_check_cutoff(repository,reference,sequence) VALUES(?1,?2,?3)
             ON CONFLICT(repository,reference) DO UPDATE SET sequence=excluded.sequence
             WHERE sequence<=excluded.sequence", params![repository, pattern, cutoff]).map_err(db_error)?;
        if count != 1 {
            return Err("protection audit sequence moved backwards".into());
        }
    }
    Ok(())
}

/// The first new check on an older holder seals only uninitialized patterns
/// before the original credential is published. Existing boundaries never move.
pub(super) fn initialize_check_cutoffs(
    root: &Path,
    repository: &str,
    cutoff: u64,
) -> Result<(), String> {
    let Some(conn) = open(root, false)? else {
        return Ok(());
    };
    let (_, missing) = check_boundaries(&conn, repository, |_| true)?;
    if missing.is_empty() {
        return Ok(());
    }
    drop(conn);
    let mut conn = open(root, true)?.ok_or("missing hosting database")?;
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(db_error)?;
    save_cutoffs(&tx, repository, &missing, cutoff)?;
    tx.commit().map_err(db_error)
}

pub(super) fn decide(
    root: &Path,
    request: &HostingRequest,
    action: impl FnOnce(HostingSettings, HostingDelegations) -> Result<HostingReply, String>,
) -> Result<HostingReply, String> {
    let mut conn = open(root, true)?.ok_or("missing hosting database")?;
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(db_error)?;
    let prior: Option<Vec<u8>> = tx
        .query_row(
            "SELECT reply FROM hosting_operation WHERE id=?1",
            [&request.operation_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(db_error)?;
    if let Some(bytes) = prior {
        let reply: HostingReply = crate::binary::decode(&bytes)?;
        reply.validate_for(request)?;
        return Ok(reply);
    }
    let current = read(&tx, &request.repository)?;
    let changed = match &request.change {
        HostingChange::Protect(rules) => changed_branches(&current.rules, rules),
        _ => BTreeSet::new(),
    };
    let reply = action(current, read_delegations(&tx, &request.repository)?)?;
    reply.validate_for(request)?;
    if reply.outcome != crate::protocol::HostingOutcome::Pending {
        if let Some(settings) = &reply.settings {
            if !changed.is_empty() {
                save_cutoffs(
                    &tx,
                    &request.repository,
                    &changed,
                    policy::protection_watermark(root)?,
                )?;
            }
            if let HostingChange::Delegate(grants) = &request.change {
                tx.execute("INSERT INTO repository_delegation(repository,value) VALUES(?1,?2) ON CONFLICT(repository) DO UPDATE SET value=excluded.value",
                    params![request.repository, crate::binary::encode(grants)?]).map_err(db_error)?;
            }
            tx.execute("INSERT INTO repository_settings(repository,value) VALUES(?1,?2) ON CONFLICT(repository) DO UPDATE SET value=excluded.value",
                params![request.repository, crate::binary::encode(settings)?]).map_err(db_error)?;
        }
        tx.execute(
            "INSERT INTO hosting_operation(id,reply) VALUES(?1,?2)",
            params![request.operation_id, crate::binary::encode(&reply)?],
        )
        .map_err(db_error)?;
    }
    tx.commit().map_err(db_error)?;
    Ok(reply)
}
