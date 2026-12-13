//! Credential-bound same-repository PR mutations with durable operation receipts.
use super::*;
use crate::protocol::{PullMutation, PullMutationCommand, PullMutationState, PullMutationStatus};
use crate::repository::{
    captured_for_target, PullEditTarget, PullOperationScope, PullRefresh, ServiceGuard,
};

fn share_allowed(settings: &Settings, target: &str, source_name: &str) -> Result<(), String> {
    if source_name == target
        || !super::super::hosting::may_share(&settings.root, source_name, target, &settings.actor)?
    {
        return Err("source has not authorized sharing to target readers".into());
    }
    let policy = settings
        .policy
        .as_ref()
        .ok_or("sharing requires current source authorization")?;
    policy.authorize(&settings.actor, source_name, None, false, false)?;
    credential_limit(settings).require_current()
}

fn shared_source(
    settings: &Settings,
    target: &Repository,
    target_name: &str,
    source_name: &str,
    branch: &str,
) -> Result<(Repository, ServiceGuard, String, Vec<u8>), String> {
    share_allowed(settings, target_name, source_name)?;
    let source = Repository::open(repository_path(settings, source_name)?)?;
    let guard = source.service_lock(TIMEOUT)?;
    let head = source
        .state()?
        .branches
        .get(branch)
        .ok_or("source branch does not exist")?
        .clone();
    let state = target.state()?;
    let have = state
        .branches
        .values()
        .chain(state.tags.values())
        .cloned()
        .collect::<Vec<_>>();
    let (_, bundle) = source.network_bundle(std::slice::from_ref(&head), &have)?;
    Ok((source, guard, head, bundle))
}

fn can_comment(settings: &Settings, name: &str) -> Result<(), String> {
    if !settings.write {
        return Err("server is read-only".into());
    }
    if let Some(policy) = &settings.policy {
        policy.authorize(&settings.actor, name, None, false, false)?;
    }
    credential_limit(settings).require_current()
}

enum StateEdit {
    Update(Option<String>, Option<String>),
    Close,
    Reopen,
    Ready,
    Draft,
}
fn edit_state(
    settings: &Settings,
    name: &str,
    repo: &Repository,
    gate: &ServiceGuard,
    scope: &PullOperationScope,
    target: PullEditTarget<'_>,
    change: StateEdit,
) -> Result<(), String> {
    let current = repo.pull(target.number)?;
    if !captured_for_target(&current, name) {
        return Err("pull capture is unavailable".into());
    }
    owner_or_writer(settings, name, &current)?;
    repo.edit_pull_scoped(
        gate,
        target,
        |p| {
            owner_or_writer(settings, name, p)?;
            Ok(match change {
                StateEdit::Update(title, body) => {
                    if let Some(title) = title {
                        p.title = title;
                    }
                    if let Some(body) = body {
                        p.body = body;
                    }
                    PullEventKind::Updated {
                        title: p.title.clone(),
                        body: p.body.clone(),
                    }
                }
                StateEdit::Close => {
                    if !matches!(p.state, PullState::Open | PullState::Draft) {
                        return Err("pull request is not open".into());
                    }
                    p.state = PullState::Closed;
                    PullEventKind::Closed
                }
                StateEdit::Reopen => {
                    if p.state != PullState::Closed {
                        return Err("pull request is not closed".into());
                    }
                    p.state = PullState::Open;
                    PullEventKind::Reopened
                }
                StateEdit::Ready => {
                    if p.state != PullState::Draft {
                        return Err("pull request is not a draft".into());
                    }
                    p.state = PullState::Open;
                    PullEventKind::Ready
                }
                StateEdit::Draft => {
                    if p.state != PullState::Open {
                        return Err("pull request is not open".into());
                    }
                    p.state = PullState::Draft;
                    PullEventKind::Draft
                }
            })
        },
        scope,
        None,
        || {
            owner_or_writer(settings, name, &current)?;
            credential_limit(settings).require_current()
        },
    )?;
    Ok(())
}

pub(crate) fn run(
    settings: &Settings,
    name: &str,
    repo: &Repository,
    gate: &ServiceGuard,
    mutation: PullMutation,
    scope: &PullOperationScope,
) -> Result<PullMutationStatus, String> {
    mutation.validate()?;
    let original = mutation.clone();
    if !settings.write
        || scope.actor != settings.actor
        || scope.repository != name
        || scope.operation_id != mutation.operation_id
    {
        return Err("pull operation scope or write authority is invalid".into());
    }
    let number = mutation.command.number();
    if let PullMutationCommand::Merge { number, .. } = &mutation.command {
        repo.reconcile_hosted_merge(gate, scope, *number)?;
    }
    let prior = repo.reserve_pull_operation(gate, scope, number)?;
    if matches!(
        prior.state,
        PullMutationState::Applied { .. } | PullMutationState::Closed
    ) {
        original.validate_status(&prior)?;
        return Ok(prior);
    }
    match mutation.command {
        PullMutationCommand::Merge {
            number,
            revision,
            head,
            base,
            method,
            message,
        } => {
            let p = repo.pull(number)?;
            if !captured_for_target(&p, name) {
                return Err("pull capture is unavailable".into());
            }
            run_with_scope(
                settings,
                name,
                repo,
                PullCommand::Merge {
                    number,
                    version: revision,
                    head,
                    base,
                    method,
                    message,
                },
                Some(scope),
            )?;
        }
        PullMutationCommand::Create {
            source_branch,
            base_branch,
            head,
            base,
            title,
            body,
            draft,
        } => {
            let (captured, bundle) = source(settings, repo, name, &source_branch)?;
            if captured != head {
                return Err("source branch changed before capture".into());
            }
            let p = PullRecord {
                schema: 1,
                number: 0,
                version: 0,
                source_repository: name.into(),
                source_branch: source_branch.clone(),
                base_branch,
                author: settings.actor.clone(),
                title,
                body,
                state: if draft {
                    PullState::Draft
                } else {
                    PullState::Open
                },
                base: String::new(),
                head: captured,
                revisions: vec![],
                events: vec![],
                merge: None,
            };
            repo.create_pull_scoped(gate, p, &bundle, scope, (&head, &base), || {
                can_write(settings, &settings.actor, name, &source_branch)?;
                credential_limit(settings).require_current()
            })?;
        }
        PullMutationCommand::CreateShared {
            source_repository,
            source_branch,
            base_branch,
            head,
            base,
            title,
            body,
            draft,
        } => {
            can_write(settings, &settings.actor, name, &base_branch)?;
            let (source, _source_guard, captured, bundle) =
                shared_source(settings, repo, name, &source_repository, &source_branch)?;
            if captured != head {
                return Err("source branch changed before capture".into());
            }
            let p = PullRecord {
                schema: 1,
                number: 0,
                version: 0,
                source_repository: source_repository.clone(),
                source_branch: source_branch.clone(),
                base_branch: base_branch.clone(),
                author: settings.actor.clone(),
                title,
                body,
                state: if draft {
                    PullState::Draft
                } else {
                    PullState::Open
                },
                base: String::new(),
                head: captured,
                revisions: vec![],
                events: vec![],
                merge: None,
            };
            repo.create_pull_scoped(gate, p, &bundle, scope, (&head, &base), || {
                can_write(settings, &settings.actor, name, &base_branch)?;
                share_allowed(settings, name, &source_repository)?;
                if source.state()?.branches.get(&source_branch) != Some(&head) {
                    return Err("source branch changed before publication".into());
                }
                credential_limit(settings).require_current()
            })?;
        }
        PullMutationCommand::Refresh {
            number,
            revision,
            head,
            base,
            new_head,
            new_base,
        } => {
            let current = repo.pull(number)?;
            if current.source_repository != name {
                return Err("shared captures require the shared refresh operation".into());
            }
            owner_or_writer(settings, name, &current)?;
            let (captured, bundle) = source(settings, repo, name, &current.source_branch)?;
            if captured != new_head {
                return Err("source branch changed before refresh".into());
            }
            repo.edit_pull_scoped(
                gate,
                PullEditTarget {
                    number,
                    revision,
                    head: &head,
                    base: &base,
                },
                |p| {
                    owner_or_writer(settings, name, p)?;
                    if !matches!(p.state, PullState::Open | PullState::Draft) {
                        return Err("pull request is not open".into());
                    }
                    Ok(PullEventKind::Refreshed {
                        title: p.title.clone(),
                        body: p.body.clone(),
                    })
                },
                scope,
                Some(PullRefresh {
                    captured: &captured,
                    bundle: &bundle,
                    expected: (&new_head, &new_base),
                }),
                || {
                    owner_or_writer(settings, name, &current)?;
                    can_write(settings, &settings.actor, name, &current.source_branch)?;
                    credential_limit(settings).require_current()
                },
            )?;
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
            let current = repo.pull(number)?;
            if current.source_repository != source_repository
                || !captured_for_target(&current, name)
            {
                return Err("pull capture is unavailable".into());
            }
            can_write(settings, &settings.actor, name, &current.base_branch)?;
            let (source, _source_guard, captured, bundle) = shared_source(
                settings,
                repo,
                name,
                &source_repository,
                &current.source_branch,
            )?;
            if captured != new_head {
                return Err("source branch changed before refresh".into());
            }
            repo.edit_pull_scoped(
                gate,
                PullEditTarget {
                    number,
                    revision,
                    head: &head,
                    base: &base,
                },
                |p| {
                    can_write(settings, &settings.actor, name, &p.base_branch)?;
                    if !matches!(p.state, PullState::Open | PullState::Draft) {
                        return Err("pull request is not open".into());
                    }
                    Ok(PullEventKind::Refreshed {
                        title: p.title.clone(),
                        body: p.body.clone(),
                    })
                },
                scope,
                Some(PullRefresh {
                    captured: &captured,
                    bundle: &bundle,
                    expected: (&new_head, &new_base),
                }),
                || {
                    can_write(settings, &settings.actor, name, &current.base_branch)?;
                    share_allowed(settings, name, &source_repository)?;
                    if source.state()?.branches.get(&current.source_branch) != Some(&new_head) {
                        return Err("source branch changed before publication".into());
                    }
                    credential_limit(settings).require_current()
                },
            )?;
        }
        PullMutationCommand::Review {
            number,
            revision,
            head,
            base,
            decision,
            body,
        } => {
            let current = repo.pull(number)?;
            if !captured_for_target(&current, name) {
                return Err("pull capture is unavailable".into());
            }
            can_write(settings, &settings.actor, name, &current.base_branch)?;
            repo.edit_pull_scoped(
                gate,
                PullEditTarget {
                    number,
                    revision,
                    head: &head,
                    base: &base,
                },
                |p| {
                    can_write(settings, &settings.actor, name, &p.base_branch)?;
                    if p.state != PullState::Open {
                        return Err("only open pull requests can be reviewed".into());
                    }
                    if decision == ReviewDecision::Approve && p.author == settings.actor {
                        return Err("pull authors cannot approve their own request".into());
                    }
                    Ok(PullEventKind::Review { decision, body })
                },
                scope,
                None,
                || {
                    can_write(settings, &settings.actor, name, &current.base_branch)?;
                    credential_limit(settings).require_current()
                },
            )?;
        }
        PullMutationCommand::Comment {
            number,
            revision,
            head,
            base,
            body,
        } => {
            can_comment(settings, name)?;
            repo.edit_pull_scoped(
                gate,
                PullEditTarget {
                    number,
                    revision,
                    head: &head,
                    base: &base,
                },
                |_| Ok(PullEventKind::Comment { body }),
                scope,
                None,
                || can_comment(settings, name),
            )?;
        }
        PullMutationCommand::Update {
            number,
            revision,
            head,
            base,
            title,
            body,
        } => edit_state(
            settings,
            name,
            repo,
            gate,
            scope,
            PullEditTarget {
                number,
                revision,
                head: &head,
                base: &base,
            },
            StateEdit::Update(title, body),
        )?,
        PullMutationCommand::Close {
            number,
            revision,
            head,
            base,
        } => edit_state(
            settings,
            name,
            repo,
            gate,
            scope,
            PullEditTarget {
                number,
                revision,
                head: &head,
                base: &base,
            },
            StateEdit::Close,
        )?,
        PullMutationCommand::Reopen {
            number,
            revision,
            head,
            base,
        } => edit_state(
            settings,
            name,
            repo,
            gate,
            scope,
            PullEditTarget {
                number,
                revision,
                head: &head,
                base: &base,
            },
            StateEdit::Reopen,
        )?,
        PullMutationCommand::Ready {
            number,
            revision,
            head,
            base,
        } => edit_state(
            settings,
            name,
            repo,
            gate,
            scope,
            PullEditTarget {
                number,
                revision,
                head: &head,
                base: &base,
            },
            StateEdit::Ready,
        )?,
        PullMutationCommand::Draft {
            number,
            revision,
            head,
            base,
        } => edit_state(
            settings,
            name,
            repo,
            gate,
            scope,
            PullEditTarget {
                number,
                revision,
                head: &head,
                base: &base,
            },
            StateEdit::Draft,
        )?,
        PullMutationCommand::Check {
            number,
            revision,
            head,
            base,
            context,
            state,
            description,
        } => {
            let current = repo.pull(number)?;
            if !captured_for_target(&current, name) {
                return Err("pull capture is unavailable".into());
            }
            check_issuer(settings, name, &current, &context)?;
            let reference = format!("refs/heads/{}", current.base_branch);
            let cutoff = policy::check_cutoff(&settings.root, name, &reference)?;
            if cutoff != 0
                && !policy::check_issued_after(
                    &settings.root,
                    name,
                    &settings.actor,
                    &scope.operation_id,
                    &scope.request_sha256,
                    cutoff,
                )?
            {
                return Err("check credential predates the current branch protection".into());
            }
            let expected_context = context.clone();
            repo.edit_pull_scoped(
                gate,
                PullEditTarget {
                    number,
                    revision,
                    head: &head,
                    base: &base,
                },
                |p| {
                    check_issuer(settings, name, p, &context)?;
                    if !matches!(p.state, PullState::Open | PullState::Draft) {
                        return Err("pull request is not open".into());
                    }
                    Ok(PullEventKind::Check {
                        context,
                        state,
                        description,
                    })
                },
                scope,
                None,
                || {
                    check_issuer(settings, name, &current, &expected_context)?;
                    credential_limit(settings).require_current()
                },
            )?;
        }
    }
    let status = repo.pull_operation_status(gate, scope)?;
    if !matches!(status.state, PullMutationState::Applied { .. }) {
        return Err("pull result is not durably observable".into());
    }
    original.validate_status(&status)?;
    Ok(status)
}
