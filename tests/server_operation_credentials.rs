#![cfg(all(feature = "client", feature = "server", unix))]
//! Real CLI and HTTP coverage for immutable, request-bound credentials.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{Shutdown, TcpStream},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use wasm_git::{
    binary,
    protocol::{
        self, CommandEnvelope, Operation, OperationCredentialQuery, OperationCredentialQueryReply,
        OperationCredentialReceipt, OperationCredentialRequest, PullMutation, PullMutationCommand,
        PullMutationStatus, RecoveryAuditAction, RefNamespace, Request, Response, RetentionCommand,
        RetentionReply, ScopedUploadState, ScopedUploadStatus, UploadBinding,
    },
    repository::{ReferenceEdit, ReferenceEditKind, Repository},
};

const WASM: &[u8] = b"\0asm\x01\0\0\0";
static NEXT: AtomicU64 = AtomicU64::new(0);

#[test]
fn push_protection_read_combines_hosted_and_global_rules_and_binds_credentials() {
    let temp = Temp::new();
    fs::set_permissions(&temp.0, fs::Permissions::from_mode(0o700)).unwrap();
    Repository::init(temp.0.join("project")).unwrap();
    set_policy(&temp.0, 0, policy(true, true));
    let config = temp.0.join("protection.json");
    let compiled = temp.0.join("protection.bin");
    fs::write(
        &config,
        json!({"version":1,"rules":[{"repository":"project","branches":["refs/heads/main"],
        "required_reviews":0,"required_checks":[],"check_issuers":{}}]})
        .to_string(),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_wasm-git-server"))
        .arg("compile-protection")
        .arg(&config)
        .arg(&compiled)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let server = Server::start_with_protection(&temp.0, true, None, Some(&compiled));
    issue(
        &temp.0,
        &issuance(
            460,
            "alice",
            "activate-protection-read",
            request("project", Operation::Advertise {}),
            &[],
            now() + 120,
        ),
    );
    let manage = |number, revision, change| {
        json!({"version":1,"actor":"alice","repository":"project","policy_generation":1,
        "expires_at":now()+120,"operation_id":id(number),"expected_revision":revision,"change":change})
    };
    let enroll = success(command(
        &temp.0,
        "repository-manage",
        &manage(461, 0, json!("enroll")),
    ));
    assert_eq!(enroll["result"]["value"]["outcome"], "applied");
    let protect = success(command(
        &temp.0,
        "repository-manage",
        &manage(
            462,
            0,
            json!({"protect":[{
        "reference":"refs/heads/hosted","required_reviews":0,"check_issuers":{},"methods":["FastForward"]}]}),
        ),
    ));
    assert_eq!(protect["result"]["value"]["outcome"], "applied");
    for (number, reference, expected) in [
        (463, "refs/heads/main", true),
        (464, "refs/heads/hosted", true),
        (465, "refs/heads/free", false),
    ] {
        let read = protocol::RepositoryReadRequest {
            version: 1,
            command: protocol::RepositoryReadCommand::PushProtection {
                reference: reference.into(),
            },
        };
        let original = request(
            "project",
            Operation::RepositoryRead {
                request: read.clone(),
            },
        );
        let token = format!("protection-{number}");
        issue(
            &temp.0,
            &issuance(number, "alice", &token, original.clone(), &[], now() + 120),
        );
        let (header, payload) = rpc(&server.address, &token, &original, &[]).packet();
        assert!(header.ok);
        let reply: protocol::RepositoryReadReply = binary::decode(&payload).unwrap();
        reply.validate_for_repository(&read, "project").unwrap();
        assert!(reply.validate_for_repository(&read, "other").is_err());
        match reply {
            protocol::RepositoryReadReply::PushProtection {
                repository,
                reference: actual,
                protected,
                ..
            } => {
                assert_eq!(repository, "project");
                assert_eq!(actual, reference);
                assert_eq!(protected, expected);
            }
            _ => panic!("unexpected protection reply"),
        }
        let wrong_ref = request(
            "project",
            Operation::RepositoryRead {
                request: protocol::RepositoryReadRequest {
                    version: 1,
                    command: protocol::RepositoryReadCommand::PushProtection {
                        reference: "refs/heads/other".into(),
                    },
                },
            },
        );
        rpc(&server.address, &token, &wrong_ref, &[]).denied();
        let wrong_repo = request("other", original.operation.clone());
        rpc(&server.address, &token, &wrong_repo, &[]).denied();
    }
    assert!(protocol::RepositoryReadRequest {
        version: 1,
        command: protocol::RepositoryReadCommand::PushProtection {
            reference: "refs/tags/main".into()
        }
    }
    .validate()
    .is_err());
}

#[test]
fn strict_repository_read_is_bound_to_subject_request_and_current_policy() {
    let temp = Temp::new();
    fs::set_permissions(&temp.0, fs::Permissions::from_mode(0o700)).unwrap();
    let repo = Repository::init(temp.0.join("project")).unwrap();
    let branch = repo.state().unwrap().head;
    let files = BTreeMap::from([("main.wasm".to_owned(), WASM.to_vec())]);
    let commit = repo
        .commit_files_on_branch(&files, "first", &[], &branch, None, None)
        .unwrap();
    set_policy(&temp.0, 0, policy(true, true));
    let server = Server::start(&temp.0, true, None);
    let view = protocol::RepositoryReadRequest {
        version: 1,
        command: protocol::RepositoryReadCommand::Snapshot {
            commit: Some(commit.clone()),
        },
    };
    let snapshot = request(
        "project",
        Operation::RepositoryRead {
            request: view.clone(),
        },
    );
    let issued = issuance(
        451,
        "alice",
        "read-snapshot",
        snapshot.clone(),
        &[],
        now() + 120,
    );
    issue(&temp.0, &issued);
    let (response, payload) = rpc(&server.address, "read-snapshot", &snapshot, &[]).packet();
    assert!(response.ok);
    let reply: protocol::RepositoryReadReply = binary::decode(&payload).unwrap();
    reply.validate_for(&view).unwrap();
    match reply {
        protocol::RepositoryReadReply::Snapshot {
            commit: Some(actual),
            parents,
            files,
            ..
        } => {
            assert_eq!(actual, commit);
            assert!(parents.is_empty());
            assert_eq!(files.len(), 1);
            assert_eq!(files[0].path, "main.wasm");
        }
        _ => panic!("unexpected snapshot"),
    }
    let file = protocol::RepositoryReadRequest {
        version: 1,
        command: protocol::RepositoryReadCommand::File {
            commit: commit.clone(),
            path: "main.wasm".into(),
            offset: 0,
        },
    };
    let file_request = request(
        "project",
        Operation::RepositoryRead {
            request: file.clone(),
        },
    );
    rpc(&server.address, "read-snapshot", &file_request, &[]).denied();
    let issued = issuance(
        452,
        "alice",
        "read-file",
        file_request.clone(),
        &[],
        now() + 120,
    );
    issue(&temp.0, &issued);
    let (response, payload) = rpc(&server.address, "read-file", &file_request, &[]).packet();
    assert!(response.ok);
    let reply: protocol::RepositoryReadReply = binary::decode(&payload).unwrap();
    reply.validate_for(&file).unwrap();
    match reply {
        protocol::RepositoryReadReply::File { bytes, sha256, .. } => {
            assert_eq!(bytes, WASM);
            assert_eq!(sha256, hash(WASM));
        }
        _ => panic!("unexpected file"),
    }
    let other = request("other", Operation::RepositoryRead { request: file });
    rpc(&server.address, "read-file", &other, &[]).denied();
    set_policy(&temp.0, 1, policy(true, false));
    rpc(&server.address, "read-file", &file_request, &[]).denied();
}

#[test]
fn hosted_creation_recovers_exact_initial_refs_and_requires_destination_authority() {
    let temp = Temp::new();
    fs::set_permissions(&temp.0, fs::Permissions::from_mode(0o700)).unwrap();
    let source = Repository::init(temp.0.join("source")).unwrap();
    let base = source.commit(WASM, "fork base").unwrap();
    let mut grants = policy(true, true);
    grants["principals"][1]["grants"][0]["create"] = json!(true);
    set_policy(&temp.0, 0, grants);
    let _strict = Server::start(&temp.0, true, None);
    issue(
        &temp.0,
        &issuance(
            876,
            "alice",
            "activate-strict",
            request("source", Operation::Advertise {}),
            &[],
            now() + 120,
        ),
    );
    let request = json!({"version":1,"actor":"alice","repository":"new-repo","operation_id":id(877),
        "policy_generation":1,"expires_at":now()+120,"source":null});
    let read = |action: &str, input: &Value| {
        success(command(&temp.0, action, input))["result"]["value"].clone()
    };
    assert_eq!(read("repository-create-query", &request)["created"], false);
    let first = read("repository-create", &request);
    assert_eq!(first["created"], true);
    assert_eq!(first, read("repository-create-query", &request));
    assert_eq!(first, read("repository-create", &request));
    let mut changed = request.clone();
    changed["repository"] = json!("other-name");
    assert!(!command(&temp.0, "repository-create", &changed)
        .status
        .success());
    let mut denied = request.clone();
    denied["actor"] = json!("bob");
    denied["operation_id"] = json!(id(878));
    denied["repository"] = json!("not-created");
    assert!(!command(&temp.0, "repository-create", &denied)
        .status
        .success());
    assert!(!temp.0.join("not-created").exists());
    let mut fork = request.clone();
    fork["operation_id"] = json!(id(879));
    fork["repository"] = json!("fork");
    fork["source"] = json!({"repository":"source","generation":hash(&binary::encode(&source.advertised_state().unwrap()).unwrap())});
    let frozen = read("repository-create", &fork);
    assert_eq!(frozen["initial_state"]["branches"]["main"], base);
    source.commit(WASM, "later").unwrap();
    assert_eq!(read("repository-create", &fork), frozen);
    fork["operation_id"] = json!(id(880));
    fork["repository"] = json!("stale");
    assert!(!command(&temp.0, "repository-create", &fork)
        .status
        .success());
    let mut expired = request.clone();
    expired["operation_id"] = json!(id(881));
    expired["repository"] = json!("expired");
    expired["expires_at"] = json!(now());
    assert_eq!(read("repository-create-query", &expired)["closed"], true);
    assert_eq!(read("repository-create", &expired)["created"], false);
    let mut manage = json!({"version":1,"actor":"alice","repository":"fork","policy_generation":1,"expires_at":now()+120,
        "operation_id":id(882),"expected_revision":0,"change":{"protect":[{"reference":"refs/tags/stable","required_reviews":0,"check_issuers":{},"methods":["FastForward"]}]}});
    let protected = read("repository-manage", &manage);
    assert_eq!(protected["outcome"], "applied");
    assert_eq!(protected["settings"]["revision"], 1);
    assert_eq!(read("repository-manage-query", &manage), protected);
    let mut stale = manage.clone();
    stale["operation_id"] = json!(id(883));
    stale["change"] = json!("archive");
    assert_eq!(
        read("repository-manage", &stale)["outcome"],
        "revision_conflict"
    );
    manage["actor"] = json!("bob");
    manage["operation_id"] = json!(id(884));
    manage["expected_revision"] = json!(1);
    assert_eq!(read("repository-manage", &manage)["outcome"], "forbidden");
    let mut grant = manage.clone();
    grant["actor"] = json!("alice");
    grant["operation_id"] = json!(id(8840));
    grant["change"] =
        json!({"delegate":{"managers":["bob"],"shares":[{"repository":"new-repo","actor":"bob"}]}});
    let applied = read("repository-manage", &grant);
    assert_eq!(applied["outcome"], "applied");
    assert_eq!(read("repository-manage-query", &grant), applied);
    grant["actor"] = json!("bob");
    grant["expected_revision"] = json!(2);
    grant["operation_id"] = json!(id(8841));
    assert_eq!(read("repository-manage", &grant)["outcome"], "forbidden");
    manage["expected_revision"] = json!(2);
    manage["operation_id"] = json!(id(8842));
    assert_eq!(read("repository-manage", &manage)["outcome"], "applied");
    grant["actor"] = json!("alice");
    grant["operation_id"] = json!(id(8843));
    grant["expected_revision"] = json!(3);
    grant["change"] = json!({"delegate":{"managers":[],"shares":[]}});
    assert_eq!(read("repository-manage", &grant)["outcome"], "applied");
    manage["expected_revision"] = json!(4);
    manage["operation_id"] = json!(id(8844));
    assert_eq!(read("repository-manage", &manage)["outcome"], "forbidden");
    manage["actor"] = json!("alice");
    manage["operation_id"] = json!(id(885));
    manage["change"] = json!("archive");
    let archived = read("repository-manage", &manage);
    assert_eq!(archived["settings"]["state"], "archived");
    let snapshot = request_for_read("fork");
    issue(
        &temp.0,
        &issuance(
            887,
            "alice",
            "archived-read",
            snapshot.clone(),
            &[],
            now() + 120,
        ),
    );
    assert!(
        rpc(&_strict.address, "archived-read", &snapshot, &[])
            .packet()
            .0
            .ok
    );
    manage["operation_id"] = json!(id(886));
    manage["expected_revision"] = json!(5);
    manage["change"] = json!("delete");
    let deleted = read("repository-manage", &manage);
    assert_eq!(deleted["settings"]["state"], "deleted");
    rpc(&_strict.address, "archived-read", &snapshot, &[]).denied();
    assert_eq!(read("repository-manage-query", &manage), deleted);
}

fn request_for_read(name: &str) -> Request {
    request(name, Operation::Advertise {})
}

#[test]
fn strict_program_bundle_contains_the_requested_history_and_rechecks_the_reader() {
    let temp = Temp::new();
    fs::set_permissions(&temp.0, fs::Permissions::from_mode(0o700)).unwrap();
    let repo = Repository::init(temp.0.join("project")).unwrap();
    let branch = repo.state().unwrap().head;
    let files = BTreeMap::from([("main.wasm".to_owned(), WASM.to_vec())]);
    let commit = repo
        .commit_files_on_branch(&files, "fixed", &[], &branch, None, None)
        .unwrap();
    set_policy(&temp.0, 0, policy(true, true));
    let server = Server::start(&temp.0, true, None);
    let query = |id: &str| {
        request(
            "project",
            Operation::RepositoryRead {
                request: protocol::RepositoryReadRequest {
                    version: 1,
                    command: protocol::RepositoryReadCommand::ProgramBundle {
                        commit: id.to_owned(),
                        offset: 0,
                        expected: None,
                    },
                },
            },
        )
    };
    let wanted = query(&commit);
    issue(
        &temp.0,
        &issuance(
            471,
            "alice",
            "bundle-read",
            wanted.clone(),
            &[],
            now() + 120,
        ),
    );
    let (header, payload) = rpc(&server.address, "bundle-read", &wanted, &[]).packet();
    assert!(header.ok);
    let protocol::RepositoryReadReply::ProgramBundle {
        bytes,
        sha256,
        size,
        ..
    } = binary::decode(&payload).unwrap()
    else {
        panic!("wrong reply")
    };
    assert_eq!(size as usize, bytes.len());
    assert_eq!(format!("{:x}", Sha256::digest(&bytes)), sha256);
    assert_eq!(
        Repository::bundle_state(&bytes).unwrap().tip(),
        Some(&commit)
    );
    let absent = "e".repeat(64);
    let evidence=serde_json::to_vec(&json!([{"commit":commit,"verification":"unsigned"},{"commit":absent,"verification":"private-observation"}])).unwrap();
    let capture = request(
        "project",
        Operation::RepositoryRead {
            request: protocol::RepositoryReadRequest {
                version: 1,
                command: protocol::RepositoryReadCommand::CollaborationEvidence {
                    repository: "project".into(),
                    offset: 0,
                    expected: None,
                    evidence: protocol::RepositoryAuthorPublicKey {
                        sha256: hash(&evidence),
                        bytes: evidence.len() as u64,
                    },
                },
            },
        },
    );
    issue(
        &temp.0,
        &issuance(
            474,
            "alice",
            "archive-evidence",
            capture.clone(),
            &evidence,
            now() + 120,
        ),
    );
    rpc(&server.address, "archive-evidence", &capture, b"[]").denied();
    let (ok, payload) = rpc(&server.address, "archive-evidence", &capture, &evidence).packet();
    assert!(ok.ok, "{:?}", ok);
    let protocol::RepositoryReadReply::CollaborationBundle { bytes, .. } =
        binary::decode(&payload).unwrap()
    else {
        panic!("wrong archive reply")
    };
    assert!(bytes.starts_with(b"author-observations.json\0"));
    let size = usize::from_str_radix(
        std::str::from_utf8(&bytes[124..136])
            .unwrap()
            .trim_matches(char::from(0))
            .trim(),
        8,
    )
    .unwrap();
    let index: Value = serde_json::from_slice(&bytes[512..512 + size]).unwrap();
    assert_eq!(index["commits"][&commit]["signed"], false);
    assert_eq!(
        index["commits"][&commit]["recorded_verification"]["verification"],
        "unsigned"
    );
    assert!(index["commits"].get(absent).is_none());
    rpc(&server.address, "bundle-read", &query(&"f".repeat(64)), &[]).denied();
    let missing = query(&"f".repeat(64));
    issue(
        &temp.0,
        &issuance(
            472,
            "alice",
            "absent-bundle",
            missing.clone(),
            &[],
            now() + 120,
        ),
    );
    let (rejection, data) = rpc(&server.address, "absent-bundle", &missing, &[]).packet();
    assert!(!rejection.ok && data.is_empty());
    set_policy(&temp.0, 1, policy(false, true));
    rpc(&server.address, "bundle-read", &wanted, &[]).denied();
}

#[test]
fn strict_reference_pages_are_bound_to_actor_cursor_and_generation() {
    let temp = Temp::new();
    fs::set_permissions(&temp.0, fs::Permissions::from_mode(0o700)).unwrap();
    let repo = Repository::init(temp.0.join("project")).unwrap();
    let commit = repo.commit(WASM, "base").unwrap();
    let edits: Vec<_> = (0..260)
        .map(|n| ReferenceEdit {
            kind: ReferenceEditKind::Create,
            reference: format!("refs/heads/topic-{n:04}"),
            new: Some(commit.clone()),
            expected: None,
            no_deref: false,
        })
        .collect();
    repo.prepare_reference_edits(&edits, "references")
        .unwrap()
        .commit()
        .unwrap();
    repo.create_tag("v1", &commit).unwrap();
    set_policy(&temp.0, 0, policy(true, true));
    let server = Server::start(&temp.0, true, None);
    let first = protocol::RepositoryReadRequest {
        version: 1,
        command: protocol::RepositoryReadCommand::References {
            namespace: RefNamespace::Branch,
            after: None,
            expected: None,
        },
    };
    let first_rpc = request(
        "project",
        Operation::RepositoryRead {
            request: first.clone(),
        },
    );
    issue(
        &temp.0,
        &issuance(
            461,
            "alice",
            "refs-first",
            first_rpc.clone(),
            &[],
            now() + 120,
        ),
    );
    let (response, bytes) = rpc(&server.address, "refs-first", &first_rpc, &[]).packet();
    assert!(response.ok);
    let first_reply: protocol::RepositoryReadReply = binary::decode(&bytes).unwrap();
    first_reply.validate_for(&first).unwrap();
    let (cursor, generation) = match first_reply {
        protocol::RepositoryReadReply::References {
            branch,
            items,
            next: Some(cursor),
            generation,
            ..
        } => {
            assert_eq!(branch, "main");
            assert_eq!(items.len(), 256);
            assert_eq!(items[0].name, "refs/heads/main");
            (cursor, generation)
        }
        _ => panic!("expected a reference page"),
    };
    let second = protocol::RepositoryReadRequest {
        version: 1,
        command: protocol::RepositoryReadCommand::References {
            namespace: RefNamespace::Branch,
            after: Some(cursor.clone()),
            expected: Some(generation.clone()),
        },
    };
    let second_rpc = request(
        "project",
        Operation::RepositoryRead {
            request: second.clone(),
        },
    );
    rpc(&server.address, "refs-first", &second_rpc, &[]).denied();
    issue(
        &temp.0,
        &issuance(
            462,
            "alice",
            "refs-second",
            second_rpc.clone(),
            &[],
            now() + 120,
        ),
    );
    let (response, bytes) = rpc(&server.address, "refs-second", &second_rpc, &[]).packet();
    assert!(response.ok);
    let second_reply: protocol::RepositoryReadReply = binary::decode(&bytes).unwrap();
    second_reply.validate_for(&second).unwrap();
    match second_reply {
        protocol::RepositoryReadReply::References {
            items, next: None, ..
        } => {
            assert_eq!(items.len(), 5);
            assert!(items
                .iter()
                .all(|item| item.name.starts_with("refs/heads/") && item.oid == commit));
        }
        _ => panic!("expected the final reference page"),
    }
    let tags = protocol::RepositoryReadRequest {
        version: 1,
        command: protocol::RepositoryReadCommand::References {
            namespace: RefNamespace::Tag,
            after: None,
            expected: None,
        },
    };
    let tags_rpc = request(
        "project",
        Operation::RepositoryRead {
            request: tags.clone(),
        },
    );
    issue(
        &temp.0,
        &issuance(
            463,
            "alice",
            "refs-tags",
            tags_rpc.clone(),
            &[],
            now() + 120,
        ),
    );
    let (response, bytes) = rpc(&server.address, "refs-tags", &tags_rpc, &[]).packet();
    assert!(response.ok);
    let tags_reply: protocol::RepositoryReadReply = binary::decode(&bytes).unwrap();
    tags_reply.validate_for(&tags).unwrap();
    match tags_reply {
        protocol::RepositoryReadReply::References {
            items, next: None, ..
        } => {
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].name, "refs/tags/v1");
            assert_eq!(items[0].oid, commit);
        }
        _ => panic!("expected tags"),
    }
    repo.create_branch("newer", &commit).unwrap();
    rpc(&server.address, "refs-second", &second_rpc, &[]).denied();
    set_policy(&temp.0, 1, policy(true, false));
    rpc(&server.address, "refs-first", &first_rpc, &[]).denied();
    assert!(protocol::RepositoryReadRequest {
        version: 1,
        command: protocol::RepositoryReadCommand::References {
            namespace: RefNamespace::Branch,
            after: Some(cursor),
            expected: None
        }
    }
    .validate()
    .is_err());
}

#[test]
fn strict_same_repository_pull_reads_exclude_cross_repository_captures() {
    use wasm_git::pull::{PullRecord, PullState};
    let temp = Temp::new();
    fs::set_permissions(&temp.0, fs::Permissions::from_mode(0o700)).unwrap();
    let repo = Repository::init(temp.0.join("project")).unwrap();
    let base = repo.commit(WASM, "base").unwrap();
    repo.create_branch("topic", &base).unwrap();
    repo.switch_branch("topic").unwrap();
    let head = repo.commit(WASM, "feature").unwrap();
    repo.switch_branch("main").unwrap();
    let (_, bundle) = repo
        .network_bundle(std::slice::from_ref(&head), &[])
        .unwrap();
    let create = |source: &str| {
        repo.create_pull(
            PullRecord {
                schema: 1,
                number: 0,
                version: 0,
                source_repository: source.into(),
                source_branch: "topic".into(),
                base_branch: "main".into(),
                author: "alice".into(),
                title: "Proposal".into(),
                body: "Description".into(),
                state: PullState::Open,
                base: String::new(),
                head: head.clone(),
                revisions: vec![],
                events: vec![],
                merge: None,
            },
            &bundle,
        )
        .unwrap()
    };
    let first = create("project");
    set_policy(&temp.0, 0, policy(true, true));
    let server = Server::start(&temp.0, true, None);
    let archive = request(
        "project",
        Operation::RepositoryRead {
            request: protocol::RepositoryReadRequest {
                version: 1,
                command: protocol::RepositoryReadCommand::CollaborationBundle {
                    repository: "project".into(),
                    offset: 0,
                    expected: None,
                },
            },
        },
    );
    issue(
        &temp.0,
        &issuance(
            478,
            "alice",
            "archive-read",
            archive.clone(),
            &[],
            now() + 120,
        ),
    );
    let (response, bytes) = rpc(&server.address, "archive-read", &archive, &[]).packet();
    assert!(response.ok);
    let protocol::RepositoryReadReply::CollaborationBundle {
        bytes: tar, sha256, ..
    } = binary::decode(&bytes).unwrap()
    else {
        panic!("expected archive")
    };
    assert_eq!(sha256, format!("{:x}", Sha256::digest(&tar)));
    for field in [
        b"pulls/1.json".as_slice(),
        b"Description",
        b"Created",
        base.as_bytes(),
        head.as_bytes(),
    ] {
        assert!(tar.windows(field.len()).any(|window| window == field));
    }
    let hidden = create("another-project");
    create("another-project");
    let second = create("project");
    issue(
        &temp.0,
        &issuance(
            479,
            "alice",
            "archive-cross",
            archive.clone(),
            &[],
            now() + 120,
        ),
    );
    rpc(&server.address, "archive-cross", &archive, &[]).denied();
    let page = protocol::RepositoryReadRequest {
        version: 1,
        command: protocol::RepositoryReadCommand::Pulls {
            repository: "project".into(),
            after: 0,
            limit: 1,
        },
    };
    let page_rpc = request(
        "project",
        Operation::RepositoryRead {
            request: page.clone(),
        },
    );
    issue(
        &temp.0,
        &issuance(
            471,
            "alice",
            "pull-page-1",
            page_rpc.clone(),
            &[],
            now() + 120,
        ),
    );
    let (response, bytes) = rpc(&server.address, "pull-page-1", &page_rpc, &[]).packet();
    assert!(response.ok);
    let reply: protocol::RepositoryReadReply = binary::decode(&bytes).unwrap();
    reply.validate_for(&page).unwrap();
    match reply {
        protocol::RepositoryReadReply::Pulls {
            items,
            next: Some(cursor),
            ..
        } => {
            assert_eq!(items[0].number, first.number);
            assert_eq!(cursor, first.number);
            assert_eq!((&items[0].base, &items[0].head), (&base, &head));
        }
        _ => panic!("expected first same-repository pull"),
    }
    let page2 = protocol::RepositoryReadRequest {
        version: 1,
        command: protocol::RepositoryReadCommand::Pulls {
            repository: "project".into(),
            after: first.number,
            limit: 1,
        },
    };
    let page2_rpc = request(
        "project",
        Operation::RepositoryRead {
            request: page2.clone(),
        },
    );
    rpc(&server.address, "pull-page-1", &page2_rpc, &[]).denied();
    issue(
        &temp.0,
        &issuance(
            472,
            "alice",
            "pull-page-2",
            page2_rpc.clone(),
            &[],
            now() + 120,
        ),
    );
    let (response, bytes) = rpc(&server.address, "pull-page-2", &page2_rpc, &[]).packet();
    assert!(response.ok);
    let reply: protocol::RepositoryReadReply = binary::decode(&bytes).unwrap();
    reply.validate_for(&page2).unwrap();
    match reply {
        protocol::RepositoryReadReply::Pulls {
            items, next: None, ..
        } => assert_eq!(items[0].number, second.number),
        _ => panic!("expected final same-repository pull"),
    }
    let detail = protocol::RepositoryReadRequest {
        version: 1,
        command: protocol::RepositoryReadCommand::Pull {
            repository: "project".into(),
            number: first.number,
        },
    };
    let detail_rpc = request(
        "project",
        Operation::RepositoryRead {
            request: detail.clone(),
        },
    );
    issue(
        &temp.0,
        &issuance(
            473,
            "alice",
            "pull-detail",
            detail_rpc.clone(),
            &[],
            now() + 120,
        ),
    );
    let (response, bytes) = rpc(&server.address, "pull-detail", &detail_rpc, &[]).packet();
    assert!(response.ok);
    let reply: protocol::RepositoryReadReply = binary::decode(&bytes).unwrap();
    reply.validate_for(&detail).unwrap();
    match reply {
        protocol::RepositoryReadReply::Pull { body, item, .. } => {
            assert_eq!(body, "Description");
            assert_eq!(item.number, first.number);
        }
        _ => panic!("expected pull detail"),
    }
    let cross = protocol::RepositoryReadRequest {
        version: 1,
        command: protocol::RepositoryReadCommand::Pull {
            repository: "project".into(),
            number: hidden.number,
        },
    };
    let cross_rpc = request("project", Operation::RepositoryRead { request: cross });
    issue(
        &temp.0,
        &issuance(
            474,
            "alice",
            "pull-cross",
            cross_rpc.clone(),
            &[],
            now() + 120,
        ),
    );
    rpc(&server.address, "pull-cross", &cross_rpc, &[]).denied();
    let wrong_scope = protocol::RepositoryReadRequest {
        version: 1,
        command: protocol::RepositoryReadCommand::Pulls {
            repository: "another-project".into(),
            after: 0,
            limit: 1,
        },
    };
    let wrong_rpc = request(
        "project",
        Operation::RepositoryRead {
            request: wrong_scope,
        },
    );
    issue(
        &temp.0,
        &issuance(
            475,
            "alice",
            "pull-wrong-scope",
            wrong_rpc.clone(),
            &[],
            now() + 120,
        ),
    );
    rpc(&server.address, "pull-wrong-scope", &wrong_rpc, &[]).denied();
    set_policy(&temp.0, 1, policy(true, false));
    rpc(&server.address, "pull-detail", &detail_rpc, &[]).denied();
}

#[test]
fn strict_author_verification_binds_fixed_commit_actor_and_public_key_bytes() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use wasm_git::repository::{
        author_key_info, AuthorVerificationReason, AuthorVerificationStatus, SignatureFormat,
        SigningIdentity,
    };
    let temp = Temp::new();
    fs::set_permissions(&temp.0, fs::Permissions::from_mode(0o700)).unwrap();
    let repo = Repository::init(temp.0.join("project")).unwrap();
    let key = temp.0.join("author.key");
    let public = temp.0.join("author.pub");
    let generated = Command::new(env!("CARGO_BIN_EXE_wasm-git"))
        .arg("keygen")
        .arg(&key)
        .arg(&public)
        .output()
        .unwrap();
    assert!(
        generated.status.success(),
        "{}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let signature = author_key_info(SignatureFormat::Native, &fs::read(public).unwrap()).unwrap();
    let canonical = STANDARD.decode(signature.public_base64).unwrap();
    let commit = repo
        .commit_signed(
            WASM,
            "signed",
            &SigningIdentity {
                author: "Alice".into(),
                key,
                timestamp: 123,
            },
        )
        .unwrap();
    set_policy(&temp.0, 0, policy(true, true));
    let server = Server::start(&temp.0, true, None);
    let verify = |public: &[u8]| protocol::RepositoryReadRequest {
        version: 1,
        command: protocol::RepositoryReadCommand::Author {
            commit: commit.clone(),
            public_key: Some(protocol::RepositoryAuthorPublicKey {
                sha256: hash(public),
                bytes: public.len() as u64,
            }),
        },
    };
    let expected = verify(&canonical);
    let rpc_request = request(
        "project",
        Operation::RepositoryRead {
            request: expected.clone(),
        },
    );
    issue(
        &temp.0,
        &issuance(
            481,
            "alice",
            "author-read",
            rpc_request.clone(),
            &canonical,
            now() + 120,
        ),
    );
    rpc(&server.address, "author-read", &rpc_request, &[7; 32]).denied();
    let (header, payload) = rpc(&server.address, "author-read", &rpc_request, &canonical).packet();
    assert!(header.ok);
    let reply: protocol::RepositoryReadReply = binary::decode(&payload).unwrap();
    reply.validate_for(&expected).unwrap();
    match reply {
        protocol::RepositoryReadReply::Author { result } => {
            assert_eq!(result.status, AuthorVerificationStatus::Valid);
            assert_eq!(result.signature.unwrap().key_id, signature.key_id);
        }
        _ => panic!("expected author verification"),
    }
    let other = [7u8; 32];
    let wrong = verify(&other);
    let wrong_rpc = request(
        "project",
        Operation::RepositoryRead {
            request: wrong.clone(),
        },
    );
    rpc(&server.address, "author-read", &wrong_rpc, &other).denied();
    issue(
        &temp.0,
        &issuance(
            482,
            "alice",
            "author-wrong-key",
            wrong_rpc.clone(),
            &other,
            now() + 120,
        ),
    );
    let (header, payload) = rpc(&server.address, "author-wrong-key", &wrong_rpc, &other).packet();
    assert!(header.ok);
    let reply: protocol::RepositoryReadReply = binary::decode(&payload).unwrap();
    reply.validate_for(&wrong).unwrap();
    match reply {
        protocol::RepositoryReadReply::Author { result } => {
            assert_eq!(result.status, AuthorVerificationStatus::Unavailable);
            assert_eq!(result.reason, Some(AuthorVerificationReason::KeyMismatch));
        }
        _ => panic!("expected author verification"),
    }
    set_policy(&temp.0, 1, policy(true, false));
    rpc(&server.address, "author-read", &rpc_request, &canonical).denied();
}

fn recover_pull(
    root: &Path,
    n: u64,
    original: &OperationCredentialRequest,
    action: RecoveryAuditAction,
) -> PullMutationStatus {
    let recovery = protocol::OperationRecoveryRequest {
        version: 1,
        recovery_id: id(n),
        original: original.clone(),
        action,
        reconcile: vec![],
    };
    let output = success(command(root, "operation-recover", &recovery));
    let envelope: CommandEnvelope<protocol::OperationRecoveryReply> =
        serde_json::from_value(output).unwrap();
    let reply = envelope
        .validate_for("operation-recover", 0)
        .unwrap()
        .unwrap();
    reply.validate_for(&recovery).unwrap();
    let protocol::RecoveryState::Pull { status } = &reply.state else {
        panic!("expected pull recovery")
    };
    status.clone()
}

#[test]
fn strict_pull_mutations_replay_and_recover_the_exact_original_operation() {
    use wasm_git::{
        protocol::PullMutationState,
        pull::{PullEventKind, ReviewDecision},
    };
    let temp = Temp::new();
    fs::set_permissions(&temp.0, fs::Permissions::from_mode(0o700)).unwrap();
    let repo = Repository::init(temp.0.join("project")).unwrap();
    let base = repo.commit(WASM, "base").unwrap();
    repo.create_branch("topic", &base).unwrap();
    repo.switch_branch("topic").unwrap();
    let head = repo.commit(WASM, "first feature").unwrap();
    repo.switch_branch("main").unwrap();
    set_policy(&temp.0, 0, policy(true, true));
    let server = Server::start(&temp.0, true, None);
    let original = |n: u64, actor: &str, token: &str, action: PullMutationCommand| {
        let mutation = PullMutation {
            version: 1,
            operation_id: id(n),
            command: action,
        };
        issuance(
            n,
            actor,
            token,
            request("project", Operation::PullMutation { mutation }),
            &[],
            now() + 120,
        )
    };
    let send = |request: &OperationCredentialRequest, token: &str| {
        let (header, bytes) = rpc(&server.address, token, &request.request, &[]).packet();
        assert!(header.ok, "{:?}", header.error);
        let status: PullMutationStatus = binary::decode(&bytes).unwrap();
        status.validate_scope(request).unwrap();
        status
    };
    let recover =
        |n, request: &OperationCredentialRequest, action| recover_pull(&temp.0, n, request, action);
    let create = original(
        501,
        "alice",
        "pull-create",
        PullMutationCommand::Create {
            source_branch: "topic".into(),
            base_branch: "main".into(),
            head: head.clone(),
            base: base.clone(),
            title: "Feature".into(),
            body: "Review the change".into(),
            draft: false,
        },
    );
    issue(&temp.0, &create);
    let (first, second) = std::thread::scope(|scope| {
        let a = scope.spawn(|| send(&create, "pull-create"));
        let b = scope.spawn(|| send(&create, "pull-create"));
        (a.join().unwrap(), b.join().unwrap())
    });
    assert_eq!(first, second);
    let PullMutationState::Applied { receipt } = &first.state else {
        panic!("create did not apply")
    };
    assert_eq!((receipt.number, receipt.revision), (1, 1));
    assert_eq!((&receipt.base, &receipt.head), (&base, &head));
    assert_eq!(recover(601, &create, RecoveryAuditAction::Inspect), first);
    let Operation::PullMutation { mutation } = &create.request.operation else {
        unreachable!()
    };
    let mut cli = Command::new(env!("CARGO_BIN_EXE_wasm-git"));
    cli.args([
        "--format",
        "json",
        "pull-mutation-rpc",
        &format!("http://{}/project", server.address),
    ])
    .env("WASM_GIT_REMOTE_TOKEN", "pull-create");
    let output = bounded_output(cli, Some(&serde_json::to_vec(mutation).unwrap()));
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let envelope: CommandEnvelope<PullMutationStatus> =
        serde_json::from_slice(&output.stdout).unwrap();
    protocol::IntegrationValidation::PullMutationCliReply {
        original: create.clone(),
        process_exit: 0,
        response: envelope,
    }
    .validate()
    .unwrap();
    assert_eq!(repo.pulls(0, 100).unwrap().records.len(), 1);
    let mut changed = create.clone();
    if let Operation::PullMutation { mutation } = &mut changed.request.operation {
        if let PullMutationCommand::Create { title, .. } = &mut mutation.command {
            *title = "Different".into();
        }
    }
    rpc(&server.address, "pull-create", &changed.request, &[]).denied();
    assert!(!command(&temp.0, "operation-credential-issue", &changed)
        .status
        .success());
    let approve = original(
        502,
        "bob",
        "pull-review",
        PullMutationCommand::Review {
            number: 1,
            revision: 1,
            head: head.clone(),
            base: base.clone(),
            decision: ReviewDecision::Approve,
            body: "Reviewed".into(),
        },
    );
    issue(&temp.0, &approve);
    let reviewed = send(&approve, "pull-review");
    assert!(
        matches!(&reviewed.state, PullMutationState::Applied { receipt } if receipt.revision == 2)
    );
    let self_review = original(
        503,
        "alice",
        "pull-self-review",
        PullMutationCommand::Review {
            number: 1,
            revision: 2,
            head: head.clone(),
            base: base.clone(),
            decision: ReviewDecision::Approve,
            body: String::new(),
        },
    );
    issue(&temp.0, &self_review);
    let (rejected, _) = rpc(
        &server.address,
        "pull-self-review",
        &self_review.request,
        &[],
    )
    .packet();
    assert!(!rejected.ok && rejected.publication_unknown);
    assert!(matches!(
        recover(603, &self_review, RecoveryAuditAction::Close).state,
        PullMutationState::Closed
    ));
    assert!(matches!(
        send(&self_review, "pull-self-review").state,
        PullMutationState::Closed
    ));
    repo.switch_branch("topic").unwrap();
    let new_head = repo.commit(WASM, "updated feature").unwrap();
    repo.switch_branch("main").unwrap();
    let refresh = original(
        504,
        "alice",
        "pull-refresh",
        PullMutationCommand::Refresh {
            number: 1,
            revision: 2,
            head: head.clone(),
            base: base.clone(),
            new_head: new_head.clone(),
            new_base: base.clone(),
        },
    );
    issue(&temp.0, &refresh);
    let refreshed = send(&refresh, "pull-refresh");
    assert!(
        matches!(&refreshed.state, PullMutationState::Applied { receipt } if receipt.revision == 3 && receipt.head == new_head)
    );
    assert_eq!(send(&create, "pull-create"), first);
    assert_eq!(send(&refresh, "pull-refresh"), refreshed);
    let stale = original(
        505,
        "bob",
        "pull-stale",
        PullMutationCommand::Review {
            number: 1,
            revision: 2,
            head: head.clone(),
            base: base.clone(),
            decision: ReviewDecision::Approve,
            body: String::new(),
        },
    );
    issue(&temp.0, &stale);
    let (rejected, _) = rpc(&server.address, "pull-stale", &stale.request, &[]).packet();
    assert!(!rejected.ok && rejected.publication_unknown);
    assert!(matches!(
        recover(605, &stale, RecoveryAuditAction::Close).state,
        PullMutationState::Closed
    ));
    let comment = original(
        506,
        "bob",
        "pull-comment",
        PullMutationCommand::Comment {
            number: 1,
            revision: 3,
            head: new_head.clone(),
            base: base.clone(),
            body: "Comment".into(),
        },
    );
    issue(&temp.0, &comment);
    let commented = send(&comment, "pull-comment");
    assert!(
        matches!(&commented.state, PullMutationState::Applied { receipt } if receipt.revision == 4)
    );
    assert_eq!(send(&comment, "pull-comment"), commented);
    let record = repo.pull(1).unwrap();
    assert_eq!(
        record
            .events
            .iter()
            .filter(|e| matches!(e.kind, PullEventKind::Comment { .. }))
            .count(),
        1
    );
    let event_page = |after, revision| protocol::RepositoryReadRequest {
        version: 1,
        command: protocol::RepositoryReadCommand::PullEvents {
            repository: "project".into(),
            number: 1,
            revision,
            after,
            limit: 2,
        },
    };
    let first_events = event_page(0, 4);
    let events_request = request(
        "project",
        Operation::RepositoryRead {
            request: first_events.clone(),
        },
    );
    issue(
        &temp.0,
        &issuance(
            509,
            "bob",
            "pull-events-first",
            events_request.clone(),
            &[],
            now() + 120,
        ),
    );
    let (header, bytes) = rpc(&server.address, "pull-events-first", &events_request, &[]).packet();
    assert!(header.ok);
    let events: protocol::RepositoryReadReply = binary::decode(&bytes).unwrap();
    events.validate_for(&first_events).unwrap();
    let protocol::RepositoryReadReply::PullEvents {
        items,
        next: Some(cursor),
        ..
    } = events
    else {
        panic!("expected first event page")
    };
    assert_eq!(items.len(), 2);
    assert!(matches!(items[0].event.kind, PullEventKind::Created { .. }));
    assert!(matches!(items[1].event.kind, PullEventKind::Review { .. }));
    let second_events = event_page(cursor, 4);
    let second_request = request(
        "project",
        Operation::RepositoryRead {
            request: second_events.clone(),
        },
    );
    rpc(&server.address, "pull-events-first", &second_request, &[]).denied();
    issue(
        &temp.0,
        &issuance(
            510,
            "bob",
            "pull-events-second",
            second_request.clone(),
            &[],
            now() + 120,
        ),
    );
    let (header, bytes) = rpc(&server.address, "pull-events-second", &second_request, &[]).packet();
    assert!(header.ok);
    let events: protocol::RepositoryReadReply = binary::decode(&bytes).unwrap();
    events.validate_for(&second_events).unwrap();
    let protocol::RepositoryReadReply::PullEvents {
        items, next: None, ..
    } = events
    else {
        panic!("expected final event page")
    };
    assert_eq!(items.len(), 2);
    assert!(matches!(
        items[0].event.kind,
        PullEventKind::Refreshed { .. }
    ));
    assert!(matches!(items[1].event.kind, PullEventKind::Comment { .. }));
    let stale_events = event_page(0, 3);
    let stale_request = request(
        "project",
        Operation::RepositoryRead {
            request: stale_events,
        },
    );
    issue(
        &temp.0,
        &issuance(
            511,
            "bob",
            "pull-events-stale",
            stale_request.clone(),
            &[],
            now() + 120,
        ),
    );
    assert!(
        !rpc(&server.address, "pull-events-stale", &stale_request, &[])
            .packet()
            .0
            .ok
    );
    let never_sent = original(
        507,
        "alice",
        "pull-never-sent",
        PullMutationCommand::Create {
            source_branch: "topic".into(),
            base_branch: "main".into(),
            head: new_head.clone(),
            base: base.clone(),
            title: "Never created".into(),
            body: String::new(),
            draft: false,
        },
    );
    issue(&temp.0, &never_sent);
    assert!(matches!(
        recover(607, &never_sent, RecoveryAuditAction::Inspect).state,
        PullMutationState::Unobserved
    ));
    assert!(matches!(
        recover(608, &never_sent, RecoveryAuditAction::Close).state,
        PullMutationState::Closed
    ));
    assert!(matches!(
        send(&never_sent, "pull-never-sent").state,
        PullMutationState::Closed
    ));
    assert_eq!(repo.pulls(0, 100).unwrap().records.len(), 1);
    let lost = original(
        508,
        "alice",
        "pull-lost-ack",
        PullMutationCommand::Create {
            source_branch: "topic".into(),
            base_branch: "main".into(),
            head: new_head,
            base,
            title: "Lost acknowledgement".into(),
            body: String::new(),
            draft: false,
        },
    );
    issue(&temp.0, &lost);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = listener.local_addr().unwrap();
    let upstream = server.address.clone();
    let worker = std::thread::spawn(move || {
        let (mut client, _) = listener.accept().unwrap();
        let mut request = Vec::new();
        client.read_to_end(&mut request).unwrap();
        let mut holder = TcpStream::connect(upstream).unwrap();
        holder.write_all(&request).unwrap();
        holder.shutdown(Shutdown::Write).unwrap();
        let mut acknowledgement = Vec::new();
        holder.read_to_end(&mut acknowledgement).unwrap();
        assert!(acknowledgement.starts_with(b"HTTP/1.1 200"));
        // The holder completed, but the transport deliberately drops its reply.
    });
    let mut packet = Vec::new();
    protocol::write_packet(&mut packet, &lost.request, &[]).unwrap();
    let mut client = TcpStream::connect(proxy).unwrap();
    write!(client, "POST /v1/wasm-git HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer pull-lost-ack\r\nContent-Length: {}\r\n\r\n", packet.len()).unwrap();
    client.write_all(&packet).unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let mut dropped = Vec::new();
    client.read_to_end(&mut dropped).unwrap();
    worker.join().unwrap();
    assert!(dropped.is_empty());
    let recovered = recover(609, &lost, RecoveryAuditAction::Inspect);
    assert!(
        matches!(&recovered.state, PullMutationState::Applied { receipt } if receipt.number == 2)
    );
    assert_eq!(send(&lost, "pull-lost-ack"), recovered);
    assert_eq!(repo.pulls(0, 100).unwrap().records.len(), 2);
    set_policy(&temp.0, 1, policy(true, false));
    rpc(&server.address, "pull-create", &create.request, &[]).denied();
}

fn issue_pull(
    root: &Path,
    n: u64,
    actor: &str,
    command: PullMutationCommand,
) -> (OperationCredentialRequest, String) {
    let token = format!("pull-state-{n}");
    let mutation = PullMutation {
        version: 1,
        operation_id: id(n),
        command,
    };
    let original = issuance(
        n,
        actor,
        &token,
        request("project", Operation::PullMutation { mutation }),
        &[],
        now() + 120,
    );
    issue(root, &original);
    (original, token)
}

fn send_pull(
    server: &Server,
    (original, token): &(OperationCredentialRequest, String),
) -> PullMutationStatus {
    let (header, bytes) = rpc(&server.address, token, &original.request, &[]).packet();
    assert!(header.ok, "{:?}", header.error);
    let status: PullMutationStatus = binary::decode(&bytes).unwrap();
    status.validate_scope(original).unwrap();
    status
}

#[test]
fn strict_pull_lifecycle_and_checks_require_current_issuer_authority() {
    use wasm_git::{
        protocol::PullMutationState,
        pull::{CheckState, PullEventKind, PullState},
    };
    let temp = Temp::new();
    fs::set_permissions(&temp.0, fs::Permissions::from_mode(0o700)).unwrap();
    let repo = Repository::init(temp.0.join("project")).unwrap();
    let base = repo.commit(WASM, "base").unwrap();
    repo.create_branch("topic", &base).unwrap();
    repo.switch_branch("topic").unwrap();
    let head = repo.commit(WASM, "feature").unwrap();
    repo.switch_branch("main").unwrap();
    set_policy(&temp.0, 0, policy(true, true));
    let config = temp.0.join("protection.json");
    let compiled = temp.0.join("protection.bin");
    fs::write(
        &config,
        json!({"version":1,"rules":[{"repository":"project","branches":["refs/heads/main"],
        "required_reviews":1,"required_checks":["build"],"check_issuers":{"build":["bob"]}}]})
        .to_string(),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_wasm-git-server"))
        .arg("compile-protection")
        .arg(&config)
        .arg(&compiled)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let server = Server::start_with_protection(&temp.0, true, None, Some(&compiled));
    let original = |n, actor: &str, command| issue_pull(&temp.0, n, actor, command);
    let send = |request: &(OperationCredentialRequest, String)| send_pull(&server, request);
    let create = original(
        521,
        "alice",
        PullMutationCommand::Create {
            source_branch: "topic".into(),
            base_branch: "main".into(),
            head: head.clone(),
            base: base.clone(),
            title: "Feature".into(),
            body: String::new(),
            draft: false,
        },
    );
    assert!(matches!(
        send(&create).state,
        PullMutationState::Applied { .. }
    ));
    let fake = original(
        522,
        "alice",
        PullMutationCommand::Check {
            number: 1,
            revision: 1,
            head: head.clone(),
            base: base.clone(),
            context: "build".into(),
            state: CheckState::Success,
            description: String::new(),
        },
    );
    let (denied, _) = rpc(&server.address, &fake.1, &fake.0.request, &[]).packet();
    assert!(!denied.ok && denied.publication_unknown);
    let check = original(
        523,
        "bob",
        PullMutationCommand::Check {
            number: 1,
            revision: 1,
            head: head.clone(),
            base: base.clone(),
            context: "build".into(),
            state: CheckState::Success,
            description: String::new(),
        },
    );
    assert!(
        matches!(send(&check).state, PullMutationState::Applied { receipt } if receipt.revision == 2)
    );
    let update = original(
        524,
        "alice",
        PullMutationCommand::Update {
            number: 1,
            revision: 2,
            head: head.clone(),
            base: base.clone(),
            title: Some("Renamed".into()),
            body: None,
        },
    );
    let updated = send(&update);
    assert!(
        matches!(updated.state, PullMutationState::Applied { ref receipt } if receipt.revision == 3)
    );
    let draft = original(
        525,
        "alice",
        PullMutationCommand::Draft {
            number: 1,
            revision: 3,
            head: head.clone(),
            base: base.clone(),
        },
    );
    send(&draft);
    assert_eq!(repo.pull(1).unwrap().state, PullState::Draft);
    let ready = original(
        526,
        "alice",
        PullMutationCommand::Ready {
            number: 1,
            revision: 4,
            head: head.clone(),
            base: base.clone(),
        },
    );
    send(&ready);
    assert_eq!(repo.pull(1).unwrap().state, PullState::Open);
    let close = original(
        527,
        "alice",
        PullMutationCommand::Close {
            number: 1,
            revision: 5,
            head: head.clone(),
            base: base.clone(),
        },
    );
    send(&close);
    assert_eq!(repo.pull(1).unwrap().state, PullState::Closed);
    let reopen = original(
        528,
        "alice",
        PullMutationCommand::Reopen {
            number: 1,
            revision: 6,
            head,
            base,
        },
    );
    send(&reopen);
    assert_eq!(repo.pull(1).unwrap().state, PullState::Open);
    assert_eq!(send(&update), updated);
    let record = repo.pull(1).unwrap();
    assert_eq!(record.title, "Renamed");
    assert_eq!(
        record
            .events
            .iter()
            .filter(|e| matches!(e.kind, PullEventKind::Check { .. }))
            .count(),
        1
    );
    assert!(!record
        .events
        .iter()
        .any(|e| matches!(e.kind, PullEventKind::Refreshed { .. })));
}

fn strict_merge_fixture(root: &Path) -> (Server, Repository, String, String) {
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let source = Repository::init(root.join("source")).unwrap();
    let base = source.commit(WASM, "base").unwrap();
    source.create_branch("topic", &base).unwrap();
    source.switch_branch("topic").unwrap();
    let head = source.commit(WASM, "topic").unwrap();
    source.switch_branch("main").unwrap();
    let repo = Repository::clone_local(root.join("source"), root.join("project")).unwrap();
    set_policy(root, 0, policy(true, true));
    let server = Server::start(root, true, None);
    let create = issue_pull(
        root,
        581,
        "alice",
        PullMutationCommand::Create {
            source_branch: "topic".into(),
            base_branch: "main".into(),
            base: base.clone(),
            head: head.clone(),
            title: "A change".into(),
            body: String::new(),
            draft: false,
        },
    );
    assert!(
        matches!(send_pull(&server, &create).state, protocol::PullMutationState::Applied { receipt }
        if (receipt.number, receipt.revision) == (1, 1))
    );
    (server, repo, base, head)
}

#[cfg(target_os = "linux")]
#[test]
fn strict_merge_requires_fresh_check_after_hosted_protection_round_trip() {
    use protocol::{
        HostingChange, HostingOutcome, HostingReply, HostingRequest, HostingRule, PullMutationState,
    };
    use wasm_git::pull::{CheckState, MergeMethod, PullState};

    let temp = Temp::new();
    let (server, repo, base, head) = strict_merge_fixture(&temp.0);
    let expires_at = now() + 120;
    let manage = |n, expected_revision, change| {
        let original = HostingRequest {
            version: 1,
            operation_id: id(n),
            repository: "project".into(),
            actor: "alice".into(),
            policy_generation: 1,
            expires_at,
            expected_revision,
            change,
        };
        let output = success(command(&temp.0, "repository-manage", &original));
        let envelope: CommandEnvelope<HostingReply> = serde_json::from_value(output).unwrap();
        let reply = envelope
            .validate_for("repository-manage", 0)
            .unwrap()
            .unwrap();
        reply.validate_for(&original).unwrap();
        assert_eq!(reply.outcome, HostingOutcome::Applied);
    };
    let main_rule = |methods| HostingRule {
        reference: "refs/heads/main".into(),
        required_reviews: 0,
        check_issuers: BTreeMap::from([("build".into(), vec!["bob".into()])]),
        methods,
    };
    let check = |n, revision| {
        issue_pull(
            &temp.0,
            n,
            "bob",
            PullMutationCommand::Check {
                number: 1,
                revision,
                head: head.clone(),
                base: base.clone(),
                context: "build".into(),
                state: CheckState::Success,
                description: String::new(),
            },
        )
    };
    let merge = |n, revision| {
        issue_pull(
            &temp.0,
            n,
            "alice",
            PullMutationCommand::Merge {
                number: 1,
                revision,
                head: head.clone(),
                base: base.clone(),
                method: MergeMethod::FastForward,
                message: "Integrate change".into(),
            },
        )
    };

    manage(590, 0, HostingChange::Enroll);
    let main = main_rule(vec![MergeMethod::FastForward]);
    let a = HostingChange::Protect(vec![main.clone()]);
    manage(591, 0, a.clone());
    let first = check(592, 1);
    let checked = send_pull(&server, &first);
    assert!(
        matches!(&checked.state, PullMutationState::Applied { receipt } if receipt.revision == 2)
    );
    let delayed = check(601, 2);

    // No intervening PR traffic. Both policies allow this merge method and issuer.
    let b = main_rule(vec![MergeMethod::FastForward, MergeMethod::Squash]);
    manage(593, 1, HostingChange::Protect(vec![b]));
    manage(594, 2, a.clone());
    assert_eq!(send_pull(&server, &first), checked);
    let stale = merge(595, 2);
    let (denied, _) = rpc(&server.address, &stale.1, &stale.0.request, &[]).packet();
    assert!(
        !denied.ok && denied.error.as_deref().is_some_and(|e| e.contains("check")),
        "{denied:?}"
    );
    assert!(matches!(
        recover_pull(&temp.0, 596, &stale.0, RecoveryAuditAction::Close).state,
        PullMutationState::Closed
    ));
    assert_eq!(repo.resolve("main").unwrap(), base);
    let open = repo.pull(1).unwrap();
    assert_eq!((open.state, open.version), (PullState::Open, 2));

    // Reissuing the same credential cannot move its first issuance past the change.
    issue(&temp.0, &delayed.0);
    let (denied, _) = rpc(&server.address, &delayed.1, &delayed.0.request, &[]).packet();
    assert!(
        !denied.ok,
        "delayed check accepted at unchanged PR revision: {denied:?}"
    );
    assert!(matches!(
        recover_pull(&temp.0, 602, &delayed.0, RecoveryAuditAction::Close).state,
        PullMutationState::Closed
    ));
    assert_eq!(repo.pull(1).unwrap().version, 2);

    assert!(
        matches!(send_pull(&server, &check(597, 2)).state, PullMutationState::Applied { receipt } if receipt.revision == 3)
    );
    // Neither an exact replay nor a change confined to another branch invalidates main.
    manage(594, 2, a);
    let other = HostingRule {
        reference: "refs/heads/other".into(),
        ..main.clone()
    };
    manage(603, 3, HostingChange::Protect(vec![main, other]));
    let fresh = merge(598, 3);
    let merged = send_pull(&server, &fresh);
    assert!(
        matches!(&merged.state, PullMutationState::Applied { receipt } if receipt.merged_commit.as_ref() == Some(&head))
    );
    assert_eq!(repo.resolve("main").unwrap(), head);

    manage(
        599,
        4,
        HostingChange::Protect(vec![main_rule(vec![MergeMethod::Squash])]),
    );
    assert_eq!(
        recover_pull(&temp.0, 600, &fresh.0, RecoveryAuditAction::Inspect),
        merged
    );
    assert_eq!(repo.resolve("main").unwrap(), head);
}

#[test]
fn strict_merge_methods_reconcile_the_original_publication() {
    use protocol::PullMutationState;
    use wasm_git::pull::{MergeMethod, PullState};
    for method in [
        MergeMethod::FastForward,
        MergeMethod::Merge,
        MergeMethod::Squash,
    ] {
        let temp = Temp::new();
        let (server, repo, base, head) = strict_merge_fixture(&temp.0);
        let (merge, token) = issue_pull(
            &temp.0,
            582,
            "alice",
            PullMutationCommand::Merge {
                number: 1,
                revision: 1,
                head: head.clone(),
                base: base.clone(),
                method,
                message: "Integrate change".into(),
            },
        );
        let mut packet = Vec::new();
        protocol::write_packet(&mut packet, &merge.request, &[]).unwrap();
        let mut client = TcpStream::connect(&server.address).unwrap();
        write!(client,"POST /v1/wasm-git HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\n\r\n",packet.len()).unwrap();
        client.write_all(&packet).unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        // The server publishes before writing the HTTP header. Wait for that
        // boundary without taking the repository writer lock or consuming
        // the acknowledgement, then discard the connection.
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        assert_eq!(client.peek(&mut [0u8; 1]).unwrap(), 1);
        drop(client);
        assert_eq!(repo.pull(1).unwrap().state, PullState::Merged);
        let status = recover_pull(&temp.0, 583, &merge, RecoveryAuditAction::Inspect);
        let PullMutationState::Applied { receipt } = &status.state else {
            panic!("unconfirmed merge: {:?}", status.state)
        };
        assert_eq!(receipt.revision, 3);
        assert_eq!(repo.state().unwrap().tip(), receipt.merged_commit.as_ref());
        let merged = repo
            .read_commit(receipt.merged_commit.as_ref().unwrap())
            .unwrap();
        match method {
            MergeMethod::FastForward => assert_eq!(merged.id, head),
            MergeMethod::Squash => assert_eq!(merged.commit.parents, vec![base]),
            MergeMethod::Merge => assert_eq!(merged.commit.parents, vec![base, head]),
        };
        let (response, bytes) = rpc(&server.address, &token, &merge.request, &[]).packet();
        assert!(response.ok);
        assert_eq!(
            binary::decode::<PullMutationStatus>(&bytes).unwrap(),
            status
        );
    }
}

#[test]
fn shared_capture_requires_source_grant_and_survives_revocation_and_source_deletion() {
    use wasm_git::protocol::{
        PullMutation, PullMutationCommand, PullMutationState, PullMutationStatus,
        RepositoryReadCommand, RepositoryReadReply, RepositoryReadRequest,
    };
    let temp = Temp::new();
    fs::set_permissions(&temp.0, fs::Permissions::from_mode(0o700)).unwrap();
    let target = Repository::init(temp.0.join("project")).unwrap();
    let base = target.commit(WASM, "target base").unwrap();
    let grant = json!({"repository":"*", "read":true, "write":["refs/heads/*"], "force":false, "create":true, "release_retention":true});
    let reader = json!({"repository":"project", "read":true, "write":[], "force":false, "create":false, "release_retention":false});
    set_policy(
        &temp.0,
        0,
        json!({"version":3,"principals":[
        {"name":"alice","token_sha256":hash(b"alice-legacy"),"grants":[grant]},
        {"name":"bob","token_sha256":hash(b"bob-legacy"),"grants":[reader]}]}),
    );
    let server = Server::start(&temp.0, true, None);
    issue(
        &temp.0,
        &issuance(
            701,
            "alice",
            "activate-sharing",
            request("project", Operation::Advertise {}),
            &[],
            now() + 120,
        ),
    );
    let create_source = json!({"version":1,"actor":"alice","repository":"source","operation_id":id(702),
        "policy_generation":1,"expires_at":now()+120,"source":null});
    assert_eq!(
        success(command(&temp.0, "repository-create", &create_source))["result"]["value"]
            ["created"],
        true
    );
    let source = Repository::open(temp.0.join("source")).unwrap();
    let head = source.commit(WASM, "source change").unwrap();
    let mutation = |operation, command| {
        issuance(
            operation,
            "alice",
            &format!("share-{operation}"),
            request(
                "project",
                Operation::PullMutation {
                    mutation: PullMutation {
                        version: 1,
                        operation_id: id(operation),
                        command,
                    },
                },
            ),
            &[],
            now() + 120,
        )
    };
    let make_create = || PullMutationCommand::CreateShared {
        source_repository: "source".into(),
        source_branch: "main".into(),
        base_branch: "main".into(),
        head: head.clone(),
        base: base.clone(),
        title: "Shared change".into(),
        body: "captured".into(),
        draft: false,
    };
    let denied = mutation(703, make_create());
    issue(&temp.0, &denied);
    assert!(
        !rpc(&server.address, "share-703", &denied.request, &[])
            .packet()
            .0
            .ok
    );
    let manage = |id_value, revision, change| {
        json!({"version":1,"actor":"alice","repository":"source","policy_generation":1,"expires_at":now()+120,
        "operation_id":id(id_value),"expected_revision":revision,"change":change})
    };
    let grant = manage(
        704,
        0,
        json!({"delegate":{"managers":[],"shares":[{"repository":"project","actor":"alice"}]}}),
    );
    assert_eq!(
        success(command(&temp.0, "repository-manage", &grant))["result"]["value"]["outcome"],
        "applied"
    );
    let original = mutation(705, make_create());
    issue(&temp.0, &original);
    let (reply, bytes) = rpc(&server.address, "share-705", &original.request, &[]).packet();
    assert!(reply.ok, "{:?}", reply.error);
    let status: PullMutationStatus = binary::decode(&bytes).unwrap();
    status.validate_scope(&original).unwrap();
    assert!(
        matches!(status.state, PullMutationState::Applied { ref receipt } if receipt.number == 1 && receipt.revision == 1)
    );
    let permitted_refresh = mutation(
        712,
        PullMutationCommand::RefreshShared {
            source_repository: "source".into(),
            number: 1,
            revision: 1,
            head: head.clone(),
            base: base.clone(),
            new_head: head.clone(),
            new_base: base.clone(),
        },
    );
    issue(&temp.0, &permitted_refresh);
    let (header, bytes) = rpc(
        &server.address,
        "share-712",
        &permitted_refresh.request,
        &[],
    )
    .packet();
    assert!(header.ok, "{:?}", header.error);
    let refreshed: PullMutationStatus = binary::decode(&bytes).unwrap();
    refreshed.validate_scope(&permitted_refresh).unwrap();
    assert!(
        matches!(refreshed.state, PullMutationState::Applied { ref receipt } if receipt.revision == 2)
    );
    assert_eq!(
        target
            .pull(1)
            .unwrap()
            .events
            .iter()
            .filter(|event| matches!(
                event.kind,
                wasm_git::pull::PullEventKind::SharedCapture { .. }
            ))
            .count(),
        2
    );
    let read = RepositoryReadRequest {
        version: 1,
        command: RepositoryReadCommand::Pull {
            repository: "project".into(),
            number: 1,
        },
    };
    let query = request(
        "project",
        Operation::RepositoryRead {
            request: read.clone(),
        },
    );
    issue(
        &temp.0,
        &issuance(706, "bob", "target-reader", query.clone(), &[], now() + 120),
    );
    let (header, bytes) = rpc(&server.address, "target-reader", &query, &[]).packet();
    assert!(header.ok);
    let reply: RepositoryReadReply = binary::decode(&bytes).unwrap();
    reply.validate_for(&read).unwrap();
    assert!(
        matches!(reply, RepositoryReadReply::Pull { ref item, .. } if item.source_repository == "source" && item.head == head)
    );
    let source_read = request("source", Operation::Advertise {});
    issue(
        &temp.0,
        &issuance(
            707,
            "bob",
            "source-denied",
            source_read.clone(),
            &[],
            now() + 120,
        ),
    );
    rpc(&server.address, "source-denied", &source_read, &[]).denied();
    let revoke = manage(708, 1, json!({"delegate":{"managers":[],"shares":[]}}));
    assert_eq!(
        success(command(&temp.0, "repository-manage", &revoke))["result"]["value"]["outcome"],
        "applied"
    );
    let refresh = mutation(
        709,
        PullMutationCommand::RefreshShared {
            source_repository: "source".into(),
            number: 1,
            revision: 2,
            head: head.clone(),
            base: base.clone(),
            new_head: head.clone(),
            new_base: base.clone(),
        },
    );
    issue(&temp.0, &refresh);
    assert!(
        !rpc(&server.address, "share-709", &refresh.request, &[])
            .packet()
            .0
            .ok
    );
    let delete = manage(710, 2, json!("delete"));
    assert_eq!(
        success(command(&temp.0, "repository-manage", &delete))["result"]["value"]["outcome"],
        "applied"
    );
    let (header, bytes) = rpc(&server.address, "target-reader", &query, &[]).packet();
    assert!(header.ok);
    let reply: RepositoryReadReply = binary::decode(&bytes).unwrap();
    reply.validate_for(&read).unwrap();
    assert!(matches!(reply, RepositoryReadReply::Pull { item, .. } if item.head == head));
    let fixed = RepositoryReadRequest {
        version: 1,
        command: RepositoryReadCommand::ProgramBundle {
            commit: head.clone(),
            offset: 0,
            expected: None,
        },
    };
    let fixed_request = request(
        "project",
        Operation::RepositoryRead {
            request: fixed.clone(),
        },
    );
    issue(
        &temp.0,
        &issuance(
            713,
            "bob",
            "shared-program",
            fixed_request.clone(),
            &[],
            now() + 120,
        ),
    );
    let (header, bytes) = rpc(&server.address, "shared-program", &fixed_request, &[]).packet();
    assert!(header.ok);
    let reply: RepositoryReadReply = binary::decode(&bytes).unwrap();
    reply.validate_for(&fixed).unwrap();
    let RepositoryReadReply::ProgramBundle { bytes, .. } = reply else {
        panic!("expected captured program")
    };
    assert_eq!(Repository::bundle_state(&bytes).unwrap().tip(), Some(&head));
    let archive = RepositoryReadRequest {
        version: 1,
        command: RepositoryReadCommand::CollaborationBundle {
            repository: "project".into(),
            offset: 0,
            expected: None,
        },
    };
    let archive_request = request(
        "project",
        Operation::RepositoryRead {
            request: archive.clone(),
        },
    );
    issue(
        &temp.0,
        &issuance(
            711,
            "alice",
            "shared-archive",
            archive_request.clone(),
            &[],
            now() + 120,
        ),
    );
    let (header, bytes) = rpc(&server.address, "shared-archive", &archive_request, &[]).packet();
    assert!(header.ok);
    let reply: RepositoryReadReply = binary::decode(&bytes).unwrap();
    reply.validate_for(&archive).unwrap();
    let RepositoryReadReply::CollaborationBundle { bytes, .. } = reply else {
        panic!("expected archive")
    };
    assert!(bytes
        .windows(b"pulls/1.json".len())
        .any(|part| part == b"pulls/1.json"));
    assert!(bytes
        .windows(b"SharedCapture".len())
        .any(|part| part == b"SharedCapture"));
}

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "wasm-git-operation-credentials-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn id(value: u64) -> String {
    format!("{value:064x}")
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn wait_until(expiry: u64) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while now() < expiry {
        assert!(
            Instant::now() < deadline,
            "clock did not reach credential expiry"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_for(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(12);
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn bounded_output(mut command: Command, input: Option<&[u8]>) -> Output {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    command.stdin(if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    let mut child = command.spawn().unwrap();
    if let Some(input) = input {
        if let Err(error) = child.stdin.take().unwrap().write_all(input) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("write command input: {error}");
        }
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return child.wait_with_output().unwrap(),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            result => {
                let _ = child.kill();
                let output = child.wait_with_output().unwrap();
                panic!(
                    "command did not finish ({result:?}): {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
    }
}

fn command(root: &Path, name: &str, input: &impl serde::Serialize) -> Output {
    let path = root.join(format!(
        "request-{}.json",
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(&path, serde_json::to_vec(input).unwrap()).unwrap();
    let mut process = Command::new(env!("CARGO_BIN_EXE_wasm-git-server"));
    process.args(["--format", "json", name]).arg(root).arg(path);
    bounded_output(process, None)
}

fn success(output: Output) -> Value {
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn validate(value: Value, expected: bool) {
    let mut process = Command::new(env!("CARGO_BIN_EXE_wasm-git"));
    process.args(["--format", "json", "integration-validate"]);
    let result = bounded_output(process, Some(&serde_json::to_vec(&value).unwrap()));
    assert_eq!(
        result.status.success(),
        expected,
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
}

fn policy(alice_exists: bool, alice_allowed: bool) -> Value {
    let grant = json!({"repository":"*", "read":true, "write":["refs/heads/*"],
        "force":false, "create":false, "release_retention":true});
    let mut principals =
        vec![json!({"name":"bob", "token_sha256":hash(b"bob-legacy"), "grants":[grant.clone()]})];
    if alice_exists {
        principals.push(json!({"name":"alice", "token_sha256":hash(b"alice-legacy"),
            "grants":if alice_allowed { vec![grant] } else { vec![] }}));
    }
    json!({"version":3, "principals":principals})
}

fn set_policy(root: &Path, generation: u64, value: Value) {
    let result = success(command(
        root,
        "policy-set",
        &json!({"version":1,
        "operation_id":id(1000 + generation), "expected_generation":generation, "policy":value}),
    ));
    assert_eq!(result["result"]["value"]["outcome"], "applied");
}

fn request(repository: &str, operation: Operation) -> Request {
    Request {
        version: 1,
        repository: repository.into(),
        operation,
    }
}

fn issuance(
    number: u64,
    actor: &str,
    token: &str,
    request: Request,
    payload: &[u8],
    expiry: u64,
) -> OperationCredentialRequest {
    OperationCredentialRequest {
        version: 1,
        operation_id: id(number),
        actor: actor.into(),
        token_sha256: hash(token.as_bytes()),
        request,
        payload_sha256: hash(payload),
        expires_at: expiry,
        policy_generation: 1,
    }
}

fn issue(root: &Path, request: &OperationCredentialRequest) -> OperationCredentialReceipt {
    let result = success(command(root, "operation-credential-issue", request));
    let envelope: CommandEnvelope<OperationCredentialReceipt> =
        serde_json::from_value(result.clone()).unwrap();
    let receipt = envelope
        .validate_for("operation-credential-issue", 0)
        .unwrap()
        .unwrap()
        .clone();
    receipt.validate_request(request).unwrap();
    validate(
        json!({"kind":"operation_credential_issue_cli_reply", "request":request,
        "process_exit":0, "response":result}),
        true,
    );
    receipt
}

fn query_credential(
    root: &Path,
    original: &OperationCredentialRequest,
) -> OperationCredentialReceipt {
    let query = OperationCredentialQuery {
        version: 1,
        operation_id: original.operation_id.clone(),
    };
    let result = success(command(root, "operation-credential-query", &query));
    let envelope: CommandEnvelope<OperationCredentialQueryReply> =
        serde_json::from_value(result.clone()).unwrap();
    let reply = envelope
        .validate_for("operation-credential-query", 0)
        .unwrap()
        .unwrap();
    reply.validate_request(original).unwrap();
    validate(
        json!({"kind":"operation_credential_query_cli_reply", "request":original,
        "process_exit":0, "response":result}),
        true,
    );
    reply
        .receipt
        .clone()
        .expect("credential receipt must remain queryable")
}

struct Server {
    child: Child,
    address: String,
}
impl Server {
    fn start(root: &Path, strict: bool, hook: Option<&Path>) -> Self {
        Self::start_with_protection(root, strict, hook, None)
    }
    fn start_with_protection(
        root: &Path,
        strict: bool,
        hook: Option<&Path>,
        protection: Option<&Path>,
    ) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_wasm-git-server"));
        command.args([
            "--root",
            root.to_str().unwrap(),
            "--listen",
            "127.0.0.1:0",
            "--allow-write",
            "--policy",
            root.join("unused-bootstrap").to_str().unwrap(),
        ]);
        if strict {
            command.arg("--require-operation-credentials");
        }
        if let Some(hook) = hook {
            command.arg("--pre-receive").arg(hook);
        }
        if let Some(protection) = protection {
            command.arg("--protection").arg(protection);
        }
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let output = child.stdout.take().unwrap();
        let (send, receive) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut line = String::new();
            let result = BufReader::new(output).read_line(&mut line).map(|_| line);
            let _ = send.send(result);
        });
        let line = match receive.recv_timeout(Duration::from_secs(15)) {
            Ok(Ok(line)) => line,
            other => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                panic!("server readiness failed: {other:?}");
            }
        };
        reader.join().unwrap();
        let parsed: Value = match serde_json::from_str(&line) {
            Ok(value) => value,
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("invalid server readiness {line:?}: {error}");
            }
        };
        let address = match parsed["listen"].as_str() {
            Some(address) => address.to_owned(),
            None => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("missing listen address in readiness: {parsed}");
            }
        };
        Self { child, address }
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Wire {
    status: u16,
    body: Vec<u8>,
}
impl Wire {
    fn packet(self) -> (Response, Vec<u8>) {
        assert_eq!(self.status, 200, "{}", String::from_utf8_lossy(&self.body));
        protocol::read_complete_packet(&self.body).unwrap()
    }
    fn denied(self) {
        if self.status == 200 {
            let (response, _) = protocol::read_complete_packet::<Response>(&self.body).unwrap();
            assert!(!response.ok, "unexpected successful response: {response:?}");
        } else {
            assert!(
                matches!(self.status, 401 | 403 | 503),
                "unexpected HTTP {}",
                self.status
            );
        }
    }
}

fn rpc(address: &str, token: &str, request: &Request, payload: &[u8]) -> Wire {
    let mut packet = Vec::new();
    protocol::write_packet(&mut packet, request, payload).unwrap();
    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(25)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    write!(stream, "POST /v1/wasm-git HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\n\r\n", packet.len()).unwrap();
    stream.write_all(&packet).unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).unwrap();
    let offset = bytes
        .windows(4)
        .position(|b| b == b"\r\n\r\n")
        .expect("HTTP headers")
        + 4;
    let status = std::str::from_utf8(&bytes[..offset])
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    Wire {
        status,
        body: bytes[offset..].to_vec(),
    }
}

struct HookGuard {
    root: PathBuf,
}
impl HookGuard {
    fn install(root: &Path) -> (PathBuf, Self) {
        let hook = root.join("receive-hook.sh");
        fs::write(&hook, b"#!/bin/sh\ntouch \"$WASM_GIT_REPOSITORY/../hook-started\"\nfor i in $(seq 1 900); do if test -f \"$WASM_GIT_REPOSITORY/../hook-release\"; then touch \"$WASM_GIT_REPOSITORY/../hook-finished\"; exit 0; fi; sleep 0.02; done\nexit 1\n").unwrap();
        fs::set_permissions(&hook, fs::Permissions::from_mode(0o700)).unwrap();
        (hook, Self { root: root.into() })
    }
    fn release(&self) {
        fs::write(self.root.join("hook-release"), b"release").unwrap();
    }
}
impl Drop for HookGuard {
    fn drop(&mut self) {
        if self.root.join("hook-started").exists() {
            let _ = fs::write(self.root.join("hook-release"), b"release");
            let deadline = Instant::now() + Duration::from_secs(3);
            while !self.root.join("hook-finished").exists() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

fn scoped_fixture() -> (Temp, Repository, Vec<u8>, UploadBinding, String) {
    let temp = Temp::new();
    let repo = Repository::init(temp.0.join("project")).unwrap();
    let base = repo.commit(WASM, "base").unwrap();
    let fork = Repository::fork_local(temp.0.join("project"), temp.0.join("fork")).unwrap();
    let mut next = WASM.to_vec();
    next.extend([0, 3, 1, b'x', 1]);
    let head = fork.commit(&next, "feature").unwrap();
    let bytes = fork
        .network_bundle(std::slice::from_ref(&head), std::slice::from_ref(&base))
        .unwrap()
        .1;
    let operation = Operation::UpdateRef {
        namespace: RefNamespace::Branch,
        name: "topic".into(),
        expected: None,
        new: Some(head.clone()),
        force: false,
    };
    let binding = UploadBinding::for_payload(operation, &bytes).unwrap();
    set_policy(&temp.0, 0, policy(true, true));
    (temp, repo, bytes, binding, head)
}

#[test]
fn strict_activation_binds_request_payload_actor_and_current_policy() {
    let temp = Temp::new();
    let repo = Repository::init(temp.0.join("project")).unwrap();
    repo.commit(WASM, "base").unwrap();
    let tree = repo
        .create_files_tree(&BTreeMap::from([("module.wasm".into(), WASM.to_vec())]))
        .unwrap();
    let commit = repo.create_commit_object(&tree, &[], "release").unwrap();
    set_policy(&temp.0, 0, policy(true, true));

    let mut missing_policy = Command::new(env!("CARGO_BIN_EXE_wasm-git-server"));
    missing_policy.args([
        "--root",
        temp.0.to_str().unwrap(),
        "--require-operation-credentials",
        "--allow-write",
    ]);
    let missing_policy = bounded_output(missing_policy, None);
    assert!(!missing_policy.status.success());
    let mut strict_stdio = Command::new(env!("CARGO_BIN_EXE_wasm-git-server"));
    strict_stdio.args([
        "--stdio",
        "--root",
        temp.0.to_str().unwrap(),
        "--policy",
        temp.0.join("unused-bootstrap").to_str().unwrap(),
        "--principal",
        "alice",
        "--require-operation-credentials",
    ]);
    let strict_stdio = bounded_output(strict_stdio, None);
    assert!(!strict_stdio.status.success());
    assert!(String::from_utf8_lossy(&strict_stdio.stderr)
        .contains("operation credentials require an HTTP policy entry point"));

    let legacy = Server::start(&temp.0, false, None);
    let strict = Server::start(&temp.0, true, None);
    let advertise = request("project", Operation::Advertise {});
    assert!(
        rpc(&legacy.address, "alice-legacy", &advertise, &[])
            .packet()
            .0
            .ok
    );
    // A legacy request may already have passed header authentication while
    // still waiting for its body. Activation must fence that request too.
    let mut pending_packet = Vec::new();
    protocol::write_packet(&mut pending_packet, &advertise, &[]).unwrap();
    let mut pending = TcpStream::connect(&legacy.address).unwrap();
    pending
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    pending
        .set_write_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    write!(pending, "POST /v1/wasm-git HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer alice-legacy\r\nExpect: 100-continue\r\nContent-Length: {}\r\n\r\n", pending_packet.len()).unwrap();
    let mut interim = Vec::new();
    while !interim.ends_with(b"\r\n\r\n") {
        assert!(interim.len() < 1024, "oversized interim response");
        let mut byte = [0];
        pending.read_exact(&mut byte).unwrap();
        interim.push(byte[0]);
    }
    assert!(interim.starts_with(b"HTTP/1.1 100"));
    let read = issuance(
        1,
        "alice",
        "alice-read-credential",
        advertise.clone(),
        &[],
        now() + 120,
    );
    let first = issue(&temp.0, &read);
    pending.write_all(&pending_packet).unwrap();
    pending.shutdown(Shutdown::Write).unwrap();
    let mut rejected = Vec::new();
    pending.read_to_end(&mut rejected).unwrap();
    assert!(
        rejected.starts_with(b"HTTP/1.1 503"),
        "{}",
        String::from_utf8_lossy(&rejected)
    );
    assert_eq!(query_credential(&temp.0, &read), first);
    assert_eq!(issue(&temp.0, &read), first);
    let mut altered = read.clone();
    altered.expires_at += 1;
    assert!(!command(&temp.0, "operation-credential-issue", &altered)
        .status
        .success());
    assert_eq!(
        rpc(&legacy.address, "alice-legacy", &advertise, &[]).status,
        503
    );
    let mut legacy_restart = Command::new(env!("CARGO_BIN_EXE_wasm-git-server"));
    legacy_restart.args([
        "--root",
        temp.0.to_str().unwrap(),
        "--policy",
        temp.0.join("unused-bootstrap").to_str().unwrap(),
    ]);
    let legacy_restart = bounded_output(legacy_restart, None);
    assert!(!legacy_restart.status.success());
    assert!(
        String::from_utf8_lossy(&legacy_restart.stderr).contains("strict credential entry point")
    );
    let mut legacy_stdio = Command::new(env!("CARGO_BIN_EXE_wasm-git-server"));
    legacy_stdio.args([
        "--stdio",
        "--root",
        temp.0.to_str().unwrap(),
        "--policy",
        temp.0.join("unused-bootstrap").to_str().unwrap(),
        "--principal",
        "alice",
    ]);
    let legacy_stdio = bounded_output(legacy_stdio, None);
    assert!(!legacy_stdio.status.success());
    assert!(String::from_utf8_lossy(&legacy_stdio.stderr).contains("strict credential entry point"));
    rpc(&strict.address, "alice-legacy", &advertise, &[]).denied();
    assert!(
        rpc(&strict.address, "alice-read-credential", &advertise, &[])
            .packet()
            .0
            .ok
    );
    rpc(
        &strict.address,
        "alice-read-credential",
        &request("other", Operation::Advertise {}),
        &[],
    )
    .denied();
    rpc(
        &strict.address,
        "alice-read-credential",
        &request("project", Operation::Fetch {}),
        &[],
    )
    .denied();
    rpc(
        &strict.address,
        "alice-read-credential",
        &advertise,
        b"changed payload",
    )
    .denied();

    let retention_id = id(77);
    let prepare = request(
        "project",
        Operation::ReleaseRetention {
            command: RetentionCommand::Prepare {
                operation: retention_id.clone(),
                commit,
                paths: vec!["module.wasm".into()],
            },
        },
    );
    let permit = issuance(
        2,
        "alice",
        "alice-retention",
        prepare.clone(),
        &[],
        now() + 120,
    );
    let receipt = issue(&temp.0, &permit);
    assert!(receipt.effect_key.is_some());
    assert!(
        rpc(&strict.address, "alice-retention", &prepare, &[])
            .packet()
            .0
            .ok
    );
    let mut renewed = permit.clone();
    renewed.operation_id = id(3);
    renewed.token_sha256 = hash(b"different-token");
    renewed.expires_at += 1;
    assert!(!command(&temp.0, "operation-credential-issue", &renewed)
        .status
        .success());
    let retention_query = request(
        "project",
        Operation::ReleaseRetention {
            command: RetentionCommand::Query {
                operation: retention_id,
            },
        },
    );
    let bob = issuance(
        4,
        "bob",
        "bob-query",
        retention_query.clone(),
        &[],
        now() + 120,
    );
    issue(&temp.0, &bob);
    rpc(&strict.address, "bob-query", &retention_query, &[]).denied();
    let alice = issuance(
        5,
        "alice",
        "alice-query",
        retention_query.clone(),
        &[],
        now() + 120,
    );
    issue(&temp.0, &alice);
    let (response, payload) = rpc(&strict.address, "alice-query", &retention_query, &[]).packet();
    assert!(response.ok, "{response:?}");
    let reply: RetentionReply = binary::decode(&payload).unwrap();
    assert!(
        matches!(reply, RetentionReply::State { record: Some(record), .. } if record.actor == "alice")
    );

    let raw_write = issuance(
        6,
        "alice",
        "raw-write",
        request(
            "project",
            Operation::UpdateRef {
                namespace: RefNamespace::Branch,
                name: "topic".into(),
                expected: None,
                new: None,
                force: false,
            },
        ),
        &[],
        now() + 120,
    );
    assert!(!command(&temp.0, "operation-credential-issue", &raw_write)
        .status
        .success());
    set_policy(&temp.0, 1, policy(true, false));
    assert_eq!(
        rpc(&strict.address, "alice-read-credential", &advertise, &[]).status,
        401
    );
    set_policy(&temp.0, 2, policy(true, true));
    // Restoring the same grants cannot resurrect credentials from generation 1.
    assert_eq!(
        rpc(&strict.address, "alice-read-credential", &advertise, &[]).status,
        401
    );
    assert_eq!(
        rpc(&strict.address, "alice-retention", &prepare, &[]).status,
        401
    );
    let stale = issuance(
        7,
        "alice",
        "stale-generation",
        advertise.clone(),
        &[],
        now() + 120,
    );
    assert!(!command(&temp.0, "operation-credential-issue", &stale)
        .status
        .success());
    let mut fresh = issuance(
        8,
        "alice",
        "generation-three-read",
        advertise.clone(),
        &[],
        now() + 120,
    );
    fresh.policy_generation = 3;
    issue(&temp.0, &fresh);
    assert!(
        rpc(&strict.address, "generation-three-read", &advertise, &[])
            .packet()
            .0
            .ok
    );
    let mut renewed_after_regrant = permit.clone();
    renewed_after_regrant.operation_id = id(9);
    renewed_after_regrant.token_sha256 = hash(b"regrant-write-token");
    renewed_after_regrant.expires_at += 2;
    renewed_after_regrant.policy_generation = 3;
    assert_eq!(
        renewed_after_regrant.receipt().unwrap().effect_key,
        receipt.effect_key
    );
    assert!(!command(
        &temp.0,
        "operation-credential-issue",
        &renewed_after_regrant
    )
    .status
    .success());
    set_policy(&temp.0, 3, policy(false, false));
    assert_eq!(
        rpc(&strict.address, "generation-three-read", &advertise, &[]).status,
        401
    );
    assert_eq!(query_credential(&temp.0, &read), first);
    assert_eq!(query_credential(&temp.0, &permit), receipt);
    assert_eq!(issue(&temp.0, &read), first);
}

#[test]
fn scoped_apply_keeps_its_result_after_credential_expiry() {
    let (temp, repo, bytes, binding, head) = scoped_fixture();
    let server = Server::start(&temp.0, true, None);
    let session = id(200);
    let slice = request(
        "project",
        Operation::UploadChunk {
            chunk: protocol::ScopedChunkIdentity {
                version: 1,
                operation_id: id(20),
                scope: protocol::ScopedExecution {
                    actor: "alice".into(),
                    repository: "project".into(),
                    session: session.clone(),
                    binding: binding.clone(),
                },
                offset: 0,
                payload_sha256: hash(&bytes),
            },
        },
    );
    let upload = issuance(
        20,
        "alice",
        "slice-token",
        slice.clone(),
        &bytes,
        now() + 120,
    );
    issue(&temp.0, &upload);
    let mut changed = bytes.clone();
    changed[0] ^= 1;
    rpc(&server.address, "slice-token", &slice, &changed).denied();
    assert!(
        rpc(&server.address, "slice-token", &slice, &bytes)
            .packet()
            .0
            .ok
    );

    let apply = request(
        "project",
        Operation::ApplyScopedUpload {
            session: session.clone(),
            binding: binding.clone(),
        },
    );
    let expiry = now() + 5;
    let issued = issuance(21, "alice", "apply-token", apply.clone(), &[], expiry);
    let original = issue(&temp.0, &issued);
    let response = rpc(&server.address, "apply-token", &apply, &[]).packet().0;
    assert!(response.ok, "{response:?}");
    assert_eq!(repo.resolve("topic").unwrap(), head);
    wait_until(expiry);
    rpc(&server.address, "apply-token", &apply, &[]).denied();
    assert_eq!(query_credential(&temp.0, &issued), original);
    assert_eq!(issue(&temp.0, &issued), original);

    let query = request(
        "project",
        Operation::QueryScopedUpload {
            session: session.clone(),
            binding: binding.clone(),
        },
    );
    let fresh = issuance(22, "alice", "fresh-query", query.clone(), &[], now() + 120);
    issue(&temp.0, &fresh);
    let (response, payload) = rpc(&server.address, "fresh-query", &query, &[]).packet();
    assert!(response.ok, "{response:?}");
    let status: ScopedUploadStatus = binary::decode(&payload).unwrap();
    status.validate_for("project", &session, &binding).unwrap();
    assert!(
        matches!(status.state, Some(ScopedUploadState::FinishedV4 { receipt })
        if receipt.response.ok && receipt.scope.actor == "alice" && receipt.scope.session == session)
    );
}

#[test]
fn scoped_apply_expiring_during_hook_does_not_publish_reference() {
    let (temp, repo, bytes, binding, _) = scoped_fixture();
    let (hook, hook_guard) = HookGuard::install(&temp.0);
    let server = Server::start(&temp.0, true, Some(&hook));
    let session = id(300);
    let slice = request(
        "project",
        Operation::UploadChunk {
            chunk: protocol::ScopedChunkIdentity {
                version: 1,
                operation_id: id(30),
                scope: protocol::ScopedExecution {
                    actor: "alice".into(),
                    repository: "project".into(),
                    session: session.clone(),
                    binding: binding.clone(),
                },
                offset: 0,
                payload_sha256: hash(&bytes),
            },
        },
    );
    issue(
        &temp.0,
        &issuance(
            30,
            "alice",
            "hook-slice",
            slice.clone(),
            &bytes,
            now() + 120,
        ),
    );
    assert!(
        rpc(&server.address, "hook-slice", &slice, &bytes)
            .packet()
            .0
            .ok
    );
    let apply = request(
        "project",
        Operation::ApplyScopedUpload {
            session: session.clone(),
            binding: binding.clone(),
        },
    );
    let expiry = now() + 8;
    let issued = issuance(31, "alice", "hook-apply", apply.clone(), &[], expiry);
    let original = issue(&temp.0, &issued);
    let address = server.address.clone();
    let worker = std::thread::spawn(move || rpc(&address, "hook-apply", &apply, &[]));
    wait_for(&temp.0.join("hook-started"));
    wait_until(expiry);
    hook_guard.release();
    let response = worker.join().unwrap().packet().0;
    assert!(!response.ok, "{response:?}");
    assert!(repo.resolve("topic").is_err());
    assert_eq!(query_credential(&temp.0, &issued), original);

    let query = request(
        "project",
        Operation::QueryScopedUpload {
            session: session.clone(),
            binding: binding.clone(),
        },
    );
    issue(
        &temp.0,
        &issuance(32, "alice", "hook-query", query.clone(), &[], now() + 120),
    );
    let (response, payload) = rpc(&server.address, "hook-query", &query, &[]).packet();
    assert!(response.ok, "{response:?}");
    let status: ScopedUploadStatus = binary::decode(&payload).unwrap();
    status.validate_for("project", &session, &binding).unwrap();
    assert!(
        matches!(&status.state, Some(ScopedUploadState::FinishedV4 { receipt }) if !receipt.response.ok)
            || matches!(&status.state, Some(ScopedUploadState::Aborted { .. }))
    );
}
