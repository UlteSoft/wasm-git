#![cfg(all(feature = "client", feature = "server", target_os = "linux"))]
//! Operator enrollment binds one actual legacy repository and survives retries.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};
use wasm_git::{
    protocol::{Operation, OperationCredentialRequest, Request},
    repository::Repository,
};

static NEXT: AtomicU64 = AtomicU64::new(0);
fn id(value: u64) -> String {
    format!("{value:064x}")
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn hash(value: &[u8]) -> String {
    format!("{:x}", Sha256::digest(value))
}
struct Fixture {
    root: PathBuf,
    server: Child,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.server.kill();
        let _ = self.server.wait();
        let _ = fs::remove_dir_all(&self.root);
    }
}
fn command(root: &Path, name: &str, value: &impl serde::Serialize) -> Output {
    let request = root.join(format!(
        "enroll-request-{}.json",
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(&request, serde_json::to_vec(value).unwrap()).unwrap();
    Command::new(env!("CARGO_BIN_EXE_wasm-git-server"))
        .args(["--format", "json", name])
        .arg(root)
        .arg(request)
        .output()
        .unwrap()
}
fn value(output: Output) -> Value {
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice::<Value>(&output.stdout).unwrap()["result"]["value"].clone()
}
fn fixture() -> Fixture {
    let root = std::env::temp_dir().join(format!(
        "wasm-git-enroll-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    Repository::init(root.join("legacy")).unwrap();
    fs::set_permissions(root.join("legacy"), fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(
        root.join("legacy/.wasm-git"),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let grant = json!({"repository":"*", "read":true, "write":["refs/heads/*"], "force":false, "create":true, "release_retention":true});
    let policy = json!({"version":3,"principals":[
        {"name":"alice","token_sha256":hash(b"alice"),"grants":[grant.clone()]},
        {"name":"bob","token_sha256":hash(b"bob"),"grants":[grant]}]});
    assert_eq!(
        value(command(
            &root,
            "policy-set",
            &json!({"version":1,"operation_id":id(1),"expected_generation":0,"policy":policy})
        ))["outcome"],
        "applied"
    );
    let mut server = Command::new(env!("CARGO_BIN_EXE_wasm-git-server"))
        .args([
            "--root",
            root.to_str().unwrap(),
            "--listen",
            "127.0.0.1:0",
            "--allow-write",
            "--policy",
        ])
        .arg(root.join("unused-bootstrap"))
        .arg("--require-operation-credentials")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut ready = String::new();
    BufReader::new(server.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    assert!(serde_json::from_str::<Value>(&ready).unwrap()["listen"].is_string());
    let issued = OperationCredentialRequest {
        version: 1,
        operation_id: id(2),
        actor: "alice".into(),
        token_sha256: hash(b"test"),
        request: Request {
            version: 1,
            repository: "legacy".into(),
            operation: Operation::Advertise {},
        },
        payload_sha256: hash(b""),
        expires_at: now() + 120,
        policy_generation: 1,
    };
    value(command(&root, "operation-credential-issue", &issued));
    Fixture { root, server }
}
fn request(number: u64, repository: &str, actor: &str, revision: u64, change: Value) -> Value {
    json!({"version":1,"operation_id":id(number),"repository":repository,"actor":actor,
        "policy_generation":1,"expires_at":now()+120,"expected_revision":revision,"change":change})
}

#[test]
fn legacy_enrollment_requires_operator_authority_and_survives_lost_replies() {
    let f = fixture();
    let protect = json!({"protect":[{"reference":"refs/heads/main","required_reviews":0,"check_issuers":{},"methods":["FastForward"]}]});
    let before = request(10, "legacy", "alice", 0, protect.clone());
    assert_eq!(
        value(command(&f.root, "repository-manage", &before))["outcome"],
        "forbidden"
    );
    let enroll = request(11, "legacy", "alice", 0, json!("enroll"));
    assert_eq!(
        value(command(&f.root, "repository-manage-query", &enroll))["outcome"],
        "pending"
    );
    let applied = value(command(&f.root, "repository-manage", &enroll));
    assert_eq!(applied["outcome"], "applied");
    assert_eq!(applied["settings"]["revision"], 0);
    assert_eq!(
        value(command(&f.root, "repository-manage-query", &enroll)),
        applied
    );
    assert_eq!(
        value(command(&f.root, "repository-manage", &enroll)),
        applied
    );
    assert_eq!(
        value(command(
            &f.root,
            "repository-manage",
            &request(12, "legacy", "alice", 0, json!("enroll"))
        ))["outcome"],
        "applied"
    );
    assert_eq!(
        value(command(
            &f.root,
            "repository-manage",
            &request(13, "legacy", "bob", 0, json!("enroll"))
        ))["outcome"],
        "forbidden"
    );
    assert_eq!(
        value(command(
            &f.root,
            "repository-manage",
            &request(14, "legacy", "alice", 0, protect)
        ))["outcome"],
        "applied"
    );
    let marker = f.root.join("legacy/.wasm-git/host-enrollment.json");
    assert_eq!(
        fs::metadata(&marker).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let bytes = fs::read(&marker).unwrap();
    fs::rename(f.root.join("legacy"), f.root.join("old-directory")).unwrap();
    Repository::init(f.root.join("legacy")).unwrap();
    fs::set_permissions(f.root.join("legacy"), fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(
        f.root.join("legacy/.wasm-git"),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    fs::write(&marker, bytes).unwrap();
    fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(!command(&f.root, "repository-manage-query", &enroll)
        .status
        .success());
    assert!(!command(
        &f.root,
        "repository-manage",
        &request(15, "legacy", "alice", 1, json!("enroll"))
    )
    .status
    .success());
}

#[test]
fn created_repository_owner_has_priority_and_untrusted_metadata_is_rejected() {
    let f = fixture();
    let create = json!({"version":1,"actor":"alice","repository":"created","operation_id":id(20),
        "policy_generation":1,"expires_at":now()+120,"source":null});
    assert_eq!(
        value(command(&f.root, "repository-create", &create))["created"],
        true
    );
    for path in ["created", "created/.wasm-git"] {
        assert_eq!(
            fs::metadata(f.root.join(path))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }
    assert_eq!(
        fs::metadata(f.root.join("created/.wasm-git/host-creation.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        value(command(
            &f.root,
            "repository-manage",
            &request(21, "created", "bob", 0, json!("enroll"))
        ))["outcome"],
        "forbidden"
    );
    assert_eq!(
        value(command(
            &f.root,
            "repository-manage",
            &request(22, "created", "alice", 0, json!("enroll"))
        ))["outcome"],
        "applied"
    );
    assert!(f
        .root
        .join("created/.wasm-git/host-enrollment.json")
        .exists());
    fs::set_permissions(
        f.root.join("legacy/.wasm-git"),
        fs::Permissions::from_mode(0o777),
    )
    .unwrap();
    assert!(!command(
        &f.root,
        "repository-manage",
        &request(23, "legacy", "alice", 0, json!("enroll"))
    )
    .status
    .success());
    assert!(!f
        .root
        .join("legacy/.wasm-git/host-enrollment.json")
        .exists());
}
