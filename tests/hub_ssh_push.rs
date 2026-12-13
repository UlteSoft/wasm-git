#![cfg(all(unix, feature = "server"))]
//! The SSH shim simulates a lost apply reply; repository mutation authority is
//! exercised separately by the Hub holder's real integration tests.
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);
const REPOSITORY: &str = "00000000-0000-4000-8000-000000000001";
const SHIM: &str = r##"#!/usr/bin/env python3
import json, os, subprocess, sys
binary, root, directory = (os.environ[key] for key in ('HUB_TEST_BINARY','HUB_TEST_ROOT','HUB_TEST_DIRECTORY'))
frame = sys.stdin.buffer.read()
if sys.argv[-1] != 'wasmros-hub-push-v1':
    run = subprocess.run([binary, 'server', '--stdio', '--root', root, '--allow-force'], input=frame, capture_output=True)
    sys.stdout.buffer.write(run.stdout); sys.stderr.buffer.write(run.stderr); sys.exit(run.returncode)
run = subprocess.run([binary, '--format', 'json', 'ssh-push-inspect'], input=frame, capture_output=True)
if run.returncode: sys.stderr.buffer.write(run.stderr); sys.exit(run.returncode)
request = json.loads(run.stdout)['result']['value']
with open(os.path.join(directory, 'frames.jsonl'), 'a', encoding='utf-8') as log:
    log.write(json.dumps({'kind':request['kind'],'id':request['operationId']})+'\n')
path = os.path.join(directory, 'state.json')
try:
    with open(path, encoding='utf-8') as f: saved = json.load(f)
except FileNotFoundError: saved = None
kind, operation = request['kind'], request['operationId']
if saved and saved['id'] != operation: sys.exit(3)
state = 'missing' if saved is None else saved['state']
if kind == 'begin' and saved is None:
    saved = {'id':operation, 'state':'ready', 'binding':request['binding']}; state = 'ready'
elif kind == 'begin' and saved['binding'] != request['binding']: sys.exit(4)
elif kind == 'chunk' and state != 'ready': sys.exit(5)
elif kind == 'apply' and state == 'ready':
    publication = subprocess.run([binary, 'push', os.environ['HUB_TEST_LOCAL'], 'test-holder'], capture_output=True)
    if publication.returncode:
        sys.stderr.buffer.write(publication.stderr); sys.exit(publication.returncode)
    saved['state'] = 'applied'; state = 'applied'
    with open(path, 'w', encoding='utf-8') as f: json.dump(saved, f)
    sys.exit(6) # accepted by the simulated holder, but the reply was lost
if saved:
    with open(path, 'w', encoding='utf-8') as f: json.dump(saved, f)
reply = {key:request[key] for key in ('version','repositoryId','operationId','kind','frameSha256')}
reply.update(state=state, tip=os.environ['HUB_TEST_TIP'] if state == 'applied' else None, error=None)
run = subprocess.run([binary, '--format', 'native', 'ssh-push-reply'], input=json.dumps(reply).encode(), capture_output=True)
sys.stdout.buffer.write(run.stdout); sys.stderr.buffer.write(run.stderr); sys.exit(run.returncode)
"##;

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join(".tmp");
        fs::create_dir_all(&parent).unwrap();
        let path = parent.join(format!(
            "hub-ssh-integration-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn path(&self, value: &str) -> String {
        self.0.join(value).to_string_lossy().into_owned()
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn command(args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_wasm-git"));
    cmd.args(args)
        .env_remove("WASM_GIT_SSH_PROGRAM")
        .env_remove("WASM_GIT_REMOTE_TOKEN");
    cmd
}
fn success(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}
fn run(args: &[&str]) -> String {
    success(command(args).output().unwrap())
}
fn tip(repo: &str) -> String {
    serde_json::from_str::<serde_json::Value>(&run(&["show", repo, "HEAD"])).unwrap()["id"]
        .as_str()
        .unwrap()
        .into()
}

#[test]
fn normal_push_resolves_lost_apply_using_its_persisted_uuid() {
    let temp = Temp::new();
    let root = temp.path("server");
    fs::create_dir(&root).unwrap();
    let upstream = Path::new(&root)
        .join(REPOSITORY)
        .to_string_lossy()
        .into_owned();
    let local = temp.path("local");
    let input = temp.path("module.wasm");
    let shim = temp.path("ssh");
    fs::write(&input, b"\0asm\x01\0\0\0").unwrap();
    run(&["init", &upstream]);
    run(&["commit", &upstream, &input, "-m", "base"]);
    fs::write(&shim, SHIM).unwrap();
    fs::set_permissions(&shim, fs::Permissions::from_mode(0o700)).unwrap();
    let url = format!("ssh://test@localhost/wasmros-hub-v1/{REPOSITORY}");
    let configured = |args: &[&str], expected: &str| {
        let mut cmd = command(args);
        cmd.env("WASM_GIT_SSH_PROGRAM", &shim)
            .env("HUB_TEST_BINARY", env!("CARGO_BIN_EXE_wasm-git"))
            .env("HUB_TEST_ROOT", &root)
            .env("HUB_TEST_DIRECTORY", &temp.0)
            .env("HUB_TEST_LOCAL", &local)
            .env("HUB_TEST_TIP", expected);
        cmd
    };
    success(configured(&["clone", &url, &local], "").output().unwrap());
    fs::write(&input, b"\0asm\x01\0\0\0\0\x03\x01xy").unwrap();
    run(&["commit", &local, &input, "-m", "change"]);
    let expected = tip(&local);
    let ordinary = format!("ssh://test@localhost/ordinary/{REPOSITORY}");
    run(&["remote", &local, "add", "test-holder", &ordinary]);
    let first = configured(&["push", &local], &expected).output().unwrap();
    assert!(!first.status.success());
    assert!(String::from_utf8_lossy(&first.stderr).contains("original Hub push operation"));
    assert!(Path::new(&local)
        .join(".wasm-git/hub-push/origin.bin")
        .is_file());
    success(configured(&["push", &local], &expected).output().unwrap());
    assert!(!Path::new(&local)
        .join(".wasm-git/hub-push/origin.bin")
        .exists());
    assert!(Path::new(&local)
        .join(".wasm-git/hub-push/origin.done")
        .is_file());
    let events: Vec<serde_json::Value> = fs::read_to_string(temp.path("frames.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(events.iter().any(|event| event["kind"] == "apply"));
    assert!(events.iter().all(|event| event["id"] == events[0]["id"]));
    assert_eq!(events.last().unwrap()["kind"], "inspect");
}

#[test]
fn ordinary_ssh_repository_named_as_uuid_keeps_its_original_push() {
    let temp = Temp::new();
    let root = temp.path("server");
    fs::create_dir(&root).unwrap();
    let upstream = Path::new(&root)
        .join(REPOSITORY)
        .to_string_lossy()
        .into_owned();
    let local = temp.path("local");
    let input = temp.path("module.wasm");
    let shim = temp.path("ssh");
    fs::write(&input, b"\0asm\x01\0\0\0").unwrap();
    run(&["init", &upstream]);
    run(&["commit", &upstream, &input, "-m", "base"]);
    fs::write(&shim, SHIM).unwrap();
    fs::set_permissions(&shim, fs::Permissions::from_mode(0o700)).unwrap();
    let url = format!("ssh://test@localhost/ordinary/{REPOSITORY}");
    let configured = |args: &[&str]| {
        let mut cmd = command(args);
        cmd.env("WASM_GIT_SSH_PROGRAM", &shim)
            .env("HUB_TEST_BINARY", env!("CARGO_BIN_EXE_wasm-git"))
            .env("HUB_TEST_ROOT", &root)
            .env("HUB_TEST_DIRECTORY", &temp.0)
            .env("HUB_TEST_TIP", "");
        cmd
    };
    success(configured(&["clone", &url, &local]).output().unwrap());
    fs::write(&input, b"\0asm\x01\0\0\0\0\x03\x01xy").unwrap();
    run(&["commit", &local, &input, "-m", "change"]);
    let expected = tip(&local);
    success(configured(&["push", &local]).output().unwrap());
    assert_eq!(tip(&upstream), expected);
    assert!(!Path::new(&temp.path("frames.jsonl")).exists());
}
