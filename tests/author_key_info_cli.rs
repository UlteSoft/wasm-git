#![cfg(feature = "client")]
use base64::{engine::general_purpose::STANDARD, Engine};
use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};
use wasm_git::{
    protocol::{AuthorKeyInfoRequest, CommandEnvelope, IntegrationValidation},
    repository::{AuthorKeyInfo, SignatureFormat},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "wasm-git-author-key-info-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn key(&self, name: &str) -> Vec<u8> {
        let public = self.0.join(format!("{name}.pub"));
        let output = Command::new(env!("CARGO_BIN_EXE_wasm-git"))
            .arg("keygen")
            .arg(self.0.join(name))
            .arg(&public)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        fs::read(public).unwrap()
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn author_key_cli_validates_format_and_binds_output_to_exact_input() {
    let temp = Temp::new();
    let request = AuthorKeyInfoRequest {
        version: 1,
        format: SignatureFormat::Native,
        public_base64: STANDARD.encode(temp.key("first")),
    };
    let mut child = Command::new(env!("CARGO_BIN_EXE_wasm-git"))
        .args(["--format", "json", "author-key-info"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&request).unwrap())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let response: CommandEnvelope<AuthorKeyInfo> = serde_json::from_slice(&output.stdout).unwrap();
    let info = response
        .validate_for("author-key-info", 0)
        .unwrap()
        .unwrap();
    request.validate_reply(info).unwrap();
    let other = AuthorKeyInfoRequest {
        public_base64: STANDARD.encode(temp.key("second")),
        ..request.clone()
    };
    assert!(other.validate_reply(info).is_err());
    let invalid = AuthorKeyInfoRequest {
        public_base64: "====".into(),
        ..request.clone()
    };
    assert!(invalid.validate().is_err());
    IntegrationValidation::AuthorKeyInfoCliReply {
        request,
        process_exit: 0,
        response,
    }
    .validate()
    .unwrap();
}
