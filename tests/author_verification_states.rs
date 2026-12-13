#![cfg(all(feature = "client", unix))]
use base64::{engine::general_purpose::STANDARD, Engine};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
};
use wasm_git::repository::{
    author_key_info, AuthorVerificationReason, AuthorVerificationStatus, Repository,
    SignatureFormat, SigningIdentity,
};

static NEXT: AtomicU64 = AtomicU64::new(0);
static ENV_LOCK: Mutex<()> = Mutex::new(());
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "author-state-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        if self.path("gpg").exists() {
            let _ = Command::new("gpgconf")
                .env("GNUPGHOME", self.path("gpg"))
                .args(["--kill", "gpg-agent"])
                .output();
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}
struct EnvGuard(&'static str, Option<std::ffi::OsString>);
impl EnvGuard {
    fn set(name: &'static str, value: &Path) -> Self {
        let old = std::env::var_os(name);
        std::env::set_var(name, value);
        Self(name, old)
    }
}
impl Drop for EnvGuard {
    fn drop(&mut self) {
        if let Some(value) = &self.1 {
            std::env::set_var(self.0, value);
        } else {
            std::env::remove_var(self.0);
        }
    }
}
fn ok(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}
fn key_info(format: SignatureFormat, path: &Path) -> (String, Vec<u8>) {
    let info = author_key_info(format, &fs::read(path).unwrap()).unwrap();
    info.validate().unwrap();
    let public = STANDARD.decode(&info.public_base64).unwrap();
    (info.key_id, public)
}
fn signed(repo: &Repository, format: SignatureFormat, key: PathBuf) -> String {
    let wasm = wat::parse_str("(module (func (result i32) i32.const 1))").unwrap();
    repo.commit_signed_format(
        &wasm,
        "signed",
        &SigningIdentity {
            author: "Alice".into(),
            key,
            timestamp: 123,
        },
        format,
    )
    .unwrap()
}
fn altered(repo: &Repository, id: &str) -> String {
    let mut commit = repo.read_commit(id).unwrap().commit;
    commit.message.push('!');
    repo.hash_payload("commit", &commit.to_bytes().unwrap(), true)
        .unwrap()
}

#[test]
fn native_signatures_are_bound_to_the_fixed_commit_and_public_key() {
    let _guard = ENV_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let t = Temp::new();
    let repo = Repository::init(t.path("repo")).unwrap();
    let unsigned = repo
        .commit(&wat::parse_str("(module)").unwrap(), "unsigned")
        .unwrap();
    let result = repo.inspect_author(&unsigned, None).unwrap();
    assert_eq!(result.status, AuthorVerificationStatus::Unsigned);
    result.validate_for(&unsigned).unwrap();
    assert!(result.validate_for(&"0".repeat(64)).is_err());
    ok(Command::new(env!("CARGO_BIN_EXE_wasm-git"))
        .args([
            "keygen",
            t.path("key").to_str().unwrap(),
            t.path("public").to_str().unwrap(),
        ])
        .output()
        .unwrap());
    let (id, public) = key_info(SignatureFormat::Native, &t.path("public"));
    let commit = signed(&repo, SignatureFormat::Native, t.path("key"));
    let result = repo.inspect_author(&commit, Some(&public)).unwrap();
    assert_eq!(result.status, AuthorVerificationStatus::Valid);
    assert_eq!(result.signature.as_ref().unwrap().key_id, id);
    assert_eq!(
        repo.inspect_author(&commit, Some(&[7; 32])).unwrap().reason,
        Some(AuthorVerificationReason::KeyMismatch)
    );
    let mut forged = result.clone();
    forged.reason = Some(AuthorVerificationReason::ToolMissing);
    assert!(forged.validate_for(&commit).is_err());
    let mut malformed = repo.read_commit(&commit).unwrap().commit;
    malformed.message.push('!');
    assert!(
        repo.hash_payload("commit", &malformed.to_bytes().unwrap(), true)
            .is_err(),
        "invalid native objects must be rejected before ingestion"
    );
}

#[test]
fn ssh_verification_distinguishes_invalid_from_a_missing_tool() {
    let _guard = ENV_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let t = Temp::new();
    let repo = Repository::init(t.path("repo")).unwrap();
    let key = t.path("ssh");
    ok(Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f", key.to_str().unwrap()])
        .output()
        .unwrap());
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    let malformed_key = format!("ssh-ed25519 {}", STANDARD.encode(b"\0\0\0\x0bssh-ed25519"));
    assert!(author_key_info(SignatureFormat::Ssh, malformed_key.as_bytes()).is_err());
    let (id, public) = key_info(SignatureFormat::Ssh, &t.path("ssh.pub"));
    let commit = signed(&repo, SignatureFormat::Ssh, key);
    let result = repo.inspect_author(&commit, Some(&public)).unwrap();
    assert_eq!(result.status, AuthorVerificationStatus::Valid);
    assert_eq!(result.signature.as_ref().unwrap().key_id, id);
    let malformed = altered(&repo, &commit);
    let result = repo.inspect_author(&malformed, None).unwrap();
    assert_eq!(result.status, AuthorVerificationStatus::Invalid);
    assert_eq!(
        result.reason,
        Some(AuthorVerificationReason::InvalidSignature)
    );
    fs::create_dir(t.path("empty-path")).unwrap();
    let _path = EnvGuard::set("PATH", &t.path("empty-path"));
    let result = repo.inspect_author(&commit, None).unwrap();
    assert_eq!(result.status, AuthorVerificationStatus::Unavailable);
    assert_eq!(result.reason, Some(AuthorVerificationReason::ToolMissing));
}

#[test]
fn openpgp_verification_uses_the_current_certificate_and_revocation() {
    let _guard = ENV_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let t = Temp::new();
    let home = t.path("gpg");
    fs::create_dir(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    let _home = EnvGuard::set("GNUPGHOME", &home);
    let gpg = |args: &[&str]| {
        Command::new("gpg")
            .args([
                "--no-options",
                "--batch",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
            ])
            .args(args)
            .output()
            .unwrap()
    };
    ok(gpg(&[
        "--quick-generate-key",
        "Alice Test <alice@example.invalid>",
        "ed25519",
        "cert",
        "0",
    ]));
    let listing = String::from_utf8(ok(gpg(&["--with-colons", "--list-keys"]))).unwrap();
    let fingerprint = listing
        .lines()
        .find(|line| line.starts_with("fpr:"))
        .unwrap()
        .split(':')
        .nth(9)
        .unwrap();
    ok(gpg(&[
        "--quick-add-key",
        fingerprint,
        "ed25519",
        "sign",
        "0",
    ]));
    let public = t.path("public.pgp");
    fs::write(&public, ok(gpg(&["--export", fingerprint]))).unwrap();
    let (id, original) = key_info(SignatureFormat::Openpgp, &public);
    let repo = Repository::init(t.path("repo")).unwrap();
    let commit = signed(&repo, SignatureFormat::Openpgp, PathBuf::from(fingerprint));
    let result = repo.inspect_author(&commit, Some(&original)).unwrap();
    assert_eq!(result.status, AuthorVerificationStatus::Valid);
    assert_eq!(result.signature.unwrap().key_id, id);
    fs::create_dir(t.path("empty-path")).unwrap();
    {
        let _path = EnvGuard::set("PATH", &t.path("empty-path"));
        let unavailable = repo.inspect_author(&commit, None).unwrap();
        assert_eq!(unavailable.status, AuthorVerificationStatus::Unavailable);
        assert_eq!(
            unavailable.reason,
            Some(AuthorVerificationReason::ToolMissing)
        );
    }
    let malformed = altered(&repo, &commit);
    let invalid = repo.inspect_author(&malformed, Some(&original)).unwrap();
    assert_eq!(invalid.status, AuthorVerificationStatus::Invalid);
    assert_eq!(
        invalid.reason,
        Some(AuthorVerificationReason::InvalidSignature)
    );
    let revocation = fs::read_to_string(
        home.join("openpgp-revocs.d")
            .join(format!("{fingerprint}.rev")),
    )
    .unwrap();
    let revoke = t.path("revoke.asc");
    fs::write(
        &revoke,
        &revocation.as_bytes()[revocation
            .find(":-----BEGIN PGP PUBLIC KEY BLOCK-----")
            .unwrap()
            + 1..],
    )
    .unwrap();
    ok(gpg(&["--import", revoke.to_str().unwrap()]));
    fs::write(&public, ok(gpg(&["--export", fingerprint]))).unwrap();
    let (updated_id, updated) = key_info(SignatureFormat::Openpgp, &public);
    assert_eq!(updated_id, id);
    let revoked = repo.inspect_author(&commit, Some(&updated)).unwrap();
    assert_eq!(revoked.status, AuthorVerificationStatus::Invalid);
    assert_eq!(revoked.reason, Some(AuthorVerificationReason::KeyRevoked));
    assert_eq!(
        repo.inspect_author(&commit, Some(&original))
            .unwrap()
            .status,
        AuthorVerificationStatus::Valid
    );
}
