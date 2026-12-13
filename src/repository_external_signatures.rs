//! Native binary attestations using installed OpenSSH/GnuPG implementations.
//! Verification uses an isolated public keyring, never the user's trustdb.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha256};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const LIMIT: usize = 1024 * 1024;
const NAMESPACE: &str = "commit@wasm-git";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum SignatureFormat {
    Native,
    Ssh,
    Openpgp,
}
impl SignatureFormat {
    pub(super) fn version(self) -> u32 {
        match self {
            Self::Native => 1,
            Self::Ssh => 2,
            Self::Openpgp => 3,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct ExternalSignature {
    pub public: Vec<u8>,
    pub signature: Vec<u8>,
}

struct Workspace(PathBuf);

enum ToolFailure {
    Unavailable(AuthorVerificationReason),
    Rejected { stdout: Vec<u8>, stderr: Vec<u8> },
}
fn tool_error<E>(_: E) -> ToolFailure {
    ToolFailure::Unavailable(AuthorVerificationReason::ToolError)
}

impl ToolFailure {
    fn message(self) -> String {
        match self {
            Self::Unavailable(reason) => format!("signature tool unavailable: {reason:?}"),
            Self::Rejected { stderr, .. } => format!(
                "signature tool rejected the operation: {}",
                String::from_utf8_lossy(&stderr)
            ),
        }
    }
}

impl Workspace {
    fn new() -> RepositoryResult<Self> {
        let path = std::env::temp_dir().join(unique_name("wasm-git-signature"));
        let builder = fs::DirBuilder::new();
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = builder;
            builder.mode(0o700);
            builder
        };
        builder
            .create(&path)
            .map_err(|e| format!("create signature workspace: {e}"))?;
        Ok(Self(path))
    }
    fn put(&self, name: &str, bytes: &[u8]) -> RepositoryResult<PathBuf> {
        let path = self.0.join(name);
        write_new_file(&path, bytes)?;
        Ok(path)
    }
    fn run(&self, command: Command, input: &[u8]) -> RepositoryResult<Vec<u8>> {
        self.run_checked(command, input)
            .map_err(ToolFailure::message)
    }
    fn run_checked(&self, mut command: Command, input: &[u8]) -> Result<Vec<u8>, ToolFailure> {
        let name = unique_name("command");
        let stdin = self.put(&format!("{name}.in"), input).map_err(tool_error)?;
        let stdout = self.put(&format!("{name}.out"), &[]).map_err(tool_error)?;
        let stderr = self.put(&format!("{name}.err"), &[]).map_err(tool_error)?;
        command
            .current_dir(&self.0)
            .env("LC_ALL", "C")
            .env("SSH_ASKPASS_REQUIRE", "never")
            .stdin(Stdio::from(File::open(stdin).map_err(tool_error)?))
            .stdout(Stdio::from(
                OpenOptions::new()
                    .write(true)
                    .open(&stdout)
                    .map_err(tool_error)?,
            ))
            .stderr(Stdio::from(
                OpenOptions::new()
                    .write(true)
                    .open(&stderr)
                    .map_err(tool_error)?,
            ));
        let mut child = command.spawn().map_err(|e| {
            ToolFailure::Unavailable(if e.kind() == std::io::ErrorKind::NotFound {
                AuthorVerificationReason::ToolMissing
            } else {
                AuthorVerificationReason::ToolError
            })
        })?;
        let deadline = Instant::now() + Duration::from_secs(30);
        let result = loop {
            let bounded = [&stdout, &stderr]
                .iter()
                .all(|p| fs::metadata(p).is_ok_and(|m| m.len() <= LIMIT as u64));
            if !bounded {
                break Err(ToolFailure::Unavailable(
                    AuthorVerificationReason::ToolError,
                ));
            }
            if Instant::now() >= deadline {
                break Err(ToolFailure::Unavailable(
                    AuthorVerificationReason::ToolTimeout,
                ));
            }
            match child.try_wait() {
                Ok(Some(status)) if status.success() => break Ok(()),
                Ok(Some(_)) => {
                    break Err(ToolFailure::Rejected {
                        stdout: read_regular(&stdout).map_err(tool_error)?,
                        stderr: read_regular(&stderr).map_err(tool_error)?,
                    })
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(5)),
                Err(_) => {
                    break Err(ToolFailure::Unavailable(
                        AuthorVerificationReason::ToolError,
                    ))
                }
            }
        };
        if result.is_err() {
            let _ = child.kill();
            let _ = child.wait();
        }
        result?;
        let bytes = read_regular(&stdout).map_err(tool_error)?;
        if bytes.len() > LIMIT {
            return Err(ToolFailure::Unavailable(
                AuthorVerificationReason::ToolError,
            ));
        }
        Ok(bytes)
    }
    fn gpg(&self) -> Command {
        let mut command = Command::new("gpg");
        command
            .args([
                "--no-options",
                "--batch",
                "--no-tty",
                "--no-autostart",
                "--no-auto-key-retrieve",
                "--auto-key-locate",
                "clear",
                "--homedir",
            ])
            .arg(&self.0);
        command
    }
}
impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn decode_ssh_public(bytes: &[u8]) -> RepositoryResult<Vec<u8>> {
    let text = std::str::from_utf8(bytes).map_err(|_| "SSH public key must be UTF-8")?;
    let mut fields = text.split_whitespace();
    let algorithm = fields.next().ok_or("missing SSH key algorithm")?;
    let blob = STANDARD
        .decode(fields.next().ok_or("missing SSH public key")?)
        .map_err(|e| e.to_string())?;
    if ssh_algorithm(&blob)? != algorithm {
        return Err("SSH public key algorithm mismatch".into());
    }
    Ok(blob)
}
fn ssh_algorithm(bytes: &[u8]) -> RepositoryResult<&str> {
    let size = u32::from_be_bytes(
        bytes
            .get(..4)
            .ok_or("truncated SSH public key")?
            .try_into()
            .unwrap(),
    ) as usize;
    let algorithm = std::str::from_utf8(
        bytes
            .get(4..4usize.checked_add(size).ok_or("SSH size overflow")?)
            .ok_or("truncated SSH algorithm")?,
    )
    .map_err(|_| "invalid SSH algorithm")?;
    if algorithm.is_empty()
        || algorithm.len() > 128
        || !algorithm
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-@._".contains(&b))
    {
        return Err("invalid SSH public key algorithm".into());
    }
    Ok(algorithm)
}
fn ssh_public_text(bytes: &[u8]) -> RepositoryResult<String> {
    Ok(format!(
        "{} {}",
        ssh_algorithm(bytes)?,
        STANDARD.encode(bytes)
    ))
}
pub(super) fn validate_ssh_public(public: &[u8]) -> RepositoryResult<()> {
    let work = Workspace::new()?;
    let file = work.put("ssh.public", ssh_public_text(public)?.as_bytes())?;
    let mut command = Command::new("ssh-keygen");
    command.args(["-l", "-f"]).arg(file);
    work.run(command, &[])?;
    Ok(())
}
fn armor(bytes: &[u8]) -> Vec<u8> {
    format!(
        "-----BEGIN SSH SIGNATURE-----\n{}\n-----END SSH SIGNATURE-----\n",
        STANDARD.encode(bytes)
    )
    .into_bytes()
}
fn unarmor(bytes: &[u8]) -> RepositoryResult<Vec<u8>> {
    let text = std::str::from_utf8(bytes).map_err(|_| "invalid SSH signature armor")?;
    let body = text
        .trim()
        .strip_prefix("-----BEGIN SSH SIGNATURE-----")
        .and_then(|s| s.strip_suffix("-----END SSH SIGNATURE-----"))
        .ok_or("invalid SSH signature armor")?;
    let bytes = STANDARD
        .decode(body.split_whitespace().collect::<String>())
        .map_err(|e| e.to_string())?;
    if !bytes.starts_with(b"SSHSIG") {
        return Err("invalid SSH signature magic".into());
    }
    Ok(bytes)
}
fn pgp_fingerprint(work: &Workspace, public: &[u8]) -> RepositoryResult<String> {
    let file = work.put(&unique_name("public.pgp"), public)?;
    let mut command = work.gpg();
    command
        .args(["--with-colons", "--import-options", "show-only", "--import"])
        .arg(file);
    let output =
        String::from_utf8(work.run(command, &[])?).map_err(|_| "invalid GPG key metadata")?;
    let mut keys = 0;
    let mut fingerprint = None;
    for line in output.lines() {
        let f: Vec<_> = line.split(':').collect();
        match f.first().copied() {
            Some("sec" | "ssb") => {
                return Err("private OpenPGP material is not accepted as a public key".into())
            }
            Some("pub") => keys += 1,
            Some("fpr") if fingerprint.is_none() => fingerprint = f.get(9).map(|s| s.to_string()),
            _ => (),
        }
    }
    let fingerprint = fingerprint.ok_or("GPG key has no primary fingerprint")?;
    if keys != 1
        || !matches!(fingerprint.len(), 40 | 64)
        || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("one OpenPGP public certificate with a full fingerprint is required".into());
    }
    Ok(fingerprint.to_ascii_uppercase())
}
pub(super) fn key_id(version: u32, public: &[u8]) -> RepositoryResult<[u8; 32]> {
    if public.is_empty() || public.len() > LIMIT {
        return Err("external public key exceeds bounds".into());
    }
    let mut digest = Sha256::new();
    digest.update(b"wasm-git.external.author.key.v1\0");
    digest.update(version.to_be_bytes());
    match version {
        2 => {
            ssh_algorithm(public)?;
            digest.update(public);
        }
        3 => digest.update(pgp_fingerprint(&Workspace::new()?, public)?),
        _ => return Err("unsupported external signature version".into()),
    }
    Ok(digest.finalize().into())
}
pub(super) fn import_public(format: SignatureFormat, path: &Path) -> RepositoryResult<Vec<u8>> {
    if fs::symlink_metadata(path).map_err(|e| e.to_string())?.len() > LIMIT as u64 {
        return Err("public key exceeds 1 MiB".into());
    }
    let bytes = read_regular(path)?;
    if bytes.len() > LIMIT {
        return Err("public key exceeds 1 MiB".into());
    }
    match format {
        SignatureFormat::Ssh => {
            let public = decode_ssh_public(&bytes)?;
            validate_ssh_public(&public)?;
            Ok(public)
        }
        SignatureFormat::Openpgp => {
            let work = Workspace::new()?;
            pgp_fingerprint(&work, &bytes)?;
            let file = work.put("key.pgp", &bytes)?;
            let mut command = work.gpg();
            command
                .args(["--import-options", "import-export", "--import"])
                .arg(file);
            work.run(command, &[])
        }
        SignatureFormat::Native => Err("native public keys use the native importer".into()),
    }
}
pub(super) fn import_public_bytes(
    format: SignatureFormat,
    bytes: &[u8],
) -> RepositoryResult<Vec<u8>> {
    if bytes.is_empty() || bytes.len() > LIMIT {
        return Err("public key exceeds bounds".into());
    }
    let work = Workspace::new()?;
    let path = work.put("input.public", bytes)?;
    import_public(format, &path)
}
pub(super) fn public_for_signing(format: SignatureFormat, key: &Path) -> RepositoryResult<Vec<u8>> {
    let work = Workspace::new()?;
    match format {
        SignatureFormat::Ssh => {
            let sidecar = PathBuf::from(format!("{}.pub", key.display()));
            if key.extension().is_some_and(|s| s == "pub") {
                return import_public(format, key);
            }
            if sidecar.exists() {
                return import_public(format, &sidecar);
            }
            let mut command = Command::new("ssh-keygen");
            command
                .args(["-y", "-f"])
                .arg(crate::platform_fs::canonicalize(key).map_err(|e| e.to_string())?);
            decode_ssh_public(&work.run(command, &[])?)
        }
        SignatureFormat::Openpgp => {
            let key = key
                .to_str()
                .ok_or("OpenPGP key requires a full fingerprint")?;
            let fingerprint = key.strip_suffix('!').unwrap_or(key);
            if !matches!(fingerprint.len(), 40 | 64)
                || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err("OpenPGP signing requires a full 40/64-digit key fingerprint, optionally suffixed by '!'".into());
            }
            let mut command = Command::new("gpg");
            command.args([
                "--no-options",
                "--batch",
                "--no-tty",
                "--export-options",
                "export-minimal",
                "--export",
                key,
            ]);
            let bytes = work.run(command, &[])?;
            pgp_fingerprint(&work, &bytes)?;
            Ok(bytes)
        }
        SignatureFormat::Native => Err("native signing does not use an external tool".into()),
    }
}
pub(super) fn sign(
    format: SignatureFormat,
    key: &Path,
    public: Vec<u8>,
    message: &[u8],
) -> RepositoryResult<ExternalSignature> {
    let work = Workspace::new()?;
    let signature = match format {
        SignatureFormat::Ssh => {
            let mut command = Command::new("ssh-keygen");
            command
                .args(["-Y", "sign", "-n", NAMESPACE, "-f"])
                .arg(crate::platform_fs::canonicalize(key).map_err(|e| e.to_string())?);
            unarmor(&work.run(command, message)?)?
        }
        SignatureFormat::Openpgp => {
            let mut command = Command::new("gpg");
            command
                .args([
                    "--no-options",
                    "--batch",
                    "--no-tty",
                    "--pinentry-mode",
                    "error",
                    "--detach-sign",
                    "--local-user",
                ])
                .arg(key)
                .args(["--output", "-"]);
            work.run(command, message)?
        }
        SignatureFormat::Native => return Err("expected external signature format".into()),
    };
    Ok(ExternalSignature { public, signature })
}
pub(super) fn decode(signature: &AuthorSignature) -> RepositoryResult<ExternalSignature> {
    if signature.signature.len() > 2 * LIMIT {
        return Err("external signature envelope exceeds 2 MiB".into());
    }
    let envelope: ExternalSignature = crate::binary::decode(&signature.signature)?;
    if envelope.public.is_empty()
        || envelope.public.len() > LIMIT
        || envelope.signature.is_empty()
        || envelope.signature.len() > LIMIT
    {
        return Err("external key/signature sizes are invalid".into());
    }
    if signature.version == 2 {
        ssh_algorithm(&envelope.public)?;
        if !envelope.signature.starts_with(b"SSHSIG") {
            return Err("invalid SSH signature".into());
        }
    }
    Ok(envelope)
}
pub(super) fn verify(
    signature: &AuthorSignature,
    message: &[u8],
    trusted_public: Option<&[u8]>,
) -> RepositoryResult<()> {
    verify_checked(signature, message, trusted_public)
        .map_err(|reason| format!("author verification failed: {reason:?}"))
}

fn key_error(error: String) -> AuthorVerificationReason {
    if error.contains("ToolMissing") {
        AuthorVerificationReason::ToolMissing
    } else if error.contains("ToolTimeout") {
        AuthorVerificationReason::ToolTimeout
    } else {
        AuthorVerificationReason::KeyUnavailable
    }
}

pub(super) fn verify_checked(
    signature: &AuthorSignature,
    message: &[u8],
    trusted_public: Option<&[u8]>,
) -> Result<(), AuthorVerificationReason> {
    use AuthorVerificationReason::*;
    let envelope = decode(signature).map_err(|_| InvalidSignature)?;
    let public = trusted_public.unwrap_or(&envelope.public);
    if key_id(signature.version, public).map_err(key_error)? != signature.public_key {
        return Err(if trusted_public.is_some() {
            KeyMismatch
        } else {
            InvalidSignature
        });
    }
    let work = Workspace::new().map_err(|_| ToolError)?;
    match signature.version {
        2 => {
            let allowed = work
                .put(
                    "allowed-signers",
                    format!(
                        "wasm-git-author namespaces=\"{NAMESPACE}\" {}\n",
                        ssh_public_text(public).map_err(|_| KeyUnavailable)?
                    )
                    .as_bytes(),
                )
                .map_err(|_| ToolError)?;
            let sig = work
                .put("signature", &armor(&envelope.signature))
                .map_err(|_| ToolError)?;
            let mut command = Command::new("ssh-keygen");
            command
                .args([
                    "-Y",
                    "verify",
                    "-n",
                    NAMESPACE,
                    "-I",
                    "wasm-git-author",
                    "-f",
                ])
                .arg(allowed)
                .arg("-s")
                .arg(sig);
            match work.run_checked(command, message) {
                Ok(_) => Ok(()),
                Err(ToolFailure::Unavailable(reason)) => Err(reason),
                Err(ToolFailure::Rejected { stderr, .. }) => {
                    let text = String::from_utf8_lossy(&stderr);
                    if text.contains("incorrect signature")
                        || text.contains("Could not verify signature")
                        || text.contains("Signature verification failed")
                    {
                        Err(InvalidSignature)
                    } else {
                        Err(ToolError)
                    }
                }
            }
        }
        3 => {
            let fingerprint = pgp_fingerprint(&work, public).map_err(key_error)?;
            let public_file = work.put("public.pgp", public).map_err(|_| ToolError)?;
            let mut command = work.gpg();
            command.arg("--import").arg(public_file);
            match work.run_checked(command, &[]) {
                Ok(_) => (),
                Err(ToolFailure::Unavailable(reason)) => return Err(reason),
                Err(ToolFailure::Rejected { .. }) => return Err(KeyUnavailable),
            }
            let sig = work
                .put("signature.pgp", &envelope.signature)
                .map_err(|_| ToolError)?;
            let data = work.put("message", message).map_err(|_| ToolError)?;
            let mut command = work.gpg();
            command
                .args(["--status-fd=1", "--verify"])
                .arg(sig)
                .arg(data);
            let (output, success) = match work.run_checked(command, &[]) {
                Ok(output) => (output, true),
                Err(ToolFailure::Unavailable(reason)) => return Err(reason),
                Err(ToolFailure::Rejected { stdout, .. }) => (stdout, false),
            };
            let output = String::from_utf8(output).map_err(|_| ToolError)?;
            let mut valid = 0;
            for line in output.lines().filter_map(|s| s.strip_prefix("[GNUPG:] ")) {
                let fields: Vec<_> = line.split_whitespace().collect();
                match fields.first().copied() {
                    Some("VALIDSIG") => {
                        if fields.len() < 10 {
                            return Err(ToolError);
                        }
                        let primary = fields.get(10).unwrap_or(&fields[1]);
                        if *primary != fingerprint {
                            return Err(InvalidSignature);
                        }
                        valid += 1;
                    }
                    Some("BADSIG") => return Err(InvalidSignature),
                    Some("REVKEYSIG" | "KEYREVOKED") => return Err(KeyRevoked),
                    Some("EXPKEYSIG" | "KEYEXPIRED") => return Err(KeyExpired),
                    Some("EXPSIG" | "SIGEXPIRED") => return Err(SignatureExpired),
                    Some("ERRSIG") => return Err(ToolError),
                    _ => (),
                }
            }
            if !success || valid != 1 {
                return Err(ToolError);
            }
            Ok(())
        }
        _ => Err(KeyUnavailable),
    }
}
