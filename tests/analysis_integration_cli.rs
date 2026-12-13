#![cfg(feature = "client")]
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};
use wasm_git::{
    patch::BytePatch,
    protocol::{
        AnalysisDiffReply, AnalysisFile, AnalysisPair, AnalysisPatchReply, CommandEnvelope,
        IntegrationValidation,
    },
};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "wasm-git-analysis-{}-{}",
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
fn file(bytes: &[u8]) -> AnalysisFile {
    AnalysisFile {
        sha256: format!("{:x}", Sha256::digest(bytes)),
        bytes: bytes.len() as u64,
    }
}

#[test]
fn analysis_reports_are_bound_to_inputs_and_patch_reconstructs_exact_target() {
    let temp = Temp::new();
    let base = b"\0asm\x01\0\0\0";
    let target = b"\0asm\x01\0\0\0\0\x01\0";
    let base_path = temp.0.join("base.wasm");
    let target_path = temp.0.join("target.wasm");
    let patch_path = temp.0.join("change.wgp");
    fs::write(&base_path, base).unwrap();
    fs::write(&target_path, target).unwrap();
    let pair = AnalysisPair {
        version: 1,
        base: file(base),
        target: file(target),
    };
    let diff = Command::new(env!("CARGO_BIN_EXE_wasm-git"))
        .arg("--format")
        .arg("json")
        .arg("analysis-diff")
        .arg(&base_path)
        .arg(&target_path)
        .output()
        .unwrap();
    assert!(
        diff.status.success(),
        "{}",
        String::from_utf8_lossy(&diff.stderr)
    );
    let diff: CommandEnvelope<AnalysisDiffReply> = serde_json::from_slice(&diff.stdout).unwrap();
    let report = diff.validate_for("analysis-diff", 0).unwrap().unwrap();
    report.validate_for(&pair).unwrap();
    assert!(report.changed);
    assert!(report.edit_count > 0);
    assert!(report.semantic.is_some());
    let mut other_pair = pair.clone();
    other_pair.target.sha256 = "0".repeat(64);
    assert!(report.validate_for(&other_pair).is_err());
    IntegrationValidation::AnalysisDiffCliReply {
        request: pair.clone(),
        process_exit: 0,
        response: diff,
    }
    .validate()
    .unwrap();

    let component_path = temp.0.join("component.wasm");
    fs::write(&component_path, b"\0asm\x0d\0\x01\0").unwrap();
    let component = Command::new(env!("CARGO_BIN_EXE_wasm-git"))
        .arg("--format")
        .arg("json")
        .arg("analysis-diff")
        .arg(&base_path)
        .arg(&component_path)
        .output()
        .unwrap();
    assert!(component.status.success());
    let component: CommandEnvelope<AnalysisDiffReply> =
        serde_json::from_slice(&component.stdout).unwrap();
    assert!(component
        .validate_for("analysis-diff", 0)
        .unwrap()
        .unwrap()
        .semantic
        .is_none());

    let run_patch = || {
        Command::new(env!("CARGO_BIN_EXE_wasm-git"))
            .arg("--format")
            .arg("json")
            .arg("analysis-patch")
            .arg(&base_path)
            .arg(&target_path)
            .arg(&patch_path)
            .output()
            .unwrap()
    };
    let output = run_patch();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let response: CommandEnvelope<AnalysisPatchReply> =
        serde_json::from_slice(&output.stdout).unwrap();
    let receipt = response.validate_for("analysis-patch", 0).unwrap().unwrap();
    receipt.validate_for(&pair).unwrap();
    let encoded = fs::read(&patch_path).unwrap();
    assert_eq!(receipt.patch, file(&encoded));
    let patch = BytePatch::from_bytes(&encoded).unwrap();
    assert_eq!(patch.apply(base).unwrap(), target);
    assert!(patch.apply(target).is_err());
    let mut wrong = pair.clone();
    wrong.target.sha256 = "0".repeat(64);
    assert!(receipt.validate_for(&wrong).is_err());
    IntegrationValidation::AnalysisPatchCliReply {
        request: pair,
        process_exit: 0,
        response,
    }
    .validate()
    .unwrap();
    assert!(
        !run_patch().status.success(),
        "a patch must never replace an existing output"
    );
    assert_eq!(fs::read(patch_path).unwrap(), encoded);
}
