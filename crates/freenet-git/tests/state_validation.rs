//! Both binaries must check a repo state they fetched before using it.
//!
//! These tests run the real executables against the fake gateway, so they
//! cover the wiring (every fetch path goes through the check) and not
//! just the check itself.

#[path = "support/fake_gateway.rs"]
mod fake_gateway;

use std::collections::HashMap;
use std::io::Write;
use std::process::{Command, Output, Stdio};

use ed25519_dalek::SigningKey;
use fake_gateway::{FakeGateway, Reply};
use freenet_git_cli::ids::repo_contract_id_from_prefix;
use freenet_git_cli::state_init::initial_repo_state;
use freenet_git_cli::REPO_CONTRACT_WASM;
use freenet_git_types::signing::sign_ref_entry;
use freenet_git_types::{RepoParams, RepoState};

/// A correctly signed repo with one branch.
fn signed_repo() -> (RepoParams, RepoState) {
    let owner = SigningKey::from_bytes(&[7u8; 32]);
    let params = RepoParams::from_owner(&owner.verifying_key().to_bytes(), 12);
    let mut state = initial_repo_state(&params, &owner, "repo", "test repo", "refs/heads/main");
    state.refs.insert(
        "refs/heads/main".into(),
        sign_ref_entry(&params, &owner, "refs/heads/main", [0xAA; 20], 1, 0),
    );
    (params, state)
}

/// The same repo with the branch repointed but not re-signed.
fn repo_with_altered_ref() -> (RepoParams, RepoState) {
    let (params, mut state) = signed_repo();
    state.refs.get_mut("refs/heads/main").unwrap().target = [0xBB; 20];
    (params, state)
}

/// A correctly signed state that belongs to a different owner.
fn repo_of_another_owner() -> (RepoParams, RepoState) {
    let (params, _) = signed_repo();
    let other = SigningKey::from_bytes(&[8u8; 32]);
    let other_params = RepoParams::from_owner(&other.verifying_key().to_bytes(), 12);
    let state = initial_repo_state(&other_params, &other, "other", "", "refs/heads/main");
    (params, state)
}

async fn serve(params: &RepoParams, state: &RepoState) -> FakeGateway {
    let id = repo_contract_id_from_prefix(REPO_CONTRACT_WASM, &params.prefix);
    FakeGateway::start(HashMap::from([(id, Reply::State(state.to_bytes()))])).await
}

/// Run a command off the async runtime, which has to keep serving the
/// gateway meanwhile.
async fn run(mut cmd: Command, input: &'static str) -> Output {
    tokio::task::spawn_blocking(move || {
        let mut child = cmd
            .env_remove("FREENET_GIT_REPO_WASM")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn");
        // A child that exits early closes the pipe; its output says why.
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        child.wait_with_output().expect("wait")
    })
    .await
    .expect("join")
}

async fn list(params: &RepoParams, state: &RepoState) -> Output {
    let gateway = serve(params, state).await;
    let dir = tempfile::tempdir().unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_git-remote-freenet"));
    cmd.args(["origin", &format!("freenet:{}", params.prefix)])
        .env("FREENET_GIT_WS_URL", gateway.url())
        .env("GIT_DIR", dir.path());
    run(cmd, "list\n").await
}

async fn rescue(params: &RepoParams, state: &RepoState) -> Output {
    let gateway = serve(params, state).await;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_freenet-git"));
    cmd.args(["rescue", &format!("freenet:{}", params.prefix)])
        .args(["--ws-url", gateway.url()]);
    run(cmd, "").await
}

fn assert_refused(out: &Output, reason: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "must fail; stderr: {stderr}");
    assert!(stderr.contains("failed validation"), "stderr: {stderr}");
    assert!(stderr.contains(reason), "stderr: {stderr}");
}

#[tokio::test]
async fn list_serves_a_correctly_signed_state() {
    let (params, state) = signed_repo();
    let out = list(&params, &state).await;
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!(
            "{} refs/heads/main\n@refs/heads/main HEAD\n\n",
            "aa".repeat(20)
        )
    );
}

#[tokio::test]
async fn list_refuses_a_state_with_an_altered_ref() {
    let (params, state) = repo_with_altered_ref();
    let out = list(&params, &state).await;
    assert_refused(&out, "signature verification failed");
    assert!(out.stdout.is_empty(), "no ref may reach git: {out:?}");
}

#[tokio::test]
async fn list_refuses_a_state_of_another_owner() {
    let (params, state) = repo_of_another_owner();
    let out = list(&params, &state).await;
    assert_refused(&out, "owner pubkey does not match");
    assert!(out.stdout.is_empty(), "no ref may reach git: {out:?}");
}

#[tokio::test]
async fn rescue_accepts_a_correctly_signed_state() {
    let (params, state) = signed_repo();
    let out = rescue(&params, &state).await;
    assert!(out.status.success(), "{out:?}");
}

#[tokio::test]
async fn rescue_refuses_a_state_with_an_altered_ref() {
    let (params, state) = repo_with_altered_ref();
    assert_refused(
        &rescue(&params, &state).await,
        "signature verification failed",
    );
}

#[tokio::test]
async fn rescue_refuses_a_state_of_another_owner() {
    let (params, state) = repo_of_another_owner();
    assert_refused(
        &rescue(&params, &state).await,
        "owner pubkey does not match",
    );
}
