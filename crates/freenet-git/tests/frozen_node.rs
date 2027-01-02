//! A frozen node still accepts TCP connections, because the kernel does
//! that for it, but never answers. Every command must then fail within a
//! bounded time instead of hanging.

#[path = "support/fake_gateway.rs"]
mod fake_gateway;

use std::collections::HashMap;
use std::process::Output;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use fake_gateway::{FakeGateway, Reply};
use freenet_git_cli::ids::{pack_contract_id, repo_contract_id_from_prefix};
use freenet_git_cli::state_init::initial_repo_state;
use freenet_git_cli::{wsclient, PACK_CONTRACT_WASM, REPO_CONTRACT_WASM};
use freenet_git_types::signing::sign_bundle_record;
use freenet_git_types::{ObjectBundle, RepoParams};
use tokio::net::TcpListener;

/// Far longer than any of these commands needs with a 2 s timeout.
const HANG: Duration = Duration::from_secs(60);

/// Run a command off the async runtime, which has to keep serving the
/// gateway meanwhile. Kills the command after [`HANG`].
async fn run(mut cmd: assert_cmd::Command) -> Output {
    cmd.env("FREENET_GIT_PACK_CACHE", "off")
        .env_remove("FREENET_GIT_REPO_WASM")
        .timeout(HANG);
    tokio::task::spawn_blocking(move || cmd.output().expect("run"))
        .await
        .expect("join")
}

#[tokio::test(start_paused = true)]
async fn connect_gives_up_by_default_and_names_the_node() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());

    // A longer per-operation timeout must not lengthen the wait.
    let long = Duration::from_secs(180);
    for connected in [
        tokio::time::timeout(HANG, wsclient::connect(&url)).await,
        tokio::time::timeout(HANG, wsclient::connect_within(&url, long)).await,
    ] {
        let err = connected
            .expect("connect must not hang")
            .err()
            .expect("nobody answered");
        let err = format!("{err:#}");
        assert!(err.contains(&url), "{err}");
        assert!(err.contains("no answer within 30s"), "{err}");
    }
}

#[tokio::test]
async fn list_fails_when_the_handshake_is_never_answered() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let dir = tempfile::tempdir().unwrap();

    let mut cmd = assert_cmd::Command::new(env!("CARGO_BIN_EXE_git-remote-freenet"));
    cmd.args(["origin", "freenet:abc123456789"])
        .env("FREENET_GIT_WS_URL", &url)
        .env("FREENET_GIT_WS_TIMEOUT_SECS", "2")
        .env("GIT_DIR", dir.path())
        .write_stdin("list\n");
    let out = run(cmd).await;

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{out:?}");
    assert!(stderr.contains(&url), "{out:?}");
    assert!(stderr.contains("no answer within 2s"), "{out:?}");
}

#[tokio::test]
async fn rescue_reports_every_bundle_when_the_node_freezes() {
    let owner = SigningKey::from_bytes(&[7u8; 32]);
    let params = RepoParams::from_owner(&owner.verifying_key().to_bytes(), 12);
    let mut state = initial_repo_state(&params, &owner, "repo", "", "refs/heads/main");
    let mut replies = HashMap::new();
    for i in 0..6u8 {
        let content = [i; 8];
        let hash = *blake3::hash(&content).as_bytes();
        let bundle = if i % 2 == 0 {
            ObjectBundle::SinglePack {
                pack_hash: hash,
                size_bytes: 8,
            }
        } else {
            ObjectBundle::ChunkedPack {
                manifest_hash: hash,
                total_size: 8,
                chunk_count: 1,
            }
        };
        let record = sign_bundle_record(&params, &owner, bundle.clone(), 0);
        state.object_index.insert(bundle.id(), record);
        replies.insert(
            pack_contract_id(PACK_CONTRACT_WASM, &content),
            Reply::Freeze,
        );
    }
    replies.insert(
        repo_contract_id_from_prefix(REPO_CONTRACT_WASM, &params.prefix),
        Reply::State(state.to_bytes()),
    );
    let gateway = FakeGateway::start(replies).await;

    let mut cmd = assert_cmd::Command::new(env!("CARGO_BIN_EXE_freenet-git"));
    cmd.args(["rescue", &format!("freenet:{}", params.prefix)])
        .args(["--ws-url", gateway.url(), "--timeout-secs", "2"])
        .args(["--parallel-bundles", "1"]);
    let out = run(cmd).await;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{out:?}");
    assert!(
        stdout.contains("rescued 0 bundle(s), 0 chunk(s); 6 failure(s)"),
        "{out:?}"
    );
    for kind in ["SinglePack", "ChunkedPack"] {
        assert!(
            stderr
                .lines()
                .any(|l| l.contains(kind) && l.contains("no answer within 2s")),
            "{out:?}"
        );
    }
}

/// The client library queues one request behind the one it is writing, so
/// the third is the first that has to wait for the node.
#[tokio::test]
async fn requests_give_up_when_the_node_stops_reading() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let _open = tokio_tungstenite::accept_async(stream).await.unwrap();
        std::future::pending::<()>().await;
    });
    let mut api = wsclient::connect(&url).await.unwrap();

    const STUCK: &str = "the node stopped reading requests";
    let larger_than_socket_buffers = vec![0u8; 32 << 20];
    for attempt in 1..=3 {
        let put = wsclient::put_contract(
            &mut api,
            b"wasm",
            vec![attempt],
            larger_than_socket_buffers.clone(),
            Duration::from_secs(1),
        );
        let err = tokio::time::timeout(HANG, put)
            .await
            .unwrap_or_else(|_| panic!("PUT {attempt} hung"))
            .expect_err("the node never confirmed");
        let want = if attempt < 3 { "timed out" } else { STUCK };
        assert!(err.to_string().contains(want), "PUT {attempt}: {err:#}");
    }

    let id = pack_contract_id(b"wasm", b"any");
    let timeout = Duration::from_secs(1);
    let update = wsclient::update_state(&mut api, id, b"wasm", vec![1], timeout);
    let err = tokio::time::timeout(HANG, update)
        .await
        .expect("UPDATE hung")
        .expect_err("the node never confirmed");
    assert!(err.to_string().contains(STUCK), "{err:#}");

    // A retry on this connection could only get stuck again.
    let mut attempts = 0;
    let get = wsclient::retry_transient_get(3, "pack", async || {
        attempts += 1;
        wsclient::get_state(&mut api, id, false, timeout).await
    });
    let err = tokio::time::timeout(HANG, get)
        .await
        .expect("GET hung")
        .expect_err("the node never answered");
    assert!(err.to_string().contains(STUCK), "{err:#}");
    assert_eq!(attempts, 1);
}
