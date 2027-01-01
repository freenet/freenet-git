//! Chunked publish and rescue against a fake Freenet node.
//!
//! The fake speaks the real client WebSocket protocol, so these tests
//! see what actually crosses the wire. The pack cache is on, as it is
//! for users: a check that only reads the cache must fail here.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use freenet_git_cli::chunked::{publish_chunked_pack_with_progress, rescue_chunked_pack};
use freenet_git_types::chunked::{split_pack, ChunkedPackManifestV1};
use freenet_stdlib::client_api::{
    ClientError, ClientRequest, ContractRequest, ContractResponse, ErrorKind, HostResponse,
};
use freenet_stdlib::prelude::*;
use futures::{SinkExt, StreamExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;

const WASM: &[u8] = b"\0asm-fake-pack-contract";
const CHUNK: u32 = 1000;
const TIMEOUT: Duration = Duration::from_secs(10);

type Hash = [u8; 32];

/// Point the pack cache at a directory owned by this test process.
/// Every test calls this before anything reads the environment.
fn use_temp_cache() {
    static DIR: LazyLock<tempfile::TempDir> = LazyLock::new(|| {
        // A static is never dropped, so keep it out of the system temp dir.
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        std::env::set_var("FREENET_GIT_PACK_CACHE_DIR", dir.path());
        std::env::remove_var("FREENET_GIT_PACK_CACHE");
        std::env::remove_var("FREENET_GIT_CHUNK_RETRIES");
        dir
    });
    LazyLock::force(&DIR);
}

fn hash(bytes: &[u8]) -> Hash {
    *blake3::hash(bytes).as_bytes()
}

fn key_of(hash: Hash) -> ContractKey {
    ContractKey::from_params_and_code(
        Parameters::from(hash.to_vec()),
        ContractCode::from(WASM.to_vec()),
    )
}

#[derive(Default)]
struct Node {
    stored: HashMap<ContractInstanceId, Vec<u8>>,
    /// Acknowledge a PUT of these but do not keep the bytes.
    lose: HashSet<Hash>,
    /// Close the connection on a GET of these.
    hang_up_on: HashSet<ContractInstanceId>,
    /// After a GET of these, accept connections but never answer again.
    wedge_on: HashSet<ContractInstanceId>,
    wedged: bool,
    /// Answer the next GET of these with a transient error.
    time_out_once: HashSet<ContractInstanceId>,
    gets: Vec<ContractInstanceId>,
    puts: Vec<Hash>,
}

impl Node {
    fn store(&mut self, bytes: &[u8]) {
        self.stored
            .insert(*key_of(hash(bytes)).id(), bytes.to_vec());
    }

    /// `None` means hang up.
    fn answer(&mut self, req: ClientRequest<'_>) -> Option<Result<HostResponse, ClientError>> {
        let response = match req {
            ClientRequest::ContractOp(ContractRequest::Put {
                contract, state, ..
            }) => {
                let bytes: &[u8] = state.as_ref();
                self.puts.push(hash(bytes));
                if !self.lose.contains(&hash(bytes)) {
                    self.stored.insert(*contract.key().id(), bytes.to_vec());
                }
                ContractResponse::PutResponse {
                    key: contract.key(),
                }
            }
            ClientRequest::ContractOp(ContractRequest::Get { key, .. }) => {
                self.gets.push(key);
                if self.hang_up_on.contains(&key) {
                    return None;
                }
                self.wedged |= self.wedge_on.contains(&key);
                if self.time_out_once.remove(&key) {
                    return Some(Err(ErrorKind::OperationError {
                        cause: "get timed out after 1 peer attempt(s)".into(),
                    }
                    .into()));
                }
                match self.stored.get(&key) {
                    Some(bytes) => ContractResponse::GetResponse {
                        key: key_of(hash(bytes)),
                        contract: None,
                        state: WrappedState::new(bytes.clone()),
                    },
                    None => ContractResponse::NotFound { instance_id: key },
                }
            }
            ClientRequest::Close | ClientRequest::Disconnect { .. } => return None,
            other => panic!("unexpected request: {other:?}"),
        };
        Some(Ok(response.into()))
    }
}

async fn serve(stream: TcpStream, node: Arc<Mutex<Node>>) {
    if node.lock().unwrap().wedged {
        std::future::pending::<()>().await;
    }
    let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
    while let Some(Ok(msg)) = ws.next().await {
        let Message::Binary(bytes) = msg else {
            continue;
        };
        let req: ClientRequest = bincode::deserialize(&bytes).unwrap();
        let Some(answer) = node.lock().unwrap().answer(req) else {
            return;
        };
        if node.lock().unwrap().wedged {
            std::future::pending::<()>().await;
        }
        let answer = bincode::serialize(&answer).unwrap();
        if ws.send(Message::Binary(answer.into())).await.is_err() {
            return;
        }
    }
}

async fn start(node: Node) -> (String, Arc<Mutex<Node>>) {
    use_temp_cache();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let node = Arc::new(Mutex::new(node));
    let served = node.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve(stream, served.clone()));
        }
    });
    (url, node)
}

/// A pack of `n` distinct chunks. `seed` keeps tests from finding each
/// other's chunks in the shared cache.
fn pack(seed: u8, n: u8) -> (Vec<u8>, Vec<Vec<u8>>, Vec<u8>) {
    let bytes: Vec<u8> = (0..n)
        .flat_map(|i| {
            let mut chunk = vec![seed; CHUNK as usize];
            chunk[0] = i;
            chunk
        })
        .collect();
    let chunks = split_pack(&bytes, CHUNK);
    let manifest = ChunkedPackManifestV1::from_chunks(CHUNK, &chunks).to_bytes();
    (bytes, chunks, manifest)
}

async fn publish(url: &str, pack: Vec<u8>) -> anyhow::Result<()> {
    publish_chunked_pack_with_progress(url, WASM, pack, CHUNK, 2, TIMEOUT, |_, _, _| {})
        .await
        .map(|_| ())
}

#[tokio::test]
async fn publish_reads_every_chunk_and_the_manifest_back_from_the_node() {
    let (bytes, chunks, manifest) = pack(1, 3);
    let (url, node) = start(Node::default()).await;

    publish(&url, bytes).await.unwrap();

    let read: HashSet<_> = node.lock().unwrap().gets.iter().copied().collect();
    let want: HashSet<_> = chunks
        .iter()
        .chain([&manifest])
        .map(|b| *key_of(hash(b)).id())
        .collect();
    assert_eq!(read, want);
}

#[tokio::test]
async fn publish_fails_before_the_manifest_when_the_node_lost_a_chunk() {
    let (bytes, chunks, manifest) = pack(2, 3);
    let (url, node) = start(Node {
        lose: HashSet::from([hash(&chunks[1])]),
        ..Node::default()
    })
    .await;

    let err = publish(&url, bytes).await.expect_err("chunk 2/3 is gone");

    let err = format!("{err:#}");
    assert!(err.contains("re-GET chunk 2/3 for verification"), "{err}");
    assert!(!node.lock().unwrap().puts.contains(&hash(&manifest)));
}

#[tokio::test]
async fn publish_fails_when_the_node_lost_the_manifest() {
    let (bytes, _, manifest) = pack(3, 3);
    let (url, _node) = start(Node {
        lose: HashSet::from([hash(&manifest)]),
        ..Node::default()
    })
    .await;

    let err = publish(&url, bytes).await.expect_err("manifest is gone");

    let err = format!("{err:#}");
    assert!(err.contains("re-GET manifest for verification"), "{err}");
}

#[tokio::test]
async fn publish_survives_one_timeout_while_verifying() {
    let (bytes, chunks, manifest) = pack(4, 3);
    let slow = [&chunks[2], &manifest].map(|b| *key_of(hash(b)).id());
    let (url, node) = start(Node {
        time_out_once: HashSet::from(slow),
        ..Node::default()
    })
    .await;

    publish(&url, bytes).await.unwrap();

    assert!(node.lock().unwrap().time_out_once.is_empty());
}

#[tokio::test]
async fn rescue_re_puts_all_chunks_and_the_manifest() {
    let (_, chunks, manifest) = pack(5, 3);
    let mut node = Node::default();
    chunks.iter().chain([&manifest]).for_each(|b| node.store(b));
    let (url, node) = start(node).await;

    let n = rescue_chunked_pack(&url, WASM, hash(&manifest), 2, TIMEOUT)
        .await
        .unwrap();

    assert_eq!(n, 3);
    let puts: HashSet<_> = node.lock().unwrap().puts.iter().copied().collect();
    let want: HashSet<_> = chunks.iter().chain([&manifest]).map(|b| hash(b)).collect();
    assert_eq!(puts, want);
}

#[tokio::test]
async fn rescue_continues_past_a_missing_chunk_and_still_fails() {
    let (_, chunks, manifest) = pack(6, 3);
    let mut node = Node::default();
    [&chunks[1], &chunks[2], &manifest]
        .into_iter()
        .for_each(|b| node.store(b));
    let (url, node) = start(node).await;

    let err = rescue_chunked_pack(&url, WASM, hash(&manifest), 1, TIMEOUT)
        .await
        .expect_err("chunk 1/3 is gone, so the bundle is not rescued");

    assert_eq!(
        node.lock().unwrap().puts,
        [&chunks[1], &chunks[2], &manifest].map(|b| hash(b))
    );
    let err = err.to_string();
    assert!(err.contains("1 of 3 chunk(s) not rescued (1)"), "{err}");
    assert!(err.contains(&hex::encode(hash(&chunks[0]))), "{err}");
    assert!(err.contains("not found"), "{err}");
}

#[tokio::test]
async fn rescue_continues_after_the_node_drops_the_connection() {
    let (_, chunks, manifest) = pack(7, 3);
    let mut node = Node {
        hang_up_on: HashSet::from([*key_of(hash(&chunks[0])).id()]),
        ..Node::default()
    };
    chunks.iter().chain([&manifest]).for_each(|b| node.store(b));
    let (url, node) = start(node).await;

    rescue_chunked_pack(&url, WASM, hash(&manifest), 1, TIMEOUT)
        .await
        .expect_err("chunk 1/3 could not be read");

    assert_eq!(
        node.lock().unwrap().puts,
        [&chunks[1], &chunks[2], &manifest].map(|b| hash(b))
    );
}

#[tokio::test]
async fn rescue_gives_up_when_the_node_stops_answering() {
    let (_, chunks, manifest) = pack(8, 3);
    let mut node = Node {
        wedge_on: HashSet::from([*key_of(hash(&chunks[0])).id()]),
        ..Node::default()
    };
    chunks.iter().chain([&manifest]).for_each(|b| node.store(b));
    let (url, node) = start(node).await;

    let rescue = rescue_chunked_pack(&url, WASM, hash(&manifest), 1, Duration::from_secs(1));
    let err = tokio::time::timeout(Duration::from_secs(20), rescue)
        .await
        .expect("rescue must not hang")
        .expect_err("nothing was rescued");

    assert!(node.lock().unwrap().puts.is_empty());
    let err = err.to_string();
    assert!(
        err.contains("3 of 3 chunk(s) not rescued (1, 2, 3)"),
        "{err}"
    );
    assert!(err.contains("could not reconnect"), "{err}");
}
