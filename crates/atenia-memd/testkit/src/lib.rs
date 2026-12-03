//! Test helpers for atenia-memd (T026): a stand-in for the local model's
//! embeddings endpoint and a scanner for what a forgotten fact may leave in
//! files.
//!
//! * [`embed`] is a deterministic bag-of-words embedding: every word adds a
//!   pseudo-random direction derived from its SHA-256, and the sum is scaled
//!   to unit length. Texts that share words point in similar directions, and
//!   the same text always gives the same vector, so a test knows the exact
//!   bytes ([`embedding_bytes`]) memd stores for it.
//! * [`serve`] answers `POST /v1/embeddings` on a UNIX socket the way
//!   llama-server's OpenAI-compatible endpoint does, or refuses it the way
//!   llama-server does when it was started without `--embeddings`.
//! * [`scan`] searches files for a text and for the bytes of its embedding.
//!
//! None of this ships in a production image: the package
//! `atenia-memd-testkit` is installed only on test images.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

/// Model name the stand-in reports by default.
pub const MODEL: &str = "atenia-test-embedder";

/// Dimensions of the stand-in's vectors by default.
pub const DIMS: usize = 64;

/// Largest request head the stand-in reads.
const MAX_HEAD: usize = 64 * 1024;

/// Largest request body the stand-in reads.
const MAX_BODY: usize = 4 * 1024 * 1024;

/// The words of `text`: runs of alphanumeric characters, in lower case.
fn words(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
}

/// The deterministic embedding of `text` with `dims` dimensions, of unit
/// length. A text without words gets the first axis.
#[must_use]
pub fn embed(text: &str, dims: usize) -> Vec<f32> {
    let mut sum = vec![0.0_f64; dims];
    for word in words(text) {
        let mut block = 0_u32;
        let mut index = 0;
        while index < dims {
            let digest = Sha256::new()
                .chain_update(word.as_bytes())
                .chain_update(block.to_le_bytes())
                .finalize();
            let (pairs, _) = digest.as_chunks::<2>();
            for pair in pairs {
                if index == dims {
                    break;
                }
                let raw = u16::from_le_bytes(*pair);
                sum[index] += f64::from(raw) / 32767.5 - 1.0;
                index += 1;
            }
            block += 1;
        }
    }
    let norm = sum.iter().map(|x| x * x).sum::<f64>().sqrt();
    if norm == 0.0 {
        let mut axis = vec![0.0; dims];
        if let Some(first) = axis.first_mut() {
            *first = 1.0;
        }
        return axis;
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a unit vector's components fit in f32"
    )]
    sum.iter().map(|x| (x / norm) as f32).collect()
}

/// The bytes memd stores for `vector`: little-endian float32, one after
/// another (sqlite-vec's `float[N]` layout).
#[must_use]
pub fn embedding_bytes(vector: &[f32]) -> Vec<u8> {
    vector.iter().flat_map(|x| x.to_le_bytes()).collect()
}

/// What the stand-in answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    /// Embeddings of [`Settings::dims`] dimensions, named [`Settings::model`].
    Serve,
    /// HTTP 501, as llama-server answers without `--embeddings`.
    NotSupported,
}

/// How the stand-in answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The model name in every answer.
    pub model: String,
    /// The dimensions of every vector.
    pub dims: usize,
    /// Serve or refuse.
    pub mode: Mode,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            model: MODEL.to_owned(),
            dims: DIMS,
            mode: Mode::Serve,
        }
    }
}

/// Counts the requests a stand-in answered.
#[derive(Debug, Clone, Default)]
pub struct Counter(Arc<AtomicUsize>);

impl Counter {
    /// Requests so far.
    #[must_use]
    pub fn get(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

/// Serves `listener` with `settings` until the listener fails. Each
/// connection carries one request and is closed after the answer.
///
/// # Errors
///
/// Returns the error of `accept`.
pub async fn serve(listener: UnixListener, settings: Settings, counter: Counter) -> io::Result<()> {
    let settings = Arc::new(settings);
    loop {
        let (stream, _) = listener.accept().await?;
        let settings = Arc::clone(&settings);
        let counter = counter.clone();
        tokio::spawn(async move {
            // A client that goes away early is not the stand-in's problem.
            let _ = answer(stream, &settings, &counter).await;
        });
    }
}

/// Reads one request and writes its answer.
async fn answer(mut stream: UnixStream, settings: &Settings, counter: &Counter) -> io::Result<()> {
    let mut buffer = Vec::new();
    let head_end = loop {
        if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            break end + 4;
        }
        if buffer.len() > MAX_HEAD {
            return respond(&mut stream, 431, "{}").await;
        }
        let mut chunk = [0_u8; 4096];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buffer.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let length = lines
        .filter_map(|l| l.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    if length > MAX_BODY {
        return respond(&mut stream, 413, "{}").await;
    }
    let mut body = buffer[head_end..].to_vec();
    while body.len() < length {
        let mut chunk = [0_u8; 4096];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        body.extend_from_slice(&chunk[..n]);
    }
    counter.0.fetch_add(1, Ordering::SeqCst);
    if !request_line.starts_with("POST /v1/embeddings ") {
        return respond(&mut stream, 404, r#"{"error":{"code":404}}"#).await;
    }
    if settings.mode == Mode::NotSupported {
        return respond(
            &mut stream,
            501,
            r#"{"error":{"code":501,"message":"This server does not support embeddings. Start it with `--embeddings`","type":"not_supported_error"}}"#,
        )
        .await;
    }
    let Ok(request) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return respond(&mut stream, 400, r#"{"error":{"code":400}}"#).await;
    };
    let Some(input) = request.get("input").and_then(serde_json::Value::as_str) else {
        return respond(&mut stream, 400, r#"{"error":{"code":400}}"#).await;
    };
    let vector = embed(input, settings.dims);
    let reply = serde_json::json!({
        "object": "list",
        "model": settings.model,
        "data": [{"object": "embedding", "index": 0, "embedding": vector}],
        "usage": {"prompt_tokens": 0, "total_tokens": 0},
    });
    respond(&mut stream, 200, &reply.to_string()).await
}

/// Writes an HTTP/1.1 answer with a JSON body and closes the connection.
async fn respond(stream: &mut UnixStream, status: u16, body: &str) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    stream.shutdown().await
}

/// What [`scan`] found in one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// The file.
    pub path: PathBuf,
    /// Whether it holds the text.
    pub text: bool,
    /// Whether it holds the embedding's bytes.
    pub embedding: bool,
}

/// Searches every regular file at or below each of `roots` for `text` and
/// for `embedding` (bytes), without following symbolic links. A missing
/// root is skipped. Returns the files that hold either.
///
/// # Errors
///
/// Returns the first error reading a directory or a file that exists.
pub fn scan(roots: &[PathBuf], text: &[u8], embedding: &[u8]) -> io::Result<Vec<Hit>> {
    let mut hits = Vec::new();
    let mut pending: Vec<PathBuf> = roots.to_vec();
    while let Some(path) = pending.pop() {
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if meta.is_dir() {
            for entry in std::fs::read_dir(&path)? {
                pending.push(entry?.path());
            }
        } else if meta.is_file() {
            let bytes = match std::fs::read(&path) {
                Ok(b) => b,
                // Removed between listing and reading (a -wal file).
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            let hit = Hit {
                text: contains(&bytes, text),
                embedding: contains_split(&bytes, embedding),
                path,
            };
            if hit.text || hit.embedding {
                hits.push(hit);
            }
        }
    }
    hits.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(hits)
}

/// Whether `haystack` holds `needle` even if a page boundary splits it.
///
/// sqlite-vec keeps vectors in chunk blobs that span many overflow pages,
/// and each overflow page starts with a 4-byte pointer, so a vector can be
/// cut in two at any byte. A needle shorter than a page is cut at most once,
/// so one of its two halves is always whole: finding either half is finding
/// the needle. Halves of a float32 vector (32 values for the test
/// embedding's 64) do not occur by chance, unless a half is one byte
/// repeated (the zeros of a vector with few words), which free pages hold
/// too: then only the whole needle counts.
#[must_use]
pub fn contains_split(haystack: &[u8], needle: &[u8]) -> bool {
    let (first, second) = needle.split_at(needle.len() / 2);
    let constant = |half: &[u8]| half.iter().all(|b| Some(b) == half.first());
    if needle.len() < 2 || constant(first) || constant(second) {
        return contains(haystack, needle);
    }
    contains(haystack, first) || contains(haystack, second)
}

/// Whether `haystack` contains `needle` (an empty needle never matches).
#[must_use]
pub fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// The store files of the database at `db`: the file itself and its
/// `-wal`, `-shm` and `-journal` companions.
#[must_use]
pub fn store_files(db: &Path) -> Vec<PathBuf> {
    ["", "-wal", "-shm", "-journal"]
        .iter()
        .map(|suffix| {
            let mut name = db.as_os_str().to_owned();
            name.push(suffix);
            PathBuf::from(name)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

    use super::*;

    #[test]
    fn embeddings_are_deterministic_unit_vectors() {
        let a = embed("Ada likes green tea", DIMS);
        assert_eq!(a, embed("ada LIKES green, tea!", DIMS));
        assert_eq!(a.len(), DIMS);
        let norm: f32 = a.iter().map(|x| x * x).sum::<f32>().sqrt();
        assert!((norm - 1.0).abs() < 1e-5, "{norm}");
        assert_eq!(embed("", 4), vec![1.0, 0.0, 0.0, 0.0]);
    }

    #[test]
    fn shared_words_are_closer_than_none() {
        let dot = |a: &[f32], b: &[f32]| a.iter().zip(b).map(|(x, y)| x * y).sum::<f32>();
        let fact = embed("the project deadline is in march", DIMS);
        let near = embed("project deadline", DIMS);
        let far = embed("favourite colour blue", DIMS);
        assert!(dot(&fact, &near) > dot(&fact, &far) + 0.2);
    }

    #[test]
    fn scan_finds_text_and_bytes_and_skips_links() {
        let dir = tempfile::tempdir().unwrap();
        let vector = embed("marker", 8);
        let bytes = embedding_bytes(&vector);
        std::fs::write(dir.path().join("a"), b"xx marker yy").unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        let mut b = b"zz".to_vec();
        b.extend_from_slice(&bytes);
        std::fs::write(dir.path().join("sub/b"), &b).unwrap();
        std::fs::write(dir.path().join("c"), b"clean").unwrap();
        std::os::unix::fs::symlink(dir.path().join("a"), dir.path().join("link")).unwrap();
        let hits = scan(&[dir.path().to_owned()], b"marker", &bytes).unwrap();
        assert_eq!(
            hits,
            vec![
                Hit {
                    path: dir.path().join("a"),
                    text: true,
                    embedding: false
                },
                Hit {
                    path: dir.path().join("sub/b"),
                    text: false,
                    embedding: true
                },
            ]
        );
        assert_eq!(
            scan(&[dir.path().join("missing")], b"x", b"y").unwrap(),
            Vec::new()
        );
    }

    #[test]
    fn an_embedding_cut_by_a_page_header_is_still_found() {
        let bytes = embedding_bytes(&embed("marker", DIMS));
        for cut in [1, 100, 128, 200, bytes.len() - 1] {
            let mut file = b"head".to_vec();
            file.extend_from_slice(&bytes[..cut]);
            file.extend_from_slice(&[0, 0, 0, 7]);
            file.extend_from_slice(&bytes[cut..]);
            assert!(!contains(&file, &bytes), "cut at {cut}");
            assert!(contains_split(&file, &bytes), "cut at {cut}");
        }
        let other = embedding_bytes(&embed("another text", DIMS));
        assert!(!contains_split(&other, &bytes));
    }
}
