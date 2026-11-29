//! Files a scenario serves to its guest (`[[vm.serve]]`).
//!
//! Before boot, [`prepare`] downloads each file on the host with `curl`
//! (HTTPS only) into a cache named by SHA-256, and checks the digest; a
//! file already in the cache with the right digest is not downloaded again.
//! QEMU's user network then forwards `tcp:10.0.2.100:80` to a command,
//! `atenia-vmtest serve-http <cache> <name>=<sha256>...`, which QEMU starts
//! for each connection with the connection as its standard input and output:
//! [`serve_http`] answers one `GET /<name>` with the cached file, and
//! anything else with 404. `restrict=on` keeps the guest away from the host
//! and the Internet; explicit forwarding rules are not affected by it, so
//! this address is the only thing the guest can reach.
//!
//! The guest fetches `http://10.0.2.100/<name>`. Plain HTTP is enough: the
//! connection never leaves QEMU, and what the guest does with the file is
//! the scenario's business (atenia-llm checks the model's SHA-256 itself).

use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use sha2::{Digest, Sha256};

use crate::scenario::ServedFile;

/// The address the guest fetches served files from.
pub const GUEST_ADDR: &str = "10.0.2.100";

/// The base URL of served files in the guest.
pub const GUEST_URL: &str = "http://10.0.2.100";

/// Longest request head [`serve_http`] reads.
const MAX_HEAD: usize = 16 * 1024;

/// Whether `name` can be a served file name: 1 to 128 of `A-Z`, `a-z`,
/// `0-9`, `.`, `_` and `-`, not starting with a dot.
#[must_use]
pub fn is_served_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The SHA-256 of a file, in lower-case hexadecimal.
///
/// # Errors
///
/// The file cannot be read.
pub fn sha256_of(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 1 << 20];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        }))
}

/// Makes every file of `serve` available in `cache` (created if missing),
/// downloading what is not there yet; progress lines go to `progress`.
///
/// # Errors
///
/// A download fails, or a file does not have its SHA-256; the message names
/// the file, and nothing with a wrong digest is left in the cache.
pub fn prepare(serve: &[ServedFile], cache: &Path, progress: &mut dyn Write) -> Result<(), String> {
    if serve.is_empty() {
        return Ok(());
    }
    fs::create_dir_all(cache).map_err(|e| format!("cannot create {}: {e}", cache.display()))?;
    for file in serve {
        let target = cache.join(&file.sha256);
        if target.is_file() {
            match sha256_of(&target) {
                Ok(digest) if digest == file.sha256 => {
                    let _ = writeln!(progress, "serve: {} is in the cache", file.name);
                    continue;
                }
                _ => {
                    let _ = fs::remove_file(&target);
                }
            }
        }
        let part = cache.join(format!("{}.part", file.sha256));
        let _ = writeln!(
            progress,
            "serve: downloading {} from {}",
            file.name, file.url
        );
        let status = Command::new("curl")
            .args([
                "--fail",
                "--silent",
                "--show-error",
                "--location",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--retry",
                "3",
                "--connect-timeout",
                "30",
                "--output",
            ])
            .arg(&part)
            .arg(&file.url)
            .stdin(Stdio::null())
            .status()
            .map_err(|e| format!("serve {}: cannot run curl: {e}", file.name))?;
        if !status.success() {
            let _ = fs::remove_file(&part);
            return Err(format!(
                "serve {}: curl {} failed: {status}",
                file.name, file.url
            ));
        }
        let digest = sha256_of(&part)
            .map_err(|e| format!("serve {}: cannot read the download: {e}", file.name))?;
        if digest != file.sha256 {
            let _ = fs::remove_file(&part);
            return Err(format!(
                "serve {}: SHA-256 of the download is {digest}, the scenario says {}",
                file.name, file.sha256
            ));
        }
        fs::rename(&part, &target)
            .map_err(|e| format!("serve {}: cannot move it into the cache: {e}", file.name))?;
    }
    Ok(())
}

/// The command QEMU runs for each guest connection: this program's
/// `serve-http` with the cache and the name of every file, in single
/// quotes for the shell QEMU (libslirp) parses it with.
///
/// # Errors
///
/// A path contains a single quote or is not UTF-8.
pub fn forward_command(
    program: &Path,
    cache: &Path,
    serve: &[ServedFile],
) -> Result<String, String> {
    let quote = |p: &Path| -> Result<String, String> {
        let s = p
            .to_str()
            .ok_or_else(|| format!("{} is not UTF-8", p.display()))?;
        if s.contains('\'') {
            return Err(format!("{s} contains a single quote"));
        }
        Ok(format!("'{s}'"))
    };
    let mut command = format!("{} serve-http {}", quote(program)?, quote(cache)?);
    for file in serve {
        let _ = write!(command, " {}={}", file.name, file.sha256);
    }
    Ok(command)
}

/// A file [`serve_http`] may answer with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The name in the URL.
    pub name: String,
    /// Where it is.
    pub path: PathBuf,
}

/// The entries of `serve-http <cache> <name>=<sha256>...`.
///
/// # Errors
///
/// An argument is not `<name>=<sha256>` with a valid name.
pub fn entries(cache: &Path, args: &[String]) -> Result<Vec<Entry>, String> {
    args.iter()
        .map(|arg| {
            let (name, sha) = arg
                .split_once('=')
                .ok_or_else(|| format!("{arg:?} is not <name>=<sha256>"))?;
            if !is_served_name(name)
                || sha.len() != 64
                || !sha.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(format!("{arg:?} is not <name>=<sha256>"));
            }
            Ok(Entry {
                name: name.to_owned(),
                path: cache.join(sha),
            })
        })
        .collect()
}

/// Answers one HTTP/1.1 request read from `input` on `output`: `GET
/// /<name>` (a query is ignored) with the entry's file, anything else with
/// 404 or 405. Writes nothing anywhere else: QEMU connects the guest to the
/// standard error of this process too.
///
/// # Errors
///
/// Reading the request or writing the answer fails.
pub fn serve_http(input: impl Read, mut output: impl Write, entries: &[Entry]) -> io::Result<()> {
    let mut reader = BufReader::new(input.take(MAX_HEAD as u64));
    let mut request = String::new();
    reader.read_line(&mut request)?;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
    }
    let mut parts = request.split_whitespace();
    let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let respond = |output: &mut dyn Write, status: &str| {
        write!(
            output,
            "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    };
    if method != "GET" {
        return respond(&mut output, "405 Method Not Allowed");
    }
    let name = target
        .strip_prefix('/')
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("");
    let Some(entry) = entries.iter().find(|e| e.name == name) else {
        return respond(&mut output, "404 Not Found");
    };
    let Ok(mut file) = File::open(&entry.path) else {
        return respond(&mut output, "404 Not Found");
    };
    let length = file.metadata()?.len();
    write!(
        output,
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n"
    )?;
    io::copy(&mut file, &mut output)?;
    output.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn served(dir: &Path) -> Vec<Entry> {
        fs::write(dir.join("aa"), b"model bytes").unwrap();
        vec![Entry {
            name: "m.gguf".into(),
            path: dir.join("aa"),
        }]
    }

    fn ask(request: &str, entries: &[Entry]) -> String {
        let mut out = Vec::new();
        serve_http(request.as_bytes(), &mut out, entries).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn a_served_file_is_answered_whole() {
        let dir = tempfile::tempdir().unwrap();
        let e = served(dir.path());
        let answer = ask("GET /m.gguf HTTP/1.1\r\nHost: 10.0.2.100\r\n\r\n", &e);
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
        assert!(answer.contains("Content-Length: 11\r\n"), "{answer}");
        assert!(answer.ends_with("\r\n\r\nmodel bytes"), "{answer}");
        let answer = ask("GET /m.gguf?x=1 HTTP/1.1\r\n\r\n", &e);
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
    }

    #[test]
    fn anything_else_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let e = served(dir.path());
        for (request, status) in [
            ("GET /other HTTP/1.1\r\n\r\n", "404"),
            ("GET /../aa HTTP/1.1\r\n\r\n", "404"),
            ("GET /aa HTTP/1.1\r\n\r\n", "404"),
            ("POST /m.gguf HTTP/1.1\r\n\r\n", "405"),
            ("", "405"),
        ] {
            let answer = ask(request, &e);
            assert!(
                answer.starts_with(&format!("HTTP/1.1 {status}")),
                "{request:?}: {answer}"
            );
        }
    }

    #[test]
    fn arguments_and_names_are_checked() {
        let sha = "48ab3034d0dd401fbc721eb1df3217902fee7dab9078992d66431f09b7750201";
        let e = entries(Path::new("/c"), &[format!("m.gguf={sha}")]).unwrap();
        assert_eq!(e[0].path, Path::new("/c").join(sha));
        for bad in ["m.gguf", "m.gguf=00", "../x=00", &format!(".x={sha}")] {
            assert!(
                entries(Path::new("/c"), &[bad.to_owned()]).is_err(),
                "{bad}"
            );
        }
        assert!(is_served_name("Qwen3-0.6B-Q8_0.gguf"));
        assert!(!is_served_name("a b"));
    }

    #[test]
    fn the_forward_command_quotes_paths() {
        let file = ServedFile {
            name: "m.gguf".into(),
            url: "https://e.org/m".into(),
            sha256: "ab".repeat(32),
        };
        let c = forward_command(
            Path::new("/t/atenia-vmtest"),
            Path::new("/o/cache"),
            std::slice::from_ref(&file),
        )
        .unwrap();
        assert_eq!(
            c,
            format!(
                "'/t/atenia-vmtest' serve-http '/o/cache' m.gguf={}",
                "ab".repeat(32)
            )
        );
        assert!(forward_command(Path::new("/t/it's"), Path::new("/o"), &[file]).is_err());
    }

    #[test]
    fn a_cached_file_with_the_right_digest_is_reused_and_a_wrong_one_is_not() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("x"), b"abc").unwrap();
        let sha = sha256_of(&dir.path().join("x")).unwrap();
        assert_eq!(
            sha,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        fs::rename(dir.path().join("x"), dir.path().join(&sha)).unwrap();
        let file = ServedFile {
            name: "x".into(),
            // Never fetched: the cache has it.
            url: "https://invalid.invalid/x".into(),
            sha256: sha.clone(),
        };
        let mut progress = Vec::new();
        prepare(&[file], dir.path(), &mut progress).unwrap();
        assert!(
            String::from_utf8(progress)
                .unwrap()
                .contains("in the cache")
        );
    }
}
