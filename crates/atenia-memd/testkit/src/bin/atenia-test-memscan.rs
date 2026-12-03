//! `atenia-test-memscan`: searches files for a text and for the bytes of its
//! stand-in embedding, for test images only.
//!
//! ```text
//! atenia-test-memscan --text TEXT [--marker MARKER] [--dims N] PATH...
//! ```
//!
//! Walks every `PATH` (files and directories, without following symbolic
//! links) and prints one line per file that holds `MARKER` (`text <file>`)
//! or the little-endian float32 bytes of `atenia_memd_testkit::embed(TEXT,
//! N)` (`embedding <file>`), then `found <count>` or `clean`. `MARKER` is
//! `TEXT` unless given: a text longer than a database page is split across
//! overflow pages, so a long fact is searched for by a marker at its start. The exit status is
//! 0 either way, and 1 if a file cannot be read.

use std::path::PathBuf;
use std::process::ExitCode;

use atenia_memd_testkit::{DIMS, embed, embedding_bytes, scan};

fn usage() -> ExitCode {
    eprintln!("usage: atenia-test-memscan --text TEXT [--marker MARKER] [--dims N] PATH...");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut text = None;
    let mut marker = None;
    let mut dims = DIMS;
    let mut roots = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--text" => text = args.next(),
            "--marker" => marker = args.next(),
            "--dims" => match args.next().and_then(|d| d.parse().ok()) {
                Some(d) if d > 0 => dims = d,
                _ => return usage(),
            },
            _ => roots.push(PathBuf::from(arg)),
        }
    }
    let Some(text) = text else {
        return usage();
    };
    if roots.is_empty() {
        return usage();
    }
    let marker = marker.unwrap_or_else(|| text.clone());
    if marker.is_empty() {
        return usage();
    }
    let bytes = embedding_bytes(&embed(&text, dims));
    match scan(&roots, marker.as_bytes(), &bytes) {
        Ok(hits) => {
            let mut count = 0;
            for hit in &hits {
                if hit.text {
                    println!("text {}", hit.path.display());
                    count += 1;
                }
                if hit.embedding {
                    println!("embedding {}", hit.path.display());
                    count += 1;
                }
            }
            if count == 0 {
                println!("clean");
            } else {
                println!("found {count}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("atenia-test-memscan: {e}");
            ExitCode::FAILURE
        }
    }
}
