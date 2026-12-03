//! Writes atenia-ctl's man pages and shell completions from its command
//! line definition (`src/cli.rs`) into `$OUT_DIR`:
//!
//! * `man/atenia-ctl.1` and one `man/atenia-ctl-<command>[-<subcommand>].1`
//!   per command;
//! * `completions/atenia-ctl.bash`, `completions/_atenia-ctl` (zsh) and
//!   `completions/atenia-ctl.fish`.
//!
//! `packaging/arch/atenia/PKGBUILD` installs them. Nothing here is
//! committed: they are made from the same definition the binary parses, so
//! they cannot drift from it.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use clap::CommandFactory as _;
use clap_complete::Shell;

#[allow(dead_code, reason = "the build script uses only the definitions")]
#[path = "src/cli.rs"]
mod cli;

fn main() -> io::Result<()> {
    println!("cargo::rerun-if-changed=src/cli.rs");
    println!("cargo::rerun-if-changed=build.rs");
    let out = PathBuf::from(
        std::env::var_os("OUT_DIR").ok_or_else(|| io::Error::other("OUT_DIR is not set"))?,
    );
    let man = out.join("man");
    let completions = out.join("completions");
    fs::create_dir_all(&man)?;
    fs::create_dir_all(&completions)?;

    let mut command = cli::Cli::command();
    command.build();
    write_man_pages(&command, "atenia-ctl", &man)?;

    for (shell, file) in [
        (Shell::Bash, "atenia-ctl.bash"),
        (Shell::Zsh, "_atenia-ctl"),
        (Shell::Fish, "atenia-ctl.fish"),
    ] {
        let mut text = Vec::new();
        clap_complete::generate(shell, &mut cli::Cli::command(), "atenia-ctl", &mut text);
        fs::write(completions.join(file), text)?;
    }
    Ok(())
}

/// One page for `command` (named `name`) and one for each subcommand,
/// recursively (`atenia-ctl-task-run.1`).
fn write_man_pages(command: &clap::Command, name: &str, dir: &Path) -> io::Result<()> {
    let page = command.clone().name(name.to_owned());
    let mut text = Vec::new();
    clap_mangen::Man::new(page)
        .title(name.to_uppercase())
        .section("1")
        .source(concat!("atenia-ctl ", env!("CARGO_PKG_VERSION")))
        .manual("AtenIA OS")
        .render(&mut text)?;
    fs::write(dir.join(format!("{name}.1")), text)?;
    for sub in command.get_subcommands() {
        if sub.is_hide_set() {
            continue;
        }
        write_man_pages(sub, &format!("{name}-{}", sub.get_name()), dir)?;
    }
    Ok(())
}
