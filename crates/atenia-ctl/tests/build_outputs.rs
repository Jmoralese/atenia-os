//! The man pages and shell completions the build script writes, and the
//! help snapshots, are in step with the command line definition: one page
//! per command, every command and option in each completion, and no
//! snapshot left for a command that no longer exists.

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

use std::collections::BTreeSet;
use std::path::Path;

use atenia_ctl::cli::Cli;
use clap::CommandFactory as _;

/// `(name, command)` for every command that has a page: `atenia-ctl`,
/// `atenia-ctl-task`, `atenia-ctl-task-run`, ...
fn commands() -> Vec<(String, clap::Command)> {
    fn walk(c: &clap::Command, name: &str, out: &mut Vec<(String, clap::Command)>) {
        out.push((name.to_owned(), c.clone()));
        for sub in c.get_subcommands() {
            if sub.is_hide_set() || sub.get_name() == "help" {
                continue;
            }
            walk(sub, &format!("{name}-{}", sub.get_name()), out);
        }
    }
    let mut command = Cli::command();
    command.build();
    let mut out = Vec::new();
    walk(&command, "atenia-ctl", &mut out);
    out
}

fn out_dir() -> &'static Path {
    Path::new(env!("OUT_DIR"))
}

fn names_in(dir: &Path) -> BTreeSet<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect()
}

#[test]
fn one_man_page_per_command() {
    let commands = commands();
    // 1 + 5 groups + 19 subcommands (the PR and the VM scenario say 25).
    assert_eq!(commands.len(), 25);
    let expected: BTreeSet<String> = commands.iter().map(|(n, _)| format!("{n}.1")).collect();
    assert_eq!(names_in(&out_dir().join("man")), expected);
    for (name, command) in &commands {
        let page =
            std::fs::read_to_string(out_dir().join("man").join(format!("{name}.1"))).unwrap();
        let th = format!(".TH {} 1 ", name.to_uppercase());
        assert!(
            page.lines().any(|l| l.starts_with(&th)),
            "{name}: no {th:?}"
        );
        assert!(
            page.contains(concat!("atenia-ctl ", env!("CARGO_PKG_VERSION"))),
            "{name}: no source line"
        );
        assert!(page.contains("AtenIA OS"), "{name}: no manual name");
        // Every long option of the command is documented on its page.
        for arg in command.get_arguments() {
            if let Some(long) = arg.get_long() {
                let roff = format!("\\-\\-{}", long.replace('-', "\\-"));
                assert!(page.contains(&roff), "{name}: --{long} is not on the page");
            }
        }
    }
}

#[test]
fn completions_know_every_command_and_option() {
    let dir = out_dir().join("completions");
    assert_eq!(
        names_in(&dir),
        ["_atenia-ctl", "atenia-ctl.bash", "atenia-ctl.fish"]
            .into_iter()
            .map(str::to_owned)
            .collect()
    );
    for file in ["_atenia-ctl", "atenia-ctl.bash", "atenia-ctl.fish"] {
        let text = std::fs::read_to_string(dir.join(file)).unwrap();
        assert!(!text.is_empty(), "{file}");
        for (name, command) in commands() {
            assert!(text.contains(command.get_name()), "{file}: no {name}");
            for arg in command.get_arguments() {
                if let Some(long) = arg.get_long() {
                    // fish writes `-l accept-licence`, the others `--accept-licence`.
                    assert!(
                        text.contains(&format!("--{long}")) || text.contains(&format!("-l {long}")),
                        "{file}: no --{long} of {name}"
                    );
                }
            }
        }
    }
    // The values of an option with a fixed list are completed.
    let bash = std::fs::read_to_string(dir.join("atenia-ctl.bash")).unwrap();
    for state in atenia_ctl::cli::TASK_STATES {
        assert!(
            bash.contains(state),
            "bash completion lacks task state {state}"
        );
    }
}

#[test]
fn every_help_snapshot_belongs_to_a_command() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/snapshots/help");
    let mut expected: BTreeSet<String> =
        commands().iter().map(|(n, _)| format!("{n}.txt")).collect();
    expected.insert("short.txt".to_owned());
    assert_eq!(names_in(&dir), expected);
}
