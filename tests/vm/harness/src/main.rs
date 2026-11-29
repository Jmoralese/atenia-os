//! `atenia-vmtest`: runs VM test scenarios (ADR-0013). See the library
//! documentation and `tests/vm/README.md`.
//!
//! Exit status: 0 when every scenario passed, 1 when one failed, 2 when the
//! command line or a scenario file is wrong (nothing was booted).

use std::path::PathBuf;
use std::process::ExitCode;

use atenia_vmtest::qemu::AccelChoice;
use atenia_vmtest::scenario::Scenario;
use atenia_vmtest::{Options, run_scenario, serve};

const USAGE: &str = "\
Usage: atenia-vmtest [options] <scenario.toml>...

Boots the image of each scenario in QEMU and runs its steps. Results go to
<out-dir>/<scenario>/ (serial.log, qemu.log, qmp.log, journal-boot<n>.*,
result.txt).

Options:
  --accel auto|kvm|tcg   accelerator (default auto: KVM when /dev/kvm is
                         usable, TCG with longer timeouts otherwise)
  --image <file>         boot this image instead of the scenario's [vm] image
  --out-dir <dir>        results directory (default out/vm)
  --check                only load and check the scenario files
  serve-http <cache> <name>=<sha256>...
                         (internal) answer one HTTP request for a served
                         file on stdin and stdout; QEMU runs it per guest
                         connection
  -h, --help             this help
";

struct Cli {
    options: Options,
    check: bool,
    scenarios: Vec<PathBuf>,
}

fn parse_args(args: impl Iterator<Item = String>) -> Result<Option<Cli>, String> {
    let mut options = Options::default();
    let mut check = false;
    let mut scenarios = Vec::new();
    let mut args = args.peekable();
    let value = |args: &mut std::iter::Peekable<_>, flag: &str| -> Result<String, String> {
        args.next().ok_or_else(|| format!("{flag} needs a value"))
    };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--check" => check = true,
            "--accel" => {
                options.accel = match value(&mut args, "--accel")?.as_str() {
                    "auto" => AccelChoice::Auto,
                    "kvm" => AccelChoice::Kvm,
                    "tcg" => AccelChoice::Tcg,
                    other => {
                        return Err(format!("--accel must be auto, kvm or tcg, not {other:?}"));
                    }
                };
            }
            "--image" => options.image = Some(PathBuf::from(value(&mut args, "--image")?)),
            "--out-dir" => options.out_dir = PathBuf::from(value(&mut args, "--out-dir")?),
            "--" => scenarios.extend(args.by_ref().map(PathBuf::from)),
            flag if flag.starts_with('-') => return Err(format!("unknown option {flag}")),
            _ => scenarios.push(PathBuf::from(arg)),
        }
    }
    if scenarios.is_empty() {
        return Err("no scenario given".to_owned());
    }
    Ok(Some(Cli {
        options,
        check,
        scenarios,
    }))
}

/// `atenia-vmtest serve-http <cache> <name>=<sha256>...`: what QEMU runs for
/// each guest connection to a served file (`atenia_vmtest::serve`). It
/// prints nothing: its standard error is the guest's connection too.
fn serve_http(args: &[String]) -> ExitCode {
    let Some((cache, files)) = args.split_first() else {
        return ExitCode::from(2);
    };
    let Ok(entries) = serve::entries(std::path::Path::new(cache), files) else {
        return ExitCode::from(2);
    };
    match serve::serve_http(std::io::stdin().lock(), std::io::stdout().lock(), &entries) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("serve-http") {
        return serve_http(&args[1..]);
    }
    let cli = match parse_args(args.into_iter()) {
        Ok(Some(cli)) => cli,
        Ok(None) => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(message) => {
            eprintln!("atenia-vmtest: {message}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    // Every file is checked before anything boots.
    let mut scenarios = Vec::new();
    let mut invalid = false;
    for path in &cli.scenarios {
        match Scenario::load(path) {
            Ok(scenario) => scenarios.push(scenario),
            Err(e) => {
                eprintln!("atenia-vmtest: {e}");
                invalid = true;
            }
        }
    }
    if invalid {
        return ExitCode::from(2);
    }
    if cli.check {
        for scenario in &scenarios {
            println!(
                "ok {} ({} steps)",
                scenario.path.display(),
                scenario.steps.len()
            );
        }
        return ExitCode::SUCCESS;
    }

    let mut failed = Vec::new();
    for scenario in &scenarios {
        println!("=== {}: {}", scenario.name, scenario.description);
        let report = run_scenario(scenario, &cli.options);
        if report.passed() {
            print!("{report}");
        } else {
            eprint!("{report}");
            failed.push(scenario.name.clone());
        }
    }
    if failed.is_empty() {
        println!("atenia-vmtest: {} scenario(s) passed", scenarios.len());
        ExitCode::SUCCESS
    } else {
        eprintln!("atenia-vmtest: FAILED: {}", failed.join(", "));
        ExitCode::from(1)
    }
}

#[cfg(test)]
mod tests {
    use super::parse_args;
    use atenia_vmtest::qemu::AccelChoice;
    use std::path::PathBuf;

    fn parse(args: &[&str]) -> Result<Option<super::Cli>, String> {
        parse_args(args.iter().map(|s| (*s).to_owned()))
    }

    #[test]
    fn options_and_scenarios() {
        let cli = parse(&[
            "--accel",
            "tcg",
            "--image",
            "x.iso",
            "--out-dir",
            "o",
            "--check",
            "a.toml",
            "--",
            "-b.toml",
        ])
        .unwrap()
        .unwrap();
        assert_eq!(cli.options.accel, AccelChoice::Tcg);
        assert_eq!(cli.options.image, Some(PathBuf::from("x.iso")));
        assert_eq!(cli.options.out_dir, PathBuf::from("o"));
        assert!(cli.check);
        assert_eq!(
            cli.scenarios,
            [PathBuf::from("a.toml"), PathBuf::from("-b.toml")]
        );
    }

    #[test]
    fn defaults() {
        let cli = parse(&["a.toml"]).unwrap().unwrap();
        assert_eq!(cli.options.accel, AccelChoice::Auto);
        assert_eq!(cli.options.out_dir, PathBuf::from("out/vm"));
        assert_eq!(cli.options.image, None);
        assert!(!cli.check);
    }

    #[test]
    fn errors() {
        assert!(parse(&["--help"]).unwrap().is_none());
        assert_eq!(parse(&[]).err().unwrap(), "no scenario given");
        assert!(parse(&["--accel"]).err().unwrap().contains("needs a value"));
        assert!(
            parse(&["--accel", "xen", "a.toml"])
                .err()
                .unwrap()
                .contains("auto, kvm or tcg")
        );
        assert!(
            parse(&["--frobnicate", "a.toml"])
                .err()
                .unwrap()
                .contains("unknown option")
        );
    }
}
