//! `atenia-sandbox-exec`: checks a sandbox and applies a Landlock domain
//! before `exec`, or relays the forwarder's connections. See
//! [`atenia_toolhost::launcher`] for the modes.
//!
//! It writes errors to standard error only: inside a tool sandbox standard
//! output is the MCP channel, and the journal's socket is not reachable.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use atenia_proto::catalog::Code;
use atenia_toolhost::launcher::{self, Failure, UnitOptions};
use atenia_toolhost::sandbox::LaunchPlan;

const USAGE: &str = "usage: atenia-sandbox-exec tool --plan <json> -- <program> [args...]
       atenia-sandbox-exec unit [--no-fs] [--ro <path>]... [--rw <path>]... [--tcp-bind <port>]...
                                [--tcp-connect <port>]... [--expect <path>:<dev>:<ino>]...
                                [--masked <path>]... -- <program> [args...]
       atenia-sandbox-exec forward --socket <path>";

fn usage(message: &str) -> Failure {
    Failure {
        code: Code::InvalidArgument,
        message: format!("{message}\n{USAGE}"),
    }
}

/// Splits `args` at the first `--`: options before it, the program after.
fn split(args: &[OsString]) -> Result<(Vec<String>, OsString, Vec<OsString>), Failure> {
    let pos = args
        .iter()
        .position(|a| a == "--")
        .ok_or_else(|| usage("missing -- before the program"))?;
    let mut rest = args[pos + 1..].to_vec();
    if rest.is_empty() {
        return Err(usage("missing program"));
    }
    let program = rest.remove(0);
    let opts = args[..pos]
        .iter()
        .map(|a| {
            a.to_str()
                .map(str::to_owned)
                .ok_or_else(|| usage("options must be UTF-8"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((opts, program, rest))
}

fn value<'a>(it: &mut impl Iterator<Item = &'a String>, flag: &str) -> Result<&'a String, Failure> {
    it.next()
        .ok_or_else(|| usage(&format!("{flag} needs a value")))
}

fn port(s: &str) -> Result<u16, Failure> {
    s.parse().map_err(|_| usage(&format!("not a port: {s}")))
}

fn tool(args: &[OsString]) -> Failure {
    let (opts, program, rest) = match split(args) {
        Ok(x) => x,
        Err(f) => return f,
    };
    let [flag, json] = opts.as_slice() else {
        return usage("tool takes exactly --plan <json>");
    };
    if flag != "--plan" {
        return usage("tool takes exactly --plan <json>");
    }
    let plan: LaunchPlan = match serde_json::from_str(json) {
        Ok(p) => p,
        Err(e) => return usage(&format!("invalid plan: {e}")),
    };
    launcher::run_tool(&plan, &program, &rest)
}

fn unit(args: &[OsString]) -> Failure {
    let (opts, program, rest) = match split(args) {
        Ok(x) => x,
        Err(f) => return f,
    };
    let parse = || -> Result<UnitOptions, Failure> {
        let mut o = UnitOptions::default();
        let mut it = opts.iter();
        while let Some(flag) = it.next() {
            match flag.as_str() {
                "--no-fs" => o.no_fs = true,
                "--ro" => o.ro.push(PathBuf::from(value(&mut it, flag)?)),
                "--rw" => o.rw.push(PathBuf::from(value(&mut it, flag)?)),
                "--tcp-bind" => o.tcp_bind.push(port(value(&mut it, flag)?)?),
                "--tcp-connect" => o.tcp_connect.push(port(value(&mut it, flag)?)?),
                "--masked" => o.masked.push(PathBuf::from(value(&mut it, flag)?)),
                "--expect" => {
                    let v = value(&mut it, flag)?;
                    let mut parts = v.rsplitn(3, ':');
                    let (Some(ino), Some(dev), Some(path)) =
                        (parts.next(), parts.next(), parts.next())
                    else {
                        return Err(usage("--expect takes <path>:<dev>:<ino>"));
                    };
                    let num = |s: &str| s.parse::<u64>().map_err(|_| usage("--expect: bad number"));
                    o.expect.push((PathBuf::from(path), num(dev)?, num(ino)?));
                }
                other => return Err(usage(&format!("unknown option {other}"))),
            }
        }
        if o.no_fs && (!o.ro.is_empty() || !o.rw.is_empty()) {
            return Err(usage("--no-fs excludes --ro and --rw"));
        }
        Ok(o)
    };
    match parse() {
        Ok(o) => launcher::run_unit(&o, &program, &rest),
        Err(f) => f,
    }
}

fn forward(args: &[OsString]) -> Failure {
    let [flag, socket] = args else {
        return usage("forward takes exactly --socket <path>");
    };
    if flag != "--socket" {
        return usage("forward takes exactly --socket <path>");
    }
    match launcher::forward(&PathBuf::from(socket)) {
        Ok(()) => Failure {
            code: Code::Internal,
            message: "the forwarder's listener closed".to_owned(),
        },
        Err(f) => f,
    }
}

fn main() -> ExitCode {
    let mut args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if args.is_empty() {
        eprintln!("{USAGE}");
        return ExitCode::from(Code::InvalidArgument.number());
    }
    let mode = args.remove(0);
    let failure = match mode.to_str() {
        Some("tool") => tool(&args),
        Some("unit") => unit(&args),
        Some("forward") => forward(&args),
        _ => usage("unknown mode"),
    };
    eprintln!(
        "atenia-sandbox-exec: {} ({})",
        failure.message,
        failure.code.name()
    );
    ExitCode::from(failure.code.number())
}
