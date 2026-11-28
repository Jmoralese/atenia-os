//! Acceptance check of T011: "Paths honour XDG variables and fall back per
//! spec."
//!
//! Black-box tests through `atenia_common::paths`, written from the XDG Base
//! Directory Specification 0.8: a variable set to an absolute path is used as
//! is; unset, empty or relative values are invalid and the documented default
//! under `$HOME` applies; `XDG_RUNTIME_DIR` has no default at all.

use std::collections::HashMap;
use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use atenia_common::paths::{PathError, ServiceDir, UserDirs, system};

const HOME: &str = "/home/person";

/// The four variables that fall back under `$HOME`, with their defaults.
const FALLBACKS: [(&str, &str); 4] = [
    ("XDG_CONFIG_HOME", ".config"),
    ("XDG_DATA_HOME", ".local/share"),
    ("XDG_STATE_HOME", ".local/state"),
    ("XDG_CACHE_HOME", ".cache"),
];

/// Values the specification says are invalid and must be ignored.
const INVALID: [&str; 8] = ["", "relative", ".", "./x", "../x", "~", "~/x", "$HOME/x"];

fn resolve(vars: &[(&str, OsString)]) -> Result<UserDirs, PathError> {
    let vars: HashMap<&str, OsString> = vars.iter().cloned().collect();
    UserDirs::from_lookup(|name| vars.get(name).cloned())
}

fn with_home(extra: &[(&str, &str)]) -> Result<UserDirs, PathError> {
    let mut vars = vec![("HOME", OsString::from(HOME))];
    vars.extend(extra.iter().map(|(k, v)| (*k, OsString::from(v))));
    resolve(&vars)
}

/// The base directory a variable resolves to.
fn base<'a>(dirs: &'a UserDirs, variable: &str) -> &'a Path {
    match variable {
        "XDG_CONFIG_HOME" => dirs.config_home(),
        "XDG_DATA_HOME" => dirs.data_home(),
        "XDG_STATE_HOME" => dirs.state_home(),
        "XDG_CACHE_HOME" => dirs.cache_home(),
        other => panic!("not a base directory variable: {other}"),
    }
}

/// AtenIA's directory under the base directory of a variable.
fn atenia_dir(dirs: &UserDirs, variable: &str) -> PathBuf {
    match variable {
        "XDG_CONFIG_HOME" => dirs.config_dir(),
        "XDG_DATA_HOME" => dirs.data_dir(),
        "XDG_STATE_HOME" => dirs.state_dir(),
        "XDG_CACHE_HOME" => dirs.cache_dir(),
        other => panic!("not a base directory variable: {other}"),
    }
}

#[test]
fn each_variable_is_honoured_on_its_own_and_the_others_fall_back() {
    for (set, _) in FALLBACKS {
        let dirs = with_home(&[(set, "/srv/elsewhere")]).unwrap();
        for (variable, fallback) in FALLBACKS {
            let expected = if variable == set {
                PathBuf::from("/srv/elsewhere")
            } else {
                Path::new(HOME).join(fallback)
            };
            assert_eq!(base(&dirs, variable), expected, "only {set} set");
            assert_eq!(
                atenia_dir(&dirs, variable),
                expected.join("atenia"),
                "only {set} set"
            );
        }
    }
}

#[test]
fn every_invalid_value_of_every_variable_falls_back_to_the_spec_default() {
    for (variable, fallback) in FALLBACKS {
        for value in INVALID {
            let dirs = with_home(&[(variable, value)]).unwrap();
            assert_eq!(
                base(&dirs, variable),
                Path::new(HOME).join(fallback),
                "{variable}={value:?}"
            );
        }
    }
}

#[test]
fn the_fallbacks_are_exactly_the_ones_the_specification_names() {
    let dirs = with_home(&[]).unwrap();
    assert_eq!(dirs.config_home(), Path::new("/home/person/.config"));
    assert_eq!(dirs.data_home(), Path::new("/home/person/.local/share"));
    assert_eq!(dirs.state_home(), Path::new("/home/person/.local/state"));
    assert_eq!(dirs.cache_home(), Path::new("/home/person/.cache"));
    assert_eq!(dirs.config_dir(), Path::new("/home/person/.config/atenia"));
    assert_eq!(
        dirs.data_dir(),
        Path::new("/home/person/.local/share/atenia")
    );
    assert_eq!(
        dirs.state_dir(),
        Path::new("/home/person/.local/state/atenia")
    );
    assert_eq!(dirs.cache_dir(), Path::new("/home/person/.cache/atenia"));
}

#[test]
fn a_trailing_slash_on_home_or_a_variable_does_not_change_the_directory() {
    let dirs = resolve(&[
        ("HOME", OsString::from("/home/person/")),
        ("XDG_DATA_HOME", OsString::from("/srv/data/")),
    ])
    .unwrap();
    assert_eq!(dirs.config_dir(), Path::new("/home/person/.config/atenia"));
    assert_eq!(dirs.data_dir(), Path::new("/srv/data/atenia"));
}

#[test]
fn values_that_are_not_utf8_are_used_byte_for_byte() {
    let home = OsString::from_vec(b"/home/p\xe9rson".to_vec());
    let state = OsString::from_vec(b"/srv/st\xffte".to_vec());
    let dirs = resolve(&[("HOME", home.clone()), ("XDG_STATE_HOME", state.clone())]).unwrap();
    assert_eq!(dirs.config_home(), PathBuf::from(home).join(".config"));
    assert_eq!(dirs.state_home(), PathBuf::from(state));
}

#[test]
fn home_is_not_needed_when_every_variable_is_set() {
    for home in [None, Some(""), Some("relative/home")] {
        let mut vars: Vec<(&str, OsString)> = FALLBACKS
            .iter()
            .map(|(variable, _)| (*variable, OsString::from(format!("/x/{variable}"))))
            .collect();
        if let Some(home) = home {
            vars.push(("HOME", OsString::from(home)));
        }
        let dirs = resolve(&vars).unwrap();
        for (variable, _) in FALLBACKS {
            assert_eq!(
                base(&dirs, variable),
                Path::new(&format!("/x/{variable}")),
                "HOME={home:?}"
            );
        }
    }
}

#[test]
fn a_fallback_without_an_absolute_home_is_an_error_naming_the_variable() {
    for (missing, _) in FALLBACKS {
        for home in [None, Some(""), Some("home/person")] {
            let mut vars: Vec<(&str, OsString)> = FALLBACKS
                .iter()
                .filter(|(variable, _)| *variable != missing)
                .map(|(variable, _)| (*variable, OsString::from("/set")))
                .collect();
            if let Some(home) = home {
                vars.push(("HOME", OsString::from(home)));
            }
            let error = resolve(&vars).unwrap_err();
            assert_eq!(
                error,
                PathError::NoHome { variable: missing },
                "HOME={home:?}"
            );
            let shown = error.to_string();
            assert!(shown.contains(missing), "{shown}");
            assert!(shown.contains("HOME"), "{shown}");
        }
    }
}

#[test]
fn xdg_runtime_dir_is_honoured_when_absolute() {
    let dirs = with_home(&[("XDG_RUNTIME_DIR", "/run/user/1000")]).unwrap();
    assert_eq!(dirs.runtime_home(), Some(Path::new("/run/user/1000")));
    assert_eq!(
        dirs.runtime_dir().unwrap(),
        Path::new("/run/user/1000/atenia")
    );
}

#[test]
fn xdg_runtime_dir_never_gets_an_invented_fallback() {
    let mut cases: Vec<Option<&str>> = vec![None];
    cases.extend(INVALID.iter().copied().map(Some));
    for value in cases {
        let mut vars: Vec<(&str, &str)> = FALLBACKS
            .iter()
            .map(|(variable, _)| (*variable, "/set"))
            .collect();
        if let Some(value) = value {
            vars.push(("XDG_RUNTIME_DIR", value));
        }
        // Neither HOME, nor TMPDIR, nor a UID makes a runtime directory up.
        vars.extend([("TMPDIR", "/tmp"), ("UID", "1000"), ("USER", "person")]);
        let dirs = with_home(&vars).unwrap();
        assert_eq!(dirs.runtime_home(), None, "XDG_RUNTIME_DIR={value:?}");
        let error = dirs.runtime_dir().unwrap_err();
        assert_eq!(error, PathError::NoRuntimeDir);
        assert!(error.to_string().contains("XDG_RUNTIME_DIR"), "{error}");
    }
}

#[test]
fn a_missing_runtime_dir_does_not_stop_the_other_directories() {
    let dirs = resolve(&[("HOME", OsString::from(HOME))]).unwrap();
    assert!(dirs.runtime_dir().is_err());
    assert_eq!(
        dirs.state_dir(),
        Path::new("/home/person/.local/state/atenia")
    );
}

#[test]
fn variables_outside_the_specification_are_not_consulted() {
    let plain = with_home(&[]).unwrap();
    let noisy = with_home(&[
        ("XDG_CONFIG_DIRS", "/srv/a:/srv/b"),
        ("XDG_DATA_DIRS", "/srv/c"),
        ("XDG_CONFIG_HOME_EXTRA", "/srv/d"),
        ("ATENIA_CONFIG_HOME", "/srv/e"),
    ])
    .unwrap();
    assert_eq!(plain, noisy);
}

#[test]
fn from_env_reads_the_same_variables_as_from_lookup() {
    // The process environment is only read, never changed.
    assert_eq!(
        UserDirs::from_env(),
        UserDirs::from_lookup(|name| std::env::var_os(name))
    );
}

#[test]
fn system_directories_are_the_fhs_ones() {
    assert_eq!(system::VENDOR_DIR, "/usr/share/atenia");
    assert_eq!(system::ADMIN_CONFIG_DIR, "/etc/atenia");
    assert_eq!(system::LIBEXEC_DIR, "/usr/lib/atenia");
}

#[test]
fn service_directories_come_from_systemd_not_from_xdg_or_a_fixed_path() {
    // A system service with StateDirectory=atenia-capd (ADR-0005) and
    // RuntimeDirectory=atenia-llm (ADR-0007): the paths are what systemd
    // passed, and the XDG variables play no part.
    let vars: HashMap<&str, OsString> = [
        ("HOME", "/home/person"),
        ("XDG_STATE_HOME", "/srv/state"),
        ("XDG_RUNTIME_DIR", "/run/user/1000"),
        ("STATE_DIRECTORY", "/var/lib/atenia-capd"),
        ("RUNTIME_DIRECTORY", "/run/atenia-llm"),
    ]
    .into_iter()
    .map(|(k, v)| (k, OsString::from(v)))
    .collect();
    let lookup = |name: &str| vars.get(name).cloned();
    assert_eq!(
        ServiceDir::State.from_lookup(lookup).unwrap(),
        [PathBuf::from("/var/lib/atenia-capd")]
    );
    assert_eq!(
        ServiceDir::Runtime.from_lookup(lookup).unwrap(),
        [PathBuf::from("/run/atenia-llm")]
    );
}

#[test]
fn a_service_outside_systemd_gets_an_error_that_names_the_directive() {
    let lookup = |name: &str| match name {
        "HOME" => Some(OsString::from("/home/person")),
        "XDG_STATE_HOME" => Some(OsString::from("/srv/state")),
        _ => None,
    };
    for (kind, variable, directive) in [
        (ServiceDir::State, "STATE_DIRECTORY", "StateDirectory="),
        (
            ServiceDir::Runtime,
            "RUNTIME_DIRECTORY",
            "RuntimeDirectory=",
        ),
    ] {
        let error = kind.from_lookup(lookup).unwrap_err();
        let shown = error.to_string();
        assert!(shown.contains(variable), "{shown}");
        assert!(shown.contains(directive), "{shown}");
    }
}
