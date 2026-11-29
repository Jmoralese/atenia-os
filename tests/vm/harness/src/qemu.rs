//! Starting and stopping QEMU.
//!
//! The harness listens on two UNIX sockets in a private temporary directory
//! and QEMU connects to both as a client when it starts: the first serial
//! port and a QMP monitor. Listening first means no console output can be
//! lost before the harness is connected, and nothing else on the machine can
//! connect in between. The guest boots from the image with
//! `-snapshot`-like protection: an ISO is a read-only CD-ROM and a disk image
//! is opened with `snapshot=on`, so the base image is never modified.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use serde_json::json;

use crate::qmp::{Qmp, QmpError};
use crate::scenario::{Firmware, Network, VmConfig};

/// The QEMU binary.
pub const QEMU: &str = "qemu-system-x86_64";
/// OVMF code image of `edk2-ovmf` (4 MiB flash layout).
pub const OVMF_CODE: &str = "/usr/share/edk2/x64/OVMF_CODE.4m.fd";
/// OVMF variable store template of `edk2-ovmf`; each run uses a copy.
pub const OVMF_VARS: &str = "/usr/share/edk2/x64/OVMF_VARS.4m.fd";

/// How long QEMU has to connect to the sockets and answer QMP.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Which accelerator to use, as asked on the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccelChoice {
    /// KVM when `/dev/kvm` can be opened, TCG otherwise.
    Auto,
    /// KVM or fail.
    Kvm,
    /// TCG even when KVM works.
    Tcg,
}

/// The accelerator a run uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Accel {
    /// Hardware virtualisation.
    Kvm,
    /// Software emulation; `reason` says why KVM is not used.
    Tcg {
        /// Why.
        reason: String,
    },
}

impl Accel {
    /// Chooses the accelerator; `kvm_device` is normally `/dev/kvm`.
    ///
    /// # Errors
    ///
    /// KVM was required and the device cannot be opened for reading and
    /// writing.
    pub fn detect(choice: AccelChoice, kvm_device: &Path) -> Result<Self, String> {
        let probe = || {
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(kvm_device)
                .map(drop)
                .map_err(|e| format!("{} is not usable: {e}", kvm_device.display()))
        };
        match choice {
            AccelChoice::Tcg => Ok(Self::Tcg {
                reason: "TCG was requested".to_owned(),
            }),
            AccelChoice::Kvm => probe().map(|()| Self::Kvm),
            AccelChoice::Auto => Ok(match probe() {
                Ok(()) => Self::Kvm,
                Err(reason) => Self::Tcg { reason },
            }),
        }
    }

    /// The factor timeouts are multiplied by.
    #[must_use]
    pub fn timeout_factor(&self, vm: &VmConfig) -> u32 {
        match self {
            Self::Kvm => 1,
            Self::Tcg { .. } => vm.timeout_factor_tcg,
        }
    }
}

/// Resolves the `image` of a scenario: a path, or a glob whose wildcards
/// (`*`, `?`) are only in the last component and that matches exactly one
/// regular file.
///
/// # Errors
///
/// The file does not exist, a wildcard is in a directory component, or the
/// glob matches no file or more than one.
pub fn resolve_image(pattern: &str) -> Result<PathBuf, String> {
    let path = Path::new(pattern);
    let has_wildcard = |s: &str| s.contains(['*', '?']);
    if !has_wildcard(pattern) {
        return if path.is_file() {
            Ok(path.to_owned())
        } else {
            Err(format!("image {pattern} does not exist or is not a file"))
        };
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("image {pattern}: no file name"))?;
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if parent.and_then(Path::to_str).is_some_and(has_wildcard) {
        return Err(format!(
            "image {pattern}: wildcards are only allowed in the file name"
        ));
    }
    let dir = parent.unwrap_or(Path::new("."));
    let entries =
        fs::read_dir(dir).map_err(|e| format!("image {pattern}: {}: {e}", dir.display()))?;
    let mut matches: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_str().is_some_and(|n| glob_match(name, n)))
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    matches.sort();
    match matches.len() {
        1 => Ok(matches.remove(0)),
        0 => Err(format!(
            "image {pattern} matches no file (build it first, for example with scripts/dev.sh iso)"
        )),
        _ => Err(format!(
            "image {pattern} matches {} files, it must match exactly one: {} (delete the old ones or pass --image)",
            matches.len(),
            matches
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

/// Glob matching of one file name: `*` is any run of characters, `?` one
/// character; there are no character classes.
#[must_use]
pub fn glob_match(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    let (mut pi, mut ni) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ni));
            pi += 1;
        } else if let Some((sp, sn)) = star {
            pi = sp + 1;
            ni = sn + 1;
            star = Some((sp, sn + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

/// Files of one QEMU run, in its private directory.
#[derive(Debug, Clone)]
pub struct RunFiles {
    /// Serial console socket.
    pub serial: PathBuf,
    /// QMP socket.
    pub qmp: PathBuf,
    /// Copy of the OVMF variable store (UEFI only).
    pub vars: PathBuf,
    /// Extra blank disks.
    pub disks: Vec<PathBuf>,
}

impl RunFiles {
    /// The file names inside `dir`.
    #[must_use]
    pub fn in_dir(dir: &Path, vm: &VmConfig) -> Self {
        Self {
            serial: dir.join("serial.sock"),
            qmp: dir.join("qmp.sock"),
            vars: dir.join("OVMF_VARS.fd"),
            disks: (0..vm.extra_disks_gib.len())
                .map(|i| dir.join(format!("disk{i}.raw")))
                .collect(),
        }
    }
}

/// The QEMU arguments for a run (without the program name). `forward` is
/// the command that serves `[[vm.serve]]` files to the guest at
/// [`crate::serve::GUEST_ADDR`] port 80, if the scenario has any.
#[must_use]
pub fn qemu_args(
    name: &str,
    vm: &VmConfig,
    image: &Path,
    accel: &Accel,
    files: &RunFiles,
    forward: Option<&str>,
) -> Vec<OsString> {
    let mut args: Vec<OsString> = Vec::new();
    let mut push = |items: &[&str]| args.extend(items.iter().map(OsString::from));
    let path = |p: &Path| p.to_string_lossy().replace(',', ",,");

    push(&["-name", &format!("atenia-vmtest-{name}")]);
    push(&["-machine", "q35", "-nodefaults", "-no-user-config"]);
    match accel {
        Accel::Kvm => push(&["-accel", "kvm", "-cpu", "host"]),
        Accel::Tcg { .. } => push(&["-accel", "tcg", "-cpu", "max"]),
    }
    push(&[
        "-m",
        &vm.memory_mib.to_string(),
        "-smp",
        &vm.cpus.to_string(),
    ]);
    // A display device with no window: screendump works, nothing is shown.
    // virtio-vga is virtio-gpu with a VGA mode for the firmware and the boot
    // menu, the device scripts/run-vm.sh gives the guest too, so the
    // graphical session is tested on the screen people see (T028).
    push(&["-display", "none", "-device", "virtio-vga"]);
    push(&[
        "-chardev",
        &format!("socket,id=serial0,path={}", path(&files.serial)),
        "-serial",
        "chardev:serial0",
    ]);
    push(&[
        "-chardev",
        &format!("socket,id=qmp0,path={}", path(&files.qmp)),
        // QEMU 11 deprecates `-mon` in favour of the monitor-qmp object.
        "-object",
        "monitor-qmp,id=mon0,chardev=qmp0",
    ]);
    if vm.firmware == Firmware::Uefi {
        push(&[
            "-drive",
            &format!(
                "if=pflash,format=raw,unit=0,readonly=on,file={}",
                path(Path::new(OVMF_CODE))
            ),
            "-drive",
            &format!("if=pflash,format=raw,unit=1,file={}", path(&files.vars)),
        ]);
    }
    let is_iso = image
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("iso"));
    if is_iso {
        push(&[
            "-drive",
            &format!(
                "if=none,id=boot0,media=cdrom,readonly=on,format=raw,file={}",
                path(image)
            ),
            "-device",
            "ide-cd,drive=boot0,bootindex=0",
        ]);
    } else {
        let format = if image
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("qcow2"))
        {
            "qcow2"
        } else {
            "raw"
        };
        push(&[
            "-drive",
            &format!(
                "if=none,id=boot0,format={format},snapshot=on,file={}",
                path(image)
            ),
            "-device",
            "virtio-blk-pci,drive=boot0,bootindex=0",
        ]);
    }
    for (i, disk) in files.disks.iter().enumerate() {
        push(&[
            "-drive",
            &format!("if=none,id=disk{i},format=raw,file={}", path(disk)),
            "-device",
            &format!("virtio-blk-pci,drive=disk{i}"),
        ]);
    }
    if vm.network == Network::Isolated {
        // restrict=on does not apply to explicit forwarding rules, so the
        // guest reaches the served files and nothing else.
        let netdev = match forward {
            Some(command) => format!(
                "user,id=net0,restrict=on,guestfwd=tcp:{}:80-cmd:{}",
                crate::serve::GUEST_ADDR,
                command.replace(',', ",,")
            ),
            None => "user,id=net0,restrict=on".to_owned(),
        };
        push(&["-netdev", &netdev, "-device", "virtio-net-pci,netdev=net0"]);
    }
    // Entropy for the guest's early boot (the live system makes a pacman
    // keyring at every boot).
    push(&["-device", "virtio-rng-pci"]);
    args
}

/// Errors starting QEMU.
#[derive(Debug, thiserror::Error)]
pub enum LaunchError {
    /// A file or socket could not be set up.
    #[error("{what}: {source}")]
    Io {
        /// What was being done.
        what: String,
        /// Why it failed.
        #[source]
        source: io::Error,
    },
    /// QEMU exited or did not connect.
    #[error("{0}")]
    Qemu(String),
    /// The QMP handshake failed.
    #[error("{0}")]
    Qmp(#[from] QmpError),
}

fn io_err(what: impl Into<String>) -> impl FnOnce(io::Error) -> LaunchError {
    let what = what.into();
    move |source| LaunchError::Io { what, source }
}

/// A running QEMU.
#[derive(Debug)]
pub struct Qemu {
    child: Child,
    qmp: Qmp,
    exited: Option<ExitStatus>,
    // Holds the sockets, the variable store and the extra disks; deleted on
    // drop, after QEMU has been stopped.
    _run_dir: tempfile::TempDir,
}

impl Qemu {
    /// Starts QEMU for a scenario and returns it with the serial console
    /// stream. `results` is the results directory (for `qemu.log` and
    /// `qmp.log`); `forward` is as for [`qemu_args`].
    ///
    /// # Errors
    ///
    /// Files cannot be created, QEMU cannot start, exits early, or does not
    /// connect within 30 seconds.
    pub fn launch(
        name: &str,
        vm: &VmConfig,
        image: &Path,
        accel: &Accel,
        results: &Path,
        forward: Option<&str>,
    ) -> Result<(Self, UnixStream), LaunchError> {
        let run_dir = tempfile::Builder::new()
            .prefix("atenia-vmtest-")
            .tempdir()
            .map_err(io_err("cannot create a temporary directory"))?;
        let files = RunFiles::in_dir(run_dir.path(), vm);
        if vm.firmware == Firmware::Uefi {
            for file in [OVMF_CODE, OVMF_VARS] {
                if !Path::new(file).is_file() {
                    return Err(LaunchError::Qemu(format!(
                        "{file} is missing; UEFI needs edk2-ovmf (it is in the dev container)"
                    )));
                }
            }
            fs::copy(OVMF_VARS, &files.vars).map_err(io_err(format!("cannot copy {OVMF_VARS}")))?;
        }
        for (disk, gib) in files.disks.iter().zip(&vm.extra_disks_gib) {
            let file =
                File::create(disk).map_err(io_err(format!("cannot create {}", disk.display())))?;
            file.set_len(u64::from(*gib) << 30)
                .map_err(io_err(format!("cannot size {}", disk.display())))?;
        }
        let serial_listener = UnixListener::bind(&files.serial)
            .map_err(io_err("cannot listen for the serial console"))?;
        let qmp_listener =
            UnixListener::bind(&files.qmp).map_err(io_err("cannot listen for QMP"))?;

        let args = qemu_args(name, vm, image, accel, &files, forward);
        let log_path = results.join("qemu.log");
        let mut log = File::create(&log_path)
            .map_err(io_err(format!("cannot create {}", log_path.display())))?;
        let shown: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        writeln!(log, "$ {QEMU} {}", shown.join(" ")).map_err(io_err("cannot write qemu.log"))?;
        let stderr = log.try_clone().map_err(io_err("cannot write qemu.log"))?;
        let child = Command::new(QEMU)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(log)
            .stderr(stderr)
            .spawn()
            .map_err(io_err(format!("cannot start {QEMU}")))?;
        // Kills QEMU if anything below fails.
        let mut guard = ChildGuard(Some(child));
        let serial = accept(&serial_listener, guard.child(), "serial console")?;
        let qmp_stream = accept(&qmp_listener, guard.child(), "QMP")?;
        let qmp_log_path = results.join("qmp.log");
        let qmp_log = File::create(&qmp_log_path)
            .map_err(io_err(format!("cannot create {}", qmp_log_path.display())))?;
        let qmp = Qmp::handshake(qmp_stream, Box::new(qmp_log), CONNECT_TIMEOUT)?;
        let child = guard
            .0
            .take()
            .ok_or_else(|| LaunchError::Qemu("internal error: QEMU child lost".to_owned()))?;
        Ok((
            Self {
                child,
                qmp,
                exited: None,
                _run_dir: run_dir,
            },
            serial,
        ))
    }

    /// The exit status if QEMU has exited.
    pub fn poll_exit(&mut self) -> Option<ExitStatus> {
        if self.exited.is_none() {
            self.exited = self.child.try_wait().ok().flatten();
        }
        self.exited
    }

    /// Saves a PNG of the screen.
    ///
    /// # Errors
    ///
    /// QMP fails.
    pub fn screendump(&mut self, path: &Path) -> Result<(), QmpError> {
        self.qmp.execute(
            "screendump",
            Some(json!({"filename": path.to_string_lossy(), "format": "png"})),
            CONNECT_TIMEOUT,
        )?;
        Ok(())
    }

    /// Presses the keys of one chord together and releases them (QMP
    /// `send-key` with QEMU key codes).
    ///
    /// # Errors
    ///
    /// QMP fails, for example on an unknown key code.
    pub fn send_keys(&mut self, chord: &[String]) -> Result<(), QmpError> {
        let keys: Vec<_> = chord
            .iter()
            .map(|k| json!({"type": "qcode", "data": k}))
            .collect();
        self.qmp
            .execute("send-key", Some(json!({"keys": keys})), CONNECT_TIMEOUT)?;
        Ok(())
    }

    /// Presses the ACPI power button.
    ///
    /// # Errors
    ///
    /// QMP fails.
    pub fn powerdown(&mut self) -> Result<(), QmpError> {
        self.qmp
            .execute("system_powerdown", None, CONNECT_TIMEOUT)?;
        Ok(())
    }

    /// Waits up to `timeout` for QEMU to exit.
    pub fn wait_exit(&mut self, timeout: Duration) -> Option<ExitStatus> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.poll_exit() {
                return Some(status);
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Stops QEMU: `quit` over QMP, then a kill if it does not exit within
    /// ten seconds. Returns how it ended.
    pub fn stop(&mut self) -> String {
        if let Some(status) = self.poll_exit() {
            return format!("QEMU had exited ({status})");
        }
        let _ = self.qmp.execute("quit", None, Duration::from_secs(5));
        if let Some(status) = self.wait_exit(Duration::from_secs(10)) {
            return format!("QEMU stopped ({status})");
        }
        let _ = self.child.kill();
        let status = self.child.wait();
        self.exited = status.as_ref().ok().copied();
        "QEMU did not quit and was killed".to_owned()
    }
}

impl Drop for Qemu {
    fn drop(&mut self) {
        if self.poll_exit().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// Kills and reaps the child it holds when dropped.
struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn child(&mut self) -> &mut Child {
        // Only `launch` takes the child out, after the last use.
        self.0
            .as_mut()
            .unwrap_or_else(|| unreachable!("child taken"))
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Accepts one connection from QEMU, giving up when QEMU exits or after
/// [`CONNECT_TIMEOUT`].
fn accept(
    listener: &UnixListener,
    child: &mut Child,
    what: &str,
) -> Result<UnixStream, LaunchError> {
    listener
        .set_nonblocking(true)
        .map_err(io_err("cannot poll a socket"))?;
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream
                    .set_nonblocking(false)
                    .map_err(io_err("cannot configure a socket"))?;
                return Ok(stream);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(io_err(format!("cannot accept the {what}"))(e)),
        }
        if let Ok(Some(status)) = child.try_wait() {
            return Err(LaunchError::Qemu(format!(
                "QEMU exited ({status}) before connecting the {what}; see qemu.log"
            )));
        }
        if Instant::now() >= deadline {
            return Err(LaunchError::Qemu(format!(
                "QEMU did not connect the {what} within {CONNECT_TIMEOUT:?}"
            )));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(test)]
mod tests {
    use super::{Accel, AccelChoice, RunFiles, glob_match, qemu_args, resolve_image};
    use crate::scenario::{Firmware, Network, VmConfig};
    use std::path::{Path, PathBuf};

    fn vm() -> VmConfig {
        VmConfig {
            image: "out/x.iso".to_owned(),
            firmware: Firmware::Uefi,
            memory_mib: 2048,
            cpus: 2,
            timeout_factor_tcg: 5,
            extra_disks_gib: vec![],
            network: Network::Isolated,
            serve: vec![],
        }
    }

    fn args(vm: &VmConfig, image: &str, accel: &Accel) -> String {
        let files = RunFiles::in_dir(Path::new("/run/x"), vm);
        qemu_args("t", vm, Path::new(image), accel, &files, None)
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(" ")
    }

    #[test]
    fn served_files_are_forwarded_from_one_guest_address() {
        let vm = vm();
        let files = RunFiles::in_dir(Path::new("/run/x"), &vm);
        let a: Vec<String> = qemu_args(
            "t",
            &vm,
            Path::new("x.iso"),
            &Accel::Kvm,
            &files,
            Some("'/t/atenia-vmtest' serve-http '/o/a,b' m=00"),
        )
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
        assert!(
            a.contains(
                &"user,id=net0,restrict=on,guestfwd=tcp:10.0.2.100:80-cmd:'/t/atenia-vmtest' serve-http '/o/a,,b' m=00"
                    .to_owned()
            ),
            "{a:?}"
        );
    }

    #[test]
    fn kvm_uefi_iso() {
        let a = args(&vm(), "out/atenia.iso", &Accel::Kvm);
        assert!(a.contains("-accel kvm -cpu host"), "{a}");
        assert!(a.contains("-m 2048 -smp 2"), "{a}");
        assert!(a.contains("-nodefaults"), "{a}");
        assert!(
            a.contains("readonly=on,file=/usr/share/edk2/x64/OVMF_CODE.4m.fd"),
            "{a}"
        );
        assert!(a.contains("unit=1,file=/run/x/OVMF_VARS.fd"), "{a}");
        assert!(
            a.contains("media=cdrom,readonly=on,format=raw,file=out/atenia.iso"),
            "{a}"
        );
        assert!(a.contains("ide-cd,drive=boot0,bootindex=0"), "{a}");
        assert!(
            a.contains(
                "-chardev socket,id=serial0,path=/run/x/serial.sock -serial chardev:serial0"
            ),
            "{a}"
        );
        assert!(
            a.contains("-object monitor-qmp,id=mon0,chardev=qmp0"),
            "{a}"
        );
        assert!(a.contains("user,id=net0,restrict=on"), "{a}");
        assert!(
            a.contains("-display none -device virtio-vga"),
            "virtio-gpu screen without a window: {a}"
        );
        assert!(!a.contains("server"), "QEMU connects as a client: {a}");
    }

    #[test]
    fn tcg_bios_disk_with_extra_disks_and_no_network() {
        let mut vm = vm();
        vm.firmware = Firmware::Bios;
        vm.network = Network::None;
        vm.extra_disks_gib = vec![8, 16];
        let a = args(
            &vm,
            "out/disk.qcow2",
            &Accel::Tcg {
                reason: "x".to_owned(),
            },
        );
        assert!(a.contains("-accel tcg -cpu max"), "{a}");
        assert!(!a.contains("pflash"), "{a}");
        assert!(
            a.contains("format=qcow2,snapshot=on,file=out/disk.qcow2"),
            "{a}"
        );
        assert!(
            a.contains("file=/run/x/disk0.raw -device virtio-blk-pci,drive=disk0"),
            "{a}"
        );
        assert!(
            a.contains("file=/run/x/disk1.raw -device virtio-blk-pci,drive=disk1"),
            "{a}"
        );
        assert!(!a.contains("netdev"), "{a}");
    }

    #[test]
    fn commas_in_paths_are_escaped_for_qemu() {
        let a = args(&vm(), "out/a,b.iso", &Accel::Kvm);
        assert!(a.contains("file=out/a,,b.iso"), "{a}");
    }

    #[test]
    fn timeout_factor_applies_to_tcg_only() {
        assert_eq!(Accel::Kvm.timeout_factor(&vm()), 1);
        assert_eq!(
            Accel::Tcg {
                reason: String::new()
            }
            .timeout_factor(&vm()),
            5
        );
    }

    #[test]
    fn accel_detection() {
        let missing = Path::new("/nonexistent/kvm");
        assert!(matches!(
            Accel::detect(AccelChoice::Auto, missing),
            Ok(Accel::Tcg { reason }) if reason.contains("/nonexistent/kvm is not usable")
        ));
        assert!(Accel::detect(AccelChoice::Kvm, missing).is_err());
        assert!(matches!(
            Accel::detect(AccelChoice::Tcg, Path::new("/dev/null")),
            Ok(Accel::Tcg { .. })
        ));
        // Any device that opens read-write counts as usable.
        assert_eq!(
            Accel::detect(AccelChoice::Auto, Path::new("/dev/null")),
            Ok(Accel::Kvm)
        );
    }

    #[test]
    fn glob_matching() {
        assert!(glob_match("atenia-*.iso", "atenia-2026.11.28-x86_64.iso"));
        assert!(!glob_match(
            "atenia-*.iso",
            "atenia-2026.11.28-x86_64.iso.sha256"
        ));
        assert!(glob_match("a?c", "abc"));
        assert!(!glob_match("a?c", "ac"));
        assert!(glob_match("*", ""));
        assert!(glob_match("*b*b", "abxbb"));
        assert!(!glob_match("x", "y"));
    }

    #[test]
    fn image_resolution() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().display();
        let none = resolve_image(&format!("{d}/atenia-*.iso")).unwrap_err();
        assert!(none.contains("matches no file"), "{none}");
        std::fs::write(dir.path().join("atenia-1.iso"), b"").unwrap();
        std::fs::write(dir.path().join("atenia-1.iso.sha256"), b"").unwrap();
        assert_eq!(
            resolve_image(&format!("{d}/atenia-*.iso")).unwrap(),
            PathBuf::from(format!("{d}/atenia-1.iso"))
        );
        std::fs::write(dir.path().join("atenia-2.iso"), b"").unwrap();
        let two = resolve_image(&format!("{d}/atenia-*.iso")).unwrap_err();
        assert!(two.contains("matches 2 files"), "{two}");
        assert!(two.contains("atenia-1.iso, "), "{two}");
        let plain = resolve_image(&format!("{d}/atenia-2.iso")).unwrap();
        assert!(plain.ends_with("atenia-2.iso"));
        assert!(
            resolve_image(&format!("{d}/missing.iso"))
                .unwrap_err()
                .contains("does not exist")
        );
        assert!(
            resolve_image(&format!("{d}/*/x.iso"))
                .unwrap_err()
                .contains("only allowed in the file name")
        );
    }
}
