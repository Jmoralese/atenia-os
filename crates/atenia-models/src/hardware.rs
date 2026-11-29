//! Hardware detection and the hardware tier (ADR-0007, OVERVIEW section 5).
//!
//! What is read, all of it world-readable on Linux:
//!
//! * `/proc/meminfo`: `MemTotal`;
//! * `/proc/cpuinfo`: the physical cores (distinct `physical id` and
//!   `core id` pairs, or the `processor` entries when those fields are
//!   missing) and the flags of the first processor;
//! * `/sys/class/drm/card<N>/device/uevent`: each GPU with a DRM driver, its
//!   PCI class, vendor and device IDs, slot and driver;
//! * `/sys/class/drm/card<N>/device/mem_info_vram_total`: the memory of an
//!   `amdgpu` card, in bytes;
//! * the output of `nvidia-smi --query-gpu=pci.bus_id,memory.total
//!   --format=csv,noheader,nounits`, for NVIDIA cards, whose drivers put no
//!   memory size in sysfs.
//!
//! A GPU without a DRM driver is not seen, and a GPU whose memory is not
//! known (Intel cards, NVIDIA without `nvidia-smi`, `nouveau`) counts as
//! having none: the tier is then decided as if there were no GPU, which can
//! only place a machine lower, never higher. The memory an AMD APU reports is
//! the part of system memory set aside for it, counted like a card's.
//!
//! The parsers take text, so the tests run them on captures of real
//! machines (`tests/fixtures/hardware/`).

use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use atenia_proto::routing::HardwareTier;
use serde::Serialize;

use crate::catalog::{TierRule, TierRules};

/// Where `nvidia-smi` is installed by `nvidia-utils`.
pub const NVIDIA_SMI: &str = "/usr/bin/nvidia-smi";

/// How long `nvidia-smi` may take.
pub const NVIDIA_SMI_TIMEOUT: Duration = Duration::from_secs(10);

/// Why the hardware could not be read.
#[derive(Debug, thiserror::Error)]
pub enum HardwareError {
    /// A file could not be read.
    #[error("{}: {source}", path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// What went wrong.
        #[source]
        source: std::io::Error,
    },
    /// A file did not have the expected content.
    #[error("{what}: {message}")]
    Parse {
        /// Which file or output.
        what: &'static str,
        /// What is wrong.
        message: String,
    },
}

/// The CPU.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Cpu {
    /// Physical cores.
    pub cores: u32,
    /// Logical processors.
    pub threads: u32,
    /// Flags of the first processor.
    pub flags: BTreeSet<String>,
}

/// A GPU vendor, from the PCI vendor ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum GpuVendor {
    /// `0x10de`.
    Nvidia,
    /// `0x1002`.
    Amd,
    /// `0x8086`.
    Intel,
    /// Any other vendor (virtual GPUs, for example).
    Other,
}

impl GpuVendor {
    /// The vendor of a PCI vendor ID.
    #[must_use]
    pub fn from_pci(vendor: u16) -> Self {
        match vendor {
            0x10de => Self::Nvidia,
            0x1002 => Self::Amd,
            0x8086 => Self::Intel,
            _ => Self::Other,
        }
    }
}

impl fmt::Display for GpuVendor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Nvidia => "nvidia",
            Self::Amd => "amd",
            Self::Intel => "intel",
            Self::Other => "other",
        })
    }
}

/// One GPU.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Gpu {
    /// PCI slot, `dddd:bb:dd.f` in lower case.
    pub slot: String,
    /// Vendor.
    pub vendor: GpuVendor,
    /// PCI vendor ID.
    pub vendor_id: u16,
    /// PCI device ID.
    pub device_id: u16,
    /// Kernel driver.
    pub driver: String,
    /// Its memory in MiB, when known.
    pub vram_mib: Option<u64>,
}

/// What the tier is decided from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Hardware {
    /// The CPU.
    pub cpu: Cpu,
    /// `MemTotal` in MiB.
    pub ram_mib: u64,
    /// The GPUs, in card order.
    pub gpus: Vec<Gpu>,
}

impl Hardware {
    /// Memory of the GPU with the most known memory, in MiB; 0 without one.
    #[must_use]
    pub fn best_vram_mib(&self) -> u64 {
        self.gpus
            .iter()
            .filter_map(|g| g.vram_mib)
            .max()
            .unwrap_or(0)
    }

    /// The GPU with the most known memory.
    #[must_use]
    pub fn best_gpu(&self) -> Option<&Gpu> {
        self.gpus
            .iter()
            .filter(|g| g.vram_mib.is_some())
            .max_by_key(|g| g.vram_mib)
    }

    /// Reads the hardware under `root` (`/` on a running system; a fixture
    /// directory in tests), with `nvidia_smi` as the output of
    /// `nvidia-smi` when there is one.
    ///
    /// # Errors
    ///
    /// [`HardwareError`] when `proc/meminfo` or `proc/cpuinfo` cannot be read
    /// or parsed, or a DRM card's `uevent` cannot be parsed.
    pub fn read(root: &Path, nvidia_smi: Option<&str>) -> Result<Self, HardwareError> {
        let meminfo = read(&root.join("proc/meminfo"))?;
        let cpuinfo = read(&root.join("proc/cpuinfo"))?;
        let mut gpus = Vec::new();
        let drm = root.join("sys/class/drm");
        let mut cards: Vec<(u32, PathBuf)> = match std::fs::read_dir(&drm) {
            Ok(entries) => entries
                .filter_map(Result::ok)
                .filter_map(|e| {
                    let name = e.file_name().to_str()?.to_owned();
                    let n = name.strip_prefix("card")?.parse::<u32>().ok()?;
                    Some((n, e.path()))
                })
                .collect(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(source) => return Err(HardwareError::Read { path: drm, source }),
        };
        cards.sort();
        for (_, card) in cards {
            let device = card.join("device");
            let uevent = match std::fs::read_to_string(device.join("uevent")) {
                Ok(text) => text,
                // A card without a PCI device behind it (a virtual one).
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(source) => {
                    return Err(HardwareError::Read {
                        path: device.join("uevent"),
                        source,
                    });
                }
            };
            let Some(mut gpu) = parse_drm_uevent(&uevent)? else {
                continue;
            };
            if gpus.iter().any(|g: &Gpu| g.slot == gpu.slot) {
                continue;
            }
            if let Ok(text) = std::fs::read_to_string(device.join("mem_info_vram_total")) {
                gpu.vram_mib = Some(parse_vram_bytes(&text)? / (1024 * 1024));
            }
            gpus.push(gpu);
        }
        if let Some(output) = nvidia_smi {
            for (slot, mib) in parse_nvidia_smi(output)? {
                if let Some(gpu) = gpus.iter_mut().find(|g| g.slot == slot) {
                    gpu.vram_mib = Some(mib);
                }
            }
        }
        Ok(Self {
            cpu: parse_cpuinfo(&cpuinfo)?,
            ram_mib: parse_meminfo(&meminfo)?,
            gpus,
        })
    }

    /// Reads the hardware of the running system, running `nvidia-smi` when
    /// an NVIDIA card is present and the program is installed.
    ///
    /// # Errors
    ///
    /// As [`Hardware::read`].
    pub fn probe() -> Result<Self, HardwareError> {
        let without = Self::read(Path::new("/"), None)?;
        let needs_smi = without
            .gpus
            .iter()
            .any(|g| g.vendor == GpuVendor::Nvidia && g.vram_mib.is_none());
        if !needs_smi || !Path::new(NVIDIA_SMI).exists() {
            return Ok(without);
        }
        match run_nvidia_smi() {
            Some(output) => Self::read(Path::new("/"), Some(&output)),
            None => Ok(without),
        }
    }
}

fn read(path: &Path) -> Result<String, HardwareError> {
    std::fs::read_to_string(path).map_err(|source| HardwareError::Read {
        path: path.to_owned(),
        source,
    })
}

/// Runs `nvidia-smi`; `None` when it fails or takes longer than
/// [`NVIDIA_SMI_TIMEOUT`].
fn run_nvidia_smi() -> Option<String> {
    let mut child = Command::new(NVIDIA_SMI)
        .args([
            "--query-gpu=pci.bus_id,memory.total",
            "--format=csv,noheader,nounits",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env_clear()
        .spawn()
        .ok()?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(Some(_)) | Err(_) => return None,
            Ok(None) if start.elapsed() > NVIDIA_SMI_TIMEOUT => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    let mut out = String::new();
    std::io::Read::read_to_string(&mut child.stdout.take()?, &mut out).ok()?;
    Some(out)
}

fn parse_error(what: &'static str, message: impl Into<String>) -> HardwareError {
    HardwareError::Parse {
        what,
        message: message.into(),
    }
}

/// `MemTotal` of `/proc/meminfo`, in MiB.
///
/// # Errors
///
/// [`HardwareError::Parse`] without a `MemTotal: <n> kB` line.
pub fn parse_meminfo(text: &str) -> Result<u64, HardwareError> {
    let line = text
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))
        .ok_or_else(|| parse_error("/proc/meminfo", "no MemTotal line"))?;
    let kib: u64 = line
        .trim()
        .strip_suffix("kB")
        .map(str::trim)
        .and_then(|n| n.parse().ok())
        .ok_or_else(|| {
            parse_error(
                "/proc/meminfo",
                format!("MemTotal is not '<n> kB': '{}'", line.trim()),
            )
        })?;
    Ok(kib / 1024)
}

/// The CPU of `/proc/cpuinfo` (x86 format).
///
/// # Errors
///
/// [`HardwareError::Parse`] when no `processor` entry is found.
pub fn parse_cpuinfo(text: &str) -> Result<Cpu, HardwareError> {
    let mut threads = 0_u32;
    let mut cores: BTreeSet<(String, String)> = BTreeSet::new();
    let mut flags: Option<BTreeSet<String>> = None;
    let (mut physical, mut core) = (None, None);
    let mut finish = |physical: &mut Option<String>, core: &mut Option<String>| {
        if let (Some(p), Some(c)) = (physical.take(), core.take()) {
            cores.insert((p, c));
        }
    };
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            if line.trim().is_empty() {
                finish(&mut physical, &mut core);
            }
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        match key {
            "processor" => {
                finish(&mut physical, &mut core);
                threads += 1;
            }
            "physical id" => physical = Some(value.to_owned()),
            "core id" => core = Some(value.to_owned()),
            "flags" if flags.is_none() => {
                flags = Some(value.split_whitespace().map(str::to_owned).collect());
            }
            _ => {}
        }
    }
    finish(&mut physical, &mut core);
    if threads == 0 {
        return Err(parse_error("/proc/cpuinfo", "no processor entry"));
    }
    let cores = if cores.is_empty() {
        threads
    } else {
        u32::try_from(cores.len()).unwrap_or(u32::MAX)
    };
    Ok(Cpu {
        cores,
        threads,
        flags: flags.unwrap_or_default(),
    })
}

/// The GPU a DRM card's `device/uevent` describes, or `None` when the
/// device is not a display controller (PCI class `0x03xxxx`).
///
/// # Errors
///
/// [`HardwareError::Parse`] when a display controller's `PCI_ID` or
/// `PCI_SLOT_NAME` is missing or malformed.
pub fn parse_drm_uevent(text: &str) -> Result<Option<Gpu>, HardwareError> {
    let field = |name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix('='))
            .map(str::trim)
    };
    let Some(class) = field("PCI_CLASS").and_then(|c| u32::from_str_radix(c, 16).ok()) else {
        return Ok(None);
    };
    if class >> 16 != 0x03 {
        return Ok(None);
    }
    let what = "DRM uevent";
    let (vendor_id, device_id) = field("PCI_ID")
        .and_then(|id| id.split_once(':'))
        .and_then(|(v, d)| {
            Some((
                u16::from_str_radix(v, 16).ok()?,
                u16::from_str_radix(d, 16).ok()?,
            ))
        })
        .ok_or_else(|| parse_error(what, "no PCI_ID=<vendor>:<device>"))?;
    let slot = field("PCI_SLOT_NAME")
        .and_then(normalize_slot)
        .ok_or_else(|| parse_error(what, "no PCI_SLOT_NAME=<domain>:<bus>:<device>.<function>"))?;
    Ok(Some(Gpu {
        slot,
        vendor: GpuVendor::from_pci(vendor_id),
        vendor_id,
        device_id,
        driver: field("DRIVER").unwrap_or("").to_owned(),
        vram_mib: None,
    }))
}

/// `mem_info_vram_total` (bytes).
///
/// # Errors
///
/// [`HardwareError::Parse`] when it is not a number.
pub fn parse_vram_bytes(text: &str) -> Result<u64, HardwareError> {
    // A copy of a sysfs file can carry the NUL padding of the page it was
    // read into.
    let text = text.trim_matches(|c: char| c.is_whitespace() || c == '\0');
    text.parse()
        .map_err(|_| parse_error("mem_info_vram_total", format!("not a number: '{text}'")))
}

/// `(slot, MiB)` per line of `nvidia-smi
/// --query-gpu=pci.bus_id,memory.total --format=csv,noheader,nounits`.
///
/// # Errors
///
/// [`HardwareError::Parse`] for a line that is not `<bus id>, <MiB>`.
pub fn parse_nvidia_smi(text: &str) -> Result<Vec<(String, u64)>, HardwareError> {
    let what = "nvidia-smi";
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|line| {
            let (bus, mib) = line
                .split_once(',')
                .ok_or_else(|| parse_error(what, format!("not '<bus id>, <MiB>': '{line}'")))?;
            let slot = normalize_slot(bus.trim())
                .ok_or_else(|| parse_error(what, format!("not a PCI bus ID: '{}'", bus.trim())))?;
            let mib = mib
                .trim()
                .parse()
                .map_err(|_| parse_error(what, format!("not a size in MiB: '{}'", mib.trim())))?;
            Ok((slot, mib))
        })
        .collect()
}

/// `dddd:bb:dd.f` in lower case, from sysfs's `0000:01:00.0` or
/// `nvidia-smi`'s `00000000:01:00.0`.
fn normalize_slot(text: &str) -> Option<String> {
    let mut parts = text.split(':');
    let (domain, bus, rest) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let (device, function) = rest.split_once('.')?;
    let domain = u32::from_str_radix(domain, 16).ok()?;
    let bus = u8::from_str_radix(bus, 16).ok()?;
    let device = u8::from_str_radix(device, 16).ok()?;
    let function = u8::from_str_radix(function, 16).ok()?;
    if domain > 0xffff || device > 0x1f || function > 7 {
        return None;
    }
    Some(format!("{domain:04x}:{bus:02x}:{device:02x}.{function:x}"))
}

/// The tier of a machine and why it is not higher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TierAssessment {
    /// The highest tier whose rule the machine meets; `None` below the
    /// minimum.
    pub tier: Option<HardwareTier>,
    /// What the machine lacks for the next tier up, one entry per unmet
    /// requirement; empty at the top tier.
    pub missing_for_next: Vec<String>,
    /// The llama.cpp package that fits the machine: `atenia-llama-server-cuda` for an
    /// NVIDIA GPU that the tier counts, `atenia-llama-server-vulkan` for another GPU
    /// that it counts, `atenia-llama-server` otherwise.
    pub package: &'static str,
}

/// What `hardware` lacks to meet `rule`, one entry per requirement.
fn unmet(hardware: &Hardware, rule: &TierRule) -> Vec<String> {
    let mut missing = Vec::new();
    if hardware.cpu.cores < rule.min_cores {
        missing.push(format!(
            "{} CPU cores (has {})",
            rule.min_cores, hardware.cpu.cores
        ));
    }
    if hardware.ram_mib < rule.min_ram_mib {
        missing.push(format!(
            "{} MiB of memory (has {})",
            rule.min_ram_mib, hardware.ram_mib
        ));
    }
    if hardware.best_vram_mib() < rule.min_vram_mib {
        missing.push(format!(
            "{} MiB of GPU memory (has {})",
            rule.min_vram_mib,
            hardware.best_vram_mib()
        ));
    }
    for flag in &rule.cpu_flags {
        if !hardware.cpu.flags.contains(flag) {
            missing.push(format!("the CPU flag {flag}"));
        }
    }
    missing
}

/// The tier of `hardware` under `rules`: the highest whose every
/// requirement it meets.
#[must_use]
pub fn assess(hardware: &Hardware, rules: &TierRules) -> TierAssessment {
    let mut tier = None;
    let mut missing_for_next = Vec::new();
    for candidate in HardwareTier::ALL {
        let missing = unmet(hardware, rules.rule(*candidate));
        if missing.is_empty() {
            tier = Some(*candidate);
        } else {
            missing_for_next = missing;
            break;
        }
    }
    let gpu_counts = tier.is_some_and(|t| rules.rule(t).min_vram_mib > 0);
    let package = match hardware.best_gpu() {
        Some(gpu) if gpu_counts && gpu.vendor == GpuVendor::Nvidia => "atenia-llama-server-cuda",
        Some(_) if gpu_counts => "atenia-llama-server-vulkan",
        _ => "atenia-llama-server",
    };
    TierAssessment {
        tier,
        missing_for_next,
        package,
    }
}

/// `hardware` and its `assessment` as lines of text, for people.
#[must_use]
pub fn describe(hardware: &Hardware, assessment: &TierAssessment) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    // Writing to a String cannot fail.
    let _ = writeln!(
        out,
        "tier: {}",
        assessment
            .tier
            .map_or("below minimum", HardwareTier::as_str)
    );
    let _ = writeln!(
        out,
        "cpu: {} cores, {} threads",
        hardware.cpu.cores, hardware.cpu.threads
    );
    let _ = writeln!(out, "memory: {} MiB", hardware.ram_mib);
    for gpu in &hardware.gpus {
        let _ = writeln!(
            out,
            "gpu: {} {:04x}:{:04x} at {} ({}), memory {}",
            gpu.vendor,
            gpu.vendor_id,
            gpu.device_id,
            gpu.slot,
            if gpu.driver.is_empty() {
                "no driver"
            } else {
                &gpu.driver
            },
            gpu.vram_mib
                .map_or_else(|| "unknown".to_owned(), |m| format!("{m} MiB"))
        );
    }
    let _ = writeln!(out, "package: {}", assessment.package);
    for missing in &assessment.missing_for_next {
        let _ = writeln!(out, "next tier needs: {missing}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_are_normalized() {
        assert_eq!(
            normalize_slot("00000000:01:00.0").as_deref(),
            Some("0000:01:00.0")
        );
        assert_eq!(
            normalize_slot("0000:0C:00.0").as_deref(),
            Some("0000:0c:00.0")
        );
        for bad in [
            "",
            "01:00.0",
            "0000:01:00",
            "0000:01:20.0",
            "0000:01:00.8",
            "x:01:00.0",
            "0:0:0:0.0",
        ] {
            assert_eq!(normalize_slot(bad), None, "{bad}");
        }
    }

    #[test]
    fn meminfo_needs_memtotal_in_kb() {
        assert_eq!(
            parse_meminfo("MemTotal:        2048000 kB\n").unwrap(),
            2000
        );
        assert!(parse_meminfo("MemFree: 1 kB\n").is_err());
        assert!(parse_meminfo("MemTotal: 1 MB\n").is_err());
    }

    #[test]
    fn cpuinfo_without_core_ids_counts_processors() {
        let cpu = parse_cpuinfo(
            "processor\t: 0\nflags\t\t: fpu avx2\n\nprocessor\t: 1\nflags\t\t: fpu\n",
        )
        .unwrap();
        assert_eq!((cpu.cores, cpu.threads), (2, 2));
        assert!(cpu.flags.contains("avx2"), "flags of the first processor");
        assert!(parse_cpuinfo("").is_err());
    }

    #[test]
    fn a_uevent_that_is_not_a_display_controller_is_skipped() {
        let net = "DRIVER=e1000e\nPCI_CLASS=20000\nPCI_ID=8086:15B8\nPCI_SLOT_NAME=0000:00:1f.6\n";
        assert_eq!(parse_drm_uevent(net).unwrap(), None);
        assert_eq!(parse_drm_uevent("DRIVER=x\n").unwrap(), None);
        assert!(parse_drm_uevent("PCI_CLASS=30000\nPCI_SLOT_NAME=0000:00:02.0\n").is_err());
        assert!(parse_drm_uevent("PCI_CLASS=30000\nPCI_ID=8086:9A49\n").is_err());
    }

    #[test]
    fn nvidia_smi_lines_must_be_well_formed() {
        assert!(parse_nvidia_smi("00000000:01:00.0\n").is_err());
        assert!(parse_nvidia_smi("00000000:01:00.0, [N/A]\n").is_err());
        assert!(parse_nvidia_smi("bus, 6144\n").is_err());
        assert_eq!(parse_nvidia_smi("\n").unwrap(), vec![]);
    }
}
