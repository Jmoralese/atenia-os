//! Hardware detection and tiers on captures of real machines
//! (`tests/fixtures/hardware/README.md`), with the tier rules of the shipped
//! catalog.

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

use std::path::{Path, PathBuf};

use atenia_models::catalog::Catalog;
use atenia_models::hardware::{self, GpuVendor, Hardware};
use atenia_proto::routing::HardwareTier;

const SHIPPED_CATALOG: &str = include_str!("../../../data/models/catalog.toml");

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/hardware")
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// A root with the `cpu` capture's `/proc` files and the cards of each
/// `gpus` capture under `/sys/class/drm`.
fn machine(cpu: &str, gpus: &[&str]) -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    let proc = root.path().join("proc");
    copy_tree(&fixtures().join("cpu").join(cpu), &proc);
    let drm = root.path().join("sys/class/drm");
    std::fs::create_dir_all(&drm).unwrap();
    for gpu in gpus {
        copy_tree(&fixtures().join("gpu").join(gpu), &drm);
    }
    root
}

fn read(cpu: &str, gpus: &[&str], nvidia_smi: Option<&str>) -> Hardware {
    let root = machine(cpu, gpus);
    let smi = nvidia_smi
        .map(|name| std::fs::read_to_string(fixtures().join("nvidia-smi").join(name)).unwrap());
    Hardware::read(root.path(), smi.as_deref()).unwrap()
}

fn catalog() -> Catalog {
    Catalog::parse(SHIPPED_CATALOG).unwrap()
}

#[test]
fn the_reference_laptop_cpu_and_memory() {
    let hw = read("i7-11800h-wsl", &["wsl-vgem"], None);
    assert_eq!(hw.cpu.cores, 8, "distinct (physical id, core id) pairs");
    assert_eq!(hw.cpu.threads, 16);
    assert_eq!(hw.ram_mib, 16_011_600 / 1024);
    for flag in ["avx2", "fma", "f16c", "bmi2", "avx512f"] {
        assert!(hw.cpu.flags.contains(flag), "{flag}");
    }
    assert_eq!(hw.gpus.len(), 0, "vgem is a platform device, not a GPU");
    let a = hardware::assess(&hw, catalog().tiers());
    assert_eq!(a.tier, Some(HardwareTier::Minimum));
    assert_eq!(a.package, "atenia-llama-server");
    assert_eq!(
        a.missing_for_next,
        vec!["7372 MiB of GPU memory (has 0)".to_owned()]
    );
}

#[test]
fn amd_cards_report_their_memory() {
    let hw = read("i7-11800h-wsl", &["amd-rx6900xt"], None);
    let gpu = &hw.gpus[0];
    assert_eq!(
        (gpu.vendor, gpu.vendor_id, gpu.device_id),
        (GpuVendor::Amd, 0x1002, 0x73bf)
    );
    assert_eq!(gpu.slot, "0000:0c:00.0");
    assert_eq!(gpu.driver, "amdgpu");
    assert_eq!(
        gpu.vram_mib,
        Some(17_163_091_968 / (1024 * 1024)),
        "NUL padding is tolerated"
    );
    let a = hardware::assess(&hw, catalog().tiers());
    assert_eq!(a.tier, Some(HardwareTier::Recommended));
    assert_eq!(a.package, "atenia-llama-server-vulkan");
    assert_eq!(
        a.missing_for_next,
        vec![format!("29491 MiB of memory (has {})", hw.ram_mib)]
    );

    let hw = read("i7-11800h-wsl", &["amd-rx580"], None);
    assert_eq!(hw.gpus[0].vram_mib, Some(4096));
    let a = hardware::assess(&hw, catalog().tiers());
    assert_eq!(
        a.tier,
        Some(HardwareTier::Minimum),
        "4 GiB is below the recommended tier"
    );
    assert_eq!(
        a.package, "atenia-llama-server",
        "a GPU the tier does not count does not pick a GPU build"
    );
}

#[test]
fn an_apu_counts_its_carve_out() {
    let hw = read("i7-11800h-wsl", &["amd-phoenix"], None);
    assert_eq!(hw.gpus[0].device_id, 0x15bf);
    assert_eq!(hw.gpus[0].vram_mib, Some(4096));
    assert_eq!(
        hardware::assess(&hw, catalog().tiers()).tier,
        Some(HardwareTier::Minimum)
    );
}

#[test]
fn a_card_without_a_memory_file_has_unknown_memory() {
    for (gpu, vendor, driver) in [
        ("amd-rx6600", GpuVendor::Amd, "amdgpu"),
        ("intel-b580", GpuVendor::Intel, "xe"),
        ("intel-tigerlake", GpuVendor::Intel, "xe"),
        ("nvidia-rtx4080", GpuVendor::Nvidia, "nvidia"),
    ] {
        let hw = read("i7-11800h-wsl", &[gpu], None);
        assert_eq!(hw.gpus.len(), 1, "{gpu}");
        assert_eq!(
            (hw.gpus[0].vendor, hw.gpus[0].driver.as_str()),
            (vendor, driver),
            "{gpu}"
        );
        assert_eq!(hw.gpus[0].vram_mib, None, "{gpu}");
        let a = hardware::assess(&hw, catalog().tiers());
        assert_eq!(
            a.tier,
            Some(HardwareTier::Minimum),
            "{gpu}: unknown memory counts as none"
        );
        assert_eq!(a.package, "atenia-llama-server", "{gpu}");
    }
}

#[test]
fn nvidia_smi_memory_is_matched_by_slot() {
    let smi = std::fs::read_to_string(fixtures().join("nvidia-smi/rtx3060-laptop.txt")).unwrap();
    assert_eq!(
        hardware::parse_nvidia_smi(&smi).unwrap(),
        vec![("0000:01:00.0".to_owned(), 6144)]
    );
    // The RTX 4080 capture sits at 0000:09:00.0, the laptop's GPU at
    // 0000:01:00.0: another card's line must not be applied to it.
    let hw = read(
        "i7-11800h-wsl",
        &["nvidia-rtx4080"],
        Some("rtx3060-laptop.txt"),
    );
    assert_eq!(hw.gpus[0].vram_mib, None);

    // A line built for the RTX 4080 capture's slot (not a capture: 16376 MiB
    // is what nvidia-smi prints for a 16 GB card) applies to it.
    let root = machine("i7-11800h-wsl", &["nvidia-rtx4080"]);
    let hw = Hardware::read(root.path(), Some("00000000:09:00.0, 16376\n")).unwrap();
    assert_eq!(hw.gpus[0].vram_mib, Some(16376));
    let a = hardware::assess(&hw, catalog().tiers());
    assert_eq!(a.tier, Some(HardwareTier::Recommended));
    assert_eq!(a.package, "atenia-llama-server-cuda");
}

#[test]
fn several_cards_use_the_one_with_most_memory() {
    // The RX 6900 XT capture is card0 at 0000:0c:00.0, the Arc B580
    // capture card1 at 0000:09:00.0.
    let hw = read("i7-11800h-wsl", &["amd-rx6900xt", "intel-b580"], None);
    assert_eq!(hw.gpus.len(), 2);
    assert_eq!(hw.best_vram_mib(), 16368);
    assert_eq!(hw.best_gpu().map(|g| g.vendor), Some(GpuVendor::Amd));
    // Two cards at the same slot are one device seen twice (the RX 580 and
    // the B580 captures, from different machines, share 0000:09:00.0).
    let hw = read("i7-11800h-wsl", &["amd-rx580", "intel-b580"], None);
    assert_eq!(hw.gpus.len(), 1);
}

#[test]
fn a_machine_below_the_minimum_has_no_tier() {
    let hw = read("i7-11800h-wsl", &[], None);
    // Every tier asks for a flag this CPU (Tiger Lake) lacks.
    let strict = SHIPPED_CATALOG.replace(
        "cpu_flags = [\"avx2\", \"fma\", \"f16c\", \"bmi2\"]",
        "cpu_flags = [\"avx2\", \"amx_tile\"]",
    );
    assert_eq!(
        strict.matches("amx_tile").count(),
        3,
        "the three rules were replaced"
    );
    let a = hardware::assess(&hw, Catalog::parse(&strict).unwrap().tiers());
    assert_eq!(a.tier, None);
    assert_eq!(a.missing_for_next, vec!["the CPU flag amx_tile".to_owned()]);
    assert_eq!(a.package, "atenia-llama-server");
}

#[test]
fn a_missing_drm_directory_means_no_gpu() {
    let root = machine("i7-11800h-wsl", &[]);
    std::fs::remove_dir_all(root.path().join("sys")).unwrap();
    assert_eq!(Hardware::read(root.path(), None).unwrap().gpus.len(), 0);
}

#[test]
fn missing_proc_files_are_errors() {
    let root = tempfile::tempdir().unwrap();
    let error = Hardware::read(root.path(), None).unwrap_err().to_string();
    assert!(error.contains("proc/meminfo"), "{error}");
}
