//! Hardware detection and tiers on captures of real machines
//! (`tests/fixtures/hardware/README.md`), with the tier rules of the shipped
//! catalog.

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

use std::path::{Path, PathBuf};

use atenia_models::catalog::Catalog;
use atenia_models::hardware::{self, Gpu, GpuVendor, Hardware};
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

// ---------------------------------------------------------------- tester (T016)

/// A named change that lowers one requirement of a machine.
type Lowering = (&'static str, Box<dyn Fn(&mut Hardware)>);

/// The reference laptop's CPU and memory with `gpu`.
fn laptop_with(gpu: Gpu) -> Hardware {
    let mut hw = read("i7-11800h-wsl", &[], None);
    hw.gpus = vec![gpu];
    hw
}

fn gpu(vendor: GpuVendor, vram_mib: Option<u64>) -> Gpu {
    Gpu {
        slot: "0000:01:00.0".into(),
        vendor,
        vendor_id: match vendor {
            GpuVendor::Nvidia => 0x10de,
            GpuVendor::Amd => 0x1002,
            GpuVendor::Intel => 0x8086,
            GpuVendor::Other => 0x1af4,
        },
        device_id: 0,
        driver: String::new(),
        vram_mib,
    }
}

#[test]
fn the_reference_laptop_on_bare_metal_with_its_nvidia_smi_capture() {
    // The backlog's reference machine (RTX 3060 Laptop 6 GB) as Linux sees
    // it on bare metal: its GPU at 0000:01:00.0, the slot of the real
    // nvidia-smi capture. The NVIDIA uevent is the RTX 4080 capture with
    // only PCI_SLOT_NAME changed, in a temporary tree, not a fixture.
    let root = machine("i7-11800h-wsl", &["nvidia-rtx4080"]);
    let uevent = root.path().join("sys/class/drm/card1/device/uevent");
    let text = std::fs::read_to_string(&uevent).unwrap();
    assert!(text.contains("PCI_SLOT_NAME=0000:09:00.0"));
    std::fs::write(
        &uevent,
        text.replace("PCI_SLOT_NAME=0000:09:00.0", "PCI_SLOT_NAME=0000:01:00.0"),
    )
    .unwrap();
    let smi = std::fs::read_to_string(fixtures().join("nvidia-smi/rtx3060-laptop.txt")).unwrap();
    let hw = Hardware::read(root.path(), Some(&smi)).unwrap();
    assert_eq!(hw.gpus.len(), 1);
    assert_eq!(hw.gpus[0].vram_mib, Some(6144));
    assert_eq!(hw.gpus[0].vendor, GpuVendor::Nvidia);
    let a = hardware::assess(&hw, catalog().tiers());
    assert_eq!(a.tier, Some(HardwareTier::Minimum), "6 GiB is below 8 GiB");
    assert_eq!(a.package, "atenia-llama-server");
    assert_eq!(
        a.missing_for_next,
        vec!["7372 MiB of GPU memory (has 6144)".to_owned()]
    );
}

#[test]
fn each_requirement_of_each_tier_is_inclusive_and_checked_on_its_own() {
    let catalog = catalog();
    let rules = catalog.tiers();
    for tier in HardwareTier::ALL {
        let rule = rules.rule(*tier);
        // Exactly what the rule asks for, with an NVIDIA GPU of exactly
        // the memory it asks for.
        let exact = |hw: &mut Hardware| {
            hw.cpu.cores = rule.min_cores;
            hw.ram_mib = rule.min_ram_mib;
            hw.gpus = vec![gpu(GpuVendor::Nvidia, Some(rule.min_vram_mib))];
        };
        let mut hw = read("i7-11800h-wsl", &[], None);
        exact(&mut hw);
        assert_eq!(
            hardware::assess(&hw, rules).tier,
            Some(*tier),
            "{tier}: exactly the rule's values"
        );

        // One unit below on any single requirement drops the machine below
        // this tier, and the reason names that requirement.
        let below: [Lowering; 4] = [
            ("cores", Box::new(|hw| hw.cpu.cores -= 1)),
            ("memory", Box::new(|hw| hw.ram_mib -= 1)),
            (
                "GPU memory",
                Box::new(|hw| {
                    hw.gpus[0].vram_mib = Some(hw.gpus[0].vram_mib.unwrap().saturating_sub(1));
                }),
            ),
            (
                "flag",
                Box::new(|hw| {
                    hw.cpu.flags.remove("fma");
                }),
            ),
        ];
        for (what, lower) in &below {
            if *what == "GPU memory" && rule.min_vram_mib == 0 {
                continue;
            }
            let mut hw = read("i7-11800h-wsl", &[], None);
            exact(&mut hw);
            lower(&mut hw);
            let a = hardware::assess(&hw, rules);
            // Every shipped rule asks for the same flags, so a missing flag
            // leaves no tier at all; any other shortfall drops one tier.
            let expected = if *what == "flag" {
                assert!(
                    HardwareTier::ALL.iter().all(|t| rules
                        .rule(*t)
                        .cpu_flags
                        .iter()
                        .any(|f| f == "fma"))
                );
                None
            } else {
                HardwareTier::ALL
                    .iter()
                    .position(|t| t == tier)
                    .and_then(|i| i.checked_sub(1))
                    .map(|i| HardwareTier::ALL[i])
            };
            assert_eq!(a.tier, expected, "{tier}, one below on {what}");
            assert_eq!(
                a.missing_for_next.len(),
                1,
                "{tier}, {what}: {:?}",
                a.missing_for_next
            );
        }
    }
}

#[test]
fn the_comfortable_tier_picks_the_build_of_its_gpu() {
    let catalog = catalog();
    let comfortable = catalog.tiers().rule(HardwareTier::Comfortable);
    for (vendor, package) in [
        (GpuVendor::Nvidia, "atenia-llama-server-cuda"),
        (GpuVendor::Amd, "atenia-llama-server-vulkan"),
        (GpuVendor::Intel, "atenia-llama-server-vulkan"),
    ] {
        let mut hw = laptop_with(gpu(vendor, Some(12_282)));
        hw.ram_mib = comfortable.min_ram_mib;
        let a = hardware::assess(&hw, catalog.tiers());
        assert_eq!(a.tier, Some(HardwareTier::Comfortable), "{vendor}");
        assert_eq!(a.package, package, "{vendor}");
        assert!(a.missing_for_next.is_empty(), "{vendor}: top tier");
    }
}

#[test]
fn a_large_gpu_does_not_lift_a_machine_short_of_memory_or_cores() {
    // The RX 6900 XT capture (16 GiB) on a machine with 8 GB.
    let mut hw = read("i7-11800h-wsl", &["amd-rx6900xt"], None);
    hw.ram_mib = 7_800;
    let a = hardware::assess(&hw, catalog().tiers());
    assert_eq!(a.tier, Some(HardwareTier::Minimum));
    assert_eq!(
        a.package, "atenia-llama-server",
        "a GPU the minimum tier does not count picks the CPU build"
    );
    // And on four cores, below the recommended tier's six.
    let mut hw = read("i7-11800h-wsl", &["amd-rx6900xt"], None);
    hw.cpu.cores = 4;
    let a = hardware::assess(&hw, catalog().tiers());
    assert_eq!(a.tier, Some(HardwareTier::Minimum));
    assert_eq!(a.missing_for_next, vec!["6 CPU cores (has 4)".to_owned()]);
}

#[test]
fn the_package_follows_the_gpu_with_most_memory() {
    // An Intel iGPU of unknown memory first in card order, then an NVIDIA
    // card of 12 GiB: CUDA is picked, from the card that counts.
    let mut hw = laptop_with(gpu(GpuVendor::Intel, None));
    hw.gpus.push(Gpu {
        slot: "0000:02:00.0".into(),
        ..gpu(GpuVendor::Nvidia, Some(12_282))
    });
    let a = hardware::assess(&hw, catalog().tiers());
    assert_eq!(a.tier, Some(HardwareTier::Recommended));
    assert_eq!(a.package, "atenia-llama-server-cuda");
}

#[test]
fn two_sockets_count_cores_per_socket() {
    // The real capture's processors again as a second socket (physical id
    // 1): core ids repeat across sockets, so cores are (socket, core) pairs.
    let one = std::fs::read_to_string(fixtures().join("cpu/i7-11800h-wsl/cpuinfo")).unwrap();
    assert!(one.contains("physical id\t: 0"));
    let second = one
        .replace("physical id\t: 0", "physical id\t: 1")
        .lines()
        .map(|l| match l.split_once(':') {
            Some((k, v)) if k.trim() == "processor" => {
                format!("{k}: {}", v.trim().parse::<u32>().unwrap() + 16)
            }
            _ => l.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("\n");
    let cpu = hardware::parse_cpuinfo(&format!("{one}\n{second}\n")).unwrap();
    assert_eq!((cpu.cores, cpu.threads), (16, 32));
}

#[test]
fn every_cpu_capture_line_is_read_without_error() {
    // The parsers on the real files as captured, without the tree.
    let dir = fixtures().join("cpu/i7-11800h-wsl");
    let meminfo = std::fs::read_to_string(dir.join("meminfo")).unwrap();
    assert_eq!(
        hardware::parse_meminfo(&meminfo).unwrap(),
        16_011_600 / 1024
    );
    let cpu =
        hardware::parse_cpuinfo(&std::fs::read_to_string(dir.join("cpuinfo")).unwrap()).unwrap();
    assert_eq!((cpu.cores, cpu.threads), (8, 16));
    // Flags come from the first processor only; on this capture every
    // processor has the same flags.
    assert!(cpu.flags.len() > 50, "{}", cpu.flags.len());
}

#[test]
fn every_gpu_capture_parses_as_a_display_controller() {
    for name in [
        "amd-phoenix",
        "amd-rx580",
        "amd-rx6600",
        "amd-rx6900xt",
        "intel-b580",
        "intel-tigerlake",
        "nvidia-rtx4080",
    ] {
        let dir = fixtures().join("gpu").join(name);
        let card = std::fs::read_dir(&dir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let text = String::from_utf8(std::fs::read(card.join("device/uevent")).unwrap()).unwrap();
        let gpu = hardware::parse_drm_uevent(&text).unwrap();
        assert!(gpu.is_some(), "{name}");
    }
    let vgem =
        std::fs::read_to_string(fixtures().join("gpu/wsl-vgem/card0/device/uevent")).unwrap();
    assert_eq!(hardware::parse_drm_uevent(&vgem).unwrap(), None);
}

#[test]
fn drm_entries_that_are_not_cards_are_ignored() {
    // Real /sys/class/drm also holds connectors (card1-DP-1), render nodes
    // (renderD128) and a version file. Copies of a GPU's uevent under those
    // names must not add a GPU.
    let root = machine("i7-11800h-wsl", &[]);
    let drm = root.path().join("sys/class/drm");
    let source = fixtures().join("gpu/amd-rx6900xt/card0");
    for name in ["card0-DP-1", "renderD128", "cardX"] {
        copy_tree(&source, &drm.join(name));
    }
    std::fs::write(drm.join("version"), "drm 1.1.0 20060810\n").unwrap();
    assert_eq!(Hardware::read(root.path(), None).unwrap().gpus, vec![]);
}

#[test]
fn malformed_gpu_memory_is_an_error_not_a_guess() {
    let root = machine("i7-11800h-wsl", &["amd-rx580"]);
    std::fs::write(
        root.path()
            .join("sys/class/drm/card0/device/mem_info_vram_total"),
        "lots\n",
    )
    .unwrap();
    let error = Hardware::read(root.path(), None).unwrap_err().to_string();
    assert!(error.contains("mem_info_vram_total"), "{error}");
    // An nvidia-smi line that is not a size is an error too.
    let root = machine("i7-11800h-wsl", &["nvidia-rtx4080"]);
    assert!(Hardware::read(root.path(), Some("00000000:09:00.0, [N/A]\n")).is_err());
}

#[test]
fn the_tier_as_json_uses_the_wire_names() {
    let hw = read("i7-11800h-wsl", &["amd-rx6900xt"], None);
    let a = hardware::assess(&hw, catalog().tiers());
    let value = serde_json::json!({ "hardware": hw, "assessment": a });
    assert_eq!(value["assessment"]["tier"], "recommended");
    assert_eq!(value["assessment"]["package"], "atenia-llama-server-vulkan");
    assert_eq!(value["hardware"]["gpus"][0]["vendor"], "amd");
    assert_eq!(value["hardware"]["gpus"][0]["vram_mib"], 16368);

    let mut hw = read("i7-11800h-wsl", &[], None);
    hw.ram_mib = 4_000;
    let a = hardware::assess(&hw, catalog().tiers());
    assert_eq!(serde_json::json!(a)["tier"], serde_json::Value::Null);
}

#[test]
fn the_text_report_of_the_reference_laptop() {
    let hw = read("i7-11800h-wsl", &["wsl-vgem"], None);
    let a = hardware::assess(&hw, catalog().tiers());
    assert_eq!(
        hardware::describe(&hw, &a),
        format!(
            "tier: minimum\ncpu: 8 cores, 16 threads\nmemory: {} MiB\npackage: atenia-llama-server\nnext tier needs: 7372 MiB of GPU memory (has 0)\n",
            16_011_600 / 1024
        )
    );
}
