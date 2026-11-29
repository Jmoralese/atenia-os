# Hardware fixtures

Captures of real machines that `tests/hardware.rs` runs the parsers and the
tier rules on. Nothing here is edited by hand; each file is the content the
kernel or the tool printed, byte for byte.

| Directory | What | Where it comes from |
| --- | --- | --- |
| `cpu/i7-11800h-wsl/` | `/proc/meminfo`, `/proc/cpuinfo` | The project's reference laptop (Intel Core i7-11800H, 8 cores, 16 threads, 16 GB), read inside WSL 2 (Ubuntu 24.04) on 2026-11-29. WSL reserves part of the memory, which is why `MemTotal` is below 16 GiB. |
| `gpu/wsl-vgem/` | `/sys/class/drm/card0/device/uevent` | The same WSL 2 instance: its only DRM card is `vgem`, a platform device without PCI class, which detection must skip. |
| `nvidia-smi/rtx3060-laptop.txt` | `nvidia-smi --query-gpu=pci.bus_id,memory.total --format=csv,noheader,nounits` | The reference laptop's NVIDIA GeForce RTX 3060 Laptop GPU (6 GB), through the WSL driver, on 2026-11-29. |
| `gpu/amd-rx6900xt/`, `gpu/amd-rx6600/`, `gpu/amd-rx580/`, `gpu/amd-phoenix/`, `gpu/intel-b580/`, `gpu/intel-tigerlake/`, `gpu/nvidia-rtx4080/` | `card<N>/device/uevent` and, for `amdgpu` cards that have one, `card<N>/device/mem_info_vram_total` | The sysfs snapshots of LACT (Linux GPU Control Application), <https://github.com/ilya-zlobintsev/LACT>, commit `7a9d555053efc295d865fef1915327092b072431`, `tests/snapshots/<vendor>/<model>/`. MIT License, Copyright (c) 2023 Ilya Zlobintsev. The `amd-rx6900xt` files are padded with NUL bytes to 4096 bytes, as published; detection must tolerate that. |

The CPU capture and the GPU captures come from different machines; the tests
combine them into one sysfs tree per case, which is what the tier depends on
(memory and cores from one, GPU memory from the other). No capture contains a
serial number, a host name or a user name.
