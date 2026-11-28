#!/usr/bin/env bash
# archiso profile definition of the AtenIA OS live medium, read by mkarchiso
# (the variables are those of archiso 92's profile format). Build it with
# `scripts/dev.sh iso`, never with mkarchiso on this directory directly:
# scripts/build-iso.sh first fills in the pinned Arch Linux Archive date.
# See iso/README.md.

# mkarchiso reads these variables after sourcing this file.
# shellcheck disable=SC2034

iso_name="atenia"
iso_label="ATENIA_$(date --utc --date="@${SOURCE_DATE_EPOCH}" +%Y%m)"
iso_publisher="AtenIA OS <https://github.com/Jmoralese/atenia-os>"
iso_application="AtenIA OS live medium"
iso_version="$(date --utc --date="@${SOURCE_DATE_EPOCH}" +%Y.%m.%d)"
install_dir="atenia"
buildmodes=('iso')
bootmodes=('bios.syslinux'
           'uefi.systemd-boot')
arch="x86_64"
pacman_conf="pacman.conf"
airootfs_image_type="squashfs"
airootfs_image_tool_options=('-comp' 'xz' '-Xbcj' 'x86' '-b' '1M' '-Xdict-size' '1M')
# Kernel messages and a root shell on the first serial port, for tests
# (tests/vm) and for headless machines; the screen (tty0) stays the main
# console. The GPT auto generator is off so the live system never mounts
# partitions of the disks it finds. systemd-firstboot is off: every live boot
# is a first boot, and its questions (time zone, keymap) would block the
# consoles; the live system runs in UTC with the default keymap.
kernel_params_x86_64="console=ttyS0,115200 console=tty0 systemd.gpt_auto=0 systemd.firstboot=off"
file_permissions=()
