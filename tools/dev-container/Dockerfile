# AtenIA OS development container.
#
# Every input is pinned so the image can be rebuilt from this file alone:
#   - the base image by tag and by digest;
#   - every Arch Linux package by a dated snapshot of the Arch Linux Archive;
#   - the Rust toolchain by the exact version in /rust-toolchain.toml, which
#     scripts/dev.sh passes in as RUST_TOOLCHAIN.
# To move to newer inputs, change ARCH_IMAGE and ARCHIVE_DATE together (the
# archive date should be the date of the base image tag) and bump
# rust-toolchain.toml. See tools/dev-container/README.md.
#
# Build it through `scripts/dev.sh`, not by hand: the script derives the image
# tag from the inputs, so a changed input always means a new image.

ARG ARCH_IMAGE=archlinux:base-devel-20261122.0.629543@sha256:949ecb1661609ab7e8f6854ba03efd62792e7a796313738e94b040c095c20d91

FROM ${ARCH_IMAGE}

ARG ARCHIVE_DATE=2026/11/22
ARG RUST_TOOLCHAIN

LABEL org.opencontainers.image.title="atenia-dev" \
      org.opencontainers.image.description="AtenIA OS development container" \
      org.opencontainers.image.source="https://github.com/Jmoralese/atenia-os" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.atenia.archive-date="${ARCHIVE_DATE}" \
      org.atenia.rust-toolchain="${RUST_TOOLCHAIN}"

# Point pacman at the dated archive snapshot only, then bring the base image to
# exactly that snapshot (-Syyuu also downgrades anything newer) and install the
# tool set. The archive throttles many parallel downloads, so pacman uses few,
# without its stall timeout, and the transaction is retried (already downloaded
# packages stay in the cache between attempts). The package cache is dropped
# afterwards to keep the image small.
#   rustup, cargo-deny, shellcheck, git   gates and builds
#   archiso                               ISO builds
#   namcap                                package checks (packaging/)
#   qemu-base, edk2-ovmf                  VM tests (BIOS and UEFI)
#   qemu-hw-display-virtio-gpu, -vga      the VM tests' screen (virtio-vga)
#   gtk4, gtk4-layer-shell                atenia-shell
#   dbus, systemd-libs, sqlite            daemons
#   python                                helper scripts
#   cmake, shaderc, spirv-headers,        llama.cpp packages (packaging/arch/
#   vulkan-headers, vulkan-icd-loader     llama-cpp): CPU and Vulkan builds
RUN set -eu; \
    test -n "${ARCHIVE_DATE}"; \
    printf 'Server = https://archive.archlinux.org/repos/%s/$repo/os/$arch\n' "${ARCHIVE_DATE}" \
        > /etc/pacman.d/mirrorlist; \
    sed -i 's/^#\{0,1\}ParallelDownloads.*/ParallelDownloads = 2/' /etc/pacman.conf; \
    for attempt in 1 2 3 4; do \
        pacman -Syyuu --noconfirm --needed --disable-download-timeout \
            archiso \
            cargo-deny \
            cmake \
            dbus \
            edk2-ovmf \
            git \
            gtk4 \
            gtk4-layer-shell \
            namcap \
            python \
            qemu-base \
            qemu-hw-display-virtio-gpu \
            qemu-hw-display-virtio-vga \
            rustup \
            shaderc \
            shellcheck \
            spirv-headers \
            sqlite \
            systemd-libs \
            vulkan-headers \
            vulkan-icd-loader \
        && break; \
        test "${attempt}" -lt 4; \
        echo "pacman failed (attempt ${attempt}), retrying" >&2; \
        sleep $((attempt * 15)); \
    done; \
    rm -rf /var/cache/pacman/pkg/* /var/lib/pacman/sync/*

# The toolchain lives in the image (RUSTUP_HOME); the cargo registry, git
# checkouts and the advisory database live in CARGO_HOME and build output in
# CARGO_TARGET_DIR, both of which scripts/dev.sh mounts as Docker volumes.
# Automatic toolchain installs are off: a toolchain that does not match
# rust-toolchain.toml must fail loudly, not be downloaded behind our back.
# The writable directories are mode 1777 because a Docker volume copies the
# mode of its mount point when first created, and scripts/dev.sh runs the
# container as the calling user's id.
ENV RUSTUP_HOME=/opt/rustup \
    CARGO_HOME=/cargo \
    CARGO_TARGET_DIR=/target \
    RUSTUP_AUTO_INSTALL=0 \
    HOME=/home/dev \
    ATENIA_DEV_CONTAINER=1

RUN set -eu; \
    test -n "${RUST_TOOLCHAIN}" || { echo "RUST_TOOLCHAIN build argument is required" >&2; exit 1; }; \
    rustup toolchain install "${RUST_TOOLCHAIN}" --profile minimal --component rustfmt,clippy; \
    rustup default "${RUST_TOOLCHAIN}"; \
    chmod -R a+rX "${RUSTUP_HOME}"; \
    install -d -m 1777 "${CARGO_HOME}" "${CARGO_TARGET_DIR}" "${HOME}" /work; \
    rustc --version; cargo --version; cargo clippy --version; cargo fmt --version; \
    cargo deny --version; shellcheck --version

WORKDIR /src
