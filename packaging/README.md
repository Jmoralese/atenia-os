# Packaging

`packaging/arch/` holds the PKGBUILDs of AtenIA OS. They build pacman
packages, which `scripts/build-packages.sh` signs and puts into the
`[atenia]` repository, which the live ISO carries. This is pre-alpha
packaging: the packages are signed with a **development key**, made for one
build and destroyed when that build ends. No release has been signed yet;
[docs/process/package-signing.md](../docs/process/package-signing.md) says
how release signing will differ.

## Build

```sh
scripts/dev.sh packages      # out/repo/ and out/keyring/
scripts/dev.sh packages --with llama-cpp-cuda   # also the optional CUDA build
scripts/dev.sh iso           # out/atenia-<version>-x86_64.iso, which needs them
```

From Windows, run them in WSL like the other `dev.sh` commands
(see [tools/dev-container/README.md](../tools/dev-container/README.md)).
`out/` is ignored by Git.

`scripts/dev.sh packages` runs `scripts/build-packages.sh` in the dev
container as you (as `nobody`, uid 65534, when you are root, because makepkg
refuses to run as root). The script:

1. generates a new signing key: ed25519, no passphrase, with the user ID
   `AtenIA OS development signing key (DEVELOPMENT ONLY, generated for one
   build, not a release key) <development-signing@atenia.invalid>`. Its GnuPG
   home is a new directory under the container's `$HOME` (`/home/dev`, which
   is part of the container, not a volume and not your checkout), and is
   deleted, after stopping its `gpg-agent`, when the script exits, also when
   it fails. The private key is never exported;
2. writes the public key in the format `pacman-key --populate` reads
   (`atenia.gpg`, `atenia-trusted`, `atenia-revoked`), and packs the checkout
   into `atenia-workspace.tar` (everything except `.git`, `.worktrees`,
   `target`, `out` and `work`, with fixed times and owners);
3. runs `namcap` on every PKGBUILD (an optional one, `llama-cpp-cuda`, only
   when `--with` names it), builds it with `makepkg --sign`, and runs
   `namcap` on every package; an error (`E:`) from namcap stops the build,
   warnings are printed;
4. creates the repository database with `repo-add --verify --sign`, which
   checks the signature of every package first;
5. replaces `out/repo/` and `out/keyring/`. Until then the output of the last
   good build stays as it was.

`SOURCE_DATE_EPOCH` is the commit time of `HEAD` (ADR-0011), as for the ISO.
The signatures and the key are new on every build, so packages are never
bit-for-bit identical between builds, even from the same commit.

## The packages

| PKGBUILD | Packages | What they are |
|---|---|---|
| `arch/atenia/` | `atenia-common`, `atenia-capd`, `atenia-taskd`, `atenia-routerd`, `atenia-routerd-testkit`, `atenia-llm`, `atenia-toolhost`, `atenia-toolhost-testkit`, `atenia-tools`, `atenia-tools-testkit`, `atenia-agent`, `atenia-agent-testkit`, `atenia-taskd-testkit` | The Cargo workspace of the checkout: `prepare()` fetches the crates `Cargo.lock` pins, `build()` builds the workspace (`--release`, `--frozen`), `check()` runs its tests (taskd's integration tests need `dbus-daemon`, so `dbus` is a `checkdepends`). Both leave out the VM test harness `atenia-vmtest` (`tests/vm/harness`), a developer tool that no package ships. One split package per installable crate. The library `atenia-common`, which the daemons link statically, ships what they share: `NOTICE` and the configuration reference. `atenia-capd` ships the capability broker (`/usr/lib/atenia/atenia-capd`), its hardened system unit, its `sysusers.d` user, its D-Bus policy, activation and interface files, its polkit action, the vendor `capd.toml` and [its reference](../docs/reference/capd.md); it depends on `dbus`, and on `polkit` optionally (without it capd refuses every privileged scope), so the build container needs no polkit. `atenia-taskd` ships `/usr/bin/atenia-taskd`, its user unit `/usr/lib/systemd/user/atenia-taskd.service`, the D-Bus activation files of `org.atenia.Tasks1` and `org.atenia.Decisions1` in `/usr/share/dbus-1/services/` and the four interfaces it serves in `/usr/share/dbus-1/interfaces/`; like capd it links the SQLite that rusqlite bundles, and it depends on `atenia-toolhost` for `atenia-sandbox-exec`, under which every task unit starts, and on `atenia-agent`, the program every agent unit runs. `atenia-taskd-testkit` ships only `/usr/lib/atenia/test/atenia-test-agent`, the stand-in agent of the `task-units` VM scenario (crates/atenia-taskd/testkit), built on its own and left out of the workspace commands; only test images install it. `atenia-routerd` ships the model router `/usr/bin/atenia-routerd`, its hardened user unit `/usr/lib/systemd/user/atenia-routerd.service` (in `app.slice`, where capd identifies it), the D-Bus activation file of `org.atenia.Router1` in `/usr/share/dbus-1/services/`, its interface and [its reference](../docs/reference/routerd.md); it runs as the person, so it has no `sysusers.d` user and no `tmpfiles.d` entry, and it depends on `ca-certificates` (HTTPS to providers) and `systemd` (it runs `systemd-creds` for provider keys). `atenia-routerd-testkit` ships `/usr/lib/atenia/test/atenia-test-routerd`, the router with the mock provider as its local model (crates/atenia-routerd/testkit), a drop-in that points `atenia-routerd.service` at it and the mock script and requests of the `routerd` VM scenario, all below test directories; no image installs it, the scenario installs it from the medium's repository. `atenia-routerd` itself cannot run the mock: no setting does that. `atenia-llm` ships the local model ([its reference](../docs/reference/llm.md)): `atenia-llm-helper` (the binary of the `atenia-models` crate), `atenia-llm.service` and `atenia-llm-pull@.service`, its `sysusers.d` user, the polkit rule for downloads, the model catalog and the vendor `llm.toml`. It needs `llama-server`, but names `atenia-llama-server` as an optional dependency: namcap asks a split PKGBUILD to list its packages' dependencies in `makedepends`, and `atenia-llama-server` is built in the same run, so the container cannot install it. The ISO installs `atenia-llama-server`. `atenia-tools` ships the built-in tool servers `atenia-tool-fs`, `atenia-tool-sys` and `atenia-tool-web` in `/usr/lib/atenia/tools/`, their manifests in `/usr/share/atenia/tools/` and [their reference](../docs/reference/tools.md); `atenia-tools-testkit` ships only `/usr/lib/atenia/test/atenia-test-https` and the specs of the `tools` VM scenario, built on its own and left out of the workspace commands; only test images install it. |
| `arch/atenia-keyring/` | `atenia-keyring` | The public key of the build in `/usr/share/pacman/keyrings/`. Its install script runs `pacman-key --populate atenia` on a system that has a pacman keyring, as `archlinux-keyring` does. |
| `arch/atenia-session/` | `atenia-session` | The graphical session (ADR-0008), from `data/session/`: the launcher `/usr/bin/atenia-session` and the Wayland session file `atenia.desktop`; labwc's vendor configuration in `/usr/share/atenia/xdg/labwc/` (the launcher appends that directory to `XDG_CONFIG_DIRS` and runs `labwc --merge-config`); the user units `atenia-session.target` and `atenia-background.service`; the greetd configuration with ReGreet in cage, which logs nobody in automatically, and the `greetd.service` drop-in that selects it. It depends on labwc, Xwayland, greetd, ReGreet, cage, the portals (wlr, gtk), PipeWire, Noto fonts and the Adwaita icons and cursors. Architecture `any`: it is configuration and scripts. See [docs/user/desktop-session.md](../docs/user/desktop-session.md). |
| `arch/llama-cpp/` | `atenia-llama-server`, `atenia-llama-server-vulkan` | llama.cpp's HTTP server, the runtime of `atenia-llm` (ADR-0007), from the release tarball of tag `v1.1.0`, pinned by SHA-256. Only `llama-server` is built, statically linked against llama.cpp and ggml, with no prebuilt or built web UI, no HTTPS client, no `llama-connect` and no subprocess support. `atenia-llama-server` is the CPU build for x86-64-v3 (AVX2, FMA, F16C, BMI2), the default; `atenia-llama-server-vulkan` adds the Vulkan backend, replaces `atenia-llama-server`, and ships the GPU drop-in of `atenia-llm.service`. `check()` runs `llama-server --version` and looks for the pinned commit. The server is installed as `/usr/lib/atenia/llama-server` and the packages do not use Arch's name `llama-cpp`: Arch's `[extra]` has its own `llama-cpp`, and pacman takes a name from the first repository that has it, `[extra]` before `[atenia]`, so the first ISO built with that name shipped Arch's build instead (found by `tests/vm/scenarios/llm.toml`). Arch's `llama-cpp` can be installed next to it without changing what `atenia-llm` runs. |
| `arch/llama-cpp-cuda/` | `atenia-llama-server-cuda` | The same release with the CUDA backend, replacing `atenia-llama-server`. **Optional**: built only with `scripts/dev.sh packages --with llama-cpp-cuda`, because it needs the CUDA toolkit (`cuda`), which the dev container does not install; it has **not been built or run by the project yet**. |

The sources of `atenia` and `atenia-keyring` are generated by the build (the
tarball and the key files), so those PKGBUILDs use `SKIP` as their checksum;
the llama.cpp PKGBUILDs download a release tarball and check its SHA-256. Run through makepkg on their own,
they stop because those sources are missing; build them with
`scripts/dev.sh packages`.

namcap reports one warning for the keyring: `atenia-keyring W: Dependency
included, but may not be needed ('pacman')`. The dependency is on purpose: the
install script runs `pacman-key`, and without it pacman installs the keyring
into a new root before there is a shell to run that script.

For `atenia-capd` it reports four, all expected: `atenia-common`, `dbus` and
`systemd` "may not be needed" (namcap looks only at linked libraries; capd
needs the system bus and systemd to run, and `atenia-common` carries the
`NOTICE` for the binary), and the dynamic loader is an "unused shared
library" (a Rust binary names it). For `atenia-llm` it reports the same kind of four: `atenia-common`,
`ca-certificates` and `systemd` "may not be needed" (the helper reads the CA
store and runs under systemd; namcap sees neither from the binary) and the
dynamic loader. For `atenia-llama-server` and `atenia-llama-server-vulkan` it reports that
`gcc-libs` "may not be needed" and that `libgcc`, `libgomp` and `libstdc++`
are "implicitly satisfied": `gcc-libs` is the package that brings those three
in. The workspace PKGBUILD builds with
`options=(!lto !debug)`: makepkg's LTO flags would make gcc emit GCC IR for
the SQLite that rusqlite bundles, which the Rust linker cannot read, and no
debug package is published.

`atenia-taskd` adds two, both on purpose: `atenia-common` "may not be needed" (taskd links no library from it, but it ships the `NOTICE` the binary is distributed under) and the dynamic loader as an "unused shared library" (it is in every dynamically linked binary's needed list).

The session PKGBUILD declares its dependencies inside
`package_atenia-session()`, not at the top: makepkg checks top-level
`depends=()` on the build machine and stops when they are missing, and the
build container has no desktop. pacman reads them from the package all the
same. For `atenia-session` namcap reports 22 warnings, all expected: each of
its 20 dependencies "may not be needed" (namcap looks only at linked
libraries, and the package has none), and `bash` and `sh` are "referenced
libraries" that are "uninstalled dependencies" (the scripts' interpreters;
`bash` is a dependency, `sh` comes with it).

## The ISO

`scripts/build-iso.sh` refuses to build without `out/repo/` and
`out/keyring/`. It checks that the repository has a signed database, that
every package has a signature, that it holds nothing but repository files,
that nothing is a symbolic link, and that the key file is an armored public
key. Then it:

* makes a keyring for this build only (in the work directory, deleted when
  the build ends): `pacman-key --init`, `--populate archlinux`, and
  `--populate-from out/keyring --populate atenia`. mkarchiso installs every
  package, Arch's and ours, only with a valid signature from it;
* copies the repository into the live system at `/usr/share/atenia-repo`,
  where `/etc/pacman.conf` points (`SigLevel = Required`: the database and
  every package must be signed);
* installs `atenia-common`, `atenia-keyring` and `atenia-taskd` into the live
  system.

At boot, `atenia-pacman-keyring.service` creates the live system's keyring and
runs `pacman-key --populate archlinux` and `--populate atenia`, so pacman on
the live system trusts the medium's key and nothing else of ours.

## Tests

| Command | What it checks |
|---|---|
| `bash tests/packaging/run.sh` | The PKGBUILDs (version, sources, shellcheck, namcap), the install script, and the build path of `build-packages.sh` with fake `makepkg` and `namcap` but real `gpg` and `repo-add`: real signatures, the key destroyed on success and on every failure, the earlier output kept when a build fails, the tarball contents. Part of `scripts/dev.sh check` (the `packaging-tests` gate). |
| `scripts/dev.sh run bash tests/packaging/run.sh --built` | The above, plus `packages.test.sh` on the real `out/repo/`: namcap reports no error, pacman accepts the repository only with valid signatures from the key in `out/keyring/` and refuses a changed database, an untrusted key, and a package signed by another key; the keyring package ships that same key; no private key material anywhere in the output. |
| `scripts/dev.sh run bash tests/iso/run.sh --image` | On the built ISO: the repository and the keyring are on the live system, pacman verifies the repository with the key the medium ships and refuses a changed database, and no private key material is in the live root file system. |
| `scripts/dev.sh vm tests/vm/scenarios/atenia-repo.toml` | On the live system booted in QEMU with UEFI (the harness in [tests/vm/](../tests/vm/README.md)): the key is trusted after boot and has no secret part on the system, the image's `[atenia]` packages were installed with their signatures checked, pacman syncs `[atenia]` and installs from it with the signatures checked, and refuses a changed database and a package signed by a key it does not trust. `scripts/dev.sh vm` with no argument runs it with the other scenarios. |
