# Package signing: development builds today, releases later

AtenIA OS packages are signed, and pacman installs them only with a valid
signature. Today every signature comes from a **development key**. No
release key exists yet. This page says what the development key gives, what
it does not, and how release signing is planned to differ. The plan is not a
decision: the release key questions listed at the end belong to Javier, and
the choice will be an ADR before the first release (T041).

## Development builds (implemented, T008)

`scripts/build-packages.sh` (see [packaging/README.md](../../packaging/README.md)):

* generates a new ed25519 key for every build, with no passphrase and the
  user ID `AtenIA OS development signing key (DEVELOPMENT ONLY, generated for
  one build, not a release key) <development-signing@atenia.invalid>`;
* keeps it in a GnuPG home inside the dev container's own `$HOME`, never in
  the checkout or on a volume, and deletes that home when the build ends,
  also when it fails;
* signs every package and the repository database with it, and exports only
  the public key, into `out/keyring/` and the `atenia-keyring` package.

The ISO built from that repository trusts that one key and no other of ours.
The private key is not in the repository and not in the ISO;
`tests/packaging/packages.test.sh` and `tests/iso/image.test.sh` check both.
No private key is in the Git history either, on any branch, tag or pull
request head, in a file or in a commit or tag message: CI on `main` runs
`tests/security/history-keys.sh` on every push and every night.

What this gives:

* pacman on the live system refuses a database or a package changed after
  the build, and one signed by a key it does not trust;
* since the private key no longer exists, nobody, including whoever built
  the ISO, can sign anything more with it.

pacman does not tie a repository to a key: like any Arch system, the live
system also trusts Arch's packager keys, for `[atenia]` as for `[core]`.

What it does not give:

* **No authenticity.** Anyone can build an ISO with a key of their own. A
  development ISO says nothing about who built it.
* **No updates.** Each build trusts a different key, so packages of one build
  do not install on a system from another, and there is no repository to
  update from.
* **No bit-for-bit rebuilds.** Signatures and keys differ on every build
  (ADR-0011 level 1 at most).

## Release builds (planned, not implemented)

| | Development (today) | Release (plan) |
|---|---|---|
| Key | new for every build, destroyed after it | long-lived release key, kept offline by its holders |
| Where it lives | dev container, for minutes | primary key offline (for example on a hardware token); a signing subkey for releases; a revocation certificate stored apart |
| Who signs | the build script, automatically | a release key holder, in a separate step after CI has built and tested the unsigned packages |
| Public key | generated, in `out/keyring/` | committed to the repository with its fingerprint, and published on a second channel so people can compare |
| `atenia-keyring` | built from the generated key, checksums `SKIP` | built from the committed public keys, with fixed checksums; `atenia-revoked` lists revoked keys and is how a revocation reaches installed systems |
| Expiry | none needed (the private key is gone) | an expiry date, extended by the holders, so a lost key stops being trusted on its own |
| Repository | on the ISO only | also served over HTTPS for updates; the signatures, not the transport, are what pacman trusts |
| ISO | `.sha256` next to it | `.sha256` and a detached signature by the release key (T041) |

Rules that hold either way:

* No private key is ever committed, put in an image, or given to CI as a
  plain secret. A development key is never trusted by a release ISO, and a
  test will check that before the first release.
* The user ID of every key says what it is for.

## Open decisions (for Javier)

* Who holds the release key, and how many holders there are.
* Hardware token or not, and which.
* Whether CI may ever sign (for example with a key held by a hardware security
  module), or only people.
* Key algorithm and expiry period.
* Where the release repository is hosted.
