# Decisions

One document per decision. A decision document exists so that the next person —
or the next agent — can tell whether a constraint still applies, instead of
guessing from the code.

Write one when:

- a new direct dependency enters any `Cargo.toml` (CONTRIBUTING.md §4);
- a measurement settles a question (the squashfs comparison, the `.efi` size
  limit, the YAML library acceptance test);
- the master prompt was silent and you decided yourself. Then also log it in
  [QUESTIONS.md](../QUESTIONS.md) so it can be confirmed or overturned.

## Shape

Filename: `NNNN-short-slug.md`, numbered sequentially.

```markdown
# NNNN — Title

**Date:** YYYY-MM-DD
**Status:** proposed | accepted | superseded by NNNN

## Context
What forced a choice. What was measured, if anything.

## Decision
What was chosen, stated so that it can be checked against the code.

## Alternatives
What else was on the table, and what each would have cost.

## Consequences
What this makes easy, what it makes hard, and what it would cost to reverse.
```

A decision document is not a diary. If the reasoning fits in two sentences,
write two sentences.

## Index

| Document | Decision |
| --- | --- |
| [0001](0001-argon2-parameters.md) | Argon2id for the vault, parameters in the header, hard floor at RFC 9106's second option |
| [0002](0002-efi-size-limit.md) | *(superseded by 0061)* The `.efi` limit is 4 GiB − 1 byte, set by FAT32; measurement task 4.2 cancelled |
| [0003](0003-esp-on-every-pool-disk.md) | An ESP on every disk in the pool, written and deleted all-or-nothing |
| [0007](0007-initial-dependencies.md) | What serde, serde-saphyr, thiserror, indoc, clap and anyhow are for |
| [0008](0008-link-libzstd.md) | libzstd is linked, not rewritten; the container writer stays ours |
| [0009](0009-exec-is-not-an-invocation.md) | `execv` in PID 1 is a handover, not an invocation §3 forbids |
| [0010](0010-the-tree-is-data.md) | The tree a module writes into is data, not a directory: ownership without privilege |
| [0011](0011-rustix-for-the-sandbox.md) | `rustix` for `unshare`, `mount` and `chroot`, so the sandbox keeps `forbid(unsafe_code)` |
| [0004](0004-squashfs-writer.md) | *(superseded by 0005)* `mksquashfs` writes the image; `backhand` rejected on fidelity, correctness and C |
| [0005](0005-own-squashfs-writer.md) | atomos writes squashfs itself; `mksquashfs` becomes a test oracle |
| [0006](0006-zstd-encoder.md) | *(superseded by 0008)* The compressor is zstd, written in Rust, under measured bounds |
| [0012](0012-the-vault-format.md) | The vault is one text file with two keys and the entry names in the clear *(its version and last line superseded by 0019)* |
| [0013](0013-generated-key-material.md) | A build delivers an image *and* the operator's key material, reusing what it is given |
| [0014](0014-minijinja-for-templates.md) | MiniJinja renders templates, in a crate that can reach no process and no file *(the engine superseded by 0030)* |
| [0015](0015-coarse-driver-categories.md) | Five coarse driver categories, opt-in, all from official Debian, nouveau for NVIDIA |
| [0016](0016-the-resolution-phase.md) | Variables are a block of the central schema, resolved once before anything is parsed *(the name-only tag superseded by 0017)* |
| [0017](0017-the-whole-template-language.md) | The configuration is rendered with the whole template language; a variable holds any YAML value; output is text unless it prints as a number *(the errors bullet superseded by 0018)* |
| [0018](0018-what-a-template-error-says.md) | A template error says the file, line, column and the name nobody set, the same in every build, and nothing of the file's text |
| [0019](0019-the-vault-sealed-whole.md) | The vault ends with a seal over every line above it; a line changed, added, taken away or put back stops it opening |
| [0020](0020-jemalloc.md) | `atomos` allocates through jemalloc, which gives back what a build has freed: the peak halved in 2026-10, about 7 % lower today; Debian's, linked dynamically, since 0039 |
| [0021](0021-a-value-is-one-value.md) | Every value a configuration prints is one YAML value, placed where the configuration's own parser (`granit-parser`) says it lands and read again to prove it, and at most 100,000 of them; no way around it |
| [0022](0022-the-order-is-worked-out.md) | The order steps run in is worked out from what each declares it reads and writes, checked when it runs; the expensive first, contradictions an abort |
| [0023](0023-the-command-line-shows-and-says.md) | The command line completes in bash, zsh, fish, elvish and PowerShell: `clap_complete` *(its progress and its levels superseded by 0028; Nushell's dropped, Q-205)* |
| [0024](0024-a-verifier-of-our-own.md) | Debian's signed release files are checked by a narrow OpenPGP verifier of our own on `ring`, held to `sqv` and `gpgv` and fuzzed; no new crate, no exception |
| [0025](0025-each-package-checksummed-and-an-sbom.md) | Each package's checksum from the archive's signed index, read once per change of it; an SPDX 2.3 bill of materials beside every image *(its format superseded by 0046)*; xz unpacked by Debian's liblzma since 0039 |
| [0026](0026-the-accounts-debian-makes.md) | The accounts Debian makes — base-passwd's with ids, the ones packages create by name — carried in atomos and written from the archive by a script, never read off the build machine |
| [0027](0027-every-disk-from-one-layout.md) | Every disk format — qcow2, vmdk, vhd, raw — written from one layout by writers of our own, each on a thread of its own, named after one stem *(its `live_installer` dropped by Q-324; the installer an atomos system of its own, 0063)* |
| [0028](0028-one-way-of-speaking.md) | Every tool shows its route, one line per step with a check mark when done, and a framed summary through `atomos-output`; asks through `atomos-tui`; one `--verbose`, one `--yes` |
| [0029](0029-a-btrfs-writer-of-our-own.md) | *(superseded by 0054)* A virtual machine's pools are written by a btrfs writer of our own: the state `mkfs.btrfs --rootdir` leaves, held to it line for line and byte for byte but for what the configuration decides |
| [0030](0030-the-template-engine-is-ours.md) | The template engine is atomos's own, `atomos-jinja`: MiniJinja 2.24.0 taken over, cut to what atomos renders with, every fault a template reaches mended, held to Jinja2 by 11,344 recorded cases |
| [0031](0031-the-vault-opened-at-boot.md) | The image carries the vault file whole, and `atomos-keyring`, root and confined, opens it at boot the one way its unit names — the passphrase through systemd's password agents, or the hypervisor's credential — and a vault that does not open halts the machine *(its `passphrase` and `hypervisor` ways superseded by 0063: the TPM alone)* |
| [0032](0032-networkmanager-asks-the-keyring.md) | NetworkManager asks `atomos-keyring` for the secrets its profiles leave to an agent, over D-Bus; a table beside the profiles says which vault entry each is, by the profile's uuid, and the keyring answers NetworkManager alone *(its `zbus` and §15.8 superseded by 0041)* |
| [0033](0033-the-runtime-vault.md) | A machine's runtime vault is the vault's file with its first line saying so, its master key wrapped with HKDF-SHA256 of the build-time vault's (OpenSSL's since 0040), so a rebuild from the same vault file opens it |
| [0034](0034-apt-reaches-no-network.md) | apt reaches no network: the build puts the indexes it verified where apt reads them, fetches each package apt names for it — held to the verified index's hash — and the sandbox has a network of its own with nothing in it; each host is looked up once per HTTP client *(its apt path superseded by 0055)* |
| [0035](0035-x25519-dalek.md) | WireGuard's keys were made with `x25519-dalek` — superseded by 0040: OpenSSL's X25519, clamped as `wg genkey` clamps |
| [0036](0036-rcgen.md) | The internal CA's certificates were written by `rcgen` — superseded by 0040: OpenSSL's X.509, P-384 with SHA-384 |
| [0037](0037-authenticode.md) | The UKI is signed for Secure Boot by atomos itself: the ranges and the certificate table in `atomos-image`, the Authenticode `SignedData` in `atomos-engine` with `ring`, `yasna` and `pem` — no signing time, held to `sbverify` and to OVMF enforcing Secure Boot |
| [0038](0038-the-dyndns-program.md) | `atomos-dyndns` keeps a domain by dyndns2 over HTTPS or by an RFC 2136 update signed with TSIG written here and held to `nsupdate`; the kernel says when the address changes (`rustix`) *(its HMAC, randomness and base64 superseded by 0040: OpenSSL's; its TLS waits for Q-237)* |
| [0039](0039-linked-against-debian.md) | Every program links Debian's libraries, dynamically: libzstd, liblzma, zlib, jemalloc, OpenSSL, libdbus and the C library itself, found by `pkg-config`; `atomos-init`'s initramfs carries the image's loader and C library *(the host command line superseded by 0045, and restored by 0069)* |
| [0040](0040-openssl-everywhere.md) | OpenSSL, Debian's, is the one cryptography library: hashes, keys, signatures, certificates, TLS, the vault's derivation; structures around them stay ours, held to the standard tools |
| [0041](0041-libdbus.md) | The keyring speaks D-Bus through Debian's libdbus (`dbus`), synchronous, on one thread, its dispatch a few lines of our own; `zbus` and §15.8's exception go |
| [0042](0042-the-warnings-catalogue.md) | Every warning is an entry of one catalogue: an identifier, a category, a page under `docs/warnings/`; said as `warning[<id>]`, all together at the end; acknowledged in the configuration only with a reason, and only what the configuration decides |
| [0043](0043-runtime-signing-keys.md) | A runtime's release is trusted by its project's signing key, whose file and fingerprint atomos carries -- Bun's "Robobun", Ed25519 -- verified by atomos's own OpenPGP reading and pinned in the lock file; a key change stops the build (Q-168) *(withdrawn with the apps module, F12)* |
| [0044](0044-one-debian-trixie.md) | One atomos version builds on exactly one Debian: trixie, by its name in one place; another Debian is refused naming both; every build says so from 180 days before trixie's security support is handed over to LTS (2028-08-09) and before LTS ends (2030-06-30) *(its base image, `debian:trixie-slim`, superseded by 0055)* |
| [0045](0045-a-static-cli-and-image-programs-built-on-trixie.md) | The host `atomos` is static for musl, OpenSSL and the other libraries vendored; the image programs and Kanidm stay dynamic on Debian 13, always built in a clean trixie chroot, shipped prebuilt; `cargo xtask dist` releases *(the host command line and its release superseded by 0069: glibc, Debian's libraries, a `.deb`)* |
| [0046](0046-cyclonedx-only.md) | CycloneDX is the only bill-of-materials format: images, atomos, container images, the scan with VEX; SPDX dropped |
| [0047](0047-k3s-and-the-cluster-stack.md) | One tool per job in a cluster: k3s, Traefik, cert-manager, Rook/Ceph, CloudNativePG, KubeVirt, keepalived, Kea, Unbound, chrony, NUT, the OpenTelemetry Collector, VictoriaMetrics/Logs, Grafana; Podman, dnsmasq and Caddy removed |
| [0048](0048-kanidm.md) | *(superseded by Q-346, Q-347)* Kanidm is the one identity: stable, built from source on trixie, two servers, OIDC for every application; the project CA stays the root |
| [0049](0049-modules-as-webassembly-components.md) | Modules are WebAssembly components against a versioned WIT interface, run by wasmtime; one SDK for built-in and third-party modules |
| [0050](0050-owners-as-data.md) | *(superseded by 0055)* A build keeps owners as data: one id mapped, seccomp user notification answers for root, no `newuidmap`; exception 4 withdrawn |
| [0051](0051-every-step-has-a-time-limit.md) | Every step of a build has a time limit, its own: a type, no default, an hour or more only with its reason, enforced by a watchdog that names step, module, package and script |
| [0052](0052-tempfile.md) | A test's directory is a `tempfile::TempDir`, under `CARGO_TARGET_TMPDIR` in an integration test, removed when it is dropped; `tempfile` a development dependency only, `std::env::temp_dir` refused by clippy |
| [0053](0053-hex.md) | Bytes become hexadecimal, and hexadecimal bytes, through the `hex` crate on both sides of §5: `encode`, `encode_upper` for a fingerprint, `decode_to_slice`; a byte as `{:02x}` alone refused by the contract stage |
| [0054](0054-zfs-the-one-filesystem.md) | ZFS is the one filesystem, Btrfs goes: upstream OpenZFS, its version chosen and pinned by each atomos release, built against Debian's kernel in the build sandbox and signed under the operator's keys -- §12c's named exception; patch releases with atomos updates, a new series and new pool features only by a migration; Debian's kernel updates go through at once (0 of 85 kernels in two releases ever lagged); native encryption; pools created on the machine at its first start *(the early key's passphrase and hypervisor ways amended by 0063: the TPM alone)* |
| [0055](0055-packages-extracted-and-installed-by-dpkg.md) | atomos's own extractor fetches, verifies, caches and lays out the packages, the base included, from a pinned lock list checked daily for security updates; dpkg installs them for real in a user namespace of subordinate ids; a build takes its own copy from the global cache, never a hard link; the owners emulation goes, §15's exception 4 returns |
| [0056](0056-the-build-sandbox-a-central-facility.md) | The build sandbox is a central facility any module hands build-time work to: recipes from verified sources, no network, no keys, declared outputs; a project cache and a global one, keyed by content; container images built in the same build |
| [0057](0057-the-administrators-trust-model.md) | An administrator is listed with their public key in the project's configuration and signs with a personal key under a passphrase, FIDO2 optional; signed commits and publishes; the vault encrypted per administrator, every administrator reading every secret; two planes with no connection, Identity never deciding who is an administrator; the Management Server an explicit role hosting the project's repository; devices verify signatures by a chain of trust with one recovery key; keys expire after a year; a scoped machine key signs automatic security updates |
| [0058](0058-the-backup-role.md) | Backup is a role: a hub per site, synchronous within a site, pulled copies across sites, ciphertext alone, one history; maintained with or without a Management Server; databases at application level, ZFS by send, Ceph by snapshots, one catalogue and one `atomos restore`; a restore test before every publish; an immutable external copy recommended; a declared standby site, switched by majority from three sites and by command with two |
| [0059](0059-the-test-strategy.md) | Three stages: commit (no compiling, under three minutes), feature end (everything the block changed, 100 % coverage, no VMs), release (continuously on the test laptop, everything, one to two days); fuzzing and mutation on the server alone, around the clock; development, QA and the release agent |
| [0060](0060-the-administrators-keys.md) | An administrator's key is Ed25519 in OpenSSL's encrypted PKCS#8 (scrypt, AES-256-CBC), which OpenSSH and Git read; admissions and commits signed as `ssh-keygen -Y` signs; the project's vault one key wrapped to each administrator's key as age's `ssh-ed25519` recipient, a passphrase vault moved by `vault move` to a list vouched for by fingerprint |
| [0061](0061-the-system-on-partitions-of-its-own.md) | The system image leaves the UKI for A/B partitions of its own, read through dm-verity with its parity, the root hash on the signed command line; every boot disk ESP 1 GiB, two slots of 8 GiB with 256 MiB of verity each, the pools; fixed sizes, an image too large refused; a disk shared with another system keeps its ESP and gives up only free space or atomos's own *(amended by 0063: no machine without a slot, every boot disk at least 20 GB)* |
| [0062](0062-an-ovmf-variable-store-of-our-own.md) | OVMF's variable store read and written by `atomos-qemu`, the db certificate enrolled by writing PK, KEK and db with noughts for time stamps; `atomos test` starts every machine on OVMF built for Secure Boot, on Q35 -- a machine whose keys hold no db key refused -- the test image and the prober signed with a key of the run's own, never the db key |
| [0063](0063-one-machine-type.md) | One machine type: an x86-64 PC booting by UEFI from one or more disks, TPM 2.0 and Secure Boot under the project's keys always; the `vm` target the same PC with a vTPM; the vault opened by the TPM, the passphrase only the recovery path; no network boot, no PXE, no unsigned build, no live medium; every special path for other machine kinds removed |
| [0064](0064-the-package-free-image.md) | A finished image carries no package tooling: after the inventory, a stage of the build takes out apt, dpkg and its database, debconf, ucf, adduser and the Perl only they need, by each package's own list and Debian's semantics, refusing what only a script could set right; keeps the whole where a package needs it, with a notice; the image's packages listed at `/usr/lib/atomos/packages`, which the claims ask; the keymap compiled once, at build time |
| [0065](0065-the-signed-pcr-policy.md) | Every shipped UKI carries a signed PCR policy: `.pcrpkey` and `.pcrsig`, PCR 11 as systemd 257's stub measures the image worked out here, signed for one moment, before `sysinit` -- every unit that opens a secret ordered before `sysinit.target` -- with the machine's own RSA-2048 `pcr-policy.key`, made by `atomos init` and never by a build unasked; secrets sealed to it and to PCR 7 and PCR 12 by their values; handed to systemd by `atomos-init`; a test image carries none; held to `systemd-measure` and a software TPM; no rollback binding until M9.19, an accepted gap (Q-383) |
| [0066](0066-post-quantum-key-exchange.md) | Key exchange post-quantum: every client offers `*X25519MLKEM768:*X25519:secp384r1:secp256r1`, said in one constant -- the scripts and the prober's tools included, chrony's NTS client and Chromium named exceptions -- and TLS 1.2 by ECDHE alone; every server atomos configures agrees the hybrid where its software can, its tuple alone first, and its claim holds the group read from its hello, which never decides whether a handshake was agreed -- PostgreSQL 17 (P-384) and chrony's GnuTLS 3.8.9 (X25519) held to theirs until Debian 14; Ed25519 the one signature standard, three exceptions: Secure Boot's RSA-2048, a browser's P-256, a TPM's own *(signature half superseded by the cryptography standard, recorded with 0074: the composite ML-DSA-87 + ECDSA P-384 signature, Secure Boot RSA-4096, the CA and browsers P-384)* |
| [0068](0068-every-program-names-its-commit.md) | Every program names its exact version and commit -- `<program> <version> (<commit>[-dirty] <YYYY-MM-DD>)` or `(unknown)`, through `atomos-version` -- read by its build script through gitoxide without running Git (`atomos-revision`), no object taken on its word, only from a repository this user owns on the crate's own file system, every line it says to Cargo free of control characters, and files watched alone, never a directory; gitoxide's sha1dc and zlib-rs a build script's alone; a commit stated by `ATOMOS_COMMIT` held to the repository, `-dirty` where `git status` would see anything; a release held to `ci/release-identity.ere`; `--from-record` refuses a record of another or an unknown commit |
| [0069](0069-a-debian-package-for-debian-13.md) | musl dropped: the command line built for glibc against Debian 13's libraries, jemalloc Debian's `libjemalloc2`; until 1.0 Debian 13 amd64 alone supported and tested; a release is `atomos_<version>_amd64.deb`, made by cargo-deb 3.8.0, installed with `apt install`, depending on what the command line's ELF names, the image programs beside it in `/usr/lib/atomos`, manual pages from the parser (`clap_mangen`), a DEP-5 copyright file from the lock; reproducible, lintian-clean, checked by the release tier's `package` stage; signed as every release is |
| [0070](0070-the-manual-built-by-mdbook-as-a-library.md) | The manual built by mdBook 0.5 linked as a library into `atomos-xtask`, `cargo xtask manual build \| check \| vocabulary`; no external preprocessor or renderer; front matter, page shapes, unresolved directives and generated pages in atomos's own preprocessor; links, anchors and every load of the pages and their style sheets followed with html5ever, a third-party request a fault; the build the same to the byte and the mode from two copies of the sources; a destination emptied only where it is the build's own; one generator of the manual pages, `atomos __manual`; MPL-2.0 and CC-BY-4.0 scoped to the tool pending Q-407, every excepted crate fenced in by `bans` |
| [0071](0071-the-command-reference-from-the-grammar.md) | The grammar in `atomos-cli`'s library, `atomos_cli::command()`, its commands for people with every operand shown `atomos_cli::documented()`; a page of the manual for each by the task runner, a manual page for each by `clap_mangen` and `roff` through `atomos __manual`, dated by the day of the program's commit; every command, argument and option named in both, checked |
| [0072](0072-snapbox-for-the-manuals-transcripts.md) | The manual's examples run or read by `atomos-cli`'s tests through one reader of a page (pulldown-cmark as mdBook reads it), each transcript by `snapbox` in a project made as its reader makes it (`atomos init`, then the listing), status and output held, trycmd's format; `trycmd` refused for its unmaintained `humantime` (RUSTSEC-2026-0542); a block that boots marked for stage 3, and stage 3 follows every such page as written |
| [0073](0073-vale-for-the-manuals-prose.md) | Vale 3.31.0's release binary pinned by SHA-256 (Debian has none, and its Go 1.24 builds none newer than 3.12), the Google style vendored and adapted to British English, one terminology file generating the vocabulary and the glossary; every warning fails stage 1 |
| [0074](0074-the-cryptography-crate.md) | One crate chooses cryptography: `atomos-cryptography` holds the standard as data (`policy`) and every digest, randomness, secret, seal, password and key derivation, MAC, base64 and TLS client of atomos's own, moved in byte for byte from the vault, the engine and `atomos-https`, its parameters typed values of the policy that the modules read; what still names cryptography elsewhere is a row of `ci/cryptography-dependents.tsv` with the plan item or standing exception that ends it, held by the contract stage on what Cargo resolved for both locks, every cryptography crate a row of `ci/cryptography-crates.tsv`; the TLS checker's handshake at security level nought the test daemon's alone; 0066's signature half superseded by the composite signature |
