# Open questions

A log, not a rulebook. Anyone who hits something while building that is
missing, unclear, or contradictory records it here and carries on elsewhere —
nobody waits for an answer.

Numbers are sequential and never reused. **Answered questions are removed from
the body** once their decision lives somewhere durable; the index below keeps
the number meaningful, because code comments and documents refer to them.

---

## Settled

| | Decision, and where it now lives |
| --- | --- |
| Q-001 | The repository is English, without exception — CONTRIBUTING §1 |
| Q-002 | `docs/decisions/`, and no German-language exemption anywhere — §1 |
| Q-003 | `afl.rs` on stable plus `proptest`; `cargo-fuzz` needs nightly — §7 |
| Q-004 | `atomos-init` carries `deny(unsafe_code)` and one guarded `allow`, because `forbid` cannot be lifted from inside a crate — §3 |
| Q-005 | No hosted CI; one staged script, `ci/run-all.sh` — §10 |
| Q-006 | Not byte-identity with `mksquashfs`, but deterministic, round-trip exact and structurally congruent — [decision 0005](decisions/0005-own-squashfs-writer.md) |
| Q-007 | Superseded by the §3 reversal: libzstd is linked — [decision 0008](decisions/0008-link-libzstd.md) |
| Q-008 | `cargo-machete` with `--with-metadata` — §10 |
| Q-009 | Expectation derivation lives in `atomos-config`, beside the schema — §5 unchanged |
| Q-010 | Module parameters are typed in the schema, with the module list generated |
| Q-011 | An `ssh:` block naming its users; the key source declared, never inferred |
| Q-012 | The sandbox may invoke `newuidmap` and `newgidmap`, and nothing else — §15.4 |
| Q-013 | The check step has three parts — syntax, coherence, inputs — and no way to skip the third — master prompt section 24 |
| Q-014 | Vault unlocking is chosen per image: password or TPM sealed to the boot PCRs — master prompt section 20 |
| Q-015 | `atomos-agent` is the thirteenth crate — §5 |
| Q-016 | The encrypted vault travels with a network-booted image; only the runtime half is absent, and writing to it there fails loudly |
| Q-017 | WireGuard joins a network, never creates one — a VPN network is declared under `networks` like any other and referenced here. The general rule is the home zone, §11c |
| Q-018 | A global exposure block names the exposed services; `reachable_from` stays internal and a public network in it is a contradiction. A public certificate under "WireGuard only" is **not** one: atomos holds the challenge port open itself, §11d |
| Q-019 | `atomos-dyndns`, a crate and a service of its own, so the agent stays a socket process with no outbound requests. It reaches the vault for its own secret and no other — §5 |
| Q-020 | Unprivileged is possible, [measured](measurements/0003-unprivileged-boot-harness.md). virtio-serial reaches the guest, though the harness as built reads the guest's serial port from a file (`-serial file:`) and needs nothing more; an unreachable `/dev/kvm` is an honest skip |
| Q-021 | Two images from one build and one source: the shipped one and a test image identical but for the test fitting. The drift is accepted and kept minimal |
| Q-022 | The test stages follow the level hierarchy — `mechanism` for L1–L2, `effect` for L3–L4 — not cargo's target kinds. §10 |
| Q-023 | ACLs are never used. The packer keeps refusing and never drops anything quietly; the journal case is solved on the target system so that no ACL arises in the first place |
| Q-024 | 128 KiB, from the principle: compressed once, decompressed countless times, so reading wins. [Measured](measurements/0005-block-size.md): it costs 5.7 % of the image and buys half the decompression per random read |
| Q-025 | Measure against `mksquashfs`, baseline 7.0 s and 1.07 GiB, with the writer deliberately built to exploit caching and layer structure. If it loses and nothing is left to win, a conscious §3 exception for build time only |
| Q-026 | `atomos-testkit` owns every acceptance test and may depend on what it boots. §5 |
| Q-027 | All three confirmed: `execv` as a handover, a multi-line `SAFETY` block, `unsafe_code` at each crate root |
| Q-028 | Built: every compressed block is kept by the hash of what it holds, so a warm build finds what it packed last time — 5.2 s to 1.9 s for the example, byte-identical ([measurement 0013](measurements/0013-packing-the-image.md)). Measured before: [0004](measurements/0004-squashfs-writer-against-mksquashfs.md) against `mksquashfs` and [0005](measurements/0005-block-size.md) for the block size. What is left is the package step's own numbers, which the apt module unblocks |
| Q-029 | The memory approach stays, and its ceiling is measured: 262 MiB for a 75 MiB tree |
| Q-030 | `MemoryDenyWriteExecute` into the baseline with a named §15 exception for the JIT runtimes; `PrivateDevices` out of it, replaced by a positive `devices:` grant — §12, §15.6 |
| Q-031 | Option A: the package module may invoke `apt` and `dpkg`, under four conditions that are also its own contract — §3, §15.5. No lockfile, no snapshot pinning; packages are the named permanent exception to byte identity — §13 |
| Q-032 | Confirmed: the tree a module writes into is data — [decision 0010](decisions/0010-the-tree-is-data.md) |
| Q-033 | The store is bounded by size, least-recently-used first, with the ceiling a number in the tool; the btrfs backend is dropped — §5, §13 |
| Q-035 | Neither a guess nor a default: the operator names the upstream resolvers, two of them, in a `dns` block — it is their network and their contract. The check step refuses one, and whether a resolver answers is a note from the build machine and a claim on the target |
| Q-040 | The epoch is computed, never maintained, and §13 now says so. Three pipeline checks that had never run were repaired at the same time |
| Q-044 | Built: the package module compares what came back out of the sandbox against what earlier steps wrote, and a package replacing one of our files fails the build naming the file, the module and the package run. The expected replacements are declared in the module that wrote the file — §12 |
| Q-045 | `console-setup`, because it is the path the distribution takes and a great deal of other software is built on it — which is also the package discipline's justification. The live claim asks the console what keymap it is holding and compares it with what the layout compiles to |
| Q-046 | Required: an internal network always declares a VLAN id, because the id belongs to the network rather than to one machine's wiring. External networks may, and with PPPoE usually must. One native untagged network per port, any number tagged on top — §11c |
| Q-047 | A `pppoe:` block beside the address, with `username`, a `vault:` `password` and an optional `authentication`; absent means negotiate. The check step refuses either half without the other |
| Q-041 | The kernel comes out of the root filesystem — nothing on a UKI machine reads `/boot/vmlinuz` and the image is unpacked into RAM. The modules all stay: hardware changes and a disk can move to another machine |
| Q-042 | Separate files beside the binary, found by `atomos build` and never through a shell. `include_bytes!` is a comfort for later, not a must, and nobody is forced to install a musl target to compile this |
| Q-043 | No D-Bus. The timezone is asked of the C library — the time twice, once with the zone named — and the keyboard's live claim waits for something that applies a keymap (Q-045) |
| Q-036 | Both spellings: unit-less counts packets, a byte unit counts bytes. And the general rule — every service is rate limited, per client, high, and on without anybody switching it on — §12 |
| Q-037 | nftables may be installed as a test oracle. `nft --check -f` runs from the `mechanism` stage in a network namespace of its own, and the general rule that generated configuration is validated by the tool that reads it is §7 |
| Q-034 | Hardware assignment always comes from outside the YAML: with PXE the MAC is known at build time and the profile is complete; with the installer the build writes everything but the binding and the installer fills that line. The same shape for storage and for firewall rules |
| Q-038 | Closed in all three holes. The VLAN parent follows from Q-046's port rule — one native untagged network per port, any number tagged on top — and the fixed-trunk convention recommended here is **overruled**. The credentials are the `pppoe:` block of Q-047. The WLAN passphrase comes from the runtime vault at boot — [the first boot](planning/the-first-boot.md) |
| Q-039 | Both halves. `keys: generate` is built: a build delivers the image *and* the operator's material, in one output directory, reusing what it finds — [decision 0013](decisions/0013-generated-key-material.md). The `--private-key <path>` recommended here falls away with it. Host keys go into the **runtime vault** on first boot rather than onto the data partition, `sshd` starts only after the vault is open, and a network-booted machine has a defined fallback — [the first boot](planning/the-first-boot.md) |
| Q-048 | The third kind of build output: the build returns the image and the material, the CLI writes both. `keys: generate` is the second named exception to §13's byte identity, and existing material is reused so that an update keeps the machine's identity — §13, [decision 0013](decisions/0013-generated-key-material.md) |
| Q-049 | Confirmed as proposed: on a network-booted machine the host keys are ephemeral, made by the distribution's own unit at every boot, and the machine says so every time. Reachability before consistency — a recovery image that refuses SSH is one nobody can reach, and a key baked in at build time would be shared by every machine, which is worse than one that changes — [the first boot](planning/the-first-boot.md) |
| Q-050 | As built: `--keys <dir>`, defaulting to `<configuration>.keys/` beside the configuration like the vault, never beside the image — so that an `--output` elsewhere cannot quietly start a new identity. `--output` stays the image file; image and material stay apart — [the CLI](cli.md) |
| Q-051 | Replacement text released: the `contract` stage fails when a module answers `cache_epoch` with anything but the computed table, and the build script fails the build if it cannot read a module's source. The hand-raised epoch and its `CACHE_EPOCH-UNCHANGED` justification are gone — §13 |
| Q-052 | `NetworkManager` stays — WLAN and PPPoE were the reason and remain it. The **installer writes the binding as a keyfile of its own** that NetworkManager loads beside the ones in the image: nothing is patched, and no unit regenerates anything at each boot. Written once, because changed wiring is a deliberate act — an installation or a reconfiguration. A live boot has no installer and is therefore allowed to have no binding. PXE always has a fixed configuration written at build time: the same pure function, run earlier. The oracle is `nmcli --offline connection modify` — [the network phase](planning/the-network-phase.md) |
| Q-053 | Both, derived rather than configured: a machine with a provider network gets `nameserver 127.0.0.1` and a dnsmasq that also listens on the loopback; a consumer-only machine gets `NetworkManager`'s own management with `dns=default`. The claim in each case is a real name resolution on the running machine |
| Q-054 | Two new crates, not one: `atomos-settings` for the shared format — parser, writer, version — because it is a contract between sides that do not know each other and two parsers would drift, and `atomos-installer` for the tool with its terminal interface, which only uses it. §5 names both |
| Q-055 | Keep the effect, take the decision: this project writes its own exclusion file, Docker's go, and the reason is in ours so that the next base image cannot change it behind us. All of Docker's principles are kept — no fsync, the cache deleted, no translations — because they are right for a sandbox that is thrown away. **One exception: manual pages and documentation stay in the image**, because an atomos machine is one where `man nft` works for somebody at the console at three in the morning |
| Q-056 | Released: the SSH key pair with `ssh-keygen -y` as its oracle, and the `NetworkManager` keyfile with `nmcli --offline connection modify` in a round trip — §7 |
| Q-057 | The **drop-in is the pattern**: a package's own file is never touched and behaviour is changed beside it, which is configuration in §12a's sense. Nothing a package ships is deleted — `sftp-server` stays and SFTP is always on, the option to turn it off falls away with the deletion, and the two cron scripts are **neutralised** by an apt configuration of ours that sets every `APT::Periodic` key to zero. Disabling a timer stays configuration — §12a |
| Q-058 | A service user is declared under `users` with a marker and referenced by `services.user`, which gets its field for it. The general principle is §11c in both directions: a thing comes into being in one block, and any block may refer to it by name — §11c, §12b, [the schema](schema/README.md) |
| Q-059 | The settings become an input to the expectation set, so the name claim exists exactly when the name does. That brings `atomos build --settings` with it and opens the door for the installer's binding claims. A build with no settings file produces a machine with no `/etc/hostname` — `localhost` until the first boot — and no name claim. **Not built yet:** neither the settings as an input to the expectations nor `build --settings` exists; `atomos machine check` reads a settings file and nothing more |
| Q-060 | `atomos-settings` gets both: the declarations as a second file and the pure function that turns declarations plus bindings into keyfiles. It still depends on nothing, which is the consistent continuation of Q-054. The oracle stays `nmcli --offline connection modify` |
| Q-062 | Answered: a command that fills a variable runs **on the build machine**, never on the target, with every §15.7 condition but the sandbox — explicit argv, no shell, no `PATH` lookup, a fixed environment, the working directory overridable by the configuration, and the command in the build log. Variables live in the **central schema** as a top-level block and may be used anywhere in the file; the template module is one consumer of them. And the principle that follows: everything is resolved once at the start, then only executed — §14b, §15.7 |
| Q-063 | Answered: the data partition is **both** — buildable with or without, stateless and minimal when without, and several data partitions where asked for, with the disk size following from them rather than from a number in the tool. The kernel modules **all stay**: no module optimisation, no `depmod`, and no new class of boot failure for thirty megabytes — §12c |
| Q-064 | Module loading is **no longer locked**: hot-plug has to work, and a device that silently does nothing is not acceptable. Replaced by signed modules only (`lockdown=integrity`, `module.sig_enforce=1`) and a blocklist — protocols beyond TCP/UDP/ICMP, FireWire, the old filesystems, `vivid`; `squashfs` and Thunderbolt stay. Documented loudly as a guarantee given up — §12 |
| Q-065 | nouveau stays the open default; the hard block on `nvidia-driver` is gone, and NVIDIA's own driver from official Debian is to be offered as a deliberate choice — what stands in the way is Q-072 |
| Q-066 | The video path as built, the four diagnostics stay, and **no hard binding to the X server**: the display server is the operator's decision — §12c. The Xorg video drivers went with it, because they depend on the X server |
| Q-067 | The regulatory domain is derived from timezone and locale, with `system.country` as the optional override; the claim is what the kernel answers; the wifi backend stays as it is — [the schema](schema/README.md) |
| Q-068 | Both microcode packages on every image, loaded early from the UKI, with a claim reading the revision; `firmware-linux-nonfree` and `firmware-misc-nonfree` on every real machine and not on a VM; SOF stays with audio — §12c |
| Q-069 | The map with one of three keys and the phase in the engine stay; the name-only tag is overturned: the whole template language, values of any shape, arithmetic on detected numbers — [decision 0017](decisions/0017-the-whole-template-language.md) |
| Q-070 | One partition per pool in declaration order, the ESP a fixed size (since grown with the UKI — Q-097), the disk the sum, a size without a unit refused — and the sizes **at the level of the VM image**, not on the pool. The installer refuses disks that are too small — [the VM target](planning/the-vm-target.md), [the installer](planning/the-installer.md) |
| Q-071 | Derived: a VM with a data partition remembers its first boot, one without repeats it — and every derived decision is printed when a machine is built — §6a, §14a |
| Q-072 | **nouveau only.** NVIDIA's proprietary driver is neither built nor offered — DKMS on the machine, a signing key and per-machine firmware enrolment are not worth it. This withdraws Q-065's intention; the hard block on `nvidia-driver` stays gone |
| Q-073 | `parse: yaml` on a variable, beside `command` or `file`: the output is read as YAML (JSON included) with the parser the project already has, in the resolution phase — [the schema](schema/README.md) |
| Q-074 | The protocol rule is not literal: CAN, ATM, 802.15.4 with 6lowpan, NFC, Phonet, L2TP and `qrtr` stay loadable, because each is also hardware. The further exotic filesystems — `adfs` to `ufs` — are blocked |
| Q-075 | Confirmed as built: `vm.pools`, a fixed 1 GiB ESP (now at least 1 GiB and larger when the UKI needs it — Q-097), a 128 MiB floor per pool, one disk per pool with `enforce_integrity: false`, only `qcow2` for a VM, the console on `tty0` and `ttyS0` — [the VM target](planning/the-vm-target.md) |
| Q-076 | The folded base image is kept — in the **step store**, not the blob store, checked against a hash atomos records. It is atomos's own derived output, so a step result's trust level; somebody rewriting tree and hash together is already on the machine — [the base image](build/base-image.md) |
| Q-077 | **A sandbox per build**, and a lock only around a package step's apt run: different configurations must build at once on one machine; the downloads (base image, packages) stay shared, the working area does not. What a crashed build leaves behind is cleared — [the sandbox](build/sandbox.md) |
| Q-078 | The manifest's digest goes into the **store's address**, not the plan's key: a layer is only served on the base it was made on, and `validate --plan` stays offline and unchanged — [the cache](build/cache.md) |
| Q-079 | The state of Debian's archive — a digest over the `SHA256:` lines of the `Packages` indexes in the signed `InRelease` files — decides whether a package step can be served from the cache; apt decides everything once it runs — §13 |
| Q-080 | Every step result carries a hash noted when it was kept, not only the base tree — §13 |
| Q-081 | The acceptance tests share the downloads under `target/` and keep the step store empty: every step still runs |
| Q-082 | The chain stays: a security update re-runs the first package step and everything after it. The archive's state goes into the store's address from the first package-installing step on; which modules install packages is computed at compile time; the digest is over the `Packages` lines, not the whole `InRelease`; the signature is always checked (§13); an archive that cannot be asked means building from the cache and saying so loudly, in the report and the manifest |
| Q-061 | The mount unit is enabled with a **short device timeout** — loud and fast — because a missing pool is a broken machine and should look like one; the acceptance test gets a named entry that falls away when the installer creates a pool. Mechanism as described: the pool's label is its name, `btrfs-progs` in the image, one mount unit per subvolume with a path escaper. And the precision that goes with it: only targets that *need* configuration fail visibly, while PXE and the VM target are deliberately unconfigured and boot through — §14a |

---


## Q-083 — rPGP does not pass the pipeline; which verifier?

| Field | Content |
| --- | --- |
| **Date** | 2026-10-04 |
| **Area** | §4, §10 (`cargo deny`), §13 (a signature is always checked); Q-079 |
| **Status** | open — **blocks** the last part of Q-079: without a verifier, no state of the archive may be used |

Q-082's answer released rPGP (`pgp`) for checking `InRelease`. Added on a branch
of the working tree and checked, then taken out again — nothing of it is
committed:

- **§4, `multiple-versions = "deny"`: 18 duplicate crates.** `pgp` 0.21.0 — released
  yesterday, the newest — is built on the previous generation of RustCrypto
  (`digest` 0.10, `sha2` 0.10, `rsa` 0.9, `ed25519-dalek` 2, `elliptic-curve` 0.13,
  and `k256`, `p256` and `cx448`, none of which can be switched off). The workspace
  is on the current one (`sha2` 0.11, and `argon2` 0.6 and `blake2` 0.11 for the
  vault). `cargo deny check bans` reports duplicates of `aead`, `argon2`, `base64`,
  `blake2`, `block-buffer`, `cipher`, `const-oid`, `cpufeatures`, `crypto-common`,
  `digest`, `inout`, `password-hash`, `pem-rfc7468`, `serdect`, `sha2`, `signature`,
  `syn` and `universal-hash`. Some of them `pgp` brings in twice by itself.
- **§10, advisories: RUSTSEC-2023-0071 (Marvin).** `rsa` 0.9.10, which `pgp`
  needs, is reported, and so is `rsa` 0.10.0-rc.18: "still affected, `patched =
  []` is intentional". The attack is on operations with the **private** key;
  checking a signature uses only the public one, so it does not apply here — but
  `cargo deny` fails all the same, and an exception is an entry in `deny.toml`.
- The licences pass.

What the check actually needs, looked at on the build machine's own keyring
(Debian 13, the same package the base image carries): the files that sign
`InRelease` are the **Archive Automatic Signing Keys**, all **RSA 4096**. The
Ed25519 keys in the keyring are the Stable Release Keys, which sign only the main
suite, and only in addition.

**The ways it could go:**

1. **rPGP, with two exceptions in `deny.toml`**: a `skip-tree` for `pgp`, so its
   generation of RustCrypto may sit beside ours, and an `ignore` for
   RUSTSEC-2023-0071 with the reason above. The established implementation, as
   released. Costs: a second copy of the cryptography in the binary — what §4's
   rule is there to prevent — and exceptions that stay until rPGP moves to
   `digest` 0.11, for which there is no date.
2. **A narrow verifier of our own, on `ring`.** `ring` is already in the build
   (through `rustls`, and `atomos-engine` uses it directly) and checks RSA
   PKCS#1 v1.5 with SHA-256 and SHA-512 — what Debian's archive keys produce — and
   Ed25519 if it is ever needed. What would be ours is the OpenPGP framing around
   it: the armour and its checksum, version-4 key and signature packets, the
   signature's hashed subpackets (creation time, issuer, key expiry), and the
   canonical form of a clear-signed text. No cryptography of our own, no new
   crate and no exception. Costs: a few hundred lines of security-relevant parsing
   that we own. They would be fuzzed in the `fuzz` stage and checked against
   `gpgv` as an oracle in the tests (§7), which is allowed there and not on a
   build path.
3. **Wait** until rPGP is on `digest` 0.11 and `rsa` has a release that is not
   reported. Q-079 stays without its last part until then.

**My leaning: 2.** It keeps §4 and §10 without exceptions and adds nothing to the
binary, and the part we would write is small and testable against `gpgv`. It
departs from "rPGP", which is why it is your decision.

**What is built in the meantime:** everything of Q-079 that does not depend on
the verifier. Until the verifier is there, no module reports a state of the
archive, so builds behave exactly as they do today.

---

## Proposed, not implemented — the processor, in §5

The owner's instruction of 2026-10-04 is built — `.cargo/config.toml`, the release
profile, `-cpu host` in the test harness ([measurement 0012](measurements/0012-what-is-compiled.md))
— but it is a rule, and CONTRIBUTING does not say it. It was not marked as a
principle, so it is proposed rather than written in. **Proposed, for §5 under
"Shipping", for the owner to release or refuse:**

> **What is compiled is optimised, not how long compiling takes.** Everything
> this workspace compiles assumes **x86-64-v3** — AVX2, BMI1/2, FMA, MOVBE: `atomos`
> itself, which runs on build machines and gets every optimisation that pays, and
> what goes into an image. A processor without AVX2 is not one atomos supports.
> Where loading costs more than computing — `atomos-init` — size is optimised
> instead of speed. The settings live in `.cargo/config.toml` and the release
> profile, and each one is measured before it stays.
>
> **Enforcement:** the `contract` stage fails when `.cargo/config.toml` does not
> name `x86-64-v3` for both targets.

The enforcement line is part of the proposal; nothing checks it yet.

---

## Q-084 — Each package's checksum, and the SBOM

| Field | Content |
| --- | --- |
| **Date** | 2026-10-04 |
| **Area** | §13 (recording obligations), §12 (SBOM mandatory); [the manifest](build/manifest.md) |
| **Status** | open — the manifest is built without these two; the rest of it stands |

§13 says every installed package lands in the manifest **and in the SBOM**, **with
its version and checksum**. The manifest now exists and lists every package `dpkg`
says is installed, with version and architecture. Two things are missing, and
neither has an obvious answer.

**1. Which checksum, and from where.** The meaningful one is the SHA-256 of the
`.deb`, as Debian's signed `Packages` index names it: anyone can check it against
the archive or `snapshot.debian.org`. But a build does not keep that index where
it can be read afterwards:

- with the package cache, apt's lists are bound into the sandbox from
  `<cache>/packages/lists` and taken out again before the tree is read back, so
  the module that ran apt never sees them;
- with `--fresh`, they are in the tree during the run and removed afterwards,
  because they do not ship.

The ways it could go:

1. **atomos fetches the `Packages` indexes itself**, once Q-079's archive check
   exists (it waits on Q-083): the signed `InRelease` it already verifies names
   each index by hash, so the index can be fetched by that hash, checked, and
   kept like a layer — and looking up each installed package's SHA-256 in it is
   a few milliseconds. One download of a few megabytes per suite when the archive
   changed, none otherwise. **My leaning.**
2. Read `<cache>/packages/lists` after the build. Nothing to download, but
   nothing at all for `--fresh`, and two sources of truth for one field.
3. Record the per-file MD5 sums `dpkg` keeps in the image. Always there, and not
   a package checksum: nobody outside can check it against anything.

**2. Which SBOM format.** The two in use are **SPDX 2.3** (JSON; an ISO standard,
ISO/IEC 5962) and **CycloneDX 1.6** (JSON; an OWASP standard). Both can carry a
Debian package as a `purl` (`pkg:deb/debian/<name>@<version>?arch=amd64`) with
its checksum, and both are accepted by the tools that read SBOMs. My leaning:
**SPDX**, because it is the ISO standard and §12 orients on ISO 27001 — but which
tools the people receiving these images use is the better argument, and that is
yours to know.

---

## Proposed, not implemented — the manifest's name and the material's place, in §13

§13 says every installed package lands in `build.manifest.json`. A fixed name
means a second image built into the same directory overwrites the first one's
record, so the manifest is written as `<image>.manifest.json` beside the image
instead (`gw.efi.manifest.json`). **Proposed, for §13's first recording
obligation, for the owner to release or refuse:**

> - Every installed package lands in the build's manifest — `<image>.manifest.json`,
>   beside the image — and in the SBOM, with its version and checksum.

And one more sentence of §13 that the code no longer says: "A build hands over
two things" puts the material "beside it in the same output directory". The CLI
keeps it beside the **configuration** (`office-gateway.atomos.keys` for `office-gateway.atomos.yaml`, or `--keys`), because the
material belongs to the machine the configuration describes and has to be found
again by the next build of it, wherever that build writes its image — an image
written to a scratch directory would otherwise leave the keys there, and the
next build would make new ones. The user docs say so. **Proposed:**

> The CLI writes both — the image where it is told to, and that material beside
> the configuration it was built from, where the next build of the same machine
> finds it again — readable by its owner and nobody else.

---

## Q-085 — One build, several output formats: which formats?

| Field | Content |
| --- | --- |
| **Date** | 2026-10-04 |
| **Area** | `output` in the schema, the coherence rule from Q-075, `atomos-image`, the CLI's `--output`, the manifest |
| **Status** | open — the owner asked for it (2026-10-04); what is missing is which formats |

**What is there.** The schema already has a list, `output:`, with three values:
`uki`, `live_installer` (not built yet) and `qcow2`. A coherence rule, confirmed in
Q-075, allows a virtual machine `qcow2` and nothing else, and every other target
`uki` and `live_installer`. So today no target has two formats that can be built,
and the engine writes exactly one file, chosen from `target`.

**What the request needs**, whatever the formats: the engine builds the system
once — one tree, one squashfs, one UKI — and wraps it in every format the list
names; the CLI writes each as `<name>.<extension>` (with `--output` naming the
directory, or the stem); the manifest names every file with its own SHA-256.
None of that is in question. Which formats are is.

**Proposed formats**, each a wrapper around what is already built — the GPT disk
with the ESP and a partition per pool, which `qcow2` already wraps:

| Format | For | Cost |
| --- | --- | --- |
| `raw` (`.img`) | Every hypervisor imports it; written with `dd` onto a USB stick or a disk, a real machine boots it | Trivial: the disk the qcow2 writer already lays out, written sparse |
| `vhd` (fixed, `.vhd`) | Hyper-V, and Azure, which takes only fixed VHD | Trivial: `raw` plus a 512-byte footer |
| `vmdk` (stream-optimised) | VMware, VirtualBox, and the cloud imports that take it | A real encoder: grain tables and deflate, like the qcow2 one |
| `uki` alongside a disk | The bare file, for a hypervisor that boots a kernel directly | Nothing: it is built anyway |

**My leaning:** `raw` for every target and `vhd` for `vm`, now — together a few
hundred lines, both checkable with `qemu-img` as an oracle (§7). `vmdk` when
somebody needs VMware. And Q-075's rule becomes: a virtual machine is built as a
disk — `qcow2`, `raw`, `vhd`, any of them, at once — and `uki` may be listed
beside a disk for any target.

**And the question that follows from `raw` for a real machine:** `raw` written to a
disk bypasses the installer, which is what assigns disks to pools. For
`target: installation` a raw image would carry only the ESP — a boot stick, not an
installed system. Is that what you want from it, or is `raw` for virtual machines
only?

---

## Q-086 — How long may a variable's command take, and may several run at once?

| Field | Content |
| --- | --- |
| **Date** | 2026-10-04 |
| **Area** | §14b, decision 0016 (the resolution phase); "Performance is a standing job: both paths" |
| **Status** | open — a fixed bound is built, because §13 asks for one; its number and a field are yours |

A variable with `command:` runs that command once, before anything is built and
on every `validate`. It ran with no deadline (`Command::output`), and the
commands run one after another. (Built since, from the fourth review pass: §13
says waits are bounded deliberately, so every command now has **five minutes**
before it is stopped and named, its output read while it runs. Five rather than
the sixty seconds below, so that no configuration that works today stops
working before this is answered; the number is one line, and there is no field.) Under the new principle — waits are bounded
deliberately, independent work does not wait — both are worth deciding, and both
are about configurations the operator writes:

1. **A deadline.** A command that hangs today hangs `validate` and `build` with
   it, for good. Ways: a fixed bound for every command (say 60 s, with a message
   naming the variable and the command); or a field per variable (`timeout:`),
   with that default. My leaning: the fixed bound first, the field when somebody
   needs a longer one — a field nobody uses is a field to maintain.
2. **At once.** The commands do not read each other's values, but they may read
   each other's side effects — one writes a file another reads. Running them at
   once would make that a race. Ways: keep them in order; or run them at once and
   say in the schema that a command may not depend on another. My leaning: keep
   them in order. A variable's command is usually `git describe` or `date`, and
   milliseconds are not worth a rule that breaks somebody's configuration.

---

## Proposed, not implemented — where CONTRIBUTING no longer describes the code

Found by audits of the code against CONTRIBUTING. Each is CONTRIBUTING lagging
behind a decision already taken, or naming a mechanism that is not the one that
enforces it; none changes a rule's intent. **For the owner to release or refuse,
one by one:**

1. **§5 "Shipping"** says `atomos-init`, `atomos-testd` and `atomos-vault` are
   embedded with `include_bytes!`. Q-042 decided they are separate files beside
   the binary, found by `atomos build` and never through a shell — and that is
   what the code does. Proposed: "`atomos-init` and `atomos-testd` are separate
   files beside the `atomos` binary, found by it and never through a shell
   (Q-042); embedding them is a convenience for later."
2. **§3 and §15.7** speak of "the template module" running a command to fill a
   variable. There is no such module: the resolution phase in `atomos-engine`
   (decision 0016) gathers values and `atomos-template` renders with them.
   Proposed: replace "the template module" with "the resolution phase
   (decision 0016)" in both places.
3. **§15's enforcement** says the stages carry exactly the listed allowlist
   entries for external commands and no others. The `contract` stage also allows
   `atomos-testkit/src/qemu.rs` (it starts QEMU for the acceptance tests) and
   `atomos-testd/src/answer.rs` (it runs a command inside a test image when a
   test asks it to). Both are test environment, which §3 already exempts in
   prose. The `contract` stage's hardening check also excepts one file:
   `atomos-engine/src/build.rs`, which writes the test daemon's unit without the
   baseline into a `--test` image only, because a checker the baseline confines
   would answer a different question. Proposed: name the three in §15's list as
   "test environment, never on a build path".
4. **§14** says "the one place with network load is fetching container images,
   encapsulated in `atomos-oci`". Most of a build's traffic is now apt's, inside
   the sandbox, and Q-079 will add atomos's own request for the archive's state.
   Proposed: "atomos's own HTTP is encapsulated: container images in
   `atomos-oci`, and nothing else speaks HTTP without the same treatment — no
   async type crosses the crate boundary, and every wait is bounded on purpose."
5. **§7's oracle table** names `systemd-analyze verify` for a unit and nothing
   for dnsmasq, chrony, sshd or NetworkManager's own settings — and the rule
   below the table ("if the target tool can be asked, it is asked") now has an
   answer for each. Proposed rows: "A systemd unit — `systemd --test`, which
   loads it unprivileged and prints how it split every command line, and
   `systemd-analyze verify`"; "dnsmasq's fragments — `dnsmasq --test`"; "chrony's
   fragment — `chronyd -p`, from a copy of the program, which Debian's
   `AppArmor` profile would otherwise keep from reading it"; "sshd's fragment —
   `sshd -t`, and `sshd -T` for what it would do for a declared account";
   "NetworkManager's settings — `NetworkManager --print-config` against empty
   directories". All five run in the `mechanism` stage now. The table's
   existing row for "a `NetworkManager` keyfile" names `nmcli --offline
   connection modify` (Q-056, Q-060); no keyfile is written yet — the network
   phase writes them (Q-052) — so that row stays, and is proposed to say "when
   the network phase writes keyfiles".
6. **§6's enforcement** says `clippy::pedantic` denies `unwrap_used` and
   `expect_used` outside `#[cfg(test)]`. Pedantic contains neither — both are
   restriction lints — and switching them on flags some four hundred test
   helpers, which clippy cannot tell from a build path. Since `64faeba` the
   `contract` stage refuses both in every source a build compiles. Proposed:
   "The `contract` stage refuses `unwrap` and `expect` in every source a build
   compiles, outside `#[cfg(test)]` blocks and the test kit, which is the
   acceptance tests' harness."
7. **§7's enforcement** says the `contract` stage fails "when a module declares
   a port, user, or file without at least one L3 or L4 assertion". No module
   declares those in a form a script can read: the `Module` trait has no such
   declaration, and ports, accounts and files reach a module as schema fields.
   What is enforced is per field, by its full path (`5a00705`): a claim, or an
   argued entry in the unassertable list. Proposed: "fails when a schema field —
   by its full path — has neither a derived expectation nor an argued entry in
   the unassertable list, and when a module is named by no test". A
   declaration on the trait that a script could hold to an L3 or L4 claim is a
   design of its own, for when a module declares something no field does. The
   same paragraph's "`qemu` stage" is the `effect` stage, as in §10's
   "self-disable" list.
8. **§8's enforcement** says the `docs` stage verifies schema-field coverage.
   It is the `contract` stage that does. Proposed: "The `docs` stage verifies
   module-page coverage and link integrity; the `contract` stage, that every
   schema field appears in `docs/schema/`."
9. **§12c's enforcement** says the `contract` stage fails on a sources file
   without all four components. The sources file is written during a build and
   is in no tree a static check could read; the `mechanism` stage's
   `the_image_says_where_its_packages_came_from` asserts the four components.
   Proposed: "the `mechanism` stage fails when the sources file a build writes
   does not carry all four components".
10. **§5's direction table** is checked over normal dependencies only. Two
    dev-dependencies point where no normal one may: `atomos-modules` on
    `atomos-engine` (its tests plan and run a build) and `atomos-cli` on
    `atomos-testkit`. Proposed: "The direction holds for what a build links. A
    development dependency is in no build and may reach what its tests need",
    and the check says so in its output.
11. **§5 and Q-026** say `atomos-testkit` owns every acceptance test.
    `atomos-cli/tests/qemu.rs` is one too: it builds the example configurations
    through the engine and boots them with the test kit's driver. Proposed:
    "`atomos-testkit` holds the harness — the QEMU driver and the pieces it
    boots — and may depend on the crates it boots; an acceptance test lives with
    the crate whose output it boots."
12. **§7, "The machine says whether the binding is real"**, cites "the external
    connection test of Q-047". Q-047 is the `pppoe:` block, and neither it nor
    any version of it describes a connection test. Proposed: drop the citation,
    or name where that test is described — which only you know.
13. **§10's tool table** says `cargo-deny` checks "the no-C list". That list
    went with §3's relaxation, as `deny.toml` says. Proposed: "Licences,
    duplicates, advisories". And "`ci/run-all.sh` — every stage in order": with
    no argument it runs the commit tier; the stages that boot a machine run
    with `--tier merge`. Proposed: "the commit tier's stages in order; `--tier
    merge` adds the ones that boot a machine".
14. **§11** says "Every file carries the licence header"; its enforcement says
    "a source file". Since `c39c029` the check covers Rust, the scripts and the
    hooks. Proposed: "Every source file — Rust, the scripts, the hooks —
    carries the licence header. Documents and data do not; the licence covers
    them as part of the repository."

---

## Q-087 — Security keys (`sk-ssh-ed25519`) for SSH?

| Field | Content |
| --- | --- |
| **Date** | 2026-10-04 |
| **Area** | §12 (hardening), the `ssh` module's `PubkeyAcceptedAlgorithms`, `users.ssh_keys` |
| **Status** | open — the mismatch is fixed by refusing; whether to allow is yours |

`sshd` here accepts Ed25519 and RSA with SHA-2. The check used to accept ECDSA
and security-key (`sk-`) public keys as well, which `sshd` then refused at login;
it now refuses them with a message saying to use Ed25519, so nothing changed in
what the machine accepts.

A security key — `sk-ssh-ed25519@openssh.com`, a FIDO2 token — is the strongest
of these: the private key never leaves the hardware, and every login needs the
token touched. Allowing it would add `sk-ssh-ed25519@openssh.com` (and its
certificate type) to `PubkeyAcceptedAlgorithms` and to the accepted list, and
nothing else. ECDSA on the NIST curves is what the list leaves out on purpose,
and should stay out.

**My leaning:** allow `sk-ssh-ed25519@openssh.com`, keep ECDSA and
`sk-ecdsa-sha2-nistp256@openssh.com` out. It loosens what the server accepts, so
it is yours to release.

## Q-088 — A list of keyboard layouts, with nothing to switch between them

| Field | Content |
| --- | --- |
| **Date** | 2026-10-04 |
| **Area** | `system.keyboard`, the `keyboard` module, the schema's "one spelling per thing" |
| **Status** | open — the defect is fixed; whether a list stays is yours |

`system.keyboard` accepts `de,us`. It used to be written into `KEYMAP=` as it
stood, which names one console keymap, so the console's loader would have looked
for a file called `de,us`. That is fixed: `XKBLAYOUT` gets the list, `KEYMAP`
gets the first layout, and the claims ask the console for the first.

What is left is whether a list means anything. Several XKB layouts are switched
between by an option (`grp:alt_shift_toggle` and the like), and there is no field
for options, by decision: `XKBOPTIONS` is always empty. So on the console the
second layout is unreachable, and in a graphical session it is reachable only if
the desktop offers its own switch — which a kiosk running one browser does not.
A list is then a field that accepts something it cannot deliver.

Three ways:

1. **Refuse a list.** One layout, one spelling; the schema README's "one
   spelling per thing" already leans this way. A file that has `de,us` today is
   refused with a message saying to write one layout.
2. **Keep the list and add a switch** — one fixed toggle (`grp:alt_shift_toggle`)
   written whenever there is more than one layout, still no field. The console
   would hold only the first either way, because the console's keymap is one
   layout.
3. **Leave it as it is now**: the list reaches XKB, the console takes the first,
   and the page says the second needs a desktop's own switch.

**My leaning:** 1. A machine this project builds is a server, a gateway, a
kiosk or a runner; the one that has a person typing at a desktop is not among
them yet, and when it is, option 2 can be added as a decision then. Refusing
removes an accepted input, so it is yours.

## Q-089 — A rate on a group that no route uses

| Field | Content |
| --- | --- |
| **Date** | 2026-10-05 |
| **Area** | `firewall.groups.rate`, `firewall.groups.clients.rate`, the check step |
| **Status** | open — the claims no longer pretend; whether to refuse is yours |

A group's rate and its clients' rates are written into the forward chain, once
for each route that narrows itself to the group with `only`. A group no route
names gets no such rule, so its rates limit nothing. Until today the rate claims
looked for `limit rate` anywhere in the ruleset, which every opening has, so they
passed for these as well. They now look for the rule itself, and are derived
only where a route narrows to the group — so a rate on an unused group is a line
in the file that neither does nor claims anything.

That is the shape the check step refuses elsewhere: a group with no clients is
refused because a route narrowed to it would permit nothing while looking as if
it did. A rate nothing applies is the same kind of sentence.

A group without a route is not pointless in itself: a client with a `mac` gets
its DHCP reservation from it. Only the rate is.

**My leaning:** refuse a `rate` on a group, or on a client in it, when no route
lists the group in `only`, naming the rate and saying that a group's rates apply
to the routes narrowed to it. It refuses a file that is accepted today, so it is
yours.

## Q-090 — What the check step can know before a build: accounts a package brings, and package names

| Field | Content |
| --- | --- |
| **Date** | 2026-10-05 |
| **Area** | §6 (refuse early), the check step, `files.owner`/`files.group`, `users`, `packages` |
| **Status** | open |

The check step refuses `owner: www-data` on a copied file, because nothing in the
configuration creates `www-data`. But every Debian image has it: `base-passwd`
ships a fixed list of accounts with fixed ids (`www-data` is 33, `backup` 34,
`_apt` 42, …), and the build, which resolves names in the image after packages
are installed, would find it. The remedy the check step gives — "use a numeric
id" — works for those, and the claim now compares a number as a number (fixed
today; it used to fail its own claim). For an account a package creates at
install time (`postgres`), there is no fixed number to give.

The same question one level up: the check step accepts any package name, and a
typo is found by apt after the base image was fetched and half a system
installed. CONTRIBUTING already names `apt-cache show` against a real index as
the oracle for the package names this project asks for, in tests.

Three ways for accounts:

1. **Know Debian's fixed accounts by name.** Embed `base-passwd`'s list (it
   changes about once a decade, and a test against the build machine's own copy
   keeps it honest, as the tzdata table is kept). `owner: www-data` is
   accepted; any other unknown name is still refused at the check step.
2. **Defer unknown names to the build when a package is installed.** The check
   step refuses an unknown name only when the configuration installs nothing;
   otherwise the build refuses it, after packages, with the message it already
   has. Later, but it covers `postgres`.
3. **Both**: 1 for the fixed accounts, 2 for the rest.

For package names, either the check step asks a package index (which needs the
network or a cached index, and makes `validate` depend on it), or it stays the
build's refusal.

**My leaning:** 3 for accounts — fixed names are known for certain, and a name a
package brings is the build's to resolve, with the step that would refuse it
named in the message. For package names, keep the build's refusal, but have the
apt module run `apt-cache show` for every requested name before installing
anything, so that a typo is refused with all the typos listed at once, before
half a system is installed. Each loosens or moves a refusal, so it is yours.

## Q-091 — Debian's own services run without the hardening baseline

| Field | Content |
| --- | --- |
| **Date** | 2026-10-05 |
| **Area** | §12 (the baseline) against §12a (Debian's packages stay Debian's); `dnsmasq`, `ssh`, `networkmanager`, `firewall`, `time` |
| **Status** | open |

Every unit atomos **writes** carries the §12 baseline, and nothing can take it
off. The services atomos **enables** from a package run with whatever the
package shipped. Measured with `systemd-analyze security --offline` against
Debian stable's own units:

| Unit | Exposure | What the package does about it |
| --- | --- | --- |
| `chrony.service` | 3.5 (OK) | A dedicated user, `ProtectSystem=strict`, a system call filter — already close to the baseline |
| `NetworkManager.service` | 7.8 | A capability bounding set, `ProtectSystem=true`, nothing else |
| `dnsmasq.service` | 9.4 | Nothing. It starts as root and drops to its own user itself; it answers DNS and DHCP to every client of every network this machine serves |
| `ssh.service` | 9.4 | Nothing — and `sshd` has to be root to start a session; its own privilege separation is its hardening |
| `nftables.service` | 9.4 | A oneshot that loads the ruleset and exits; nothing runs to be exposed |

§12a already says how a change would be made: a **drop-in** is ours, the
package's unit stays untouched. Its first sentence also says this project does
not change the behaviour of software that comes from Debian — and a hardening
drop-in that takes a capability away is exactly a change of behaviour, made on
purpose. That tension is the question.

1. **Hardening drop-ins for the network-facing daemons atomos enables**, one
   curated set per unit — what that daemon can live with, named and argued like
   §15.6's exceptions — with an exposure ceiling per unit held by a test against
   `systemd-analyze security`, and the boot test proving the daemon still starts
   and answers. `sshd` and the oneshots stay as shipped, with the reason written
   down.
2. **Leave every packaged unit as shipped**, and say in §12 that the baseline is
   the baseline of the units atomos writes.
3. **Run the daemon from a unit of atomos's own** (`systemd::install`, the full
   baseline) and keep the package's unit disabled. Untouched, as §12a asks, but
   it duplicates what the package maintains — `dnsmasq`'s helper script, for one.

**My leaning:** 1, starting with `dnsmasq`: it is the one that answers strangers
on every served network and starts as root, and it has had remotely reachable
vulnerabilities before. It can only be proven once `dnsmasq` starts in the boot
test, which waits for the network phase (Q-052). It reads §12a's first sentence
more narrowly than it is written, so it is yours.

## Q-092 — A service that compiles while it runs

| Field | Content |
| --- | --- |
| **Date** | 2026-10-05 |
| **Area** | `services`, §12 (`MemoryDenyWriteExecute`), §15.6 (named exceptions) |
| **Status** | open |

Every service the `services` block declares runs with
`MemoryDenyWriteExecute=yes`, and a Java, Node or .NET program does not survive
it: its just-in-time compiler writes the code it then runs. The unit module has
the answer already — §15.6's named exception, `Exception::JustInTime(runtime)`,
which lifts that one directive, says so in the unit, and leaves everything else
— but only the Rust interface can ask for it. A `services` entry running
`/usr/bin/node` builds, starts, and fails at its first compiled function.

1. **A `runtime` field on a service** — `java`, `node` or `dotnet` — naming the
   case rather than the directive, which is the shape §15.6 asks for. No guess
   from the command's path; the field says it, and a claim asks systemd that
   `MemoryDenyWriteExecute` is off for that unit and nothing else moved.
2. **Wait for `web_apps`**, the block the schema plans for applications, which
   names a framework and would carry the exception from it; `services` stays for
   native programs, and the pitfall stays documented.
3. **Refuse a command whose program is a known runtime**, pointing at 1 or 2 —
   which is a guess from a path, and a list to keep.

**My leaning:** 1. It is small, it keeps the form §15.6 already chose, and
`web_apps` can use the same field when it arrives. It adds a field that relaxes
the baseline, so it is yours.

## Q-093 — `state: true` on a machine whose writable layer is in memory

| Field | Content |
| --- | --- |
| **Date** | 2026-10-05 |
| **Area** | `services.state`, `storage`, the `network_boot` target |
| **Status** | open |

The schema said `state` is "whether it keeps anything between boots". What it
does is `StateDirectory=<name>`: systemd makes `/var/lib/<name>` when the service
starts, and that directory is on the writable layer — a tmpfs. It survives the
service restarting and is gone at the next boot, unless a storage subvolume is
mounted at `/var/lib/<name>` or above it, which the storage module does not do
yet. The services page says so as a pitfall; the field's own description
promised the opposite, and now says what happens (fixed with this entry).

1. **Ask for the storage explicitly.** The check step refuses `state: true`
   unless a declared subvolume's mount covers `/var/lib/<name>`, and the remedy
   spells the subvolume to add. A `network_boot` machine, which has nothing to
   persist on, refuses `state: true` outright. The path stays fixed — there is
   still no field for *where*.
2. **Give every stateful service its own subvolume automatically**, on the first
   pool, and refuse only where there is no pool. Less to write, and a mount
   nobody wrote down.
3. **Redefine the field** as "between restarts of the service" and leave
   persistence to whoever declares storage.

**My leaning:** 1. It refuses files that are accepted now, so it is yours.

## Q-094 — A rescue shell in a shipped image

| Field | Content |
| --- | --- |
| **Date** | 2026-10-05 |
| **Area** | `atomos-init`, the initramfs a build delivers, master prompt section 17 |
| **Status** | open |

`atomos.rescue` on the kernel command line is meant to open a root shell when
the boot fails, from the *initramfs*, because the image may be what failed. The
init looks for `/bin/sh` or `/bin/busybox` there. A shipped initramfs holds the
microcode, the init, three drivers and the root filesystem — no shell. So on
every image built today, `atomos.rescue` says "there is no shell in the
initramfs" and the machine halts. The boot tests that show the shell starting
put busybox into the initramfs themselves. (Fixed with this entry: a wrong value
in another parameter no longer switches `atomos.rescue` off, the failure halts
rather than powers off so the message stays on the screen, and it is printed
once.)

1. **Ship a static busybox in every initramfs.** About a megabyte, from Debian's
   `busybox-static` — a package the build fetches like any other, from the same
   archive. Reachable only with `atomos.rescue`, which needs access to the boot
   loader's command line — and with Secure Boot and a signed UKI, the command
   line is part of what is signed, so it is not something a passer-by adds.
2. **Fall back to the image's own shell** when the failure came after the root
   filesystem was mounted, and to nothing before. No extra file, and no shell for
   the failures where the image is what is broken.
3. **Drop the rescue shell**, and with it the parameter: a failed boot is
   rebooted into the previous image or reinstalled, never repaired in place.

Related: CONTRIBUTING §15.3 says the rescue shell "is enabled automatically in
`--test` runs". It is not — the test fitting's command line has no
`atomos.rescue` — and on purpose until this is decided: with no shell in the
initramfs it would turn a failed test boot into a halt the harness waits on
until its time runs out, instead of a power-off it sees at once. With 1, it
becomes useful there too, and the fitting gains it.

**My leaning:** 1. The failures a rescue shell is for are the ones before the
root is up — a driver that did not load, a squashfs that would not mount — and
those are exactly the ones 2 cannot help with. With a signed UKI the parameter
cannot be added by anyone who could not already replace the image. It adds a
file to every image, so it is yours.

## Q-095 — A group with ports the rest of its network does not have

| Field | Content |
| --- | --- |
| **Date** | 2026-10-05 |
| **Area** | `firewall.routes`, the check step, the firewall's rules and claims |
| **Status** | open — refused as before; the refusal now says why |

The schema reads every route entry as a permission and none as a denial, and an
entry naming `only`, `ports` or `rate` permits less than one that does not. Read
that way, "the web for everyone and SSH for the administrators" is two entries
for one pair: one open on `tcp/80`, one narrowed to `admins` on `tcp/22`. The
check step refuses it, because a pair is either open or narrowed. Until today
the refusal said the open entry already permits everything the narrowed one
does, which was false for these two; it now says that the file cannot say this
yet, and names this question. The case where it was true is refused as before.

Accepting it takes three decisions, each with a consequence beyond the check
step:

1. **Which overlaps stay refused.** A narrowed entry naming a port the open
   entry also carries reads as "only the administrators", while everyone has
   it. A narrowed entry with no ports beside an open one with some — everything
   for the administrators, the web for everyone — reads as what it does.
2. **What a route's `rate` counts.** Its rule is the pair's
   (`iifname … oifname … limit rate over … drop`), so it counts everything that
   crosses, under whichever entry it crossed: a rate on the web entry would slow
   the administrators' SSH as well. The schema calls it "the route as a whole",
   and the firewall's page now says it is the pair. Several entries narrowed to
   different groups are accepted today, so this already applies to them.
3. **The narrowing claim.** `firewall:narrowed/<pair>` asks that nothing
   crosses the pair without a group, in any shape. With an open entry on other
   ports that is false on a correct machine; it would have to ask about the
   narrowed entries' own ports, which nftables lists as one port or as a set.

**My leaning:** accept a narrowed entry beside an open one when no port is in
both, counting "no ports" as all of them only on the open side — so the two
examples above are accepted and "SSH for everyone and also for the
administrators" stays refused. Count an entry's rate over what the entry
permits, its groups and its ports, through one named limit that all of its
rules share, so one ceiling stays one across its TCP and UDP rules and its
loose and bound sets. Ask the narrowing per narrowed entry and port, as a yes
or no over what `nft -j list ruleset` says rather than a needle in its text.
All three change what is accepted or what a rate means, so they are yours.

(Fixed with this entry: a pair with two narrowed entries gave two claims one
name — the narrowing, a port both named, a rate each — and a port written twice
in one entry did too; the narrowing is now the pair's, a shared port or group
is claimed once, a narrowed entry's rate is named by its groups, and a port
twice in one entry is refused like any permission stated twice. Two entries for
the same clients on different ports were refused as "permitted twice"; they
still are, and the remedy now says that one entry with the ports of both says
the same.)

## Q-096 — A wireless network on a machine that does not say it has a wireless card

| Field | Content |
| --- | --- |
| **Date** | 2026-10-05 |
| **Area** | `networks[].wlan`, `drivers`, the check step |
| **Status** | open |

A network with a `wlan` block is accepted whether or not `drivers` names
`wifi`. Without it, nothing installs what joining a wireless network needs —
`wpasupplicant`, which authenticates, and `wireless-regdb`, which tells the
kernel where it may transmit — nor the firmware, and the build reports no
wireless country (Q-067). The example on the networks page does exactly this.
The networks module does not build WLAN profiles yet, so nothing is broken
today; it will be the day it does.

1. **Refuse it**, naming the `wlan` block and saying to add `wifi` to `drivers`.
   The drivers page's rule — the hardware a machine has is something a
   configuration says, not something another module works out — stays whole,
   and the operator sees the firmware this adds before it is added.
2. **Imply it.** A `wlan` block is the configuration saying the machine has a
   wireless card, so the networks module asks the drivers module for `wifi`
   through `drivers::support`, the interface the drivers page keeps for that.
   One line less to write, and one more thing a reader of `drivers` does not
   see.

**My leaning:** 1, and the example on the networks page gains `drivers: [wifi]`.
It refuses a file that is accepted today, so it is yours.

## Q-097 — The ESP of a virtual machine's disk grows with its UKI

| Field | Content |
| --- | --- |
| **Date** | 2026-10-05 |
| **Area** | `atomos-image::disk`, `vm`, Q-070, Q-075 |
| **Status** | open — built, needs your confirmation |

Q-075 confirmed a **fixed** 1 GiB ESP. The UKI on it carries the whole root
filesystem, so a system whose UKI passed about a gibibyte built as an
installation and failed as a virtual machine, with a message about FAT32's
minimum size that did not say what was wrong. Commit `608898c` made the ESP at
least a gibibyte, and the UKI plus 64 MiB of room for the filesystem around it
when that is more, rounded to the next mebibyte. That departs from a decision
you confirmed, so it is yours to keep or undo.

1. **Keep it.** A `qcow2` stores only the clusters written, so the room costs
   nothing on disk, and the operator does not have to know how large the UKI
   came out. The VM page already describes it this way.
2. **Fixed again, and refused when it does not fit.** The 1 GiB stays as
   confirmed, and a UKI that does not fit stops the build with a message that
   names the UKI's size and the ESP's — a configuration change (fewer packages)
   rather than a silent difference between targets.
3. **A field for it** — `vm.esp` — with 1 GiB as the default. One more thing to
   write, for a value nobody has a reason to choose.

**My leaning:** 1. The fixed size was chosen when nobody had measured a UKI that
large; the growth is the same rule ("large enough for what is on it") with the
number worked out rather than guessed.

## Q-098 — Which memory allocator `atomos` uses

| Field | Content |
| --- | --- |
| **Date** | 2026-10-05 |
| **Area** | `atomos-cli`, §4 (dependencies), §14 |
| **Status** | open |

A cold build of the office gateway peaks at 1.44 GB, and about 430 MB of that is
memory the build has already freed and glibc's allocator still holds
([measurement 0017](measurements/0017-where-a-builds-memory-goes.md)). A package
step frees a whole tree's worth of allocations at once, and glibc keeps most of
it in the heap rather than giving it back. On a build machine with little memory
that is the difference between a build and an out-of-memory kill.

1. **jemalloc as the global allocator** (`tikv-jemallocator`, which links
   jemalloc's C). Measured: peak 1.20 GB as configured by default, 1.0 GB told to
   return freed memory at once, the wall clock unchanged within the noise. A C
   library, which §3 now allows; a dependency, which §4 asks to be justified, and
   an allocator is a dependency every line of the program runs through.
2. **mimalloc** (`mimalloc`, also C). Not measured yet — no build of it is on
   this machine; the expectation is close to jemalloc.
3. **glibc, as now.** No dependency; the peak stays where it is. glibc's own
   remedy — a fixed `mmap_threshold` (1.21 GB measured) — can only be set from
   inside the process through an `unsafe` call, which §3 keeps to `atomos-init`,
   or from outside through `GLIBC_TUNABLES`, which nobody running `atomos` will
   know to set.

**My leaning:** 1, configured to return freed memory promptly, with the
measurement repeated on the merge tier's machine. It is the largest memory
improvement left that does not change what is built. It adds a C dependency to
the one binary, so it is yours.

## Q-099 — A `files` copy into a directory the hardening lives in

| Field | Content |
| --- | --- |
| **Date** | 2026-10-05 |
| **Area** | `files`, the check step, §12, §11b |
| **Status** | open |

The check step refuses a copy onto the exact files atomos writes —
`/etc/ssh/sshd_config.d/10-atomos.conf`, `/etc/sysctl.d/90-atomos.conf` and the
rest — and nothing beside them. But the baseline lives in directories whose
programs read every file in name order, and decide by order:

- `sshd` takes the **first** value it reads for a setting, so
  `/etc/ssh/sshd_config.d/00-mine.conf` with `PasswordAuthentication yes` turns
  password logins back on, ahead of atomos's `10-atomos.conf`;
- `sysctl` takes the **last**, so `/etc/sysctl.d/99-mine.conf` undoes any line
  of `90-atomos.conf`;
- a unit or a drop-in copied into `/etc/systemd/system/` is a service without
  the baseline, or a baseline lifted from one that had it;
- a file in `/etc/modprobe.d/` can load what the blocklist blocks.

§12 says the hardening has no switch, and a copy is a switch with more steps.

1. **Refuse a copy into those directories** — `/etc/ssh/sshd_config.d/`,
   `/etc/sysctl.d/`, `/etc/modprobe.d/`, `/etc/systemd/system/` and the
   `*.conf.d` directories systemd reads — naming the field the configuration
   would use instead, where there is one. What an operator legitimately needs
   there becomes a field of the module that owns the place, curated like every
   other (§11b).
2. **Win by order** — atomos's files named to sort first for `sshd` and last for
   `sysctl`, plus an audit at the end of the build that every baseline setting is
   the one that takes effect. Fragile: a name that sorts earlier than ours always
   exists.
3. **Allow it**, as the operator's explicit choice, and say so in the build log.

**My leaning:** 1. It is the only one that keeps "no switch" true without a race
over file names, and it refuses something that is accepted today, so it is yours.

## Q-100 — An old entry put back into a vault

| Field | Content |
| --- | --- |
| **Date** | 2026-10-05 |
| **Area** | `atomos-vault`, [decision 0012](decisions/0012-the-vault-format.md) |
| **Status** | open |

Each entry is sealed with its own name as associated data, and the master key
with the header — so an entry cannot be renamed or moved into another vault.
But nothing binds an entry to **this version** of its own vault: the master key
never changes between writes, so anybody who can write the file can put back
an older line for the same name — from git history, since decision 0012 expects
vaults to be committed — and `get` opens it. A password that was rotated
because it leaked comes back, and nothing notices.

1. **A seal over the whole file** — a MAC, keyed from the master key, over the
   header and every entry in order, on a last line of its own; a vault whose
   seal does not match refuses to open. Changing one line means sealing the file
   again, which needs the passphrase. A new format version, and an upgrade the
   CLI does on the next write.
2. **A write counter in each entry's associated data**, raised on every write and
   kept in the header. Catches a single line put back; not a whole file put back.
3. **Leave it**, and say in the vault's page that the file's history is part of
   what has to be protected.

Neither 1 nor 2 stops the **whole file** being put back to an older version —
that needs a counter kept somewhere else, such as the TPM the runtime half
already uses.

**My leaning:** 1. It is the change that makes "the vault says what it says"
true of the file as a whole, it costs one line, and a vault is written rarely
enough that sealing it whole each time costs nothing anybody would notice. It
changes the format decision 0012 settled, so it is yours.

---

## Q-101 — A variable's value can become part of the configuration's structure

| Field | Content |
| --- | --- |
| **Date** | 2026-10-05 |
| **Area** | §14b, [decision 0016](decisions/0016-the-resolution-phase.md), Q-069 |
| **Status** | open |

A configuration is rendered and the text that comes out is parsed. A value goes
into that text as it is, so a value with YAML in it is YAML: a `file:` variable
whose file holds `2.4.1` and then a line `ssh:` with a block under it, used as
`description: gateway {{ release }}`, gives the rendered configuration an `ssh`
block nobody wrote — and it validates like one. Without a line break too: a
value `nginx, openssh-server` in `packages: [{{ name }}]` is two packages. The
build log shows the value ("3 lines of text"), not what it did. Whoever writes
the file or the command's output — a release script, a CI artifact — need not
be whoever wrote the configuration.

1. **Every text value printed as one YAML scalar**, quoted and escaped, unless a
   filter in the template says otherwise (`| raw`). A value can then never be
   structure without the file saying so. It changes how a value is written
   inside quotes: `description: "gateway {{ release }}"` would become
   `description: gateway {{ release }}`, and the examples would follow.
2. **Refuse a printed value with a line break in it.** Stops the first example,
   not the second: the renderer does not know whether it is inside a list.
3. **Leave it**, and say in the schema that what a variable reads is part of
   the configuration and trusted like it.

**My leaning:** 1. It is the only one under which "a variable is a value" is
true of what is built, and the loops and conditions Q-069 asked for still
build structure — from the template, which is the file. It changes how
templates are written, so it is yours.

---

## Q-102 — The parsers inside the two programs are not fuzzed

| Field | Content |
| --- | --- |
| **Date** | 2026-10-05 |
| **Area** | §7 (fuzzing at every parser boundary), §5 (the crate graph) |
| **Status** | open — property tests are built for the one that matters most |

Two parsers live inside programs rather than libraries: `atomos-init` reads the
kernel command line, which the bootloader — and whoever can edit its entry —
controls, and `atomos-testd` reads the claims file the build writes. The fuzz
crate links libraries, so neither has an `afl.rs` target. The command line now
has `proptest` properties that run with every `cargo test` (arbitrary text
never panics; words and quoted values read back as written), which §7 names as
the second tool, not the first.

1. **A library target in each program** — `src/lib.rs` holding the parser, the
   program using it — which the fuzz crate then links. A new edge in the crate
   graph §5 describes.
2. **The parsers in a small crate of their own**, which both the program and the
   fuzz crate depend on.
3. **Properties only**, as now for the command line.

**My leaning:** 1 for `atomos-init` — PID 1 parsing an input somebody else
controls is the case fuzzing is for — and 3 for `atomos-testd`, whose input the
build itself writes.

---

## Q-103 — The package cache changes the image

| Field | Content |
| --- | --- |
| **Date** | 2026-10-05 |
| **Area** | §13 (reproducibility), §12a, Q-077, [measurement 0009](measurements/0009-the-package-cache.md) |
| **Status** | open — the half about the umask is built: the sandbox runs under 022 whatever the builder's is, which also fixed a directory debconf makes |

The same configuration, built twice within two minutes, gave two images: one
with Debian's packages from the shared cache, one with `--fresh`, which uses
none. Every package, every step key and the size are the same; the difference
is apt's own directories. Debian's slim image ships `var/cache/apt/` without
`archives/`, and `var/lib/apt/lists/` without `partial/`:

- **Without the cache**, apt makes `var/cache/apt/archives` (0755), both
  `partial/` directories (0700, `_apt`) and `lists/auxfiles` in the image, and
  they stay — the apt module empties those directories and keeps directories.
- **With the cache**, it is bound onto those two paths. The sandbox makes the
  missing mount point itself — with the builder's umask, until that was fixed
  to Debian's 022 — and apt makes `partial/` and `auxfiles` in the cache, not in
  the image.

So the image depends on whether a cache was used. (On the umask of whoever
built it, too, until the sandbox fixed its own: a build under 022 and one under
002 differed in this directory and in one debconf makes.) Measurement 0009 found the two the same; the base image or the code
has moved since.

1. **Always bind something, and take away what was made for it.** A fresh build
   binds an empty directory of its own where the cache would go, and a mount
   point the sandbox had to make is removed once it is unmounted. Apt's download
   directories then never leave a trace in the image, cached or not: the image
   has what the base image and the packages put there. `partial/` is not among
   it, as it is not in the base image today.
2. **Make the cached build look like a fresh one**: after unmounting, create
   what apt would have made — `archives` 0755, both `partial/` 0700 owned by
   `_apt`, `lists/auxfiles`. Closest to what apt ships (`dpkg -L apt` lists both
   `partial/` directories), and an imitation of apt's behaviour that has to be
   kept in step with it.

**My leaning:** 1. It is the one where the cache cannot show in the image by
construction rather than by imitation. It
changes what a fresh build's image holds (no `partial/` directories, as in the
base image), and the apt test that says "the directories apt ships stay" would
say so for the base image's directories instead. Both are yours to decide.

---

## Q-104 — The template engine repeats a sequence without counting

| Field | Content |
| --- | --- |
| **Date** | 2026-10-05 |
| **Area** | `atomos-template`, MiniJinja 2.24.0 (the newest release before 3.0), §7 |
| **Status** | open — what can be bounded from outside is built |

Fifteen minutes of fuzzing the configuration before it is rendered found three
faults in the engine, all reached by template text the configuration itself
holds — not by a variable's value:

1. **Drawing an error's place** subtracted the start of a span from its end,
   and the parser can leave one that runs backwards (`{% for in admins %}`).
   A crash while saying what went wrong. *Built:* such an error is said without
   the drawing.
2. **Work without an end**: a loop over a loop. *Built:* the engine runs on a
   bound of fifty million instructions, and what a template renders to on a
   bound of 16 MiB.
3. **Repeating a sequence** (`(0,) * n`) multiplies its length by `n`
   unchecked — a panic where overflow is checked, a wrong length where it is
   not — and repeats an *empty* sequence `n` times one by one: `0 * (a,) *
   3000000000000000000` is a loop of 10¹⁸ turns inside one instruction, which
   neither bound sees. **Not built**: it is inside the engine.

Who can reach it is whoever writes the configuration, so it is a build that
hangs or stops on a file written to make it do so, not a way in.

1. **Carry a fix** — the engine's `repeat_iterable` with a checked
   multiplication and an empty sequence answered at once, a few lines — in a
   patched copy the workspace points at (`[patch.crates-io]`), until a release
   has it. A third party's code in this repository, and a version to keep in
   step.
2. **Report it, and wait** for a release; meanwhile the fuzz target finds it
   again on every long campaign.
3. **Bound the rendering by time**, in a thread of its own. It stops the wait
   but not the work: a thread cannot be killed, so it runs until the program
   ends — which for the command line is at once, and for a long-running caller
   is never.

**My leaning:** 2 and 1 together — report it, and carry the fix until a release
has it, because a fuzz target that keeps finding a known crash stops being
read. Carrying a third party's code is yours to allow.

## Q-105 — A misspelled timezone is found by the build, not by validate

| Field | Content |
| --- | --- |
| **Date** | 2026-10-05 |
| **Area** | `atomos-config` (`system.timezone`), the `timezone` module, §6, §14 |
| **Status** | open — nothing built |

`system.timezone: Europe/Berlinn` passes `atomos validate`: the schema refuses
only what cannot be a zone name (a path, `..`), and whether the zone exists is
decided by the `timezone` module against the image's own
`/usr/share/zoneinfo`. That is the right authority — the zones are Debian's
tzdata, which can be newer than anything this repository carries — and the
module's refusal is clear. But it comes after the base image and the packages,
and `validate` says "valid" about a file whose build will stop.

The crate already carries tzdata's `zone.tab` for the wireless country, and an
oracle holds it against the build machine's tzdata. `zone.tab` has the zones
with a country; it does not have `UTC`, `Etc/*` or the old names tzdata keeps
as links (`Europe/Kiev`), all of which are fine.

1. **Leave it at the build.** One authority, no list to keep; the cost is the
   time until the timezone step.
2. **A note at validate** when the zone is in neither `zone.tab` nor tzdata's
   list of links and `Etc/` zones — copied into the crate beside `zone.tab` and
   held by the same oracle. Never a refusal: a zone newer than the copy is
   real, and the build is where that is decided.
3. **Refuse at validate** against the copied list. Earlier, and wrong for every
   zone tzdata adds after the copy was taken.

**My leaning:** 2. It is the shape `advisories` already has for a resolver
that may not answer: said, never fatal, and decided where the answer means
something.

## Q-106 — The steps an operator edits most run before the ones that cost most

| Field | Content |
| --- | --- |
| **Date** | 2026-10-05 |
| **Area** | `atomos-modulekit` (`Registry::ordered`), the module `after` lists, §13 |
| **Status** | open — the copies are done ([0023](measurements/0023-the-copies-last.md)); the rest waits |

Every step after a changed one runs again, and once a step that installs
packages has run, nothing after it comes from the cache. Where the declared
order leaves a choice, the registry decides by name, so the cheap steps an
operator edits most come before the expensive ones: the hostname and the
timezone are ready in the second round, the kernel and every service in the
third. Measured on the example gateway, warm, with the copies already last:

| Edit | Build | Steps run, of 18 |
| --- | --- | --- |
| Nothing | 1.35-1.43 s | 0 |
| `motd` (a copy) | 1.4 s | 1 |
| `system.hostname` | 72.7 s | 17 |
| `system.timezone` | 65.1 s | 15 |
| A user's SSH key | 71.2 s | 14 |

Nothing declares that it needs the hostname or the timezone before it; `ssh`
declares the accounts and users, because it writes their keys.

1. **Leave the order to the names.** Simple; every edit above is a minute.
2. **Name the order where it pays**, as for the copies: `hostname` and
   `timezone` after every module that installs a package, with a test of the
   order. Cheap edits for those two. What it risks is a maintainer script that
   reads `/etc/hostname` or `/etc/localtime` while it installs and now sees the
   base image's; none of the modules' packages do that I know of, and the QEMU
   acceptance test would show what the example's do.
3. **Order by cost in the registry**: of the modules that are ready, those that
   install packages first, one at a time rather than a round at a time. General,
   and every new cheap module lands late without anybody naming it — but it
   changes the order of everything at once, and the same risk applies to every
   pair it swaps.
4. For the SSH key, more than an order: `ssh` would have to install the server
   in one step and write the keys in a later one, so that a key is a cheap step
   and the package is not reinstalled for it.

**My leaning:** 2 now, with the acceptance test and the reproducibility check
(0022) run on the new order; 4 when `ssh` is next touched; 3 only if the list in
2 keeps growing.

## Q-107 — Overflow is checked in the tests and not in the binary that ships

| Field | Content |
| --- | --- |
| **Date** | 2026-10-05 |
| **Area** | `[profile.release]`, §6a, §7 |
| **Status** | open — measured, nothing changed |

The tests and the fuzz targets run in the debug profile, where an integer that
overflows stops the program. The release binary is built without
`overflow-checks`, Rust's default, so the same overflow there wraps and the
build goes on with a wrong number — a length, an offset, a count in an image.
Untrusted input is mostly handled with checked arithmetic (33 places), and the
fuzz targets would have found an overflow on the paths they reach; what is left
is whatever neither reaches, in the one build that matters.

Measured with the release profile as it is and with `overflow-checks = true`
(`panic = "abort"` stays, so a check that fires stops the build), on the example
gateway, the two binaries alternating:

| Build | As shipped | With overflow checks |
| --- | --- | --- |
| Warm, nothing changed | 1.35, 1.38, 1.40 s | 1.37, 1.39, 1.38 s |
| After the `motd` changed (old order: 13 steps) | 64.8, 69.4, 69.5, 69.0 s | 64.2, 64.4, 64.3, 73.2 s |

No difference above the noise, and the same image. A build's time is apt,
dpkg, zstd and the cache, none of them this code; the Rust that runs is a few
hundred milliseconds of it.

1. **Check overflow in the release profile.** A wrong number in an image
   becomes a stopped build that says where.
2. **Leave it**, and rely on checked arithmetic where input is untrusted and on
   the fuzz targets.

**My leaning:** 1. It is the §6a direction — a build says what it cannot do —
and it costs nothing measurable. Yours, because it changes a profile setting
that 0012 measured as a whole.

## Q-108 — A template error no longer quotes the line

| Field | Content |
| --- | --- |
| **Date** | 2026-10-05 |
| **Area** | `atomos-template`, [decision 0018](decisions/0018-what-a-template-error-says.md), §6 |
| **Status** | open — built; to be confirmed or overturned |

[Decision 0017](decisions/0017-the-whole-template-language.md) promised that a
template error quotes its line and lists the names in scope. It never did in the
shipped binary: the engine draws that only in a debug build, so the tests passed
on a message nobody running `atomos` saw. [The command line's](cli.md) rule for
the parser is the opposite — no line of the file is printed, because one may be
a secret written where a reference belongs.

Built: one message in every build — file, line and column, the engine's words,
and for a name nobody set the name and the names that are set, never a value
and never the file's text. 0018 records it and supersedes that part of 0017.

1. **Keep it.** The parser's rule, everywhere.
2. **Quote the line in every build**, as 0017 said: more context, and the line
   and the values in scope in every log the error reaches.

**My leaning:** 1.
