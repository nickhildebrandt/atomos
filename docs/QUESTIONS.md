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
| Q-060 | `atomos-settings` gets both: the declarations as a second file and the pure function that turns declarations plus bindings into keyfiles. It still depends on nothing, which is the consistent continuation of Q-054. The oracle stays `nmcli --offline connection modify`. Built: the function, `atomos_settings::profiles`, which `atomos build --settings` runs; the declarations file waits for the installer that reads it — [the settings file](settings.md) |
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
| Q-075 | Confirmed as built: `vm.pools`, an ESP of one fixed size (superseded by Q-097: room for the largest UKI), a 128 MiB floor per pool, one disk per pool with `enforce_integrity: false`, only `qcow2` for a VM, the console on `tty0` and `ttyS0` — [the VM target](planning/the-vm-target.md) |
| Q-076 | The folded base image is kept — in the **step store**, not the blob store, checked against a hash atomos records. It is atomos's own derived output, so a step result's trust level; somebody rewriting tree and hash together is already on the machine — [the base image](build/base-image.md) |
| Q-077 | **A sandbox per build**, and a lock only around a package step's apt run: different configurations must build at once on one machine; the downloads (base image, packages) stay shared, the working area does not. What a crashed build leaves behind is cleared — [the sandbox](build/sandbox.md) |
| Q-078 | The manifest's digest goes into the **store's address**, not the plan's key: a layer is only served on the base it was made on, and `validate --plan` stays offline and unchanged — [the cache](build/cache.md) |
| Q-079 | The state of Debian's archive — a digest over the `SHA256:` lines of the `Packages` indexes in the signed `InRelease` files — decides whether a package step can be served from the cache; apt decides everything once it runs — §13 |
| Q-080 | Every step result carries a hash noted when it was kept, not only the base tree — §13 |
| Q-081 | The acceptance tests share the downloads under `target/` and keep the step store empty: every step still runs |
| Q-082 | The chain stays: a security update re-runs the first package step and everything after it. The archive's state goes into the store's address from the first package-installing step on; which modules install packages is computed at compile time; the digest is over the `Packages` lines, not the whole `InRelease`; the signature is always checked (§13); an archive that cannot be asked means building from the cache and saying so loudly, in the report and the manifest |
| Q-061 | The mount unit is enabled with a **short device timeout** — loud and fast — because a missing pool is a broken machine and should look like one; the acceptance test gets a named entry that falls away when the installer creates a pool. Mechanism as described: the pool's label is its name, `btrfs-progs` in the image, one mount unit per subvolume with a path escaper. And the precision that goes with it: only targets that *need* configuration fail visibly, while PXE and the VM target are deliberately unconfigured and boot through — §14a |
| Q-107 | Overflow is checked in the release profile too: an overflow stops the build and says where. Measured at no cost — `overflow-checks` in the workspace's `[profile.release]` |
| Q-108 | A template error says file, line and column, the engine's words, and for a name nobody set the names that are set — never a value, never the file's text, the same in every build — [decision 0018](decisions/0018-what-a-template-error-says.md), §6 |
| Q-096 | A `wlan` block on a machine whose `drivers` does not name `wifi` is refused, pointing at the block and saying to add it; the hardware a machine has is something the configuration says. The installer will check that the card works and say so if it does not — [the installer](planning/the-installer.md) |
| Q-104 | Not reported upstream — the owner's decision, confirmed 2026-10-07: the fix is carried — MiniJinja 2.24.0 plus a patch for repeating a sequence (checked length, an empty one at once) and for printing one past the output's bound — until a release has it; the merge tier says when a newer release is out — [third_party](../third_party/README.md), §4 |
| Q-105 | `validate` notes a timezone that is in neither tzdata's `zone.tab` nor its other zones and links, copied beside it and held to the machine's tzdata by an oracle; never a refusal — the image's zoneinfo decides — [the timezone module](modules/timezone.md) |
| Q-097 | Every ESP, in every output, is one size: room for the largest UKI FAT32 can hold (4 GiB less a byte, decision 0002) and 64 MiB for the filesystem — its upper bound is its lower bound; a UKI that does not fit is refused when it is made. Supersedes Q-075's 1 GiB — CONTRIBUTING §14a |
| Q-103 | apt's download directories are always bound — to the shared cache, or to an empty directory of the build's own — and the mount points the sandbox makes are taken away again, so a cached and a fresh build give the same image by construction; the apt test checks the base image's directories — [the sandbox](build/sandbox.md) |
| Q-099 | A copy into sshd's, sysctl's, modprobe's or systemd's directories — the places the hardening lives — is refused with no exception, naming the field to use instead; and generally, whoever touches a file atomos writes stops the build, unless the configuration says so where it names the file: `replaces_atomos` on a single copy, for a file atomos writes of its own accord — §12 |
| Q-095 | A pair may be open on some ports and narrowed to groups on others; a port in both is refused, and an open entry without ports carries every port. A route's rate is a named limit of its entry, shared by all its rules; the narrowing is claimed per port as a yes or no over `nft -j list ruleset`, read by the daemon — [the firewall](modules/firewall.md) |
| Q-100 | Version 2 of the vault ends with a seal over every line above it, made with the master key; a vault whose lines are not the ones its seal was made over does not open. Version 1 is still read and is sealed on the next write — [decision 0019](decisions/0019-the-vault-sealed-whole.md) |
| Q-098 | jemalloc through `tikv-jemallocator` as the CLI's global allocator; mimalloc measured beside it — better maintained, equal in time, a fifth more memory — and named as the fallback ([0020](decisions/0020-jemalloc.md), [0025](measurements/0025-the-allocator-three-ways.md)) |
| Q-101 | every value printed as one YAML value, placed by where it lands in the rendered text — whole and quoted where a value goes, escaped inside quotes, indented in a block, refused against unquoted text — unless `| raw` ([0021](decisions/0021-a-value-is-one-value.md)) |
| Q-102 | atomos-init's pure half is a library the fuzz crate links, and `read_cmdline` fuzzes the kernel command line; atomos-testd's readers — the claims file and its JSON — are covered by properties, which found a carriage return lost at the end of a claim |
| Q-106 | the order is worked out from what each step reads and writes: a step graph, programs before files, the expensive first, contradictions an abort, every declaration checked when the step runs; the SSH server and its access, an account and its keys, are steps of their own ([0022](decisions/0022-the-order-is-worked-out.md), [0026](measurements/0026-the-order-worked-out.md)); the parallel stages are Q-110 |
| Q-083 | A narrow OpenPGP verifier of our own on `ring` — version 4, RSA and Ed25519, SHA-2, subkeys only with their cross-signature — fuzzed, held to `sqv` and `gpgv` as oracles; the archive check of Q-079 asks with it — [decision 0024](decisions/0024-a-verifier-of-our-own.md) |
| Q-084 | Each `.deb`'s SHA-256 from the signed `Packages` index, fetched by the hash the verified `InRelease` names and kept as read; the SBOM is SPDX 2.3 JSON beside the image — [decision 0025](decisions/0025-each-package-checksummed-and-an-sbom.md) |
| Q-085 | `uki`, `qcow2`, `vmdk`, `vhd` and `raw`, several per build, each a writer of one layout; `raw` of a machine that is not virtual is its ESP alone and the build says so; `atomos write-image` puts a raw image onto a device with progress, everything that would stop it — root first — asked before anything is written; `live_installer` waits for the installer — [decision 0027](decisions/0027-every-disk-from-one-layout.md), [the CLI](cli.md), [still to build](planning/decided.md#q-085--six-output-formats-several-per-build-and-write-image) |
| Q-086 | A variable's command has 60 seconds, always; `timeout:` sets its own, and `timeout: 0` turns it off on purpose; the commands keep running in order — [the schema](schema/README.md#one-thing-a-configuration-may-look-up) |
| Q-087 | `sk-ssh-ed25519@openssh.com` and its certificate type are accepted, with `PubkeyAuthOptions touch-required`; ECDSA and `sk-ecdsa` stay out — [the ssh module](modules/ssh.md) |
| Q-088 | One keyboard layout: a list is refused, since nothing could switch to the second — [the keyboard module](modules/keyboard.md) |
| Q-089 | A rate on a group, or a client in it, that no route narrows to is refused; the group itself stays allowed for its address reservations — [the firewall](modules/firewall.md) |
| Q-090 | Every name every step installs is looked up in the archive's signed indexes before any step runs, all unknown ones refused at once with the nearest names (the index Q-084 reads, rather than `apt-cache show` in the sandbox, which reads the same index later); the check step knows the accounts Debian makes from lists carried in atomos — base-passwd's with ids, the ones packages create by name, written from the archive by a script — never the build machine's — [decision 0026](decisions/0026-the-accounts-debian-makes.md), [the accounts Debian makes](build/accounts.md) |
| Q-091 | A hardening drop-in for every daemon atomos enables — dnsmasq, NetworkManager, chrony — each under an exposure ceiling held by `systemd-analyze security` offline and on the running machine, and a boot test that it answers; what runs as shipped (`sshd`, the console logins, the bus, systemd's own) is a list with reasons that every running service is held to — [the hardening module](modules/hardening.md#hardening) |
| Q-092 | `runtime:` — `java`, `node` or `dotnet` — on a service lifts `MemoryDenyWriteExecute` through §15.6's `JustInTime`, and every service claims the baseline as systemd reads it, a runtime's differing in that one directive — [the services module](modules/services.md#hardening) |
| Q-093 | `state: true` alone is refused, since the writable layer is memory, and outright on `network_boot`; a service names a subvolume with `subvolume:` — declared with no `mount` of its own — and it is mounted where the service keeps its state, the unit waiting for it. Mounting itself is the storage half the installer brings — [the services module](modules/services.md) |
| Q-094 | Every initramfs carries Debian's `busybox-static` at `/bin/busybox`, fetched at build time by the checksum the signed index names (the newest across the suites, in Debian's order of versions), kept, and nowhere in the root filesystem; the record and the SBOM name its package; a test image boots with `atomos.rescue` — [atomos-init](boot/atomos-init.md) |
| Q-109 | A `kiosk:` block, `user` (a declared service account) and `url`: Weston in its kiosk shell from a unit of atomos's, in a session on the first console, and Chromium in kiosk mode in it, confined as far as a browser goes; the machine's locale and keyboard reach both; no X server; a `screendump` acceptance test reads the page off the screen, in German and typed on a German keyboard — [the kiosk module](modules/kiosk.md) |
| Q-110 | Every format a build writes is written on a thread of its own once the UKI exists, the UKI among them: 2.7 s for four instead of 5.8 s; steps in parallel wait for a measurement, and keys that depend only on what a step reads are a question of their own when taken up — [decision 0027](decisions/0027-every-disk-from-one-layout.md) |

---


## Q-111 — `atomos write-image`: ask before overwriting, and the zeroes

| Field | Content |
| --- | --- |
| **Date** | 2026-10-07 |
| **Area** | `atomos write-image` (Q-085), the CLI |
| **Status** | open — built as `dd` behaves; both points below change what it does |

`write-image` is built as Q-085 says: what `dd` does, comfortable and visible.
Before the first byte it refuses a non-root user, an image that is not a raw
GPT disk, a partition, a mounted disk, one something else holds (it is opened
exclusively), and one that is too small. Two things are not decided and change
how it behaves.

**Whether it asks.** It writes as soon as those checks pass, as `dd` does. One
character wrong in `/dev/sdb` is somebody's data disk — unmounted disks are the
ones the checks cannot protect.

1. **As built**: no question; the checks above are the protection, and scripts
   use it as they use `dd`.
2. **Ask, naming the disk** — vendor, model, size, removable or not, read from
   `/sys/block` — and write only after `yes`; `--yes` for scripts, and without a
   terminal it refuses unless `--yes` is given.
3. **2, and refuse a disk that is not removable** unless `--force`: a stick or a
   card is the case this command is for, an internal disk is the accident.

**The zeroes.** A device gets every byte, so a `raw` boot stick of an installed
machine — 4 GiB of ESP, a few hundred megabytes of it used — is 4 GiB written,
minutes on a USB 2 stick.

a. **As built**: every byte, as `dd`.
b. **What the image holds, and `BLKZEROOUT` for the rest**: the kernel zeroes a
   range with the device's own command where it has one — fast on an SSD or an
   NVMe drive — and by writing where it has not, which is no slower than (a).
c. **What the image holds, and nothing for the rest**: right for atomos's own
   images — free FAT clusters and empty pools mean nothing — and wrong for any
   image that counts on its zeroes, which this command cannot tell apart.

**My leaning:** 2 and b. A question naming the disk costs a second and is the
one protection against the mistake the checks cannot see; `BLKZEROOUT` keeps
`dd`'s result and takes the device's fast path where there is one.

## Q-112 — A PPPoE network has two devices: which one has its name?

| Field | Content |
| --- | --- |
| **Date** | 2026-10-07 |
| **Area** | The network phase, the profiles the build writes for a machine whose wiring it knows, the firewall |
| **Status** | open — every other kind of network's profile is built; a PPPoE network's waits for this |

The network phase rests on one rule: **every network is a kernel device with
the network's name**, because dnsmasq binds to it, the ruleset says
`iifname "<name>"`, and the claims ask for it by name. For an ethernet network
the device is the port, renamed by a `.link` file; for a tagged one it is the
VLAN device on top of the port.

A PPPoE network has **two** devices: the port the session runs over, and the
`ppp` device the session makes. The traffic of the network — the public address,
everything the firewall decides about the outside — is on the second. Both need
names, and they cannot both have the network's.

1. **The session has the network's name; the port gets a derived one** —
   `external` is the `ppp` device, and the port is renamed to something like
   `external_port`, cut to fit the kernel's fifteen characters. The rule above
   holds as it is: the device that carries the network's addresses is the one
   with its name. The derived name has to be refused where it would collide
   with another network's.
2. **The port has the network's name; the session gets a derived one** — and
   the ruleset, dnsmasq and the claims learn that a PPPoE network's traffic is
   on another device than the one named after it. Simpler to name, and a
   special case in three places.
3. **The port is not renamed**, and the profile names its parent by the name the
   installer found it under. Nothing derived, and a name that changes when a
   card is added, which is what binding by hardware address exists to avoid.

**My leaning:** 1. The rule stays one rule, and the port of a PPPoE network is a
device nothing but the session ever touches, so its name can be anything that is
stable. Whichever it is, NetworkManager's confinement (Q-091) gains `/dev/ppp`
and the `AF_PPPOX` socket family with it, for the `pppd` it starts — granted with
the profile and proved by its boot, not before. The gateway example's `external` is PPPoE, so until this is answered its
acceptance test boots without its networks' profiles, as it does today.

## Q-113 — May the kiosk leave its page's site?

| Field | Content |
| --- | --- |
| **Date** | 2026-10-08 |
| **Area** | The kiosk (Q-109), Chromium's policy |
| **Status** | open — the kiosk is built; whether it may follow a link elsewhere waits for this |

The kiosk shows one page. Its browser has no address bar, no developer tools and
no downloads, and asks nobody anything on its own — but a link on the page is
followed as a browser follows one, to any site at all. A kiosk in an entrance
hall whose page links to a supplier's site, or whose page is replaced by
somebody who can edit it, then shows whatever is behind the link, and nobody at
the screen can come back: there is no back button in kiosk mode.

Chromium's policy can hold it to an allow-list (`URLBlocklist: ["*"]` and
`URLAllowlist` naming what may be shown). Which list:

1. **The page's own site, and nothing else** — the origin of `kiosk.url`:
   scheme, host and port. Nothing to write, and a page that loads a script or a
   font from elsewhere still does, because the list is about what is
   *navigated to*, not what a page loads. A link elsewhere shows Chromium's
   "blocked" page, and the kiosk reloads its own page when the unit restarts.
2. **The page's site, and a field for more** — `kiosk.allow: [...]`, a list of
   further sites the kiosk may go to: an intranet and its single sign-on, a
   dashboard and the vendor's login page.
3. **Nothing held** — the kiosk is whatever its page makes it, as now.

**My leaning:** 2, built as 1 with the field empty. Leaving the page's site is
the one way a kiosk can end up showing something its configuration did not
name, and a login page on another host is common enough that "only the origin"
would be the reason somebody asks for a switch.

## Q-114 — Who makes a virtual machine's pool a filesystem?

| Field | Content |
| --- | --- |
| **Date** | 2026-10-08 |
| **Area** | Storage (installer step 2), the `vm` target, Q-061 |
| **Status** | open — the image's half of storage is built for an installation; a virtual machine's pools wait for this |

Q-061 decided how an image mounts its pools: the pool's label is its name, one
mount unit per subvolume, and a machine whose pool is missing fails at boot,
loudly and within seconds — *on a target that needs configuring*. An
installation is one: the installer makes the pool on the disks it was given.
A virtual machine is not: its disk is built whole, with a partition per pool at
the size the image gave it ([the VM target](planning/the-vm-target.md)), and
nobody installs it. Today that partition is empty, and nothing turns it into a
btrfs filesystem with the pool's name and its subvolumes.

1. **The build.** The partition is made into a filesystem when the disk is
   written: `mkfs.btrfs` from the image's own `btrfs-progs`, run in the build
   sandbox on a sparse file of the partition's size, with the pool's name as
   its label, its subvolumes made by `--subvol`, and its UUIDs derived from the
   configuration so that the same configuration is the same disk (§13). The
   file is written into the disk where the partition is. The virtual machine
   boots with its pools there, the mount units are the installation's, and the
   acceptance test answers the `storage:` claims instead of excusing them.
2. **The first boot.** A unit on the virtual machine formats the partition the
   build laid out — found by the GPT name the build gave it — when it holds no
   filesystem at all, and makes the subvolumes. The image stays small, and
   making a filesystem is code that runs on a machine, which the installer will
   need too.
3. **Neither, yet.** A virtual machine's pools stay empty and unmounted until
   the installer exists, and whatever makes them then is reused.

**My leaning:** 1. A virtual machine's disk is the one disk the build has in
front of it, so making its filesystem is part of building it, as laying out its
partitions already is; and nothing that runs on a machine ever decides on its
own that a partition looks empty enough to format. Until this is answered a
virtual machine with a pool gets no mount units — a mount that could only ever
fail is not one to write.

## Q-115 — The vault at boot: what opens it, what holds it, who may ask

| Field | Content |
| --- | --- |
| **Date** | 2026-10-08 |
| **Area** | `atomos-vault`, `atomos-agent`, the first boot, the settings file's `vault.unlock` |
| **Status** | open — the file and its cryptography are built (decisions 0012, 0019); nothing opens it on a machine |

The vault travels inside the image, sealed whole with the operator's passphrase
(Q-016, decision 0019), and a machine's settings say how it is opened —
`vault.unlock: password` or `tpm` (master prompt section 20). Four things are
not decided, and each of the secrets waiting for the vault — SSH host keys, the
WLAN passphrase, the PPPoE password, a service's own secret — needs all four:

1. **What is in the TPM, and who puts it there.** A seal to this machine's boot
   state can only be made on the machine, with the passphrase typed there once.
   Recommended: the **installer** seals the vault's opening key as a **systemd
   credential** (`systemd-creds encrypt --with-key=tpm2`, bound to the PCRs that
   measure the firmware and the UKI), and every update — which changes the UKI
   and so the measurement — seals it again from the open vault before the new
   image is booted. No TPM code of atomos's own: systemd's is in every image.
2. **What asks at boot.** Recommended: one unit of atomos's, early, before
   anything that needs a secret: with `password`, `systemd-ask-password` on the
   console (and the serial line); with `tpm`, `LoadCredentialEncrypted=` hands
   it the opening key, and a seal that does not open is a machine that stops
   there and says why — never a fallback to the passphrase (§6a).
3. **What holds the open vault.** Recommended: `atomos-agent`, the one process
   with the master keys in memory (`secrecy`, `zeroize`), confined like every
   unit, answering on a Unix socket and nowhere else.
4. **Who may ask for what.** Each service reaches its own entry and no other
   (Q-019). Recommended: the build writes a table — entry, and the unit allowed
   it — from the `vault:` references and the modules that consume them, and the
   agent asks the kernel which unit is on the other end of the socket (the
   peer's cgroup), never what it says it is. NetworkManager's two secrets go
   through a secret agent of atomos's that asks the same way.

The runtime half — where secrets that arise on the machine are written — lives
on a pool, which the installer makes, so it waits for that either way.

**My leaning:** as recommended in each point. All four lean on what systemd
already does with a TPM and a credential, keep the vault's keys in exactly one
process, and make "which service may read this" a table in the image that a test
can read rather than a convention.

## Q-116 — Link aggregation: how the settings file says two ports are one

| Field | Content |
| --- | --- |
| **Date** | 2026-10-08 |
| **Area** | The settings file, the profiles the build and the installer write (Q-052) |
| **Status** | open — one port per network is built; aggregation waits for this |

The master prompt asks for link aggregation (LACP) to be representable. A
network is bound to a port by its hardware address, and a port carries at most
one untagged network and any number of tagged ones (§11c). An aggregate is two
or more ports that are one, and the networks sit on it as they would on a port.

1. **A `bonds:` part of the settings file**, each a name and its ports' hardware
   addresses, and a network's `port:` naming a bond as it names a hardware
   address. The port rule is unchanged — the bond *is* the port — and the bond
   gets the name the settings give it, refused where it collides with a
   network's.
2. **`port:` takes a list.** Shorter to write, and the second network on the
   same pair of ports has to repeat the list exactly, or it is a second bond
   over the same cards.

Either way, the bond is `802.3ad` — LACP, which is what was asked for — checked
by the link every 100 ms, with the switch on the other end configured to match;
anything else (active-backup, balance modes) is a mode nobody asked for yet.

**My leaning:** 1. A bond is a thing with a name in the room — the switch has a
port-channel for it — and naming it once is what lets two networks share it
without saying it twice.
