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
| Q-111 | `atomos write-image` asks, naming the disk, and writes after `yes` — `--yes` for scripts, refused without a terminal — zeroing what the image does not hold with `BLKZEROOUT` (`FALLOC_FL_ZERO_RANGE`), past the page cache; built. The comparison with `dd` on a device needs root and is still to run — [the CLI](cli.md#atomos-write-image-source-destination) |
| Q-112 | A PPPoE network's session device has the network's name, its port a derived one; NetworkManager gains `/dev/ppp` and `AF_PPPOX` with the profile; every rule lands on the right interface by itself — [decided, to build](planning/decided.md#q-112--a-pppoe-networks-session-has-its-name) |
| Q-113 | The kiosk navigates its own origin or an `allow` list; shows a remote or a local web page (`service:` waited for) or any application (`command:`), on Weston or on the console in text, as an account or — warned about every build — as root; Chromium set right by managed policy; no shipped unit touched. Built, and booted: a page that goes where it may and is refused elsewhere, and a text kiosk on a VM's console — [the kiosk module](modules/kiosk.md) |
| Q-114 | The build makes a virtual machine's pools (`mkfs.btrfs` in the sandbox, UUIDs from the configuration — not reproducible as measured, Q-118); **persistence follows from the configuration: built**, a stateless image saying so; **mounts by UUID, label or a btrfs subvolume: built**, on every target, booted with two filesystems somebody else made; a stateless image applies its assignment file at every boot through a service of its own — [decided](planning/decided.md#q-114--the-build-makes-a-virtual-machines-pools-persistence-follows-from-the-configuration), [mounts](schema/README.md#a-filesystem-that-exists-already-is-mounted-by-what-it-is) |
| Q-115 | The vault at boot: the installer seals its key as a TPM-bound systemd credential, an early unit asks or loads it, `atomos-agent` holds it, a table in the image says which unit may read which entry, asked of the kernel — [decided, to build](planning/decided.md#q-115--the-vault-at-boot) |
| Q-116 | A `bonds:` part of the settings file, the bond named as a port; LACP by default, active-backup and the balance modes under clear names, checked every 100 ms; built, read back by `nmcli`, and booted: two machines on two wires agree on LACP — [the settings file](settings.md) |

---

## Q-117 — apt and dpkg: what was measured, and three cuts that need you

| Field | Content |
| --- | --- |
| **Date** | 2026-10-10 |
| **Area** | The `apt` module, the planner (Q-106), the build sandbox (decision 0010), §13 |
| **Status** | open — measured; the safe gain is built; three structural cuts wait for this |

[Measurement 0027](measurements/0027-where-a-package-step-goes.md) has every
number; the short version, as asked:

1. **The split.** One apt run, cold: the gateway's 125 packages take index 1.0 s,
   download 5.0–6.0 s, **unpack 3.3 s (18 %)**, configure 5.4 s, apt around dpkg
   3.0 s; the kiosk's 351 take index 1.1 s, download 11.7–18.9 s, **unpack
   9.7 s (25 %)**, configure 7.2 s, apt 5.8 s. Downloaded already, unpacking is
   26 % and 41 %. Decompression is 6.0 s of the kiosk's 9.7 s unpack.
2. **What dpkg can do by itself: nothing.** `DPKG_DEB_THREADS_MAX` leaves
   unpacking Chromium at 2.02 s either way, though its payload has 14 xz blocks;
   there is no switch to the system's decompressor, and `xz -T0` per package is
   slower over all 351 (6.88 s against 6.01 s), because almost every package is
   small and single-block.
3. **Clone, patch, own fetching.** A clone: no, for the reasons you gave. A
   patch that unpacks in parallel: sixteen packages at once decompress in 1.03 s
   instead of 6.01 s, so **at most ~6 s of a kiosk's ~40 s cold build and ~2 s of
   a gateway's** — not worth a dpkg fork carried across releases. Fetching the
   `.deb`s ourselves: **no gain** — apt's one pipelined connection did 11.6 s,
   four persistent connections 11.8 s, eight 23.1 s; the link is the limit.

**What the measurement found instead: the step structure.** The gateway's
eleven package steps took **38.4 s**; the same packages in one apt run take
12.8 s. Each step re-read all package lists three times because apt's binary
caches were off. **Built**: apt's parse of the lists is kept beside the shared
lists (`Dir::Cache::srcpkgcache`), outside the image — **38.4 s → 30.7 s**, the
cold build 54.6 s → 42–47 s, nothing in the image changed.

What is left is about **1.5 s of fixed cost per package step**: the index check
(0.4 s), apt's resolving (0.3 s), `autoclean` (0.15 s), and the sandbox's
boundary, which grows with the tree from 0.25 s to 0.85 s. Three cuts, each a
change of something decided:

a. **One index check per build.** The first package step that runs in a build
   runs `apt-get update`; later steps of the same build do not, because apt
   refreshed the shared lists minutes ago in this build and the engine's check
   of the archive (Q-079) says nothing changed since. **About 4 s** per gateway.
   It moves §13's line: atomos would decide, besides *whether* apt runs, that apt
   already refreshed its lists in this build.
b. **Adjacent package steps as one apt run.** The planner already puts every
   package step first (Q-106); running them as one sandbox and one `apt-get
   install` saves the fixed cost of all but one — **about 13 s** of a cold
   gateway. The price is the cache's grain: an edit of one module's packages
   reinstalls all of them (~13 s) rather than its own step and those after it.
c. **An overlay at the sandbox's boundary.** The tree stays data (decision
   0010), but within a build it is written to disk once, mounted read-only under
   an overlay with a fresh upper directory per step, and only the upper
   directory — what the step changed — is read back. **About 5–7 s** per
   gateway, more for larger images, and it scales with what a step changes
   rather than with the whole tree. It changes decision 0010's mechanism.

**My leaning:** **a** and **c**, not **b**. Both keep every step its own cache
entry and change no image; **b** trades the cheap edit Q-106 bought for a faster
cold build, and an edit is what a person waits for most often.

---

## Q-118 — A virtual machine's pool: `mkfs.btrfs` makes a different disk every time

| Field | Content |
| --- | --- |
| **Date** | 2026-10-10 |
| **Area** | Q-114 (the build makes a virtual machine's pools), §13, `atomos-image` |
| **Status** | open — measured; the pools are not made until this is answered |

Q-114 decided that the build runs `mkfs.btrfs` from the image's own
`btrfs-progs` in the sandbox, with the UUIDs derived from the configuration *so
that the same configuration is the same disk*. **That second half cannot be had
from `mkfs.btrfs`.** Measured with btrfs-progs 6.14, Debian's: two runs on two
files of 256 MiB, with the same `--label`, `--uuid`, `--device-uuid`, the same
`--rootdir` and the same `--subvol`s, differ in **2032 bytes**:

- the **chunk tree's UUID** is drawn at random, and every tree block carries it;
- **each subvolume's UUID** is drawn at random, in its root item and in the UUID
  tree;
- the root items' `ctime`/`otime` and the root directories' times are **the
  clock** when it ran — `SOURCE_DATE_EPOCH` is not read, and no option sets any
  of the three.

So a virtual machine's disk with a pool would be a different file every build,
and §13's promise — the same configuration, the same bytes — would end at the
ESP. Three ways:

a. **A btrfs writer of our own**, as atomos writes squashfs, FAT, GPT, qcow2,
   VMDK and VHD itself. What a pool needs at build time is small and fixed: an
   *empty* filesystem with its subvolumes — the superblock and its copies, and
   one leaf each for the chunk, root, extent, device, filesystem, checksum, UUID
   and free-space trees — with every UUID and time derived. Held to `btrfs
   check` and `btrfs inspect-internal dump-tree` against `mkfs.btrfs`'s own
   output (equal but for the UUIDs and times), fuzzed where it reads, and mounted
   in the VM boot test. No program on the build path at all. **About a day.**
b. **`mkfs.btrfs` as decided**, the two UUIDs it takes derived, and the rest a
   **named exception to §13** beside packages: a VM's disk with pools differs
   build to build, the UKI on its ESP does not. **An hour or two.**
c. `mkfs.btrfs`, then rewrite its random UUIDs, its times and every checksum
   over them ourselves: half a writer's knowledge, and broken the day `mkfs`
   lays out a tree differently. Not recommended.

**My recommendation: a** — for the reason atomos writes every other format
itself: byte identity is the contract, the filesystem a pool starts as is tiny
and fixed, and there are oracles to hold it to. Until this is answered the
pools stay unmade, as today (the build says so under "Not built yet"); the
other halves of Q-114 — mounts by UUID, label or btrfs, and the assignment
service of a stateless image — do not wait for it.

---

## Q-119 — The assignment at boot: what the service applies, and when

| Field | Content |
| --- | --- |
| **Date** | 2026-10-10 |
| **Area** | Q-114 (stateless assignments, interface assignments in the YAML), Q-052, Q-060, §12, §15 |
| **Status** | open — a design, and one hardening exception it needs |

Q-114 decided that the assignment file goes into a stateless image and a small
Rust service of its own applies it at every boot — "as much as possible at
compile time, only the assignment at run time" — and that interface
assignments may be written in the YAML, by the identifier that identifies an
interface best. Building it, three things turned out not to be settled:

1. **What the service applies, given that the build already can.** `atomos
   build --settings` writes the `.link` files and the keyfiles into the image
   today — the router, the client and the kiosk boot that way. For a stateless
   image the assignment is therefore *already* applied at compile time; what a
   service at boot would add is either nothing, or the same work moved.
2. **When.** A `.link` file renames a socket only if it is there when
   `systemd-udevd` first sees the socket, so a service that writes them runs
   **before udev** — and every unit atomos writes carries the baseline, whose
   `PrivateTmp=yes` orders a unit after `systemd-tmpfiles-setup.service`, which
   comes after `local-fs.target`, which waits for devices udev announces: an
   **ordering cycle**. Such a unit needs `PrivateTmp` lifted, by name, as a new
   §15 exception — which is a change to CONTRIBUTING.
3. **The identifier** in the YAML. A hardware address names one machine; the
   **PCI path** (`pci-0000:03:00.0`, udev's `ID_PATH`, what a `.link` file
   matches with `Path=`) names *the same slot on every identical machine*, which
   is what "identical machines whose interfaces are known" asks for.

The ways:

a. **Compile time for what the build knows, the service for the rest.** A
   stateless image is bound at build, as today; the service is the target-side
   reader for an *installed* machine, whose settings are on its disk and change
   only through the installer — applied at boot, before udev, to `/run`. One
   pure function (`atomos_settings::profiles`) either way.
b. **One mechanism for every machine.** The build never writes profiles: it
   writes the networks' declarations (Q-060's second file) and, for a stateless
   image, the settings file into the image; the service runs before udev at
   every boot and writes the `.link` files and keyfiles to `/run` — installed or
   stateless, the same path, no special case.
c. **After udev and NetworkManager.** The service renames sockets itself over
   netlink and loads keyfiles through NetworkManager's D-Bus API: no early unit
   and no exception, much more code, and a socket NetworkManager may have
   touched first.

And for the YAML: **`port:` on a network**, taking what the settings file takes
— a hardware address, a bond — **or a PCI path**; a network assigned in the
YAML is not asked by the installer, and binding it again in the settings is
refused (one place per thing, §11c). A stateless target with a declared
network that neither the YAML nor `--settings` binds is a **build error**,
naming it, as Q-114 decided — instead of today's "not built yet".

**My recommendation: b**, with a §15 exception "a unit that runs before udev:
`PrivateTmp` lifted, nothing else", held by a boot test that finds no ordering
cycle — because it is one mechanism for both lives of a machine, which is what
"the permutations stay small, no special cases" asks for. **a** is the smaller
step if you would rather keep compile time wherever it is possible.

---

## Q-120 — The vault at boot: talking to NetworkManager, and a VM that opens unattended

| Field | Content |
| --- | --- |
| **Date** | 2026-10-10 |
| **Area** | Q-115 (the vault at boot), Q-112 (PPPoE, whose password it delivers), §4, §5, §14 |
| **Status** | open — two choices the build of Q-115 cannot make alone |

Q-115 is decided down to its parts: an early unit asks for the passphrase or
loads the TPM credential, `atomos-agent` holds the open vault and answers on a
Unix socket, a table in the image says which unit may read which entry, asked
of the kernel by the peer's cgroup, and **NetworkManager's two secrets go
through a secret agent of atomos's**. Building it, two things are not settled.

**1. How the secret agent speaks D-Bus.** NetworkManager asks a secret agent
over the system bus (`org.freedesktop.NetworkManager.SecretAgent.GetSecrets`,
registered through `AgentManager.Register`); nothing else in atomos speaks
D-Bus. And the agent runs *in the image*, as a program atomos ships beside
itself like `atomos-init` — so it has to run on Debian stable whatever the
build machine is, which is why those are static musl binaries (§5).

a. **`zbus`** — pure Rust, the D-Bus crate most of the ecosystem uses, static
   with musl at no cost. But it is async inside, with an executor of its own
   even behind its blocking API, and §14 keeps async in `atomos-oci` alone: it
   needs a named exception, "the secret agent's bus".
b. **`dbus`** — the binding of `libdbus`, synchronous, widely used. Linking C is
   allowed (§3); but a static musl `libdbus` is not something Debian ships, so
   it would be built from source in the build of the agent — or the agent links
   the image's own `libdbus` dynamically, glibc and all, and is then built for
   the image's Debian rather than shipped beside `atomos`.
c. **A D-Bus client of our own** — the handful of messages the agent needs
   (authentication, `Hello`, `Register`, answering `GetSecrets` with a
   dictionary of variants), synchronous, fuzzed at its parser like every other
   format atomos reads (§4). About two days, and a protocol to own.

**2. How a virtual machine opens its vault with nobody at its console.** Q-115
names two ways — a passphrase typed when asked, and a credential the installer
sealed to the TPM. A virtual machine has no installer (Q-114), and a runner VM
nobody sits at cannot type. systemd already takes credentials **from the
hypervisor** (SMBIOS type 11, `-smbios type=11,value=io.systemd.credential:…`
in QEMU; libvirt and Proxmox have their own spelling), and a unit imports them
with `ImportCredential=`. That would be a third way, for `target: vm`: the
passphrase handed in by whoever starts the machine — and it is also the one way
the acceptance test can open a vault without typing at a console.

a. **Allow it**, for virtual machines only and said in their summary: the
   passphrase as a hypervisor credential; never a fallback after a failed TPM
   seal (Q-115 stands).
b. **Not allow it**: a VM's vault is typed at its console, and the acceptance
   test types it over the serial line.

**My recommendation: 1c and 2a.** 1c because the agent is small, runs as root
in every machine with a secret, and a protocol of a dozen messages is cheaper to
own and to fuzz than either an async runtime in the image or a C library built
for musl; 2a because a runner VM is exactly the machine nobody types at, and the
hypervisor is the one thing a VM trusts already. Until this is answered, the
vault stays out of the image (as today) and PPPoE (Q-112), whose password it
delivers, waits with it.

---

## Q-121 — PPPoE over VLAN 7 on a socket of its own: the port rule refuses it

| Field | Content |
| --- | --- |
| **Date** | 2026-10-10 |
| **Area** | Q-112 (PPPoE device names), Q-046 and §11c (the port rule), the settings check |
| **Status** | open — found while preparing Q-112; Q-112 itself waits for Q-120 |

The commonest German uplink is PPPoE **tagged with VLAN 7** on a socket that
carries nothing else — the modem's port. The schema says so (`vlan: 7` beside
`address: pppoe`), and the settings bind it `tagged: true`. But **the port rule
(§11c, Q-046) refuses a socket with only tagged networks**: exactly one network
arrives untagged on every socket, because that network's name is what the
socket is called and what a VLAN device sits on. So the commonest uplink cannot
be bound today, and declaring an untagged network on the modem's port to
satisfy the rule would be a network that is not there.

Q-112 names two devices: the session `external`, and the port PPPoE runs over,
`external_port`. Over VLAN 7 there are three — the session, the VLAN device the
frames go out on, and the socket under it — and the socket has no network to be
named after.

a. **A socket that carries only PPPoE networks, each tagged, is allowed**, and
   named after the network: the socket `external_port`, the VLAN device on it
   `external_vlan`, the session `external` — each cut to fifteen characters and
   refused where it collides with another network's name, as Q-112 decided.
   Nothing but the session carries an address; the firewall's rules name
   `external`, and the port and the VLAN device accept nothing (default deny,
   no address, no route). The port rule stays one rule for every other socket.
b. **Keep the port rule as it is**: a modem port with VLAN 7 needs an untagged
   network declared beside it — one with no address of its own, which the
   schema would have to learn first.
c. **Bind it untagged and let `vlan:` imply the tag** for PPPoE alone — which
   breaks the rule that a network bound untagged carries no tag on this machine,
   whatever its id.

**My recommendation: a** — the rule exists so that every socket has a name and
a tagged network has something to sit on, and a socket only PPPoE uses gets
both from the PPPoE network itself, without a network that is not there.

No other question is open.
