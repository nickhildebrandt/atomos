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
| Q-054 | Two new crates, not one: `atomos-settings` for the shared format — parser and writer; the version it had is withdrawn by Q-122 — because it is a contract between sides that do not know each other and two parsers would drift, and `atomos-installer` for the tool with its terminal interface, which only uses it. §5 names both |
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
| Q-104 | Not reported upstream — the owner's decision, confirmed 2026-10-07. The fix was carried as MiniJinja 2.24.0 plus a patch until the engine became atomos's own, `atomos-jinja` (2026-10-11), which mends those three faults and every other found since; nothing is carried any more — [decision 0030](decisions/0030-the-template-engine-is-ours.md) |
| Q-105 | `validate` notes a timezone that is in neither tzdata's `zone.tab` nor its other zones and links, copied beside it and held to the machine's tzdata by an oracle; never a refusal — the image's zoneinfo decides — [the timezone module](modules/timezone.md) |
| Q-097 | Every ESP, in every output, is one size: room for the largest UKI FAT32 can hold (4 GiB less a byte, decision 0002) and 64 MiB for the filesystem — its upper bound is its lower bound; a UKI that does not fit is refused when it is made. Supersedes Q-075's 1 GiB — CONTRIBUTING §14a |
| Q-103 | apt's download directories are always bound — to the shared cache, or to an empty directory of the build's own — and the mount points the sandbox makes are taken away again, so a cached and a fresh build give the same image by construction; the apt test checks the base image's directories — [the sandbox](build/sandbox.md) |
| Q-099 | A copy into sshd's, sysctl's, modprobe's or systemd's directories — the places the hardening lives — is refused with no exception, naming the field to use instead; and generally, whoever touches a file atomos writes stops the build, unless the configuration says so where it names the file: `replaces_atomos` on a single copy, for a file atomos writes of its own accord — §12 |
| Q-095 | A pair may be open on some ports and narrowed to groups on others; a port in both is refused, and an open entry without ports carries every port. A route's rate is a named limit of its entry, shared by all its rules; the narrowing is claimed per port as a yes or no over `nft -j list ruleset`, read by the daemon — [the firewall](modules/firewall.md) |
| Q-100 | Version 2 of the vault ends with a seal over every line above it, made with the master key; a vault whose lines are not the ones its seal was made over does not open. Version 1 is still read and is sealed on the next write — [decision 0019](decisions/0019-the-vault-sealed-whole.md) |
| Q-098 | jemalloc through `tikv-jemallocator` as the CLI's global allocator; mimalloc measured beside it — better maintained, equal in time, a fifth more memory — and named as the fallback ([0020](decisions/0020-jemalloc.md), [0025](measurements/0025-the-allocator-three-ways.md)) |
| Q-101 | every value printed as one YAML value, placed by where it lands in the rendered text — whole and quoted where a value goes, escaped inside quotes, indented in a block, refused against unquoted text, with no way around it since Q-126 ([0021](decisions/0021-a-value-is-one-value.md)) |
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
| Q-112 | A PPPoE network's session device has the network's name, its socket `<network>_port` — the network's name cut, the suffix kept, to fifteen characters — refused where it collides; port and VLAN device carry no address; NetworkManager gains `pppd`, `/dev/ppp` and `AF_PPPOX` with the profile and on no other machine; a connection forwarded out over the session has its segment size clamped. Built, the profiles read back by `nmcli --offline`, the ruleset by `nft --check`; the session's boot waits for the vault that delivers its password (Q-123) — [the networks module](modules/networks.md), [the settings file](settings.md) |
| Q-113 | The kiosk navigates its own origin or an `allow` list; shows a remote or a local web page (`service:` waited for) or any application (`command:`), on Weston or on the console in text, as an account or — warned about every build — as root; Chromium set right by managed policy; no shipped unit touched. Built, and booted: a page that goes where it may and is refused elsewhere, and a text kiosk on a VM's console — [the kiosk module](modules/kiosk.md) |
| Q-114 | Persistence follows from the configuration — a pool makes a machine persistent, none a stateless one, which says so; mounts by UUID, label or a btrfs subvolume on every target; interface assignments in the YAML (Q-119); and **a virtual machine's pools made by the build** (Q-118). All built and booted; the boot-time service it decided was withdrawn by Q-119 — [the schema](schema/README.md#pools-decide-what-the-first-boot-remembers), [mounts](schema/README.md#a-filesystem-that-exists-already-is-mounted-by-what-it-is), [a VM's pool](output/btrfs.md) |
| Q-115 | The vault at boot: the installer seals its key as a TPM-bound systemd credential, an early unit asks or loads it, `atomos-agent` holds it, a table in the image says which unit may read which entry, asked of the kernel — opening it, NetworkManager's secrets and the services' table built ([decision 0033](decisions/0033-the-runtime-vault.md)), the seal [decided, to build](planning/decided.md#q-115--the-vault-at-boot) |
| Q-116 | A `bonds:` part of the settings file, the bond named as a port; LACP by default, active-backup and the balance modes under clear names, checked every 100 ms; built, read back by `nmcli`, and booted: two machines on two wires agree on LACP — [the settings file](settings.md) |
| Q-117 | apt and dpkg stay as they are — no clone, no fork, no fetching of our own; the step structure is cut instead, and both cuts are built: **one index check per build** (the first package step refreshes, the later ones trust the signed state Q-079 established in this build) and **the tree kept from run to run**, laid under each run as an overlay's lower layer, only the upper layer read back and folded in; not one apt run for adjacent steps, which would cost the cheap edit Q-106 bought — [measurement 0029](measurements/0029-one-index-check-per-build.md), [measurement 0030](measurements/0030-the-tree-kept-from-run-to-run.md), [the sandbox](build/sandbox.md#what-it-does) |
| Q-118 | A btrfs writer of atomos's own writes a VM's pool: the state `mkfs.btrfs --rootdir` leaves, held to it by `btrfs check`, line for line by `dump-tree` and `dump-super` and byte for byte, but for UUIDs and times; fuzzed; booted, mounted and found whole after the kernel used it — [decision 0029](decisions/0029-a-btrfs-writer-of-our-own.md), [the format](output/btrfs.md) |
| Q-119 | Compile time, and **no boot-time service**: a stateless image is bound by the build, an installed machine by the installer on its disk, neither needs anything before udev, and no §15 exception is opened. `port:` on a network in the YAML takes a hardware address, a bond or a PCI path; bound there, it is not bound again in the settings; a stateless network nobody binds is a build error. Built, and booted: a client bound by the PCI slots of its cards, with no settings file — [the schema](schema/README.md#naming-the-socket-when-every-machine-has-the-same-one), [the settings file](settings.md) |
| Q-120 | The secret agent speaks D-Bus through `zbus`, under a §14 exception as narrow as `atomos-oci`'s — CONTRIBUTING §15.8, [decision 0032](decisions/0032-networkmanager-asks-the-agent.md); a virtual machine — and only one — opens its vault from a hypervisor credential, said in its summary, never as a fallback after a TPM seal — [decision 0031](decisions/0031-the-vault-opened-at-boot.md) |
| Q-121 | A socket that carries only PPPoE networks, each tagged, is allowed and named after the first — `external_port`, the VLAN device `external_vlan`, the session `external`; the port rule unchanged for every other socket, and held where the image says which networks are sessions. Built, beside Q-112 — [the settings file](settings.md), [§11c](../CONTRIBUTING.md) |
| Q-122 | No file atomos writes and reads back carries a version — configuration, settings, vault, build record. From 1.0 on, every reader keeps itself compatible with every earlier form of its file, migrating by itself; before 1.0 a format may break, and the owner says when stable begins — [§13a](../CONTRIBUTING.md#13a-our-files-carry-no-version) |
| Q-123 | A `vault:` block in the configuration, `unlock: passphrase \| tpm \| hypervisor`, required once any `vault:` entry is referenced and without a default; `hypervisor` only with `target: vm`, `tpm` only with `target: installation`; the summary says which. The settings file's `vault.unlock` goes. A VM's credential `atomos.vault` holds the passphrase, never the master key. The configuration half is built — [the schema](schema/README.md#how-the-vault-opens); opening it at boot is the vault's runtime half, Q-115 |
| Q-124 | A route's `rate` counts and holds each direction on its own: one rate for both, or `{ ingress, egress }` apart, a direction left out not held. A group's and a client's rate become named limits counted by the routes narrowed to the group and nothing else — one group, one bucket. Built — [the firewall](modules/firewall.md) |
| Q-125 | An account's id is derived from its name — a digest into its range, the next free one on the rare collision in the order of the names, said loudly at build time; an optional `uid` may come beside it later. Built — [the account module](modules/account.md) |
| Q-126 | `\| raw` goes — no example or test needed it — and the engine prints a list and a table as Jinja2 does, a table in the order of its keys, as a named difference — [decision 0021](decisions/0021-a-value-is-one-value.md), [decision 0030](decisions/0030-the-template-engine-is-ours.md) |
| Q-127 | The Jinja2 built-ins a configuration can use are added, each held to Jinja2 by recorded cases: `tojson`, `truncate`, `center`, `wordwrap`, `wordcount`, `urlencode`, `filesizeformat`, `striptags`, `xmlattr`, `forceescape`, the test `callable`, the functions `cycler` and `joiner` — not `random`, `lipsum`, `pprint`, `urlize` — [decision 0030](decisions/0030-the-template-engine-is-ours.md) |
| Q-128 | The runtime vault in a subvolume of its own on the first pool, for the agent alone; its master key wrapped by a key derived from the build-time vault's with HKDF; SSH host keys Ed25519 alone, made by Debian, kept by the agent and handed to `sshd` as a systemd credential through the agent's socket — the general way the vault gives a service its files. Built — [decision 0033](decisions/0033-the-runtime-vault.md), [`ssh`](modules/ssh.md); the machine id on the pool is decided, how it gets there is [Q-130](#q-130--how-the-machine-id-reaches-the-pool-before-systemd-wants-it) |
| Q-129 | Rendering a configuration keeps its 16 MiB for text, and prints at most 100,000 values, the error naming the count — [decision 0021](decisions/0021-a-value-is-one-value.md) |

---

## Q-130 — How the machine ID reaches the pool before systemd wants it

| Field | Content |
| --- | --- |
| **Date** | 2026-10-16 |
| **Area** | `atomos-init`, the `identity` module, [the first boot](planning/the-first-boot.md) step 3 |
| **Status** | open — the one part of Q-128 not built: "the machine ID on the pool" is decided; how it gets there before systemd reads it is not |

systemd fixes the machine ID the moment it starts, before it mounts anything:
from `systemd.machine_id=` on the kernel command line, `/etc/machine-id`, the
credential `system.machine_id`, on KVM the hypervisor's product UUID, and
otherwise at random (`machine-id(5)`). The image carries an empty
`/etc/machine-id` on its RAM overlay ([`identity`](modules/identity.md)), so:

- **A virtual machine whose hypervisor gives it a UUID** — libvirt and Proxmox
  always do — already has a lasting ID: systemd takes the UUID. Nothing to
  build. (QEMU started by hand without `-uuid` gives none, and gets a random
  one.)
- **An installation** gets a new ID at every boot: `ConditionFirstBoot=` holds
  at every boot for the Debian units that ask it, a journal kept on the pool
  would start a new directory each time, and whatever keys something by the ID
  sees a new machine. Installations wait for the installer to make their pools
  anyway, so this costs nothing today.

The pool is mounted by systemd, after the ID is fixed. Before systemd there is
only `atomos-init`, which mounts the image and the overlay and hands over; it
loads no disk driver today, though once the image is mounted every module the
machine has is there for it to load.

a. **`atomos-init` reads it from the first pool.** It loads the disks' drivers
   and btrfs from the image's modules, finds the pool by its label, scans a
   pool of several disks, mounts the runtime vault's subvolume, reads
   `machine-id` there — or writes a random one on a first boot — and puts it in
   the overlay's `/etc/machine-id`. On the pool, as decided; but `atomos-init`
   grows a search for disks without udev, module dependencies and a btrfs
   device scan, and **an encrypted first pool is not open then**
   ([Q-131](#q-131--what-opens-an-encrypted-first-pool-now-that-the-runtime-vault-lives-on-it)):
   such a machine stays random.
b. **`atomos-init` reads it from the ESP it booted from** — the partition
   systemd-stub names in `LoaderDevicePartUUID`. The same driver loading, vfat
   in place of btrfs, no scan, and open on every machine with a disk, encrypted
   pool or not. The installer writes the ID to every ESP when it makes the
   pool, since every pool disk has one (decision 0003) and the firmware may boot
   any of them; `atomos-init` writes a random one where it finds none (a virtual
   machine without a UUID). Not secret, so a FAT file is no loss. Beside the
   pool rather than on it.
c. **Nothing on a disk.** The hypervisor's UUID for a virtual machine, as now,
   and for an installation `systemd.machine_id=firmware`, the board's SMBIOS
   UUID: no code, but many boards ship a placeholder UUID that every board of
   the model shares — two machines with one ID, which is what an empty
   `/etc/machine-id` exists to avoid.

**My recommendation: b**, built with the installer. It works for every machine
with a disk, encrypted or not, and the ID is no secret. Option a only works
where the first pool is unencrypted.

## Q-131 — What opens an encrypted first pool, now that the runtime vault lives on it

| Field | Content |
| --- | --- |
| **Date** | 2026-10-16 |
| **Area** | the `storage` module, the installer ([step 2](planning/the-installer.md)), `atomos-agent` |
| **Status** | open — nothing built depends on it: a virtual machine's pool cannot be encrypted (the build would keep its key), and an installation's pools wait for the installer |

[The storage module](modules/storage.md) says an encrypted pool is opened by the
runtime vault. Q-128 put the runtime vault on the first pool. An encrypted first
pool would then hold the key that opens it.

a. **A key derived from the vault's master key**, HKDF under a label of its own
   per pool (`atomos pool <name>`), as the runtime vault's is (decision 0033).
   Nothing is stored anywhere: any image built from the same vault file opens
   the pool, the installer derives the key when it makes the pool, and the
   agent derives it at boot before the pool is mounted. A vault made anew
   (`vault init`) does not open the pool, as it does not open the runtime vault
   either: moving to a new vault is the updater's.
b. **A random key per pool, put into the build-time vault by the installer.**
   But that vault is the file beside the configuration: the installer would
   change the build's input after the fact, and the next build would have to
   carry what one machine's installer wrote.
c. **The runtime vault moves to the first unencrypted pool**, and an encrypted
   first pool needs one that is not. A rule about the order of pools that
   exists only because of where a key is kept.

**My recommendation: a.** No key on any disk, no order of pools to remember, and
the same rule as the runtime vault.
