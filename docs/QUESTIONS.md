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
| Q-015 | `atomos-agent` is the thirteenth crate — §5; called `atomos-keyring` since Q-182 |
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
| Q-058 | A service user is declared under `users` with a marker and referenced by `apps.user`, which gets its field for it. The general principle is §11c in both directions: a thing comes into being in one block, and any block may refer to it by name — §11c, §12b, [the schema](schema/README.md) |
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
| Q-097 | Every ESP, in every output, is one size: room for the largest UKI FAT32 can hold (4 GiB less a byte, decision 0002) and 64 MiB for the filesystem — its upper bound is its lower bound; a UKI that does not fit is refused when it is made. Supersedes Q-075's 1 GiB — CONTRIBUTING §14a; superseded by Q-138, decided and not built yet |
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
| Q-092 | `runtime:` — `java`, `node` or `dotnet` — on a service lifts `MemoryDenyWriteExecute` through §15.6's `JustInTime`, and every service claims the baseline as systemd reads it, a runtime's differing in that one directive — [the services module](modules/apps.md#hardening) |
| Q-093 | `state: true` alone is refused, since the writable layer is memory, and outright on `network_boot`; a service names a subvolume with `subvolume:` — declared with no `mount` of its own — and it is mounted where the service keeps its state, the unit waiting for it. Mounting itself is the storage half the installer brings — [the services module](modules/apps.md) |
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
| Q-120 | The secret agent speaks D-Bus through `zbus`, under a §14 exception as narrow as `atomos-oci`'s — CONTRIBUTING §15.8, [decision 0032](decisions/0032-networkmanager-asks-the-keyring.md) (since 2026-10-19 through libdbus, the exception withdrawn: [decision 0041](decisions/0041-libdbus.md)); a virtual machine — and only one — opens its vault from a hypervisor credential, said in its summary, never as a fallback after a TPM seal — [decision 0031](decisions/0031-the-vault-opened-at-boot.md) |
| Q-121 | A socket that carries only PPPoE networks, each tagged, is allowed and named after the first — `external_port`, the VLAN device `external_vlan`, the session `external`; the port rule unchanged for every other socket, and held where the image says which networks are sessions. Built, beside Q-112 — [the settings file](settings.md), [§11c](../CONTRIBUTING.md) |
| Q-122 | No file atomos writes and reads back carries a version — configuration, settings, vault, build record. From 1.0 on, every reader keeps itself compatible with every earlier form of its file, migrating by itself; before 1.0 a format may break, and the owner says when stable begins — [§13a](../CONTRIBUTING.md#13a-our-files-carry-no-version) |
| Q-123 | A `vault:` block in the configuration, `unlock: passphrase \| tpm \| hypervisor`, required once any `vault:` entry is referenced and without a default; `hypervisor` only with `target: vm`, `tpm` only with `target: installation`; the summary says which. The settings file's `vault.unlock` goes. A VM's credential `atomos.vault` holds the passphrase, never the master key. The configuration half is built — [the schema](schema/README.md#how-the-vault-opens); opening it at boot is the vault's runtime half, Q-115 |
| Q-124 | A route's `rate` counts and holds each direction on its own: one rate for both, or `{ ingress, egress }` apart, a direction left out not held. A group's and a client's rate become named limits counted by the routes narrowed to the group and nothing else — one group, one bucket. Built — [the firewall](modules/firewall.md) |
| Q-125 | An account's id is derived from its name — a digest into its range, the next free one on the rare collision in the order of the names, said loudly at build time; an optional `uid` may come beside it later. Built — [the account module](modules/account.md) |
| Q-126 | `\| raw` goes — no example or test needed it — and the engine prints a list and a table as Jinja2 does, a table in the order of its keys, as a named difference — [decision 0021](decisions/0021-a-value-is-one-value.md), [decision 0030](decisions/0030-the-template-engine-is-ours.md) |
| Q-127 | The Jinja2 built-ins a configuration can use are added, each held to Jinja2 by recorded cases: `tojson`, `truncate`, `center`, `wordwrap`, `wordcount`, `urlencode`, `filesizeformat`, `striptags`, `xmlattr`, `forceescape`, the test `callable`, the functions `cycler` and `joiner` — not `random`, `lipsum`, `pprint`, `urlize` — [decision 0030](decisions/0030-the-template-engine-is-ours.md) |
| Q-128 | The runtime vault in a subvolume of its own on the first pool, for the agent alone; its master key wrapped by a key derived from the build-time vault's with HKDF; SSH host keys Ed25519 alone, made by Debian, kept by the agent and handed to `sshd` as a systemd credential through the agent's socket — the general way the vault gives a service its files. Built — [decision 0033](decisions/0033-the-runtime-vault.md), [`ssh`](modules/ssh.md); the machine id, first put on the pool, lives beside it on the ESP — Q-130 |
| Q-129 | Rendering a configuration keeps its 16 MiB for text, and prints at most 100,000 values, the error naming the count — [decision 0021](decisions/0021-a-value-is-one-value.md) |
| Q-130 | The machine ID lives beside the pool, on the ESP the machine booted from: `atomos-init` reads it there before systemd starts, the installer writes it to every ESP, `atomos-init` a random one where there is none — Q-128's "on the pool" moved on purpose. Built in `atomos-init` — [its machine ID](boot/atomos-init.md#the-machines-id); the installer's half waits for the installer — [decided](planning/decided.md#q-130--the-machine-id-beside-the-pool-on-the-esp) |
| Q-131 | An encrypted pool's key is derived from the vault's master key with HKDF under a label per pool, stored nowhere: the installer derives it, and the agent at boot. Decided, not built — [decided](planning/decided.md#q-131--an-encrypted-first-pool-opens-with-a-derived-key) |
| Q-132 | A `wireguard` block written like `ssh`, each peer's address written; `exposure` names only what is not WireGuard, and without it only WireGuard is reachable from outside; `atomos vault wireguard` makes the server's key, its public half in the keys directory. Decided, not built — [decided](planning/decided.md#q-132--how-wireguard-and-the-exposure-block-are-written) |
| Q-133 | Debian's Caddy; a proxied thing is `<name>.<domain>`; a public certificate by ACME for what is exposed, the internal CA's for everything else. Decided, not built — [decided](planning/decided.md#q-133--the-reverse-proxy) — certificates per service by Q-202 |
| Q-134 | A root offline in the keys directory, a server intermediate in the vault for Caddy, a client intermediate in the keys directory for the build; `clients: certificate` with `users` in a `reachable_from` entry. Decided, not built — [decided](planning/decided.md#q-134--the-internal-ca-and-client-certificates) — superseded in part by Q-180, Q-181 and Q-201 |
| Q-135 | dyndns2 and RFC 2136, in a `dyndns` block of its own. Built, the record asked of the prober standing for the provider (`dyndns:kept`) — [decided](planning/decided.md#q-135--dyndns), [the module](modules/dyndns.md) |
| Q-136 | The journal on the first pool, in a subvolume `atomos-journal`, in memory at most 64 MiB without one; ninety days unless `keep` says, journald's share unless `size` does; the file forwarder with the first program that needs it — and everything logs to the journal. Built — [`journal`](modules/journal.md), [§12d](../CONTRIBUTING.md#12d-everything-logs-to-the-journal); the forwarder is [decided](planning/decided.md#q-136--the-journal) |
| Q-137 | The operator's own Secure Boot keys where the firmware allows, Microsoft's beside them; shim and a MOK where it does not, the installer deciding per machine; no dm-verity, since the signature covers the root filesystem. Decided, not built — [decided](planning/decided.md#q-137--secure-boot) |
| Q-138 | The ESP is max(5 GiB, 3 × 1.5 × the UKI + 2 × the configuration files on it); an update writes only where there is room; a start counts once `multi-user.target` is reached with no image unit failed. Supersedes Q-097. The size is built, for every disk a build writes; the rest comes with updates — [decided](planning/decided.md#q-138--the-esps-size-follows-the-uki-replaces-q-097) |
| Q-139 | The installer: one screen per decision, networks to sockets by plugging in or chosen from a list, and `atomos install --settings <file>` beside it. Decided, not built — [decided](planning/decided.md#q-139--the-installer) |
| Q-140 | Web apps run on Bun, its LTS or newest stable release pinned at build time; atomos fetches the packages from the lock file and the app's build runs without network. Decided, not built — [decided](planning/decided.md#q-140--web-apps-run-on-bun) — superseded by Q-166, Q-167 and Q-206 |
| Q-141 | Debian's PostgreSQL, no `version` field; a cluster of another major is left alone and not started. **Built**: 17 on Debian 13, its data area made at the first boot on the first pool, another major's refused — [the module](modules/postgres.md) — without a pool, Q-172 |
| Q-142 | A container's image is fetched at build time and carried in the UKI; the summary says what it costs. **Built**: fetched, folded and baked into a store Podman reads, nothing fetched at boot; what the summary says of the cost follows the measurement — [the module](modules/containers.md), [decided](planning/decided.md#q-142--container-images-are-in-the-uki) |
| Q-143 | The socket writes additions only, kept on the first pool; it speaks Varlink; the group `atomos-admin` and root may use it. Decided, not built — [decided](planning/decided.md#q-143--the-socket-interface) — withdrawn by Q-173 |
| Q-144 | A prober machine, one namespaced card per network, asks the claims only a network can answer: in the acceptance tests first, then in `build --test` and `atomos test`. Built in the acceptance tests — [the prober](planning/the-prober.md) — and as [`atomos test`](cli.md#atomos-test-file) (§15.9); the rest is [decided](planning/decided.md#q-144--the-prober) |
| Q-145 | `wtmp`, `btmp` and `lastlog` leave the image; `wtmp.db` stays, a documented exception to the journal rule. Built — [`journal`](modules/journal.md), [`apt`](modules/apt.md) |
| Q-146 | `build --test` builds, then tests; without KVM it builds and says why; the test image is derived from the shipped one, lives in the cache, and is never a user's artifact. Decided, not built — [decided](planning/decided.md#the-test-foundation) |
| Q-147 | A `tests:` block of typed kinds and `command`, run on the machine without a shell. Decided, not built — [decided](planning/decided.md#the-test-foundation) |
| Q-148 | The disturbed world: the environment disturbed and the recovery checked, what cannot recover recorded with why; pairwise variants in our own suite. **Built for six disturbances** -- the cables, the provider, DHCP, DNS, the reset button, a reboot (Q-187); the cables found a served network's resolver gone after them, now kept ([measurement 0058](measurements/0058-a-cable-pulled-out.md)) — [disturbing it](cli.md#disturbing-it), [decided](planning/decided.md#the-test-foundation) |
| Q-149 | `atomos-first-boot.service` goes; the claim is the machine ID, the ESP's and the same at every boot; a long run that lives weeks. The claim built — [`atomos-init`](boot/atomos-init.md#the-machines-id); the long run [decided](planning/decided.md#the-test-foundation) |
| Q-150 | NTS by default from PTB and Netnod, at least three sources; `time:` for others; plain NTP only by an explicit opt-out that warns. **Built**: two servers each of PTB's and Netnod's, `time.servers` and `time.nts: false` — [decided](planning/decided.md#time-and-names), [`time`](modules/time.md) |
| Q-151 | dnsmasq validates DNSSEC, `dnssec-check-unsigned` off, measured; an opt-out warns. **Built** where a machine serves networks: checked against the root's keys, `dnssec-check-unsigned` on (Q-234), `dns.dnssec: false` warns, [measured](measurements/0053-what-checking-names-costs.md); a pure client waits for Q-242 — [decided](planning/decided.md#time-and-names) |
| Q-152 | The `dbus` crate (Debian's libdbus) replaces `zbus`, synchronous; §15.8's async exception goes. Built — [decision 0041](decisions/0041-libdbus.md) |
| Q-153 | Chromium's connections to Google documented and measured with each version; wildcards in the kiosk's allow and deny. Decided, not built — [decided](planning/decided.md#the-kiosk) |
| Q-154 | The kiosk under `PrivateDevices=yes`, the console, `/dev/dri` and `/dev/input` bound in, a claim on what it can open; a `devices:` list. Decided, not built — [decided](planning/decided.md#the-kiosk) |
| Q-155 | The flowtable fast path, built under conditions where the research says it pays (Q-195). Decided, not built — [decided](planning/decided.md#the-firewall) |
| Q-156 | Per client, ceilings on concurrent forwarded connections and on the rate of new ones, on by default, raisable per group. Decided, not built — [decided](planning/decided.md#the-firewall) |
| Q-157 | The PPPoE simulator a host-side crate of its own, with the ugly cases. `atomos-pppoe`, in front of every network `atomos test` finds dialed, the prober beyond it — [the command](cli.md#a-provider); the ugly cases decided, not built — [decided](planning/decided.md#the-test-foundation) |
| Q-158 | A peer file's endpoint: the `domain`, else a fixed public address, else refused; split tunnel by default; the sensor case tested. **Built**: the pair and `wireguard/<peer>/<network>.conf` in the keys directory; the sensor joining with it is Q-159's — [`wireguard`](modules/wireguard.md#a-device-whose-key-is-generate) |
| Q-159 | The prober with the real client files, `--peer`, or keys of the test's own; every key and artifact a build makes is tested. **Built** — the prober joins as each device whose file the keys directory holds, as each device whose own file `--peer` hands it, and as a device of the test's own on a network where it has neither (Q-251); it logs in with each key the build made an account (`ssh:logs_in`) — [decided](planning/decided.md#wireguard) |
| Q-160 | Whether clients reach each other is a property of the network (Q-199); on a wire, the switch's job. Built — [the networks](modules/networks.md), [WireGuard](modules/wireguard.md) |
| Q-161 | Web services through Caddy on 443, 80 redirecting, their own port closed; `proxied: false` for an own service that is not HTTP. Decided, not built — [decided](planning/decided.md#exposure) |
| Q-162 | The root ten years, the intermediates a year at most; `atomos vault ca --renew`; a claim sixty days before; set it and forget it. **Built**: the claim `sites:root_lasts`, and the keyring's watch, which says the root's end every day from sixty days before and issues the intermediate again before it ends — [the keyring](boot/atomos-keyring.md#the-expiry-watch) |
| Q-163 | Secure Boot keys made with OpenSSL; the crypto rule: the widespread standard, never home-made. Decided, not built — [decided](planning/decided.md#keys) |
| Q-164 | Unsigned without keys, warned at every build; keys only by `atomos keys secure-boot`. Decided, not built — [decided](planning/decided.md#keys) |
| Q-165 | Debian's `dbus` on every image. Decided, not built — [decided](planning/decided.md#the-system) |
| Q-166 | No framework adapters; the web-app preset is a runtime and a target path, always behind Caddy. Decided, not built — [decided](planning/decided.md#apps) |
| Q-167 | An app is fetched and built in a build environment, its artifact's path given; built again only when its source changed. Decided, not built — [decided](planning/decided.md#apps) |
| Q-168 | Each runtime's signing key fixed in atomos, its releases pinned in the lock file. Decided, not built — [decided](planning/decided.md#apps) |
| Q-169 | The test CA only in the test image's trust store; the report says so. Built for the world's servers -- its clock, its ACME server and the domain's provider, each trusted in the test's layer alone; the report saying so is not built — [decided](planning/decided.md#the-test-foundation) |
| Q-170 | A shadow test vault derived from the user's; the user's keys and secrets always tested. Built for the image under test — [the command](cli.md#a-vault) — and for the providers the test stands for: the PPPoE password, and the domain's password or key, which the prober is handed — [decided](planning/decided.md#keys) |
| Q-171 | Answered by the PostgreSQL model of round 14, and Q-257. **Built for the databases**: `postgres: { databases }`, each owned by a role that logs in as nobody; the apps' connectors come next — [the module](modules/postgres.md) |
| Q-172 | Without a pool PostgreSQL runs in memory, loudly warned. **Built**: `databases-in-memory` — [the warning](warnings/databases-in-memory.md) |
| Q-173 | Void: the socket interface is withdrawn — [decided](planning/decided.md#the-principle) |
| Q-174 | Void: the socket interface is withdrawn — [decided](planning/decided.md#the-principle) |
| Q-175 | Root's Podman, `UserNS=auto` per container, hardened by systemd. Decided, not built — [decided](planning/decided.md#containers); each container's ids a fixed range instead, written into the store, as Q-215 has them: Q-259 |
| Q-176 | `firewall_driver = "none"`; every container rule in the one ruleset; fixed addresses. **Built**: no firewall of Podman's, fixed addresses, a container reached as a site through Caddy and on its own network; a port forwarded to a container is the ruleset's next step, refused until then — [the module](modules/containers.md), [decided](planning/decided.md#containers) |
| Q-177 | An image's layers folded into one, no whiteouts; atomos writes Podman's store, tested per Podman version, and the summary says what it costs. Decided; the store **built**, held to Podman by an oracle; the build says how much of the root it takes, held in memory — [the plan](planning/containers.md#the-order-it-is-built-in), [the summary](cli.md) |
| Q-178 | (P-01) SSH only for accounts the configuration enables for it, saying how they authenticate; root by key only; passwords forbidden; `sshd` hardened. **Built**: root by the key the build makes it, where `ssh.users` names it, which warns (the shape asks Q-250) — [`ssh`](modules/ssh.md) |
| Q-179 | (P-02) `users:` declares every account; service accounts are system accounts; none made in the background. Decided, not built — [decided](planning/decided.md#the-principle) |
| Q-180 | (P-03) Client certificates optional per site, issued by the app, checked by Caddy and passed on; the first enrolment the app's; ACME untouched, tested. Decided, not built — [decided](planning/decided.md#client-certificates) |
| Q-181 | (P-04) A client intermediate per issuing app. Decided, not built — [decided](planning/decided.md#client-certificates) |
| Q-182 | (P-05) The agent becomes `atomos-keyring`. Decided, not built — [decided](planning/decided.md#the-principle) |
| Q-183 | (P-06) A peer is a device or a site; to the outside only SSH, HTTPS and WireGuard go unwarned. Decided, not built — [decided](planning/decided.md#exposure) |
| Q-184 | (P-07) The test's parts an extra UKI section, laid over the unchanged root by `atomos-init`. Built as an archive of their own after the image's in the initrd, which the kernel unpacks and `atomos-init` lays over the root — [the UKI](output/uki.md#a-test-image-is-made-from-the-image-that-ships); the test image is made from the shipped UKI and kept in the cache under its digest by `atomos test` — [the command](cli.md#atomos-test-file); the acceptance harness boots images made the same way, by the same function — [decided](planning/decided.md#the-test-foundation) |
| Q-185 | (P-08) No command builds a test image alone. `build --test` builds what ships and tests it as `atomos test` does; without KVM it is built and not tested, saying why — [the command](cli.md#built-then-tested); `atomos test <configuration>` builds into the cache and tests — [the command](cli.md#a-configuration) |
| Q-186 | (P-09) The full catalogue of test kinds, growing as needed. **Built for what a machine answers of itself**: `command`, `file`, `directory`, `mount`, `unit`, `process`, `sysctl`, `kernel`, `user`, each negatable, asked once; **and from outside**, by the prober on its line once the machine has answered: `port`, `route`, `ping` (which holds only turned round, Q-255), `resolves`, `http`, `tls`, `ntp`, `dhcp`, and the security kinds `exposed`, `encrypted`, `audit`; and `postgres`, a query of the machine's database; the rest follows [the plan](planning/tests.md) — [your own tests](schema/README.md#where-your-own-assertions-fit) |
| Q-187 | (P-10) Every test and disturbance by default; options leave out tests or categories. **Built for six disturbances**: every cable pulled and plugged back, the provider hanging up on a dead line, DHCP gone past a lease, the world's resolvers gone, the reset button, a clean reboot -- each by default where the machine depends on it, after which every claim that held holds again; `--leave-out` leaves out all or one. A full disk is Q-265's. **Leaving out claims is built too**: `--leave-out` with an id, or a kind or family ending in `:` or `/`, which neither machine asks; whether breaking is a default too is Q-239's — [disturbing it](cli.md#disturbing-it), [decided](planning/decided.md#the-test-foundation) |
| Q-188 | (P-11) The long run with a stepped clock and replayed load, under half an hour; the suite under an hour; sections on their own; load tests. The acceptance tests in parallel, each timed and runnable alone — [CONTRIBUTING](../CONTRIBUTING.md#the-test-stages-follow-the-level-hierarchy-not-cargos-target-kinds); the long run decided, not built — [decided](planning/decided.md#the-test-foundation) |
| Q-189 | (P-12) A nightly tier, `long`. Decided, built in part: nothing left out, long fuzzing, mutation over the core — [decided](planning/decided.md#the-test-foundation) |
| Q-190 | (P-13) The network's time server over NTS first, the YAML's as fallback; NTS only to clients; DNSSEC over plain DNS; a captive portal per network. Decided; the network's server waits for Q-243, NTS to clients for W5's certificates — [decided](planning/decided.md#time-and-names) |
| Q-191 | (P-14) A validating dnsmasq on every machine; a client may fall back, said in the journal, a router or server never. Decided, not built — [decided](planning/decided.md#time-and-names) |
| Q-192 | (P-15) AFL-2.1 on §11's list; libdbus linked dynamically. Built — [decision 0041](decisions/0041-libdbus.md) |
| Q-193 | (P-16) One device vocabulary for the kiosk and services. Decided, not built — [decided](planning/decided.md#the-kiosk) |
| Q-194 | (P-17) The kiosk's patterns: `*.`, path prefixes, the most specific wins, a tie denies; tested against Chromium. Decided, not built — [decided](planning/decided.md#the-kiosk) |
| Q-195 | (P-18) The fast path researched first; measured locally and in virtual machines; the owner's connection never disturbed. Decided, not built — [decided](planning/decided.md#the-firewall) |
| Q-196 | (P-19) The image sets the connection table's size; the ceilings are fixed shares. Decided, not built — [decided](planning/decided.md#the-firewall) |
| Q-197 | (P-20) `tunnel: full` per peer, refused without a way out. **Built** — [`wireguard`](modules/wireguard.md) |
| Q-198 | (P-21) The keys beside the configuration; `--keys` for an image; what could not be checked named. **Built**: `atomos test` hands the prober from the keys directory `ca-root.crt`, which it asks the sites of the internal CA's by, the devices' files, which it joins as, and the accounts' generated keys, which it logs in with, and says what it did not ask without them — [`atomos test`](cli.md#atomos-test-file) |
| Q-199 | (P-22) `clients: together \| isolated` per network, `together` by default; no VPN network. Built — [the networks](modules/networks.md) |
| Q-200 | (P-23) No `tls: own`; the exposure rules instead. Decided, not built — [decided](planning/decided.md#exposure) |
| Q-201 | (P-24) The CA's root in the vault on the machine; the intermediates issued at every boot. **Built**: `atomos vault ca` makes the root into the vault as `ca_root`, the keyring issues the servers' intermediate at every start for the units a table gives it to; Caddy takes it with W5's step 2 — [decided](planning/decided.md#certificates-and-acme), [the plan](planning/reverse-proxy.md) |
| Q-202 | (P-25) The key strengths; Caddy the one ACME client; Pebble in tests, ZeroSSL in reserve, an expiry watch, CAA checked. Built for sites but for ZeroSSL (Q-247) and the watch over Let's Encrypt's certificates (Q-248) — [decided](planning/decided.md#certificates-and-acme) |
| Q-203 | (P-26) Debian's OpenSSL, dynamically linked. Decided, not built — [decided](planning/decided.md#dependencies) |
| Q-204 | (P-27) OpenSSL everywhere; rustls goes. Decided, not built — [decided](planning/decided.md#dependencies) |
| Q-205 | (P-28) OpenSSL first; the rest written here; Nushell's completions dropped; liblzma. liblzma linked, Nushell's completions dropped, the tar reader and the terminal lines written; OpenSSL under way (Q-236, Q-237) and the logger (Q-238) — [decided](planning/decided.md#dependencies) |
| Q-206 | (P-29) Node and Bun; Deno struck. Decided, not built — [decided](planning/decided.md#apps) |
| Q-207 | (P-30) Void with Deno — [decided](planning/decided.md#apps) |
| Q-208 | (P-31) A port on 127.0.0.1 by default; `listen: socket` where the app can. **Built for the port**: the app is handed `PORT`, and a site `HOST=127.0.0.1` (`apps:told`); the socket waits on Q-253 — [decided](planning/decided.md#apps), [the module](modules/apps.md) |
| Q-209 | (P-32) Debian's git in the build environment; secrets only to clone; the commit recorded. Decided, not built — [decided](planning/decided.md#apps) |
| Q-210 | (P-33) Building on the host is no feature; host commands warn. Decided, not built — [decided](planning/decided.md#apps) |
| Q-211 | (P-34) The working folder's state is built. Decided, not built — [decided](planning/decided.md#apps) |
| Q-212 | (P-35) Rust's official toolchain, checked and pinned; `rust-toolchain.toml` honoured. Decided, not built — [decided](planning/decided.md#apps) |
| Q-213 | (P-36) Global and per-project caches, 50 GB and 20 GB, settable, least recently used first. Decided, not built — [decided](planning/decided.md#apps) |
| Q-214 | (P-37) `DATABASE_URL` and libpq's variables; `DATABASE_URL_<NAME>` for several. **Built** over the socket, `postgresql://<account>@localhost/<database>?host=/run/postgresql`; real drivers and Npgsql's form come with the app builds — [the module](modules/postgres.md) |
| Q-215 | (P-38) Fixed id ranges and an ident map; pods. **Built**: a fixed range per container or pod, picked by its name, no two meeting (Q-259); pods; PostgreSQL from a container, through the socket mounted into it, as the role of its name -- an account the machine is given for the id it runs as, which `peer` names without a map (Q-262) — [the module](modules/containers.md), [decided](planning/decided.md#containers) |
| Q-216 | (P-39) An owner role per database. **Built**: `<database>_owner`, logging in as nobody, each writing app a member working as it, each reading app given what it makes — [the module](modules/postgres.md) |
| Q-217 | (P-40) One block, `apps:`. **Built as the block**: `services:` renamed `apps:`, every field, claim and page with it, and a configuration that still says `services:` refused by its line; the sources, the build environments and the presets follow [the plan](planning/apps.md) — [decided](planning/decided.md#apps), [the module](modules/apps.md) |
| Q-218 | (P-41) Quadlet units under a drop-in of their own; containers hardened by Podman's means. **Built**: the baseline over each unit the generator makes, each loosening measured and named; each container in its own user namespace, `NoNewPrivileges`, Podman's capabilities and seccomp. A read-only root per container waits for a field to say which images can bear one (Q-261) — [the module](modules/containers.md#hardening), [decided](planning/decided.md#containers) |
| Q-219 | (P-42) Container networks declared; addresses derived or set; a container's port forwarded to its fixed address. **Built** — [the module](modules/containers.md), [the firewall](modules/firewall.md), [decided](planning/decided.md#containers) |
| Q-220 | (P-43) The line between forbidden and warned. Decided, not built — [decided](planning/decided.md#exposure) |
| Q-221 | (P-44) The last bar goes; bytes in words. Built: `atomos-output`'s own terminal lines show "12.3 MiB of 40.1 MiB" beside the indicator — [decision 0028](decisions/0028-one-way-of-speaking.md) |
| Q-222 | (P-45) One `*.atomos.yaml` in the working directory. **Built**: `validate`, `render`, `build`, `test` and every `vault` verb take it where none is named, and say what they found where it is none or several — [the command line](cli.md) |
| Q-223 | (P-46) What `atomos init` makes; the vault committed, behind a strong passphrase. **Built but for the app**: `atomos init` writes the configuration named after the directory, every block but the name commented out, the vault under a passphrase of twelve characters at least, not one or two repeated -- as `vault init` and `vault passphrase` hold it too -- the keys directory and the `.gitignore` lines; recognising the directory's app waits on Q-253 — [the command](cli.md#atomos-init-directory); [decided](planning/decided.md#the-command-line) |
| Q-224 | (P-47) The vault's commands, `show --reveal` among them. **Built**: `set --file`, `generate`, `rename`, `passphrase`, `check` and `show --reveal` beside `init`, `set`, `remove`, `list`, `ca --renew` and `wireguard` — [the command](cli.md#atomos-vault-verb-config) |
| Q-225 | (P-48) A warning acknowledged only with a reason in the configuration. Built: `acknowledge`, by the warning's identifier, `because` required — [decision 0042](decisions/0042-the-warnings-catalogue.md), [the warnings](warnings/README.md) |
| Q-226 | (P-49) A kiosk as root forbidden; `needs_root` goes. Built — [the kiosk](modules/kiosk.md) |
| Q-227 | (P-50) The newer decision stands; the older entries say what replaced them. Decided, not built — [decided](planning/decided.md#modules-and-tests) |
| Q-228 | (P-51) No `third_party` folder; nothing to delete — [decided](planning/decided.md#modules-and-tests) |
| Q-229 | (P-52) Bounded writers in memory, claimed and driven to their bounds. Decided, not built — [decided](planning/decided.md#the-system) |
| Q-230 | (P-53) The full module contract. Decided, not built — [decided](planning/decided.md#modules-and-tests) |
| Q-231 | (P-54) No kiosk restart on hotplug. Decided, not built — [decided](planning/decided.md#the-kiosk) |

---

## Q-232 — An app that names no account, now that nothing is made in the shadow

| Field | Content |
| --- | --- |
| **Date** | 2026-10-18 |
| **Area** | `apps:` (Q-217), `users:` (Q-179), CONTRIBUTING §6a "Nothing is made in the shadow" |
| **Status** | open — the rest of W1 goes on without it |

Today a service that names no `user` runs with systemd's `DynamicUser=yes`:
systemd invents an account when the service starts and forgets it when it
stops — nothing in `/etc/passwd`, an id from a range of its own, files it
writes owned by nobody afterwards. `atomos-dyndns` runs that way too
([the audit](planning/round-14.md#w1--take-away) found it, among the things
atomos makes without a line in the configuration). Q-179 says no account is
made in the background; §6a allows what is documented and argued.

a. **`DynamicUser` stays, and is said**: for atomos's own services, and for an
   app without state that names no account, printed as a derived decision at
   every build and documented on the apps page. It is the most confined way
   systemd has to run something — no account that outlives the service, no
   file it can leave behind for another service.
b. **Every app names an account of `users:`**, `service: true`; a missing one
   is a build error. atomos's own services keep `DynamicUser`, documented.
c. **Every service, atomos's own included, gets an account of `users:`**.

**My recommendation: a.** It is the safer default and nothing is hidden: the
decision is printed, the page says it, and an app that needs a fixed account
— one that keeps files across restarts — names one.

**Found since (2026-10-21, W9):** an app that uses a database has to name
one, whatever is decided here: PostgreSQL's `peer` check names the account a
client runs as, and an account systemd makes up has a name inside its unit
alone -- images carry no `nss-systemd` to say it elsewhere. The file's check
refuses such an app, saying so.

## Q-233 — The fast path, after the research

| Field | Content |
| --- | --- |
| **Date** | 2026-10-18 |
| **Area** | the `firewall` module (Q-155, Q-195) |
| **Status** | open — nothing of it is built; W4's other firewall work goes on |

Q-195 asked for research first, and to build the flowtable fast path if the
general consensus is positive; Q-155 set the conditions: no security
disadvantage, no limit ever bypassed, the firewall never failing for a
missing device.

**What the research found** (sources read, 2026-10-18):

- **It is a legitimate, upstream-maintained fast path that pays where the
  processor is the bottleneck** — small router SoCs, many small packets. On
  x86 at gigabit speeds the gain is mostly processor time, not throughput:
  [the kernel's documentation](https://docs.kernel.org/networking/nf_flowtable.html);
  a VyOS box at 100 GbE went from 5.0 to 8.6 Mpps with 64-byte packets and
  showed "no real improvement with a few hundred TCP flows"
  ([scottstuff.net](https://scottstuff.net/posts/2025/01/13/vyos-on-a-minisforum-ms-01-part-4/));
  firewalld measured about 59 % more forwarding
  ([firewalld](https://firewalld.org/2023/05/nftables-flowtable)).
- **Nobody turns it on by default**: OpenWrt's `flow_offloading` defaults to
  0 ([OpenWrt](https://openwrt.org/docs/guide-user/firewall/firewall_configuration)),
  firewalld's `NftablesFlowtable` to off
  ([firewalld.conf](https://firewalld.org/documentation/man-pages/firewalld.conf)),
  VyOS makes it a rule of its own
  ([VyOS](https://docs.vyos.io/en/rolling/configuration/firewall/flowtables.html));
  Debian's and Proxmox's documentation do not mention it.
- **What it gives up**: once a connection is offloaded, its packets skip
  prerouting, forward and postrouting — counters, limits, quotas and logging
  there stop seeing them — and the kernel switches both directions to
  liberal TCP tracking, no longer checking sequence windows
  ([nft_flow_offload.c, 6.12](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nft_flow_offload.c)).
  The device list is fixed when the table loads; a device made later is left
  out. The flowtable code had several CVEs fixed in 6.12 point releases up to
  6.12.113 this year, and two still open in Debian's tracker
  ([CVE-2026-74695](https://security-tracker.debian.org/tracker/CVE-2026-74695)).

**What it does here** ([measurement
0045](measurements/0045-the-flowtable-on-veth.md), three namespaces on veth
pairs, a forward chain in atomos's shape): one TCP stream about 8 % faster,
eight streams about 10 %, 64-byte UDP 44 % more packets a second. On veth the
processor is always the bottleneck; on real cards at the speeds atomos's
routers forward, it rarely is.

So the consensus is positive **as an option**, and Q-155's first condition
cannot be met in full: liberal TCP tracking is a small security disadvantage
by construction, and the code path brings its own history of CVEs.

a. **Build it as an opt-in per route**: a field `fast_path: true` on a route
   no rate touches, refused on one a rate does; a table of its own loaded once
   the networks are up; warned at every build, naming liberal TCP tracking;
   a test that every limit still holds.
b. **Do not build it**: at the speeds atomos's machines forward, the gain is
   processor time they have to spare, and the cost is a weaker check.
c. **Build it as Q-155 said, on by default** where no limit applies, with the
   liberal tracking accepted and documented.

**My recommendation: b**, and to ask again when a machine atomos targets is
measured with forwarding as its bottleneck. If you want it anyway, **a**: an
operator who needs it says so, and the build says what it costs.

## Q-234 — My recommendation for `dnssec-check-unsigned` in Q-151 was wrong

| Field | Content |
| --- | --- |
| **Date** | 2026-10-18 |
| **Area** | the `dnsmasq` module (Q-151, Q-190, Q-191) |
| **Status** | open — built as recommended (a): `dnssec-check-unsigned` is on in the resolver of a machine that serves networks; a pure client's fallback waits for the answer |

Q-151's way a, which you took, said "`dnssec-check-unsigned` off (a name that
is not signed is answered as before)". The parenthesis was wrong: with the
check **on**, a name that is not signed is answered as well — dnsmasq first
proves that it is unsigned, by asking for the chain of `DS` records, which
costs a few queries more. With the check **off** dnsmasq takes any reply that
claims to be unsigned as it is. Its manual
(`man dnsmasq`, `--dnssec-check-unsigned`) calls that "inherently dangerous":
it "allows everything to appear to be working even when the upstream
nameservers do not support DNSSEC, and in this case no DNSSEC validation at
all is occurring".

That collides with Q-190 and Q-191: a router that strips the signatures
would go unnoticed — no defined behaviour, no message — and a machine in the
router role would fall back silently, which Q-191 forbids.

a. **The check on**, dnsmasq's own default: a stripping upstream makes signed
   names fail, which the router role wants. A client's fallback (Q-191) is
   then a small piece of its own: on a network where signed names fail and
   the upstream answers no `DS` at all, dnsmasq is told to stop validating for
   that network, with a journal line, and to start again on the next. The
   cost of the extra queries measured, as Q-151 asked.
b. **The check off**, as decided: fast, and no protection against a forged
   unsigned answer or a stripping router; Q-190's test would find "nothing
   noticed".

**My recommendation: a.** Without it the validation protects against much
less than it seems to, and the stripping router — the case you asked to be
tested — is exactly the one it misses.

## Q-235 — How the long tier runs every night

| Field | Content |
| --- | --- |
| **Date** | 2026-10-18 |
| **Area** | `ci/run-all.sh`, the tier `long` (Q-189) |
| **Status** | open — the tier is built either way |

Q-189 has the long tier run every night. Nothing runs anything on this machine
by itself today, and §6a says nothing is set up in the shadow.

a. **A systemd user timer** on the build machine, written in `ci/` and
   enabled by one command you run (`systemctl --user enable --now
   ci/atomos-long.timer`): at 02:00, at the lowest processor and disk
   priority, its report beside the merge tier's, and nothing while a run of
   mine is going.
b. **I start it** at the end of each working day of mine, and you run it
   yourself otherwise.

**My recommendation: a**, written and shown to you before it is enabled.

## Q-236 — The vault's cipher, which OpenSSL does not have

| Field | Content |
| --- | --- |
| **Date** | 2026-10-19 |
| **Area** | `atomos-vault` ([decision 0012](decisions/0012-the-vault-format.md)), Q-204 |
| **Status** | open — everything else of the move to OpenSSL goes on; the vault keeps its cipher until this is answered |

Q-204 makes OpenSSL the one cryptography library. Everything the vault does
OpenSSL does too — Argon2id (since OpenSSL 3.2), HKDF, SHA-256, base64,
randomness — but one thing: the vault seals each entry and its master key
with **XChaCha20-Poly1305**, a fresh **192-bit** random nonce each time
(decision 0012). OpenSSL has ChaCha20-Poly1305 only with RFC 8439's
**96-bit** nonce, and no XChaCha20 (HChaCha20 is not in its API). Building
XChaCha20 on top of it would be writing cryptography here, which the rule
forbids.

So the vault's file cannot stay byte for byte what it is and be sealed by
OpenSSL. There is no vault in this repository and none on a deployed machine
yet; the owner's own projects may have one.

a. **A new cipher, AES-256-GCM-SIV** (RFC 8452, OpenSSL 3.2 and later), 96-bit
   random nonces: misuse-resistant, so a repeated nonce reveals only that the
   same secret was sealed twice under it, never the key — the property the
   192-bit nonce was chosen for, by a different road; with AES-NI it is as fast.
   The old cipher is read once more by `atomos vault check`, which re-seals a
   vault it finds in the old form — the one place the RustCrypto crate stays,
   until 1.0 (Q-122: before 1.0 a format may break), then it goes.
b. **ChaCha20-Poly1305 with 96-bit random nonces**: OpenSSL has it; safe for
   the few hundred sealings a vault sees in its life, but a repeated nonce
   loses everything, and the design chose 192 bits to never have to count.
c. **Keep XChaCha20-Poly1305 on RustCrypto**, as the one named exception to
   the rule, in `atomos-vault` alone.

**My recommendation: a**, with the conversion in `atomos vault check` and
the old cipher gone at 1.0.

## Q-237 — One HTTPS client on OpenSSL, for two crates

| Field | Content |
| --- | --- |
| **Date** | 2026-10-19 |
| **Area** | `atomos-oci`, `atomos-dyndns`, CONTRIBUTING §5, Q-204, [decision 0040](decisions/0040-openssl-everywhere.md) |
| **Status** | open — HTTPS stays on `rustls` and `ring` until this is answered; TSIG, randomness and base64 are OpenSSL's already |

Decision 0040 planned HTTPS as `ureq` on its `native-tls` backend, which is
OpenSSL on Linux. That does not work as planned: `ureq` 3.4.2 (the latest)
compiles its native-tls code only under the feature `native-tls`, and that
feature also pulls in `webpki-root-certs`, Mozilla's root list compiled into
the binary. The lean feature `native-tls-no-default` compiles nothing — a
request panics with "provider is NativeTls but feature is not enabled", which
the network tests found. A bundled root list is what `atomos-oci`'s manifest
already rejects: a second trust store that ages on its own schedule, under a
data licence (CDLA-Permissive-2.0) the dependency policy would have to widen
for.

What works instead is small: a TLS step of our own in `ureq`'s connector
chain, on `openssl::ssl::SslConnector` — Debian's libssl, Debian's trust store
(`/etc/ssl/certs`), the host name checked, TLS 1.2 at the least. A prototype
of about 70 lines (`ureq`'s public `unversioned::transport` API) fetched
Debian's Release file and refused an expired certificate, a wrong host name, a
self-signed certificate and a TLS 1.1 server. It also drops `native-tls`,
`openssl-probe` and `der` from what `native-tls` would have brought.

Both `atomos-oci` (registries, the archive) and `atomos-dyndns` (the provider,
`address_from`) need it, and §5 lets the target-side `atomos-dyndns` depend on
nothing from the build side. Where does it live?

a. **A new leaf crate, `atomos-https`**: the agent with OpenSSL's TLS step, its
   messages for a refused certificate, and its tests against a local TLS
   server (`openssl s_server`) — depending on `openssl` and `ureq` alone, so
   the target side may use it. The twenty-first crate in §5, for a
   responsibility both sides share and neither owns.
b. **`ureq`'s full `native-tls` feature**: no code of ours, and Mozilla's list
   compiled into `atomos` and `atomos-dyndns` (unused, as the platform roots
   are what is asked for), with the licence allow list widened.
c. **The TLS step in `atomos-oci`, and `atomos-dyndns` depending on it**:
   breaks §5's rule for the target side.
d. **The TLS step written twice**, once in each crate.

**My recommendation: a.** It is the one that keeps both §5 and the rule of
one trust store; adding a crate changes §5, which is why it is asked.

## Q-238 — Where the logger of our own lives

| Field | Content |
| --- | --- |
| **Date** | 2026-10-19 |
| **Area** | `atomos-engine`, `atomos-oci`, `atomos-modules`, `atomos-output`, CONTRIBUTING §5, Q-205, [decision 0023](decisions/0023-the-command-line-shows-and-says.md) |
| **Status** | open — `tracing` stays until this is answered; the rest of W2 goes on |

Q-205 replaces `tracing` and `tracing-subscriber` with a logger written here:
what `--verbose` prints, and what the running step shows as the line it is
doing. What says those lines is spread over the build side — the engine (the
sandbox, the run, the plan, the bootstrap), `atomos-oci` (the registry and the
archive), `atomos-modules` (apt) — and what hears them is `atomos-output`,
which lays them out (decision 0028).

The part every crate calls is small: five macros, a level, the module a line
came from, and one sink a program sets once — about a hundred lines, drafted.
The question is only where it lives, since `atomos-oci` depends on no crate of
ours and should not start depending on `atomos-output` (a terminal library)
to say a line.

a. **A new leaf crate, `atomos-log`**, depending on nothing: the macros and
   the sink, with `atomos-output` setting the sink and laying the lines out.
   Every crate that says something may depend on it. The 21st (or, with Q-237's
   `atomos-https`, the 22nd) crate in §5.
b. **In `atomos-output`**, with edges from `atomos-engine`, `atomos-oci` and
   `atomos-modules` to it: no new crate, and three crates depending on the one
   that draws the terminal.
c. **The `log` crate as the facade**, and the logger behind it ours, in
   `atomos-output`: no new crate of ours, a dependency instead (MIT/Apache, no
   dependencies of its own) — and "written here" only for the half behind the
   facade.

**My recommendation: a**, for the same reason as Q-237's: a responsibility
every side shares and none owns.

## Q-239 — `atomos test --break`: the breaking run on a machine on its wires

| Field | Content |
| --- | --- |
| **Date** | 2026-10-19 |
| **Area** | `atomos test`, Q-230, [breakers](planning/breakers.md), [the CLI](cli.md#atomos-test-file) |
| **Status** | open — built as recommended (a) so that the claims a machine makes on its wires are shown able to fail; taken out again if the answer is b |

The breaking run (Q-230) shows each claim able to fail: a test image booted
with `atomos.break` breaks every claim that held, asks it again, mends it and
asks a third time. The acceptance test boots the flagship that way from its
ESP alone — no wires, no disks, no world — so the claims that hold only on a
machine on its networks and with its pools (55 kinds of them: addresses,
sessions, VLANs, upstream DNS, pools, subvolumes, WireGuard, the vault's) never
hold there and are never broken. `atomos test` is what boots a machine with
all of that: the prober on every wire, a provider in front of what it dials,
its disks, a copy of its vault.

The breaking run cannot share a boot with the prober's questions: a claim
broken inside — a network taken down — would fail what the prober is asking
at that moment, and the two machines have no way yet to agree on when (that is
the prober's own breaking run, phase 4 of the plan). So it is a second boot,
after the first passed, with the prober standing on the wires and asking
nothing.

a. **An option of `atomos test`, `--break`**: after every claim held, the image
   is booted once more with `atomos.break`, the prober standing on its wires
   as the world and asking nothing, and every claim that held is broken,
   asked, mended and asked again, a line each; the test fails when one held
   while broken or did not hold again once mended. Twice the time, only when
   asked for. The acceptance tests use it on the flagship, and anyone can on
   their own image: a claim that holds whatever the machine does is worth
   knowing about on any machine.
b. **Only for the acceptance tests**, through a harness of their own that does
   what `atomos test` does: no option a user sees, and a second copy of the
   wiring, the providers and the vault's copy.

**My recommendation: a** — the harness that wires a machine exists once, and a
user whose image makes a claim that cannot fail learns it the same way we do.

*Since:* Q-187 decided every test and every disturbance by default, options
leaving them out; the disturbances are built so -- `--leave-out` leaves them
out. Under that rule the breaking run would be a default too, and
`--leave-out breaking` its option, at twice the time of a run. Built as this
question recommends until it is answered: `--break` asks for it.

## Q-240 — Raising a service's temporary files above a tenth of the memory

| Field | Content |
| --- | --- |
| **Date** | 2026-10-20 |
| **Area** | Q-229, [systemd-unit](modules/systemd-unit.md#hardening), [apps](modules/apps.md), [measurement 0052](measurements/0052-what-a-login-can-take.md) |
| **Status** | open — built as recommended (a): every service's bound is a tenth, and no field raises it |

Q-229 decided that every service without a pool gets a RAM disk of its own for
what it writes, and that "a service that needs much raises its bound in the
configuration". The first half is built: the baseline says
`PrivateTmp=disconnected`, which systemd 257 backs with a tmpfs of the
service's own for `/tmp` and `/var/tmp`, and `TemporaryFileSystem=/dev/shm`,
another; systemd bounds both at a tenth of the memory itself, and no option of
its sizes them. A service cannot keep state in memory at all — `state: true`
without a subvolume is refused (Q-093) — so these are all it writes there.

Raising one service's bound is not a line in its unit. A sized
`TemporaryFileSystem=/tmp` beside the private one is dropped: of two mounts on
one path systemd keeps the one of the earlier kind, and a private `/tmp` is
always earlier — seen on a booted machine, where `/tmp:size=30%` beside
`PrivateTmp=disconnected` left the tenth. And `DynamicUser=`, which every
service without a named account has, forces a private `/tmp` whatever the unit
says.

a. **No field.** A tenth of the memory is what a service may write that
   vanishes when it stops — 100 MiB on the smallest machine, 3 GiB on one of
   32. A service that needs more writes it where it is kept: a `subvolume`, on
   a pool, which no memory bound holds (Q-229 itself: "a pool … is not
   bounded by them"). The decision's "raises its bound" is then read as "keeps
   it on a pool".
b. **A field, `apps[].temporary: <size>`**, built as a tmpfs mount of that
   size per service under `/run`, bound over `/tmp` and `/var/tmp` with
   `BindPaths=` — the one kind systemd keeps over a private `/tmp`. It outlives
   the service's restarts (systemd does not empty it), it has to be made the
   service's for an account systemd invents only as the service starts, and
   it is a second way to the same thing for one case nobody has yet.

**My recommendation: a** — the bound is generous for what is thrown away, a
pool is the place for what is not, and (b) is machinery for a case that has
not come up; the first service that needs it is the time to build it, with
that service's numbers.

## Q-241 — `audio` and `microphone`, which the kernel does not tell apart

| Field | Content |
| --- | --- |
| **Date** | 2026-10-20 |
| **Area** | Q-193, [systemd-unit](modules/systemd-unit.md), [kiosk](modules/kiosk.md), [apps](modules/apps.md) |
| **Status** | open — the vocabulary is not built yet; everything else of Q-193 waits on this one word |

Q-193 decided one device vocabulary for the kiosk and for services — `gpu`,
`audio`, `microphone`, `camera`, `serial`, `tpm`, `kvm`, `tun` — each documented
with the device files it opens. A unit is granted a device by systemd's
`DeviceAllow=`, which the kernel's device controller enforces by the device's
major and minor number, or by a path that names one node.

Every word maps onto that cleanly but one pair. Playing sound and recording it
are the same device class: every node under `/dev/snd` — the card's control,
its playback and its capture streams — has major 116, and Debian's kernel
numbers the minors as the cards appear (`CONFIG_SND_DYNAMIC_MINORS=y`; on the
build machine `controlC0` is 116,6, `controlC2` 116,11). What tells playback
from capture is the node's name, `pcmC0D0p` against `pcmC0D0c`, and the card's
and stream's numbers in it are the machine's, known when it boots and not when
it is built. So a service granted the devices that play sound can record, and
`microphone` would grant nothing `audio` does not.

The browser is different: for the kiosk's page Chromium itself decides, by its
policy (`AudioCaptureAllowed`, `VideoCaptureAllowed`, both off today), whether a
page may record — whatever the devices say.

a. **For services `audio` is playing and recording alike, and says so; there
   is no `microphone` for a service.** The kernel cannot hold the difference,
   so the vocabulary does not pretend it does: `audio` opens every node of
   `/dev/snd`, documented as "this service can record". For the kiosk both
   words exist: `audio` binds `/dev/snd` into its `/dev` and leaves the
   browser's capture policy off, `microphone` turns the policy on — the page
   records only where the word is written. `camera` likewise: the V4L nodes
   and, for a page, `VideoCaptureAllowed`.
b. **Grant the streams by name at boot**: a program run as each unit starts —
   or a udev rule tagging capture nodes — that writes `DeviceAllow=` for the
   playback nodes alone. It holds the difference for services too, at the
   price of a moving part at every start and a name-matching rule the kernel
   does not stand behind.

**My recommendation: a** — the words say what the machine actually enforces,
the page (where a microphone is usually wanted) gets the real difference from
its browser, and nothing new runs at every start.

## Q-242 — A pure client that validates, on a network that does not let it

| Field | Content |
| --- | --- |
| **Date** | 2026-10-20 |
| **Area** | Q-191, Q-234, [dnsmasq](modules/dnsmasq.md), [networkmanager](modules/networkmanager.md) |
| **Status** | open — a machine that serves networks validates (Q-151, built); a pure client asks its network's resolver as before (Q-053) until this is answered |

Q-191 decided a validating resolver on every machine, and that a pure client
may fall back to resolving without DNSSEC where nothing else works, every
fallback a journal line. The validating half is easy to have: NetworkManager's
own dnsmasq plugin (`dns=dnsmasq`) starts dnsmasq on the loopback, hands it the
servers DHCP names over D-Bus, and validates against Debian's root anchors with
a file in `/etc/NetworkManager/dnsmasq.d` — tried on a booted client, it starts
as `nobody`, says `DNSSEC validation enabled` and loads both root keys.

But behind QEMU's user network, on the build machine's own router, **every name
failed** — a signed one (`isc.org`), an unsigned one (`example.org`) and the
deliberately broken `dnssec-failed.org` alike: `SERVFAIL`. The router hands back
signatures over UDP, the root's keys whole (1139 bytes), and answers nothing
over TCP; something on the way cuts the answers a validator needs, and the
validator then has nothing it may pass on. A hotel's network or a cheap router
does the same. So a client that validates is one that, on such a network, has
no names at all — which is why Q-191 allows the fallback. And the fallback is
not a line of configuration: something has to notice that nothing validates on
this network, switch validation off for it, say so in the journal, and switch it
back on at the next network that answers.

a. **A small program of its own** — a new crate, `atomos-resolver` — run on a
   pure client beside NetworkManager: at every change of network it asks the
   network's resolver for the root's keys with DNSSEC; where it cannot get them
   whole, it turns NetworkManager's dnsmasq to not validating (a file and a
   reload), says so in the journal, and turns it back at the next network.
   One more program, and one more crate (§5), for exactly what Q-191 asks.
b. **The same inside an existing program**: the keyring already speaks to
   NetworkManager over D-Bus. No new crate, but the vault's program would gain
   a job that has nothing to do with the vault, on machines that have none.
c. **No validation on a pure client**: it asks its network's resolver, as now
   (Q-053). Where atomos runs the network the router validates for it (built);
   on a foreign network the client takes what it is told, as every machine
   without a resolver of its own does.

**My recommendation: a** — Q-191's decision, with the one moving part it needs
in a program that does nothing else; until it is answered the image stays at
**c**, which loses nothing it had.

## Q-243 — The network's time server over NTS: what tells chrony at every change of network

| Field | Content |
| --- | --- |
| **Date** | 2026-10-20 |
| **Area** | Q-190, Q-242, the [`time`](modules/time.md) module |
| **Status** | open — every machine keeps time from PTB's and Netnod's servers over NTS, or from those `time.servers` names (Q-150, built); the server a network names by DHCP is not asked until this is answered |

Q-190 decided that every machine first asks the time server its network names
by DHCP, over NTS, and takes the configuration's servers where that one does
not prove who it is. chrony does all of that once it is told the address:
`server <address> iburst nts prefer` — tried on chronyd itself, with a
certificate whose name is the address, the network's server is the one the
clock follows, the configuration's are asked beside it, and a server at the
same place whose certificate does not name its address is refused
(`The name in the certificate does not match the expected`) while plain NTP
from it would have answered. What is missing is what tells chrony: DHCP's
answer reaches NetworkManager, and from there only a dispatcher script hands
it on. Debian's (`20-chrony-dhcp`) writes the servers for plain NTP into a
directory atomos's `chrony.conf` no longer reads; a line it writes cannot
say `nts`.

So something of atomos's has to run at every change of network — as Q-242's
fallback has to on a pure client. And the place matters: Debian's AppArmor
profile for chronyd reads servers from `/run/chrony-dhcp` and from
`/etc/chrony`, nowhere else.

a. **One small program for both**, a new crate — Q-242's `atomos-resolver`,
   named for what it does then, `atomos-network`: NetworkManager's dispatcher
   runs it at every change, and it writes the network's time servers for
   chrony with `nts prefer` (on every machine), and on a pure client turns
   validation off for a network that cuts what a validator needs (Q-242). One
   program, one crate (§5), Rust, the DHCP answer read from NetworkManager's
   environment as Debian's script reads it.
b. **A script of atomos's own** beside Debian's in
   `/etc/NetworkManager/dispatcher.d`: twenty lines of `sh` writing
   `server <address> iburst nts prefer` for each address it is given, and
   nothing that is not four numbers and three dots. No new crate — but the
   first script atomos ships into an image, run as root with what a network's
   DHCP server said, and `system-file` writes no executable today.
c. **Not at all**: the configuration's servers alone, and a network's own
   clock is named in `time.servers`. Q-190's "the network's server first" goes.

**My recommendation: a** — the same moving part Q-242 needs, in Rust, and
both jobs are the network changing under a machine. Until it is answered a
machine keeps time from its configuration's servers over NTS, and an atomos
router serves its networks plain NTP until it has a certificate to serve NTS
with (W5): its clients, atomos's among them, do not ask it.

## Q-244 — A clock far behind at boot cannot check a time server's certificate

| Field | Content |
| --- | --- |
| **Date** | 2026-10-20 |
| **Area** | Q-150, the [`time`](modules/time.md) module |
| **Status** | open — built as **a**, chrony's default |

NTS proves who answers with TLS, and TLS checks that a certificate is valid
*now*. A machine whose clock starts far behind — a dead battery on the board,
a board without a real-time clock — finds every server's certificate not yet
valid, and so never learns the time that would make them valid. How far is
far: the four servers' certificates are Let's Encrypt's, renewed every two
months — on 2026-10-20 PTB's `ptbtime4` had one from two days before, the
other three from four to five weeks before. A clock a few days behind loses
one server and keeps three, and the majority sets it right; one two months
behind loses them all. systemd starts no clock before the date its own build
was made, which is months behind by the time a machine runs.

chrony has the remedy, `nocerttimecheck <n>`: the first n updates do not check
the certificates' dates. Its manual calls it a last resort with important
security implications: during those updates a server's certificate that has
expired is believed, so somebody who holds the key of a certificate that once
named that server, and stands on the path when the machine starts, could set
its clock once — against a majority of four servers of two operators, and
so only with old keys of most of them.

a. **As built: never.** The machine says in its journal at every attempt why
   it has no time, and its claim `time:synchronised` fails; the battery is
   replaced or the clock set once by hand.
b. **`nocerttimecheck 1` on every machine**: the first update believes an
   expired certificate, and every update after it checks.
c. **A field** — `time.clockless: true` — for a machine known to have no
   real-time clock, which turns on b for it and warns.

**My recommendation: a**, and c once a real machine needs it: the boards
atomos runs on have a real-time clock, a virtual machine takes its host's,
and a dead battery is a fault worth hearing about rather than one to work
around for everybody.

## Q-245 — A machine with a gibibyte cannot open a vault made with the default cost

| Field | Content |
| --- | --- |
| **Date** | 2026-10-20 |
| **Area** | [decision 0001](decisions/0001-argon2-parameters.md), the vault at boot (Q-115) |
| **Status** | open — nothing changed: a vault made today asks for a gibibyte |

Found while measuring what a site costs (measurement 0054): a virtual machine
of 1 GiB whose vault opens at boot from its hypervisor's credential does not
start. `atomos-keyring` derives the vault's key with Argon2id, and `atomos
vault init` makes a vault with `m` = 1 GiB; the kernel kills the keyring at
641 MB of its own memory, and the machine halts, as it does when the vault does
not open. With 2 GiB the same image starts. A 1 GiB machine has about 570 MB
available once it runs, less while it boots; every acceptance test boots its
vaulted machines with 2 GiB or more, which is why none found it.

Decision 0001 foresaw it — "if the smallest supported machine cannot afford
1 GiB with headroom, the default drops to what it can afford, down to the
floor, and the reason is recorded" — and nothing says yet which machine is the
smallest supported. Q-229's measurements took 1 GiB as the size to hold to.

a. **The default drops to 256 MiB** (`t` = 3, `p` = 4, as now), which a
   1 GiB machine affords with headroom: about a third of a second to derive
   (measurement 0048 took 1.40 s for a gibibyte),
   and a quarter of the memory an attacker needs for each guess. A vault made
   before keeps its cost — the header carries it — until it is made again,
   which `atomos vault check` could offer as Q-236 has it offer the cipher.
b. **The default stays, and 2 GiB is the smallest machine with a vault opened
   at boot**: said in the documentation, and refused by the check step where
   the configuration names the memory (a virtual machine's).
c. **The cost follows the machine**: `atomos vault init --memory <size>`, the
   check step comparing the vault's header with what the configuration knows
   of the machine.

**My recommendation: a**, by decision 0001's own rule: a gateway or a kiosk of
1 GiB is the kind of machine atomos is for, and a vault that keeps one from
starting is worse than a derivation four times cheaper -- the passphrase's
length is the defence that matters, and the floor stays where it is.

## Q-246 — What a self-signed certificate is, on a machine that keeps nothing

| Field | Content |
| --- | --- |
| **Date** | 2026-10-20 |
| **Area** | Q-202, CONTRIBUTING §12f, the [`caddy`](modules/caddy.md) module |
| **Status** | open — `certificate:` takes `internal` and `public`; `self_signed` waits |

The rule says a self-signed certificate stays selectable, always warned of.
Caddy has no self-signed issuer of its own: what it calls `tls internal` is a
CA of its own making, and a certificate signed by it. So "self-signed" can be
one of three things here, and each costs differently:

a. **A CA Caddy makes on the machine**, kept where Caddy keeps what it makes
   -- in memory on a machine without a pool, so a new one at every boot,
   which no device can be told to trust once; on the first pool where there
   is one, made once.
b. **A certificate the build makes**, self-signed for the site's name, its key
   in the vault beside the CA's root, the same on every machine of the
   configuration and at every boot: a device pins it once.
c. **No such choice**: the internal CA is what a site without a public
   certificate gets, and a device trusts its root once for every site of the
   instance -- which is what a self-signed certificate is for, done once.

**My recommendation: c**, and b if a real device can trust a single
certificate and not a CA: the internal CA already gives every device one thing
to trust, for ten years, for every site, and a self-signed certificate per
site is that, repeated.

## Q-247 — An account for ZeroSSL, the reserve issuer

| Field | Content |
| --- | --- |
| **Date** | 2026-10-20 |
| **Area** | Q-202, CONTRIBUTING §12f, the [`caddy`](modules/caddy.md) module |
| **Status** | open — Let's Encrypt alone, which needs no account of the operator's |

ZeroSSL is the reserve issuer for when Let's Encrypt is down. Unlike Let's
Encrypt, ZeroSSL's ACME server only takes an account bound to one of its own
(external account binding): Caddy makes that binding from an e-mail address,
and there is none in the configuration.

a. **A field**, `acme: { email: ... }`: Caddy binds a ZeroSSL account to it
   and tells Let's Encrypt the same address. Without it, Let's Encrypt alone,
   and the build says so among its decisions.
b. **ZeroSSL's API key in the vault** (`vault:zerossl`), which binds the
   account without an address.
c. **No reserve**: Let's Encrypt alone, and the expiry watch speaks before a
   certificate runs out while Let's Encrypt is down.

**My recommendation: a**: an address is what both issuers ask for, it is no
secret, and the decision about whose it is is the operator's.

## Q-248 — Who watches the certificates Let's Encrypt gives

| Field | Content |
| --- | --- |
| **Date** | 2026-10-20 |
| **Area** | Q-202, the [keyring's watch](boot/atomos-keyring.md#the-expiry-watch), the [`caddy`](modules/caddy.md) module |
| **Status** | open — the internal CA is watched; Let's Encrypt's certificates are renewed by Caddy, and nothing says loudly when it fails |

The decision says a certificate not renewed in time raises a loud journal
line before it expires. Caddy renews a certificate of Let's Encrypt's itself,
once a third of its life is left, and says when it fails -- at its own level
`error`, in a line of JSON on its standard error, which the journal files at
priority 6, information, as Caddy writes no priority of the journal's. Caddy
2.6 has events (`cert_failed`), and nothing in Debian's build that runs on
one. So the line is there, and nobody looking for what is critical finds it.

a. **The keyring's watch reads Caddy's certificates** where Caddy keeps them
   (`/var/lib/caddy` or `/run/caddy`, CertMagic's layout), every day, and says
   one with less than a sixth of its life left as critical: no new program,
   one watch for every certificate the machine has. The cost is the keyring's
   own: the process that holds the vault reading a directory of Caddy's, in
   a layout that is Caddy's library's to change.
b. **A program of its own**, `atomos-watch` -- a new crate, the owner's to
   allow -- with its own unit: it connects to 443 under each site's name and
   reads the certificate a client is served, so that what it checks is what
   a client sees, in no one's layout; critical below a sixth of its life.
   Later the certificates W5's step 5 hands to services that are not sites.
c. **A claim alone**, `sites:fresh/<service>`, asked by a test: a test's
   certificate was issued minutes before, so it never fails, and a running
   machine is never asked.

**My recommendation: b**: what a client is served is the one thing worth
watching, it keeps the keyring to the vault, and the step-5 certificates need
a watcher outside Caddy too. Until it is answered, the internal CA is watched
and Let's Encrypt's certificates are renewed by Caddy with nobody watching
loudly.

## Q-249 — A package that ships keys nobody keeps secret

| Field | Content |
| --- | --- |
| **Date** | 2026-10-20 |
| **Area** | the audit of the finished tree ([what an image may not carry](build/modules.md#what-the-finished-image-may-not-carry)), the [prober](planning/the-prober.md), W5 |
| **Status** | decided as recommended, for the owner to overrule — built |

The prober runs `testssl.sh` against every site (W5). Debian's package ships
`/etc/testssl/tls_data.txt`, which holds a handful of EC private keys: the
client key shares testssl.sh makes its own handshakes with, the same in every
copy, published with its source. The audit of the finished tree refuses any
image that carries a private key, so the prober could not be built. Without
the file, testssl.sh asks whether to go on and warns that what it finds may be
incomplete and wrong.

a. **A list of published keys in the audit**, each a path and its package,
   passed only while dpkg's own record says the file is as the package
   shipped it (its MD5 sum, in the status file for a configuration file and
   in the package's sums for any other). A changed byte, the package gone, or
   the same words anywhere else, and the image is refused as before.
b. **No testssl.sh**: the plan's line goes, and nothing audits a site from
   outside.
c. **The file handed to the prober at test time** instead of carried: a
   private key in the test daemon's binary or the world file, which is the
   same key, hidden where the audit does not look -- what "nothing in the
   shadow" rules out.

**My recommendation, and what is built: a.** The audit is there for keys that
are somebody's secret; a key that is by design the same everywhere is not, and
dpkg's record keeps the exception from passing anything else. The running
machine's claim `hardening:no_private_keys` holds the same list, which a test
keeps equal to the audit's, and asks dpkg on the machine: the package
installed, and `dpkg --verify` naming no change to the file.

## Q-250 — How root's SSH key is said

| Field | Content |
| --- | --- |
| **Date** | 2026-10-21 |
| **Area** | Q-178, the [`ssh`](modules/ssh.md) and [`users`](modules/users.md) modules |
| **Status** | decided as recommended, for the owner to overrule — a is built |

Root may log in over SSH, by key only (Q-178). Every other account's key is
said under `users` -- `ssh_keys`, or `keys: generate` in the `ssh` block --
and root has no entry there: every image has it, and `users` refuses one, so
that nothing about root's account is decided in two places.

a. **Generated alone**: `ssh.users: [{ name: root, keys: generate }]`. The
   build makes root a pair, the private half kept in the keys directory beside
   the configuration and never in the image, as for any generated key. No
   change to `users`; root's own key is the operator's to copy from there.
b. **Root in `users`, with `ssh_keys` alone** -- no groups, no shell, no
   `service` -- so that both key sources work for root as for everybody: a
   key the operator already has is declared. Every walk over the accounts
   then has to know that one entry is not an account the build makes.
c. **A field of its own**, `ssh.root_keys: [...]`: a second place keys are
   written, beside `users`.

**My recommendation, and what is built: a.** It is the smallest change that
does what Q-178 says, root's key is as strong as the build makes them and in
no file anybody could commit, and nothing else learns about root. b is the
step after it, where an owner wants a key of their own on root.

## Q-251 — A network whose devices' keys the test holds none of

| Field | Content |
| --- | --- |
| **Date** | 2026-10-21 |
| **Area** | Q-159, the [prober](planning/the-prober.md), [`wireguard`](modules/wireguard.md) |
| **Status** | decided as recommended, for the owner to overrule — c is built |

A network of its own that WireGuard makes is stood on by the prober as a
device does, through its tunnel (Q-159): as a device whose pair the build
made, with the file the build handed it. A network whose devices all have
their keys written in the configuration has nobody the prober can be -- each
private half is on its device -- and every claim asked from that network
then fails as not asked: what it reaches and what is closed to it, its
resolver, its clock. Q-159 names two ways out, `--peer` and keys of the
test's own; how each is meant is open.

a. **A device of the test's own, in the test image alone**: for each such
   network, a pair the test makes from a seed of its own and the network's
   name -- the same at every run, as the test world's keys are, so that a
   test image is still made once and kept -- added to the machine's tunnel
   at an address the build sets aside on the network, while the test daemon
   runs. The prober stands on the network as that device. The configuration,
   its claims and the image that ships are untouched; what it does not show
   is that a declared device gets in, which is the device's to show, its key
   being in the tunnel (`wireguard:peer`).
b. **`--peer <network>/<name>=<file>`**: the device's own file, as wg-quick
   reads it, handed by the operator, and the prober stands as that device --
   which also asks that the machine takes that device's key.
c. **Both**: a always, so that every test can ask every network; b where the
   operator hands a file, the prober standing as the real device instead of
   the test's.

**My recommendation, and what is built: c.** a closes the gap every
configuration with written keys falls into today, without anybody's secret;
b adds the one thing a cannot ask, and is a flag on top of it. The joined
claim stays the generated devices' alone: a written key's device is not the
test's to be, unless it is handed one.

## Q-252 — Running an app's build: the exception §15 does not have yet

| Field | Content |
| --- | --- |
| **Date** | 2026-10-21 |
| **Area** | Q-167, Q-210, [the apps plan](planning/apps.md), CONTRIBUTING §3 and §15 |
| **Status** | open — the block's rename and what needs no build go on without it |

An app is built from its source in atomos's own build environment (Q-167,
Q-210): its build command runs there, a build may use the internet, and its
test command runs when a build is tested. That is a module running somebody
else's program, which §3 forbids but for the exceptions §15 lists -- the
package module's `apt` and `dpkg` (15.5) and the resolution phase's command
(15.7). A build command is neither, and §3 says a second such module is a
second exception, argued on its own. The owner's decision says the builds
happen there; the conditions are not written.

a. **A ninth exception, the app builds, under conditions of their own**:
   inside the build sandbox, from the build environment's image and never the
   host's; through the environment's shell, as the developer writes the
   command -- `pnpm install && pnpm build` -- since it runs inside the
   sandbox and not in atomos's process; the internet reachable, as Q-167
   says; the source a copy and the artifact the one thing that leaves; the
   command and its output in the build log, and the source's commit in the
   lock file.
b. **The same, without a shell**: a program and its arguments, as the
   resolution phase's command (15.7). Most builds are a chain of two or three
   commands, which then become a script in the repository.
c. **The same, without the internet**: what the build needs fetched before
   it runs, by atomos, as the package module has it. Every package manager a
   build uses would need a fetcher of atomos's own.

**My recommendation: a.** The shell runs in the environment, which is the
point of having one: what the developer types at their own prompt is what
runs, and the sandbox, not the absence of a shell, is what keeps it from the
build machine. b moves the shell into the repository, and c into atomos.

## Q-253 — How an app is written

| Field | Content |
| --- | --- |
| **Date** | 2026-10-21 |
| **Area** | Q-166, Q-167, Q-208, Q-217, [the apps plan](planning/apps.md) |
| **Status** | open — the block's rename goes on without it |

The decisions name what an app has -- a source, build and test commands, an
artifact, a preset, a runtime, where it listens -- and not how the block
writes them. My proposal, beside the fields an app has today:

```yaml
apps:
  - name: shop
    description: The shop
    source:
      git: https://git.example.com/shop.git
      ref: v1.4.2               # a tag, or a branch
      key: vault:shop-deploy    # only where the repository asks for one
    # or:  source: { path: ../shop }   beside the configuration
    preset: web                 # web, rust; absent for the general case
    runtime: node               # web: node or bun; `node@22` pins one
    build: pnpm install --frozen-lockfile && pnpm build
    test: pnpm test
    artifact: dist              # a file or a folder the build leaves
    start: dist/server.js       # web: what the runtime starts
    port: 3000                  # or  listen: socket
    isolated: false
    reachable_from: [office]
```

- The artifact goes to `/usr/lib/atomos/apps/<name>/`, read-only, owned by
  root, files 0644 and executables 0755, as atomos sets them.
- `web` sets the command to the runtime and `start`, the runtime's directive
  (Q-092), and the site; `rust` sets the command to the binary the artifact
  names; the general case writes `command` as today. A field the app writes
  beside a preset wins.
- `listen: socket` hands the app `/run/<name>/app.sock` in `LISTEN_SOCKET`, or
  in the variable `listen_variable` names, and Caddy proxies to it; `port`
  hands it `PORT` and `HOST=127.0.0.1`.

a. **As above.**
b. **A nested `build:` map** -- `build: { from: ..., run: ..., test: ...,
   artifact: ... }` -- keeping what only a built app has apart from what every
   app has.
c. **Presets as their own blocks** -- `web_apps:`, `rust_apps:` -- which is
   what Q-217 merged away.

**My recommendation: a.** Every field is at the same depth as the ones every
app has, a package's app is the same entry without `source`, and nothing is
written twice.

## Q-254 — How a test of the operator's is written

| Field | Content |
| --- | --- |
| **Date** | 2026-10-21 |
| **Area** | Q-147, Q-186, [the plan](planning/tests.md) |
| **Status** | decided as recommended, for the owner to overrule — a is being built |

Q-186 decides a `tests:` block of typed kinds, and `command`, run on the
machine with no shell; every kind negatable, with a time limit, never
retried, each documented with an example. How one is written is open.

a. **The kind as the key, its target as the value, its own fields beside**:

   ```yaml
   tests:
     - name: backup-made
       file: /srv/backup/last
       contains: ok
     - name: telnet-closed
       port: tcp/23
       from: office
       not: true
     - name: nightly-check
       command: [/usr/lib/office/check, --quick]
       timeout: 30s
   ```

   One line says what is tested; `not` turns any kind round; `timeout` is
   the time limit, ten seconds unless written; `from` names the network a
   kind asked from outside -- a port, a route, a name -- is asked from, by
   the prober. Each becomes a claim, `tests:<name>`, in the report beside
   the configuration's own, answered once.
b. **A `kind:` field and a `target:`** -- `kind: file`, `target: /srv/...`
   -- which every entry then spends two lines on.
c. **A block per kind** -- `tests: { files: [...], ports: [...] }` -- which
   loses the order the operator wrote them in.

**My recommendation, and what I build: a.** It reads as the test says it,
and the schema's check refuses an entry with no kind or two, as it refuses
any field it does not know.

## Q-255 — An echo, which nothing lets through

| Field | Content |
| --- | --- |
| **Date** | 2026-10-21 |
| **Area** | Q-186, the firewall's routes and input chain, [the operator's tests](schema/README.md#where-your-own-assertions-fit) |
| **Status** | open — `ping` is built as it stands, and holds only turned round |

Q-186 lists `ping` among the operator's tests. Building it showed that no
echo is ever answered on an atomos machine: the input chain accepts no ICMP
from outside ("ICMP from outside is not accepted"), and a route with no ports
carries `meta l4proto { tcp, udp }` and nothing else -- "everything else is
forbidden in principle". What a conversation needs of ICMP -- an error about
a packet sent, *fragmentation needed* above all -- passes as `related`. So a
test that the office pings the internet fails on every atomos router, while
the office reaches the internet; only `not: true` holds.

Ping is the first thing an operator reaches for when something does not
work, and the first thing a support desk asks for.

a. **A route carries echo too**: a route with no ports adds
   `icmp type echo-request` to TCP and UDP. One with ports carries what it
   names. The machine itself answers no echo from outside, as now.
b. **a, and the machine answers echo on the networks it serves**, rate-limited
   per client like every other opening, and never on a public network.
c. **As now**: no echo anywhere; `ping` is a test that something is shut.

**My recommendation: b.** A route is "this network may reach that one", and
an operator reads an echo that does not cross as the route not working.
Answering on the networks it serves costs one rate-limited rule each and
tells a client the gateway is there; on a public network it says to the
internet that something is, which nothing needs. Built as c until you
decide; the claims of a route would then gain an `echoed` beside `routes`.

## Q-256 — How a measured test's bound is written

| Field | Content |
| --- | --- |
| **Date** | 2026-10-21 |
| **Area** | Q-186, Q-149, [the plan](planning/tests.md), step 3 |
| **Status** | open — steps 1, 2 and 4 are built; step 3 waits on this |

Q-186's catalogue has six kinds that measure: `mtu`, `latency`,
`throughput`, `memory`, `disk`, `time` -- "each a bound the operator
writes". What is open is how a bound is written, and what each kind
measures; Q-149 adds that these are not hardware benchmarks, and a test
machine is a virtual one, whose network and disk are QEMU's.

a. **The bound beside the kind, its direction the kind's own**: every kind
   has one direction an operator means, and `not` turns it round.

   ```yaml
   tests:
     - name: room-to-run
       memory: 256MiB            # at least this much available
     - name: room-to-write
       disk: /srv
       free: 10%                 # or 10GiB; at least this much free there
     - name: on-time
       time: 100ms               # synchronised, and this close at most
     - name: pppoe-sized
       mtu: uplink
       size: 1492                # the interface carries this much at least
     - name: ssh-is-quick
       latency: tcp/22
       within: 5ms               # a connection made this fast, the median
       from: lan                 # of ten
     - name: the-office-gets-out
       throughput: uplink
       at_least: 100Mbit         # what crosses from lan for ten seconds
       from: lan
   ```
b. **A comparison written out**, the same for every kind:
   `memory: ">= 256MiB"`, `time: "< 100ms"`. One form to learn, and one an
   operator can get backwards.
c. **A block of its own**: `measured: { memory: 256MiB, ... }` -- which
   loses the name each test is reported by.

**My recommendation: a.** It reads as the test means it, and nobody means
"at most this much free". The medians and the ten seconds are what makes a
measurement on a loaded test host a number at all; a bound a QEMU machine
cannot reach (`throughput` beyond what its virtual card carries) fails, and
says what it measured.

## Q-257 — How the PostgreSQL block is written, and what runs it

| Field | Content |
| --- | --- |
| **Date** | 2026-10-21 |
| **Area** | Q-141, Q-171, Q-172, Q-214, Q-216, [the plan](planning/postgresql.md) |
| **Status** | decided as recommended, for the owner to overrule — a and d are being built |

Round 14 decided the model: Debian's PostgreSQL, databases in the YAML, a
connector role per app with the databases it lists, read or read and
write, `DATABASE_URL`, an owner role per database (Q-214, Q-216). Two
things are open: how the block is written, and what runs the server.

**How it is written.**

a. **A block of the machine's, the apps naming what they use**:

   ```yaml
   postgres:
     databases:
       - name: wiki
       - name: shop
   apps:
     - name: wiki
       databases:
         - name: wiki            # read and write, the default
     - name: reports
       databases:
         - name: shop
           access: read
   ```

   As networks are the machine's and an app says it is reached from one.
b. **The databases under the apps alone**, a database being any name an
   app lists -- which leaves a database nobody uses yet unsayable, and the
   owner of a database two apps write unclear.
c. **The block naming the apps**: `databases: [{ name, writers, readers }]`
   -- which splits what an app needs between two places.

**What runs it.**

d. **atomos's own units, Debian's programs**: `initdb` on the first boot
   that finds the data area empty, `postgres` itself under a unit of
   atomos's that systemd tells when it is ready, its configuration a file
   the build writes, and what it says in the journal.
e. **Debian's `pg_ctlcluster` and `postgresql@.service`**, the cluster
   made by `pg_createcluster` -- which writes the server's log to
   `/var/log/postgresql/`, a log file the journal rule forbids (§12), and
   keeps its configuration in a directory the cluster's creation writes.

**My recommendation, and what I build: a and d.** a reads as what each
part is; d keeps every line of the server's in the journal and its
configuration in the image, where the build wrote it and a claim can read
it. The package's cluster, made in the build sandbox by its maintainer
script, is taken out again, as the SSH host keys are; so is the snakeoil
key `ssl-cert` makes, which would be the same in every image.

## Q-258 — What PostgreSQL's packages bring that never runs

| Field | Content |
| --- | --- |
| **Date** | 2026-10-21 |
| **Area** | Q-141, §12a, [measurement 0055](measurements/0055-what-postgresql-costs.md) |
| **Status** | open — the packages are installed as Debian has them |

A machine with a `postgres` block carries 93 MB more image, held in memory
as the whole root is, and 329 MiB installed: `libllvm19` (124 MiB) and
`libz3-4` (27 MiB) for compiling queries at run time, which atomos turns off
(`jit = off`, as the units forbid memory that is written and then run); Perl
(49 MiB) for Debian's `pg_ctlcluster` and its kin, which atomos's unit does
not run; `locales` (15 MiB), which `postgresql-17` depends on and atomos's
locale module already provides for. Debian's `postgresql-17` depends on
`libllvm19` directly -- its JIT is not a package of its own in Debian 13.

a. **As Debian has them** (§12a): the cost is said on the module's page and
   measured; a later Debian that puts the JIT in a package of its own takes
   it away by itself.
b. **The JIT taken out again after the install** -- `llvmjit.so`, its
   bitcode, `libLLVM` and `libz3` -- as the SSH host keys are, with a claim
   that the server never loads them: roughly 150 MiB installed, some 45 MB of
   memory per machine. Debian's package database would still list them, and
   a check of the packages' files would name them missing.
c. **PostgreSQL from another source** (the PostgreSQL project's own archive)
   -- a second archive to trust and to sign for, which Q-141 decided against.

**My recommendation: a**, until a machine that cannot spare the memory asks
for b: a package a build changes is no longer the package Debian tested, and
45 MB is a cost a router with a database can carry.

## Q-259 — Whose ids a container's files have

| Field | Content |
| --- | --- |
| **Date** | 2026-10-21 |
| **Area** | Q-175, Q-215, Q-177, [the plan](planning/containers.md) |
| **Status** | decided as recommended, for the owner to overrule — b is being built |

Q-175 decided root's Podman with `UserNS=auto` per container; Q-215 a fixed
id range per container, which the ident map names the app's role by. The
two do not meet: `UserNS=auto` hands each container a range when it starts,
from a pool, and which one is known only then. And measured on Debian 13's
kernel, 6.12: an overlayfs mount cannot itself be id-mapped
(`mount_setattr` refuses it, where a tmpfs takes it) -- and the store the
build writes is read through the machine's root, which is an overlay. With
no id-mapped mount, Podman shifts what a container sees by copying the
image's files, chowned, into the store it writes, which is in memory.

a. **`UserNS=auto`**, as Q-175 says: each container a range of its own,
   decided at start, the image's files copied for each container that runs
   from it -- the image's size in memory, again, per container -- and no
   fixed id for the ident map.
b. **A fixed range per container, derived from its name**: 65,536 ids in the
   range systemd leaves to containers (`0x00080000`-`0x6FFFFFFF`), at a block
   the container's name picks, two containers whose names pick one block
   refused; `UIDMap` and `GIDMap` in its unit. The build writes the image's
   files into the store already shifted into that range, and records the
   layer as mapped so -- measured with Podman 5.4: a container started with
   the same map runs from the layer as it is, nothing copied. Each container
   is in a user namespace of its own, as with a, and its ids are known when
   the machine is built: the ident map of Q-215 has them.
c. **The store's files as the image has them, and an id-mapped mount**:
   the store moved out of the overlay -- a squashfs of its own, or a copy
   in a tmpfs, which is the image twice in memory.

**My recommendation, and what I build: b.** It is what Q-215 asks for, it
keeps every container in a namespace of its own as Q-175 does, and it costs
nothing at run time. An image two containers run from is in the store once
per range: the cost the summary names -- in the image and the memory at rest
its metadata alone, since the squashfs writer stores files with the same
contents once ([measurement 0057](measurements/0057-files-stored-once.md)),
and in the page cache each copy's files, read apart.

## Q-260 — What a container's image is, from one build to the next

| Field | Content |
| --- | --- |
| **Date** | 2026-10-21 |
| **Area** | Q-142, §13, [the plan](planning/containers.md) |
| **Status** | decided as recommended, for the owner to overrule — a is being built |

The plan has a container's image "by a reference the lock file pins by
digest"; there is no lock file. The base image is asked what its tag names
on every build, and the digest it named is in the build's record (§13).

a. **As the base image**: the tag asked on every build, with a `HEAD` the
   registry does not count as a pull; what it names kept by digest, so a
   build that has it fetches nothing; the digest in the build's record and
   in the SBOM. A configuration that wants one image and no other writes it
   by digest, `redis@sha256:...`, and nothing is asked.
b. **A lock file beside the configuration**, written by the first build and
   read by every later one, moved on only by a command: what Q-168 decided
   for the apps' runtimes, and a pin nobody updates is a pinned
   vulnerability (§13).

**My recommendation, and what I build: a**, the same rule as the base image
and the packages; a lock file, when W8 brings one for the runtimes, may take
the images too, and this is asked again then.

## Q-261 — Which containers run with a read-only root

| Field | Content |
| --- | --- |
| **Date** | 2026-10-22 |
| **Area** | Q-218, [the module](modules/containers.md#hardening) |
| **Status** | open — every container's root is writable, its writes in memory |

Q-218 decided containers hardened by Podman's own means, "a read-only root
where possible". Which images can bear one, atomos cannot tell: a static
server like `traefik/whoami` writes nothing, `nginx` writes its cache under
`/var/cache/nginx`, a database its data. What is built: each container's root
writable, its writes in Podman's store in memory and gone with the container.

a. **Read-only by default**, `ReadOnly=true` with a tmpfs on `/tmp`, `/run`
   and `/var/tmp`, and a field, `writable: true`, for an image that writes
   elsewhere -- which then fails at its first write, saying "read-only file
   system" in the journal, until the field is written.
b. **Writable by default**, a field `read_only: true` for an image that
   bears it -- the safe direction left to the operator to remember.
c. **Read-only, with the paths an image writes declared** -- `writes:
   [/var/cache/nginx]` -- each a tmpfs: the narrowest, and a list the operator
   has to find out by trial.

**My recommendation: a**, as Q-218's "where possible" reads: the hardened
answer unless the operator says the image needs otherwise, with the claim
that the root is read-only where nothing said so.

## Q-262 — Which of a container's ids PostgreSQL knows it by

| Field | Content |
| --- | --- |
| **Date** | 2026-10-22 |
| **Area** | Q-215, Q-259, [the module](modules/containers.md) |
| **Status** | decided as recommended, for the owner to overrule — a is being built |

Q-215 decided that a container reaches PostgreSQL by its fixed range of ids,
"mapped to the app's role by an ident map". PostgreSQL's `peer` takes the id
the kernel reports for the client and asks the machine's accounts for its
name; an id no account has is refused before any map is read ("could not look
up local user ID"). So whatever the mechanism, the id a container connects
with needs an account on the machine -- and a container is not one id but
65,536: its root is the first of its range, and an image that runs as `nginx`
or `1000` connects as the first plus that.

a. **The id the image says it runs as**: the image's `User`, a name looked up
   in the image's own `/etc/passwd`, or root where it says none -- the first
   id of the range plus that. The machine gets an account of the container's
   name with that id, no home and no shell, and `peer` names it the role of
   the container's name: no ident map is needed, as the account is the role's
   name, as an app's is. A program that changes to another id after it starts
   connects as that one and is refused; a field (c) can be added then.
b. **Always the root of the range**: simple, and wrong for every image that
   does not run as root -- most images that use a database do not.
c. **A field naming the id**, `databases_as: www-data`: what b and a cannot
   know, at the cost of a field nobody can get right without reading the
   image.

**My recommendation, and what I build: a.** It follows the image as its
author wrote it, it is known when the machine is built, and the account
makes the mapping visible in `/etc/passwd` rather than in a map nobody
reads. Two containers of one pod that run as one id would be one account:
refused, naming both.

## Q-263 — What a machine needs to serve its clients NTS

| Field | Content |
| --- | --- |
| **Date** | 2026-10-22 |
| **Area** | Q-190, Q-201, Q-202, W5 step 5, [the plan](planning/reverse-proxy.md) |
| **Status** | open — a machine that runs a network serves it plain NTP until this is answered |

Q-190 decided that atomos serves its own clients NTS only, once Caddy hands
out certificates (W5 step 5). An NTS client checks the server's certificate
against the roots it trusts, by the name -- or the address -- it asked:
`ntp.<domain>`, or the address DHCP handed it. Caddy can obtain such a
certificate on a machine's behalf without serving anything (measured: a site
bound to a unix socket, `bind unix//run/caddy/...`, has Caddy obtain and renew
the certificate of its name, the internal CA's with a lifetime of its own,
and no network reaches it). Which CA issues it decides what every machine that
runs a network needs:

a. **The internal CA's, always**: every machine that runs a network gets the
   vault with the CA's root (`vault:` and `atomos vault ca`), and its clients
   are given `ca-root.crt` to trust -- as a site's clients are, which warns.
   A router without a vault is refused, saying why. A device that speaks no
   NTS -- most phones and laptops -- gets no time from the machine at all.
b. **The internal CA's where the machine has the vault, plain NTP where it
   has none**, which warns (`time-served-without-nts`): a machine works
   without a vault as it does today, and the operator is told what the
   clients lack.
c. **NTS where the vault is, and plain NTP beside it for the clients that
   cannot speak NTS**, which warns: the machine's own time is NTS; its
   clients get what they can use.

**My recommendation: b.** It keeps what works working and says what is
missing, and it keeps "atomos serves NTS only" true wherever the machine has
what NTS needs; a would make the vault a router's prerequisite and leave most
devices on a network without time, and c serves plain NTP to the devices it
cannot help. Building waits for the answer; nothing else does.

## Q-264 — How a client of PostgreSQL from outside the machine is written

| Field | Content |
| --- | --- |
| **Date** | 2026-10-22 |
| **Area** | Q-141, Q-214, Q-216, Q-257, W9, [the plan](planning/postgresql.md) |
| **Status** | open — the server listens on no address until this is answered |

Decided: "From outside only where declared: generated credentials in the
vault, visible from the configuration, TLS with an internal CA certificate";
the connection string the same as an app's with `sslmode=verify-full`. What
the block says is not decided. Built so far: the socket and `peer`, apps and
containers as roles of their accounts' names.

a. **A list of clients in the `postgres` block**, each a role of its own:

   ```text
   postgres:
     databases:
       - name: notes
     clients:
       - name: reporting
         password: vault:postgres_reporting   # made by `atomos vault postgres`
         reachable_from: [office]
         databases:
           - name: notes
             access: read
   ```

   The server listens on the machine's address on each network a client is
   reached from, TCP 5432, TLS 1.3 alone, with a certificate Caddy obtains
   for `postgres.<domain>` (W5 step 5) and the internal CA's; `hostssl` and
   `scram-sha-256` for that client, from that network, to those databases,
   and nothing else in the access file. The password is set at every boot
   from the vault, through the keyring, as the role's SCRAM secret; the image
   holds none. `atomos vault postgres` makes the missing ones and says where
   they are.
b. **An app outside, written as an app with `host:`**: one list for every
   connector, inside and out -- and an app that is not on the machine is not
   an app the machine runs.
c. **`reachable_from` on a database**: who reaches it is then the database's,
   and a client's role and password have nowhere to be written.

**My recommendation: a**: the decision's words, one place for what reaches
the server from outside, each client visible with the network it comes from
and the vault entry that holds its password. Building waits for the answer
and for W5 step 5.

## Q-265 — What a full disk is, on a machine whose root is in memory

| Field | Content |
| --- | --- |
| **Date** | 2026-10-22 |
| **Area** | Q-148, Q-187, Q-229, W12, [disturbing it](cli.md#disturbing-it) |
| **Status** | open — the other disturbances are built first |

Q-148 and Q-187 name a full disk among the disturbances `atomos test` does
by default, and check the recovery. An atomos machine has three kinds of
place that fill, and only one of them is a disk:

- **The root's writable layer**, in memory: half of it by default
  (`atomos.upper_size=`). [Measurement
  0052](measurements/0052-what-a-login-can-take.md) filled it with what does
  not compress, and a machine of 1 GiB kept a hundred megabytes and every
  service running. Every machine has it; root writes there, and so does
  anything a service may write outside its own disk.
- **A service's or a login's own disk**, in memory and bounded (Q-229): that
  filling one leaves the rest alone is claimed already
  (`memory:logins/bounded` and each service's own).
- **A pool**, on a disk, where `storage:` declares one: PostgreSQL's data,
  Caddy's certificates, an app's state.

a. **The writable layer, and every pool where there is one**: each filled in
   turn, as root, with what does not compress, until a write is refused;
   then emptied, and every claim that held before asked again, as after the
   other disturbances. What failed while it was full is not asked: Q-148
   asks for the recovery.
b. **Only the pools**: the writable layer is memory, and a machine short of
   memory is the long run's (Q-188). A machine without a pool has no full
   disk, and its test says so.
c. **As a, and each bounded disk of a service too**, filled in turn while
   the others are asked: a proof the bounds keep what fills one away from
   the rest, beside the claims that say they are bounded.

**My recommendation: a**: the writable layer is the one every machine has
and the one its operator's mistakes fill, and the pools hold what must
outlive a boot. The bounded disks are claimed already, and filling each
would add minutes to every test for what one claim each says.

## Q-266 — How the long run makes its weeks pass

| Field | Content |
| --- | --- |
| **Date** | 2026-10-23 |
| **Area** | Q-149, Q-188, Q-189, W12, [measurement 0061](measurements/0061-weeks-in-minutes.md) |
| **Status** | open — the long run waits for it; the nightly tier is built without it |

Decided: the long run is "a machine living weeks with its clock stepped and
its load replayed; nothing fills up -- well under half an hour". What lives
weeks on a machine runs on two clocks: systemd's calendar timers, a
certificate's end and a journal's retention on the wall clock; Caddy's check
of its certificates every ten minutes, chrony's polls and every
`OnUnitActiveSec` on the monotonic one. Weeks in half an hour is a factor of
some 700.

a. **The wall clock stepped**, on both machines, an hour at a time with the
   load of that hour between: fast -- weeks in minutes -- and what runs on
   the wall clock follows. What runs on the monotonic clock does not: Caddy
   sees a certificate expire that it would have renewed long before, and
   such a failure is the step's, not the machine's. Each would have to be
   told apart, or the run would say less than it seems to.
b. **The machine on virtual time**, QEMU's `icount` with `sleep=off`: every
   clock inside together, as faithful as a real machine. Measured at 32
   times real time idle (0061): a day in three quarters of an hour, two
   weeks in ten hours and a half. Weeks in half an hour it is not.
c. **The machine's own periods made short for the run**: a test image whose
   certificates last an hour, whose journal keeps a day and rotates every
   few minutes, whose timers run every few minutes -- each mechanism of the
   weeks run several times over in a real half hour, with load. What it
   proves is that each turns over and nothing fills up while it does, not
   that the weeks' own numbers hold.

**My recommendation: c for the long run within half an hour, b for days in
the nightly tier.** c tests every mechanism the weeks exercise on real
clocks, and its periods are the image's own settings, which a test image
already differs in; b adds the real numbers overnight, faithfully. a's
failures would need explaining one by one.

## Q-267 — What the kernel gives up against attacks from code already on the machine

| Field | Content |
| --- | --- |
| **Date** | 2026-10-23 |
| **Area** | §12, W13, [hardening](modules/hardening.md#cut-to-atomos), [measurement 0063](measurements/0063-the-kernels-command-line.md) |
| **Status** | open — the command line is built without them |

Of what the Kernel Self-Protection Project recommends for the kernel's
command line and its settings, four cost an atomos machine something it uses
-- speed, processors, programs, or staying up -- and are not taken until the
owner says so. Each defends against code that is already running on the
machine; the kiosk is the one machine that runs strangers' code, a page's
JavaScript, and its browser's site isolation is its defence there.

- **`pti=on`**: the kernel's page tables kept apart from a program's even
  on a processor that Meltdown does not reach -- the kernel isolates them
  itself on one it does. Against the kernel's addresses leaking through the
  processor's caches. Measured in 0063 on an AMD processor the kernel says
  is not affected: a system call costs twice as much (two million one-byte
  reads 1,352 ms → 2,792 ms), a pipe 1.6 times (478 → 769 ms), starting a
  program a tenth more (3,000 in 894 → 993 ms).
- **`nosmt`**, or `mitigations=auto,nosmt`: every core's second thread
  switched off, against one program reading another's secrets through the
  core they share. Half the threads.
- **`ia32_emulation=0`**: no 32-bit program runs; the kernel's second system
  call interface is closed. Every Debian package on an atomos image is
  64-bit; a container's image may hold a 32-bit program, which would fail
  with "exec format error".
- **`kernel.oops_limit=1`, `kernel.warn_limit=1`**: the kernel stops at its
  first oops or warning, rather than running on after an exploit may have
  half succeeded. Today nothing restarts a machine whose kernel stopped; it
  would need `panic=10` too, to boot again ten seconds later. A warning is
  also what a driver says about hardware that is merely odd -- graphics and
  radios say it often -- and a machine that reboots for each one may never
  stay up.

Taken without asking, and named so the owner sees its price: `init_on_free`
wipes all of a machine's memory as the kernel takes it over at boot -- about
40 ms a GiB on eight threads, 0.6 s for 16 GiB -- and costs a program or the
network one to two per cent at most (0063).

a. **None of them**, as built.
b. **`ia32_emulation=0`, and `kernel.oops_limit=1` with `panic=10`**: what no
   atomos program uses closed, and a kernel that has failed once replaced by
   a fresh boot of the same image. Not the warnings, not the two that cost
   speed or threads.
c. **b, and `nosmt`**: the threads too.
d. **All of them**, as the Kernel Self-Protection Project writes it.

**My recommendation: b.** It costs nothing a machine does today but a
32-bit program in a container, and an oops is a kernel that hit a fault
already. `pti=on` and `nosmt` pay every second, in speed and in threads,
for attacks that need code on the machine first; `warn_limit=1` would make
a machine with a chatty driver unusable.

## Q-268 — What a machine that serves a network and has no way out resolves

| Field | Content |
| --- | --- |
| **Date** | 2026-10-23 |
| **Area** | §11b, [dnsmasq](modules/dnsmasq.md), round 14's pairwise variants ([the variants](build/modules.md#the-configurations-variants)) |
| **Status** | open — the claims are asked as below; the check is unchanged |

A machine that serves a network runs its resolver there, and the check
refuses one without a `dns` block: the resolvers it forwards to are the
operator's to name. A machine with no way out -- no network marked
`public`, which is the one its default route is on -- reaches no resolver on
the internet: the ones it names are written down and never asked. A pairwise
variant found it, booted: a network-booted machine serving `lan` and nothing
else, its resolvers 9.9.9.9 and 149.112.112.112, every claim that asks the
world failing.

The claims now ask the world only where the machine has a way to it, as the
clock's always did (`time::reached`): through the network marked public, or
on a network of its own whose addresses hold the resolver's. What is left is
the configuration: it has to name resolvers nothing uses, and the machine's
clients get an answer for its own names and a failure for every other.

a. **As built**: the `dns` block demanded wherever a network is served, its
   resolvers unasked where nothing reaches them.
b. **Refused**: resolvers no network reaches are a contradiction (§11b), and
   a machine with no way out serves its networks without a `dns` block --
   its own names answered, everything else refused at once, rather than
   after a forwarding that times out.
c. **A warning**, `resolvers-unreachable`: the block as it is, said once at
   build time.

**My recommendation: b.** An isolated network -- a lab, a plant floor, a
machine room -- is a thing people build on purpose, and a resolver that
answers its own names and says no to the rest at once is what it wants; a
field that has to be written and is never used is the kind §11b removes.

## Q-269 — Whether a test that has grown fails

| Field | Content |
| --- | --- |
| **Date** | 2026-10-24 |
| **Area** | round 14's A1 (proposal 7), [CONTRIBUTING](../CONTRIBUTING.md#the-test-stages-follow-the-level-hierarchy-not-cargos-target-kinds) |
| **Status** | open — said, not failed |

A1 proposed every test's time recorded per run, with its trend beside it,
and a test that grows past its category's budget failing. Built: every
stage's time and every acceptance test's, kept a line a run under
`target/test-times/`; beside each acceptance test the median of its last
five passing runs in the tier; the whole run's time, and a merge that took
longer than the hour the suite is given failed. An acceptance test that took
twice its median, and two minutes more, is said in yellow as having grown --
not failed. What a unit test takes is not kept one by one: Rust's test
harness says it only with options stable Rust does not have.

A test that grows on purpose -- more asked of it, a disturbance added -- is
what makes failing on growth hard: held to the median of its last five runs,
it fails three runs in a row before its new time is its median.

a. **Said, as built**: a test that doubled is in the log of the run, for
   whoever reads it; what fails is the merge's hour, which the suite keeps
   four tests at a time ([measurement 0066](measurements/0066-acceptance-tests-four-at-a-time.md)).
b. **Failed, with a way to say it grew on purpose**: a line beside the test
   -- a comment its source carries, `// takes: 20 min` -- that the stage holds
   it to, and that a growth past it has to change in the same commit.
c. **Failed, against a budget per category** -- a booted machine five
   minutes, one disturbed twenty -- with no history in it.

**My recommendation: b.** It fails what nobody meant, says in the diff what
somebody did mean, and costs a line per acceptance test; a's yellow line is
read by nobody, c's categories are wide enough to hide a doubling.
