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
| Q-086 | A variable's command has 60 seconds, always; `timeout:` sets its own, and `timeout: unlimited` (`0` before round 15's rules) turns it off on purpose; the commands keep running in order — [the schema](schema/README.md#one-thing-a-configuration-may-look-up) |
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
| Q-155 | The flowtable fast path, built under conditions where the research says it pays (Q-195). Superseded by Q-233: not built — [decided](planning/decided.md#answers) |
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
| Q-166 | No framework adapters; the web-app preset is a runtime and a target path, always behind Caddy. Decided, **built in part**: `preset: web` on Bun or Node, always a site; `preset: rust`, its program run as the app — [decided](planning/decided.md#apps), [`apps`](modules/apps.md) |
| Q-167 | An app is fetched and built in a build environment, its artifact's path given; built again only when its source changed. Decided, **built in part**: from a path beside the configuration, in an environment of the base image, its artifact placed root's, the source's contents in the step's key; a git source not yet — [decided](planning/decided.md#apps) |
| Q-168 | Each runtime's signing key fixed in atomos, its releases pinned in the lock file. Decided, **built for Bun**: its key and fingerprint carried ([decision 0043](decisions/0043-runtime-signing-keys.md)), its release pinned in `atomos.project.lock` — [decided](planning/decided.md#apps) |
| Q-169 | The test CA only in the test image's trust store; the report says so. Built for the world's servers -- its clock, its ACME server and the domain's provider, each trusted in the test's layer alone; the report saying so is not built — [decided](planning/decided.md#the-test-foundation) |
| Q-170 | A shadow test vault derived from the user's; the user's keys and secrets always tested. Built for the image under test — [the command](cli.md#a-vault) — and for the providers the test stands for: the PPPoE password, and the domain's password or key, which the prober is handed — [decided](planning/decided.md#keys) |
| Q-171 | Answered by the PostgreSQL model of round 14, and Q-257. **Built for the databases**: `postgres: { databases }`, each owned by a role that logs in as nobody; the apps' connectors come next — [the module](modules/postgres.md) |
| Q-172 | Without a pool PostgreSQL runs in memory, loudly warned. **Built**: `databases-in-memory` — [the warning](warnings/databases-in-memory.md) |
| Q-173 | Void: the socket interface is withdrawn — [decided](planning/decided.md#the-principle) |
| Q-174 | Void: the socket interface is withdrawn — [decided](planning/decided.md#the-principle) |
| Q-175 | Root's Podman, `UserNS=auto` per container, hardened by systemd. Decided, not built — [decided](planning/decided.md#containers); each container's ids a fixed range instead, written into the store, as Q-215 has them: Q-259 |
| Q-176 | `firewall_driver = "none"`; every container rule in the one ruleset; fixed addresses. **Built**: no firewall of Podman's, fixed addresses, a container reached as a site through Caddy and on its own network; a port forwarded to a container is the ruleset's next step, refused until then — [the module](modules/containers.md), [decided](planning/decided.md#containers) |
| Q-177 | An image's layers folded into one, no whiteouts; atomos writes Podman's store, tested per Podman version, and the summary says what it costs. Decided; the store **built**, held to Podman by an oracle; the build says how much of the root it takes, held in memory — [the plan](planning/containers.md#the-order-it-is-built-in), [the summary](cli.md) |
| Q-178 | (P-01) SSH only for accounts the configuration enables for it, saying how they authenticate; root by key only; passwords forbidden; `sshd` hardened. **Built**: root by its keys where `ssh.users` names it -- the build's, the operator's own, or both (Q-250) -- which warns — [`ssh`](modules/ssh.md) |
| Q-179 | (P-02) `users:` declares every account; service accounts are system accounts; none made in the background. Decided, not built — [decided](planning/decided.md#the-principle) |
| Q-180 | (P-03) Client certificates optional per site, issued by the app, checked by Caddy and passed on; the first enrolment the app's; ACME untouched, tested. **Built**: `clients: <app>` on a site, `client_auth` with the app's intermediate, `X-Client-Subject` and `X-Client-Fingerprint` set by Caddy, `strict_sni_host`; Pebble certifies such sites by TLS-ALPN-01 and HTTP-01. Certificates atomos makes for devices: not yet — [decided](planning/decided.md#client-certificates) |
| Q-181 | (P-04) A client intermediate per issuing app. **Built**: the keyring issues it at every start, its key derived from the root's for the app (Q-279), and gives it to the app as `clients.pem` and `clients.key` — [decided](planning/decided.md#client-certificates) |
| Q-182 | (P-05) The agent becomes `atomos-keyring`. Decided, not built — [decided](planning/decided.md#the-principle) |
| Q-183 | (P-06) A peer is a device or a site; to the outside only SSH, HTTPS and WireGuard go unwarned. Decided, not built — [decided](planning/decided.md#exposure) |
| Q-184 | (P-07) The test's parts an extra UKI section, laid over the unchanged root by `atomos-init`. Built as an archive of their own after the image's in the initrd, which the kernel unpacks and `atomos-init` lays over the root — [the UKI](output/uki.md#a-test-image-is-made-from-the-image-that-ships); the test image is made from the shipped UKI and kept in the cache under its digest by `atomos test` — [the command](cli.md#atomos-test-file); the acceptance harness boots images made the same way, by the same function — [decided](planning/decided.md#the-test-foundation) |
| Q-185 | (P-08) No command builds a test image alone. `build --test` builds what ships and tests it as `atomos test` does; without KVM it is built and not tested, saying why — [the command](cli.md#built-then-tested); `atomos test <configuration>` builds into the cache and tests — [the command](cli.md#a-configuration) |
| Q-186 | (P-09) The full catalogue of test kinds, growing as needed. **Built for what a machine answers of itself**: `command`, `file`, `directory`, `mount`, `unit`, `process`, `sysctl`, `kernel`, `user`, each negatable, asked once; **and from outside**, by the prober on its line once the machine has answered: `port`, `route`, `ping` (which holds only turned round, Q-255), `resolves`, `http`, `tls`, `ntp`, `dhcp`, and the security kinds `exposed`, `encrypted`, `audit`; and `postgres`, a query of the machine's database; the rest follows [the plan](planning/tests.md) — [your own tests](schema/README.md#where-your-own-assertions-fit) |
| Q-187 | (P-10) Every test and disturbance by default; options leave out tests or categories. **Built for six disturbances**: every cable pulled and plugged back, the provider hanging up on a dead line, DHCP gone past a lease, the world's resolvers gone, the reset button, a clean reboot -- each by default where the machine depends on it, after which every claim that held holds again; `--leave-out` leaves out all or one. A full disk is Q-265's. **Leaving out claims is built too**: `--leave-out` with an id, or a kind or family ending in `:` or `/`, which neither machine asks; breaking is a default too (Q-239) — [disturbing it](cli.md#disturbing-it), [decided](planning/decided.md#the-test-foundation) |
| Q-188 | (P-11) The long run with a stepped clock and replayed load, under half an hour; the suite under an hour; sections on their own; load tests. The acceptance tests in parallel, each timed and runnable alone — [CONTRIBUTING](../CONTRIBUTING.md#the-test-stages-follow-the-level-hierarchy-not-cargos-target-kinds); the long run decided, not built — [decided](planning/decided.md#the-test-foundation) |
| Q-189 | (P-12) A nightly tier, `long`. Decided, built in part: nothing left out, long fuzzing, mutation over the core — [decided](planning/decided.md#the-test-foundation) |
| Q-190 | (P-13) The network's time server over NTS first, the YAML's as fallback; NTS only to clients; DNSSEC over plain DNS; a captive portal per network. Decided; the network's server waits for Q-243, NTS to clients for W5's certificates — [decided](planning/decided.md#time-and-names) |
| Q-191 | (P-14) A validating dnsmasq on every machine; a client may fall back, said in the journal, a router or server never. Decided, not built — [decided](planning/decided.md#time-and-names) |
| Q-192 | (P-15) AFL-2.1 on §11's list; libdbus linked dynamically. Built — [decision 0041](decisions/0041-libdbus.md) |
| Q-193 | (P-16) One device vocabulary for the kiosk and services. Decided, not built — [decided](planning/decided.md#the-kiosk) |
| Q-194 | (P-17) The kiosk's patterns: `*.`, path prefixes, the most specific wins, a tie denies; tested against Chromium. Decided, not built — [decided](planning/decided.md#the-kiosk) |
| Q-195 | (P-18) The fast path researched first; measured locally and in virtual machines; the owner's connection never disturbed. Researched ([measurement 0045](measurements/0045-the-flowtable-on-veth.md)); superseded by Q-233: not built — [decided](planning/decided.md#answers) |
| Q-196 | (P-19) The image sets the connection table's size; the ceilings are fixed shares. Decided, not built — [decided](planning/decided.md#the-firewall) |
| Q-197 | (P-20) `tunnel: full` per peer, refused without a way out. **Built** — [`wireguard`](modules/wireguard.md) |
| Q-198 | (P-21) The keys beside the configuration; `--keys` for an image; what could not be checked named. **Built**: `atomos test` hands the prober from the keys directory `ca-root.crt`, which it asks the sites of the internal CA's by, the devices' files, which it joins as, and the accounts' generated keys, which it logs in with, and says what it did not ask without them — [`atomos test`](cli.md#atomos-test-file) |
| Q-199 | (P-22) `clients: together \| isolated` per network, `together` by default; no VPN network. Built — [the networks](modules/networks.md) |
| Q-200 | (P-23) No `tls: own`; the exposure rules instead. Decided, not built — [decided](planning/decided.md#exposure) |
| Q-201 | (P-24) The CA's root in the vault on the machine; the intermediates issued at every boot. **Built**: `atomos vault ca` makes the root into the vault as `ca_root`, the keyring issues the servers' intermediate at every start for the units a table gives it to; Caddy takes it with W5's step 2 — [decided](planning/decided.md#certificates-and-acme), [the plan](planning/reverse-proxy.md) |
| Q-202 | (P-25) The key strengths; Caddy the one ACME client; Pebble in tests, ZeroSSL in reserve, an expiry watch, CAA checked. Built for sites, ZeroSSL since Q-247; no watch of our own over Let's Encrypt's certificates (Q-248) — [decided](planning/decided.md#certificates-and-acme) |
| Q-203 | (P-26) Debian's OpenSSL, dynamically linked. Decided, not built — [decided](planning/decided.md#dependencies) |
| Q-204 | (P-27) OpenSSL everywhere; rustls goes. Decided, not built — [decided](planning/decided.md#dependencies) |
| Q-205 | (P-28) OpenSSL first; the rest written here; Nushell's completions dropped; liblzma. liblzma linked, Nushell's completions dropped, the tar reader and the terminal lines written; OpenSSL under way (Q-236, Q-237) and the logger (Q-238) — [decided](planning/decided.md#dependencies) |
| Q-206 | (P-29) Node and Bun; Deno struck. Decided, **built**: Bun's newest release and Node's newest LTS, each held to its project's keys (decision 0043); Node with `libatomic1`, which its official build links — [decided](planning/decided.md#apps) |
| Q-207 | (P-30) Void with Deno — [decided](planning/decided.md#apps) |
| Q-208 | (P-31) A port on 127.0.0.1 by default; `listen: socket` where the app can. **Built for the port**: the app is handed `PORT`, and a site `HOST=127.0.0.1` (`apps:told`); the socket waits on Q-253 — [decided](planning/decided.md#apps), [the module](modules/apps.md) |
| Q-209 | (P-32) Debian's git in the build environment; secrets only to clone; the commit recorded. Decided, not built — [decided](planning/decided.md#apps) |
| Q-210 | (P-33) Building on the host is no feature; host commands warn. Decided, not built — [decided](planning/decided.md#apps) |
| Q-211 | (P-34) The working folder's state is built. Decided, **built**: a source by path is its folder as it is, but for dot files and the project's secrets — [decided](planning/decided.md#apps) |
| Q-212 | (P-35) Rust's official toolchain, checked and pinned; `rust-toolchain.toml` honoured. Decided, **built**: the newest stable, or the release the app's `rust-toolchain.toml` names, held to its key (Q-283), `build-essential` in the build's environment alone — [decided](planning/decided.md#apps), [`apps`](modules/apps.md) |
| Q-213 | (P-36) Global and per-project caches, 50 GB and 20 GB, settable, least recently used first. Decided, **built**: 50GiB over the steps, the blobs and Debian's packages, `--cache-size` or `ATOMOS_CACHE_SIZE`; the apps' builds in `.atomos/cache` beside the project, 20GiB — [decided](planning/decided.md#apps), [the cache](build/cache.md#it-does-not-grow-without-bound) |
| Q-214 | (P-37) `DATABASE_URL` and libpq's variables; `DATABASE_URL_<NAME>` for several. **Built** over the socket, `postgresql://<account>@localhost/<database>?host=/run/postgresql`; real drivers and Npgsql's form come with the app builds — [the module](modules/postgres.md) |
| Q-215 | (P-38) Fixed id ranges and an ident map; pods. **Built**: a fixed range per container or pod, picked by its name, no two meeting (Q-259); pods; PostgreSQL from a container, through the socket mounted into it, as the role of its name -- an account the machine is given for the id it runs as, which `peer` names without a map (Q-262) — [the module](modules/containers.md), [decided](planning/decided.md#containers) |
| Q-216 | (P-39) An owner role per database. **Built**: `<database>_owner`, logging in as nobody, each writing app a member working as it, each reading app given what it makes — [the module](modules/postgres.md) |
| Q-217 | (P-40) One block, `apps:`. **Built as the block**: `services:` renamed `apps:`, every field, claim and page with it, and a configuration that still says `services:` refused by its line; the sources, the build environments and the presets follow [the plan](planning/apps.md) — [decided](planning/decided.md#apps), [the module](modules/apps.md) |
| Q-218 | (P-41) Quadlet units under a drop-in of their own; containers hardened by Podman's means. **Built**: the baseline over each unit the generator makes, each loosening measured and named; each container in its own user namespace, `NoNewPrivileges`, Podman's capabilities and seccomp. A read-only root per container, unless it says `writable: true` (Q-261) — [the module](modules/containers.md#hardening), [decided](planning/decided.md#containers) |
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
| Q-232 | `DynamicUser` the default for an app without an account, not printed; `libnss-systemd` shipped so dynamic accounts are found by name. Answered 2026-10-25 — [decided](planning/decided.md#answers). **Built**: an app with `databases` and no `user` runs as the account systemd makes up under its name, which is its role; `libnss-systemd` on every image ([`nss`](modules/nss.md)); an app's name the machine has an account of already is refused |
| Q-233 | The flowtable is not built and removed. Answered 2026-10-25 — [decided](planning/decided.md#answers). **Done**: nothing of it was ever in the code -- the measurements' rulesets were patches of their own; Q-155 and Q-195 say what replaced them, and the firewall's page names it among what the module does not do, and why |
| Q-234 | a: `dnssec-check-unsigned` on, dnsmasq's default. Answered 2026-10-25 — [decided](planning/decided.md#answers) |
| Q-235 | The long tier is started by the agent itself, at full power. Answered 2026-10-25 — [decided](planning/decided.md#answers) |
| Q-236 | a: AES-256-GCM-SIV; `atomos vault check` converts old vaults. Answered 2026-10-25 — [decided](planning/decided.md#answers). **Built**: every sealing OpenSSL's AES-256-GCM-SIV, a vault in the old form refused saying so, and `check` seals it again |
| Q-237 | a: a new crate `atomos-https` on `openssl` and `ureq`; and a list of every download in the code. Answered 2026-10-25 — [decided](planning/decided.md#answers). **Built**: `atomos-https`, which `atomos-oci` and `atomos-dyndns` ask over; `rustls` and `ring` are gone. The list of downloads follows |
| Q-238 | `tracing` stays, revising Q-205; journal priorities written correctly; `tar` stays a dev-dependency as the oracle. Answered 2026-10-25 — [decided](planning/decided.md#answers). **Built for atomos's own programs**: every line the keyring, `atomos-dyndns` and `atomos-init` write carries its priority; `tracing` is the build side's, on the terminal. Caddy's lines, which cannot, ask Q-276 |
| Q-239 | c: the breaking run by default, `--leave-out breaking`. Answered 2026-10-25 — [decided](planning/decided.md#answers). **Built**: `atomos test` and `atomos build --test` break every claim that held unless `--leave-out breaking` says not, `--break` gone; an image made for a test already is tested without, and says so; the merge tier's tests that did not break leave it out, the long tier leaves out nothing — [breaking what it claims](cli.md#breaking-what-it-claims) |
| Q-240 | a: no field; more than a tenth goes to a pool. Answered 2026-10-25 — [decided](planning/decided.md#answers) |
| Q-241 | a: `audio` alone for services, "can record too"; the browser's policy holds `microphone` and `camera` apart. Answered 2026-10-25 — [decided](planning/decided.md#answers) |
| Q-242 | c: a pure client does not validate DNSSEC; no `atomos-resolver`. Answered 2026-10-25 — [decided](planning/decided.md#answers) |
| Q-243 | Time always encrypted: from a DHCP option or an atomos time server in the configuration, no NetworkManager script, PTB and Netnod the fallback. Answered 2026-10-25 — [decided](planning/decided.md#answers). **Built in part**: atomos keeps its own clock over NTS alone, `time.nts` gone with its warning; a machine of a project asks the clock of the machine that runs its network first, over NTS, by name. A DHCP option is not read: no script hands it on |
| Q-244 | a, extended: the image date from NTS at build time as `clock-epoch`; the very first query ignores only the certificate's dates. Answered 2026-10-25 — [decided](planning/decided.md#answers). **Built in part**: the first update over NTS checks everything but the certificates' dates (`nocerttimecheck 1`); the image date asks Q-277 |
| Q-245 | Argon2's default 128 MiB, or 256 MiB if decision 0001's floor forbids it. Answered 2026-10-25 — [decided](planning/decided.md#answers). **Built**: 128 MiB ([measurement 0071](measurements/0071-the-vault-at-128-mib.md)) |
| Q-246 | c: no "self-signed"; the internal CA is that. Answered 2026-10-25 — [decided](planning/decided.md#answers) |
| Q-247 | a: `acme: { email }` for Let's Encrypt and ZeroSSL. Answered 2026-10-25 — [decided](planning/decided.md#answers). **Built**: `acme: { email }`, needed where a site's certificate is `public`, told Caddy once; ZeroSSL asked after Let's Encrypt, its account Caddy's to make |
| Q-248 | No watcher of our own; Caddy renews and logs at the right journal priority. Answered 2026-10-25 — [decided](planning/decided.md#answers) |
| Q-249 | `testssl.sh` goes; a TLS checker of our own over OpenSSL, for every encrypted connection. Answered 2026-10-25 — [decided](planning/decided.md#answers). **Built**: the handshake in `atomos-https`, the checks in the test daemon (`audit-tls`), against every site and every NTS port; testssl.sh and the exception for its published keys gone |
| Q-250 | a plus: root's key generated or the operator's own public key, both in the SSH block. Answered 2026-10-25 — [decided](planning/decided.md#answers). **Built**: `ssh.users: [{ name: root, keys: [...] }]` takes `generate`, public keys, or both, as every account's does; the warning says which — [`ssh`](modules/ssh.md) |
| Q-251 | c: a device of the test's own, and `--peer`. Answered 2026-10-25 — [decided](planning/decided.md#answers) |
| Q-252 | a: the ninth §15 exception, an app's build through a shell in the sandbox. Answered 2026-10-25 — [decided](planning/decided.md#answers). **Built** but for the internet, which Q-280 asks how: CONTRIBUTING §15.10 |
| Q-253 | a: an app's fields flat, fitted to the rulebook. Answered 2026-10-25 — [decided](planning/decided.md#answers). **Built in part**: `source: { path }`, `preset`, `runtime`, `build`, `test`, `artifact`, `start`; `listen: socket` and a git source not yet — [`apps`](modules/apps.md) |
| Q-254 | a plus a kind `http`, and many ready kinds so that `command` is the way out. Answered 2026-10-25 — [decided](planning/decided.md#answers). **Built so far**: `http` and twenty more, and `group`, `package` (with `version`), `link` (with `target`) and `listening` beside them; more to come — [your own tests](schema/README.md#where-your-own-assertions-fit) |
| Q-255 | b: a route carries echo; the machine answers echo on the networks it serves, never a public one. Answered 2026-10-25 — [decided](planning/decided.md#answers). **Built**: an echo answered on each network the machine serves, ten a second from one client, and on none other; carried by a route that names no port; claimed both ways from the prober — [the firewall](modules/firewall.md#pitfalls) |
| Q-256 | a: the bound beside the kind, its direction the kind's. Answered 2026-10-25 — [decided](planning/decided.md#answers). **Built**: `memory: 256MiB` and `disk` with `free: 1GiB`, each at least, and `latency: tcp/22` with `within: 5ms`, at most, asked from a network — [your own tests](schema/README.md#where-your-own-assertions-fit) |
| Q-257 | a and d; and the major upgrade with `pg_upgrade`, a snapshot and a rollback. Answered 2026-10-25 — [decided](planning/decided.md#answers) |
| Q-258 | a: Debian's packages; the JIT always off and no field; memory share, connections, statement timeout and slow-statement threshold as fields. Answered 2026-10-25. **Built**: `postgres.memory`, `connections`, `timeout`, `slow`, asked of the running server — [decided](planning/decided.md#answers) |
| Q-259 | b: a fixed id range per container from its name. **Built** — [the module](modules/containers.md). Answered 2026-10-25 — [decided](planning/decided.md#answers) |
| Q-260 | a: the tag asked at every build, kept by digest. **Built** — [the module](modules/containers.md). Answered 2026-10-25 — [decided](planning/decided.md#answers) |
| Q-261 | a: read-only by default with tmpfs; `writable: true` acknowledged with a reason. Answered 2026-10-25 — [decided](planning/decided.md#answers). **Built**: `ReadOnly=true` in every container's unit file, Podman's memory at `/tmp`, `/run` and `/var/tmp`; `containers.writable: true` builds only acknowledged ([`writable-container-root`](warnings/writable-container-root.md)); `containers:read_only/<name>` asks Podman — [the module](modules/containers.md#hardening) |
| Q-262 | a: the image's own id as an account. **Built** — [the module](modules/containers.md); and the socket preferred. Answered 2026-10-25 — [decided](planning/decided.md#answers) |
| Q-263 | a: a machine serving networks needs the vault; NTS first, plain NTP beside it as the fallback. Answered 2026-10-25 — [decided](planning/decided.md#answers). **Built in part**: NTS served first and plain NTP beside it where the instance has a domain, from a certificate the keyring issues chrony at every start; such a machine needs the vault. Without a domain, Q-278 |
| Q-264 | a, certificate only: PostgreSQL's `cert` from the internal CA; over a network only encrypted and with a certificate. Answered 2026-10-25 — [decided](planning/decided.md#answers). **Built**: `postgres.clients`, each a role by its name over TLS 1.3 alone, let in from its networks' ranges by `cert` alone, the server's certificate issued by the keyring at every start, a client's by `atomos vault postgres` from an authority of its own ([Q-285](#q-285--what-postgresql-trusts-a-clients-certificate-by)); the server audited from the client's network, a stranger refused there, and the client let in there with a certificate the test issues it — [postgres](modules/postgres.md#a-client-over-a-network) |
| Q-265 | c: the writable layer, every pool and each bounded service area. Answered 2026-10-25 — [decided](planning/decided.md#answers). **Built for the writable layer and every pool**: the disturbance `disk`, each filled as root until a write is refused, emptied, and every claim asked again, in the long tier on every machine; what it found on the first machine filled is [Q-287](#q-287--how-the-journal-outlives-a-full-pool), until whose answer the merge tier fills none. A service's bounded area is Q-229's, not built yet, and filled once it is — [disturbing it](cli.md#disturbing-it) |
| Q-266 | b and c combined, an hour at most: short periods on `icount` time, nightly. Answered 2026-10-25 — [decided](planning/decided.md#answers). **Planned**: [the long run](planning/the-long-run.md), what lives by a period and what is claimed after; its cost reported before it is built (3.4) |
| Q-267 | Only `ia32_emulation=0`; rule 3.4 follows. Answered 2026-10-25 — [decided](planning/decided.md#answers). **Built**: on every image's command line, and claimed by a 32-bit program the running kernel refuses ([hardening](modules/hardening.md)) |
| Q-268 | b: unreachable resolvers refused; a machine with no way out answers its own names and refuses the rest at once; an offline variant. Answered 2026-10-25 — [decided](planning/decided.md#answers). **Built**: a resolver no network of the machine's holds and no way out reaches refused; no `dns` block needed without a way out, its own names answered and every other refused at once, both claimed; the pairwise variants without an uplink are the offline ones — [dnsmasq](modules/dnsmasq.md#pitfalls) |
| Q-269 | No fixed limits: run times as statistics per measuring machine, real outliers fail. Answered 2026-10-25 — [decided](planning/decided.md#answers). **Built**: every acceptance test held to its own times on the machine, by `ci/judge-times.py` -- a level that moves where three runs agree, six robust spreads and a minute failing the run ([Q-286](#q-286--how-a-tests-time-is-judged-against-its-own), [measurement 0074](measurements/0074-how-much-a-tests-time-varies.md)) |

---

## Q-270 — The template language, beside "no loops, no conditions"

| Field | Content |
| --- | --- |
| **Date** | 2026-10-25 |
| **Area** | the [project](planning/projects.md) (round 15, 1.4), Q-069, [the template language](schema/README.md#the-whole-template-language) |
| **Status** | open — built as recommended (a) until answered |

Round 15's guard rail says the project has no loops, no conditions, no
inheritance and no overrides — declare once, refer by name, derive — or
atomos becomes a second Ansible. Q-069 gave every file the whole of Jinja's
expressiveness: `variables` looked up on the build machine, and loops and
conditions over them, rendered once before the file is read
([decision 0030](decisions/0030-the-template-engine-is-ours.md)). The two
meet in every project file and machine file.

a. **The template language stays, each file's own**: rendering happens
   before anything reads the file, `atomos render` shows what it produced,
   and the project — what the files describe — has none of it. No value
   passes from one file to another through a template; what a machine reads
   of another is a reference, resolved by the check.
b. **Variables stay, loops and conditions go**: a value from the build
   machine (a revision, a version) is still printed into a file, and nothing
   else is computed.
c. **The template language goes**: every value written.

**My recommendation: a.** The guard rail is about what the files describe
and how machines relate; the template language is a way of writing one
file's text, finished before the description exists, and the rendered text
is what the check, the build and the reader of `atomos render` see. b would
take away what Q-069 asked for — a list of accounts written once and laid
out — without making a project any simpler.

## Q-271 — A machine's file without a project

| Field | Content |
| --- | --- |
| **Date** | 2026-10-25 |
| **Area** | the [project](planning/projects.md#the-files), Q-222, [the command line](cli.md) |
| **Status** | open — built as recommended (a) until answered |

Round 15 says every undertaking is a project, a single device too, and that
Q-222's "exactly one `*.atomos.yaml` in the directory" holds only outside
projects. With networks on the project and a machine's file saying only
which it is on, a machine's file alone has nothing to say its networks,
domain or vault with — unless it may also carry the project's blocks, which
would be a second way to write each of them.

a. **No machine outside a project**: a directory is a project when it has
   `atomos.project.yaml`, and a command run where there is none says so and
   points at `atomos init`, which makes one for one machine as for many.
   Q-222's rule goes; what a command finds is the project file.
b. **A single file is a project of one**: a `*.atomos.yaml` alone may carry
   the project's blocks beside its own. Two places to write a network, a
   domain and a vault, depending on whether there is a project.

**My recommendation: a.** One way to write everything, and the cost is one
short file `atomos init` writes; b keeps the old single file at the price of
the rule the rulebook is for.

**Built as a** (round 15): a command given a configuration with no
`atomos.project.yaml` beside it refuses it, and one given nothing in a
directory that is no project's says so -- both pointing at `atomos init`;
`atomos test` alone still takes a file that is no machine's, an image built
already. The documentation shows machines' files of a project of its own
([docs/project/](project/atomos.project.yaml)), and the acceptance tests boot
their fixtures and the schema's variants as the project of one machine each.

## Q-272 — A machine's way out, in a project

| Field | Content |
| --- | --- |
| **Date** | 2026-10-26 |
| **Area** | the [project](planning/projects.md#derivation), [networks](modules/networks.md), [the rules' words](schema/rules.md) |
| **Status** | open — built as recommended (a) until answered |

In a single file, `public: true` on a network says two things at once: the
internet is behind it, and it is this machine's way out -- its default route,
the network a site of Let's Encrypt's is challenged on, what `exposure` opens.
In a project, `public` is the network's own: written once, true for every
machine on it. For the router, `uplink` is public and is its way out. For a
desk behind the router, the internet is behind `uplink` too, and its way out
is the network the router routes there -- which the project says nowhere.

Derived, as round 15 derives what one machine needs of another: a machine's
way out is a public network it is on; else the network it is on whose
provider routes it to a public network, where there is exactly one. Where
there are several -- the acceptance test's client is on `private` and
`guests`, and the router routes both out -- the machine has to say which,
and that is a field of its file.

a. **`way_out: true`** on the machine's attachment to the network, allowed
   only where the derivation has several candidates or none (a written one
   where it has exactly one is the derivation said twice, refused), and only
   on a network it does not provide.
b. **`public: true` on the attachment**, as a single file writes it: the same
   word for two things again, now in two files.
c. **No way out unless derived**: a machine with several candidates has
   none, and gets one by the project's firewall routing only one of them out.

**My recommendation: a.** It says the one thing the derivation cannot know,
in whole words, where the machine is; b brings back the ambiguity the project
removed, and c makes a desk's default route a side effect of the router's
rules.

## Q-273 — A class's host name, where nothing installs it

| Field | Content |
| --- | --- |
| **Date** | 2026-10-26 |
| **Area** | the [project's classes](planning/projects.md#a-single-machine-or-a-class), [atomos-init](boot/atomos-init.md), the installer (round 15's V4) |
| **Status** | open — built as recommended (a) until answered |

Rule 4 makes what must differ between the devices of a class at install
time, a class's host name among it: the class's name and a part of the
machine's ID, made by the installer. A class of virtual machines -- booted
from its image as it ships, by a hypervisor -- has no installer, and the
installer is not built yet (V4). Yet the project's test boots a class as a
sample of two, to show what two devices of one class do to each other, and
the first thing it shows is two machines that both call themselves `kiosk`:
the router gives the name to the first lease and refuses it to the second.
systemd 258 fills each `?` in `/etc/hostname` from the machine's ID; Debian
13 ships systemd 257.

a. **Made at every boot from the machine's ID**: the build writes the
   class's name with eight `?` -- `kiosk-????????` -- in `/etc/hostname` and
   in the hosts file's line, and `atomos-init`, which puts the machine's ID
   into the new root before systemd starts, fills them with the ID's first
   eight digits. The ID is kept on the ESP, so the name is the same at every
   boot, whoever installed the machine or none did; the installer has
   nothing to make. systemd 258 fills the same `?` from a hash of the ID:
   taking that over later would rename every device, so `atomos-init` keeps
   doing it.
b. **The installer makes it**, as decided: a class's virtual machines and
   every device until V4 call themselves the class's name.
c. **A name from outside**: the hypervisor's credential or the DHCP server
   names each device -- one way per kind of machine.

**My recommendation: a.** It is rule 4's name, made from what is already
the device's own, at the one moment every machine has; b leaves the sample
of two failing on purpose until V4, and c needs a different way for each
kind of machine.

## Q-274 — A link between two sites, as each end carries it

| Field | Content |
| --- | --- |
| **Date** | 2026-10-27 |
| **Area** | the [project's links](planning/projects.md#links-between-sites), [wireguard](modules/wireguard.md), [firewall](modules/firewall.md), [vault](cli.md) |
| **Status** | open — built as recommended (a) until answered |

The plan says a link derives a key pair for each end, each end a peer of
the other with its endpoint and its networks, and the firewall letting
those through. It leaves open four things the build has to decide:

1. **What the link is on each end.** A tunnel whose one peer is the other
   end and whose allowed addresses are the other's networks. The firewall
   knows networks by name, and routes between them; what crosses a link is
   what the end's networks send to it and what comes back.
2. **Its name.** The tunnel's interface, the firewall's routes and the
   claims name it. The plan's `links: [{between: [a, b]}]` has none.
3. **Its addresses.** A tunnel carries the networks of both ends; the
   machines themselves need an address on it to say anything to each other
   and to be asked.
4. **Its keys, and who dials whom.** A network's access has its server key
   made by `atomos vault wireguard` into the project's vault, and its
   devices dial the domain or the fixed public address. Both ends of a link
   are servers.

a. **A tunnel of its own on each end, named by the link**: `links:
   [{name: berlin-hamburg, between: [gw-berlin, gw-hamburg]}]`, the name a
   network's -- the tunnel's interface, `<name>` on both ends -- and taken
   in the project as a network's is, once. Not one of the machine's
   networks: nothing is served on it -- no resolver, no clock, no addresses
   -- and nothing stands on it to be asked from, so the claims a network
   makes would be claims nobody can ask. Each end's address on it is its
   address on the first network it provides, as a `/32`: no range to
   write, none to collide with, and what the other end and its networks see
   it send from. The other end is its one peer, let in from every network
   it provides rather than from one address, as no device peer is. The pair of each end is made by `atomos vault wireguard
   <project> <link>`, into the project's vault as `wireguard_<link>_<end>`;
   each end's own vault holds its private half, the public halves are
   written beside the project. An end with a fixed public address, or the
   one the instance's domain is kept pointing at, is dialled at it; the
   other dials it and keeps the way open every 25 seconds, as a device
   behind somebody else's NAT does. Neither reachable is refused at the
   link. What crosses: every network each end provides, both ways, as
   routes `<network> -> <link>` and `<link> -> <network>` of that end's
   firewall; `networks:` narrows it later. And one thing of the machine
   itself: each end answers the other's echo through the link, from its
   address there alone -- which no firewall rule allowed before, and which
   is the one way either end can ask whether the link carries both ways.
b. **The same, without a name**: the link named after its ends,
   `<a>-<b>`, which a machine's name of up to 32 characters does not fit
   in an interface's fifteen.
c. **A range of its own for the link**, written or derived from a block
   such as 100.64.0.0/10: each end an address in it that is neither's
   network.

**My recommendation: a.** The name is the one thing the project cannot
derive that fits an interface and reads well in a claim
(`wireguard:link/berlin-hamburg`); the ends' own addresses need no range
and are what the networks behind them answer anyway; and the keys are made
the way a network's access already has its server key made.

## Q-275 — A fixed address on the public network, and no way out

| Field | Content |
| --- | --- |
| **Date** | 2026-10-27 |
| **Area** | [`networks`](modules/networks.md), the [project's links](planning/projects.md#links-between-sites) |
| **Status** | open — built as recommended (a) until answered |

A network marked `public` is the machine's way out, its default route. Taken
by DHCP or dialled by PPPoE, the provider hands the route over with the
address. Written as a fixed address -- `address: 198.51.100.20/24`, which
the schema accepts -- nothing says where the internet is: NetworkManager's
profile has the address and no gateway, the machine reaches its own subnet
and nothing beyond it, and the claim that the network is its way out cannot
hold. A link between sites dials the end with a fixed address, which then
cannot answer the other end, on another provider's network.

a. **`gateway` beside a fixed address on a public network**, required there
   and refused anywhere else: an address of the network's subnet that is not
   the machine's own, written into the profile as its gateway, and claimed
   as the default route's next hop. A provider that hands out a fixed address
   names its router with it; nothing about it can be derived.
b. **Derived: the subnet's first address.** Many providers do so, and many
   do not; a guess that is wrong is a machine that cannot reach anything,
   found after it is installed.
c. **No fixed address on a public network**: DHCP and PPPoE alone, which
   hand the route over. A business line with a fixed address and its
   provider's router named in the contract is then not something atomos can
   describe.

**My recommendation: a.** It is the one thing the provider's contract says
that the configuration has no other way to know; b is a guess, and c leaves
out the lines a site with a fixed address has.

## Q-276 — Caddy's lines in the journal, at their priority

| Field | Content |
| --- | --- |
| **Date** | 2026-10-28 |
| **Area** | [`caddy`](modules/caddy.md), Q-238, Q-248, [the journal](modules/journal.md), CONTRIBUTING §5 |
| **Status** | open — nothing built; Caddy's lines reach the journal as they do now, every one at "info" |

Q-238 has every line reach the journal at its priority, and Q-248 counts on
it: Caddy renews a site's certificate itself, and a renewal that fails has to
arrive as an error, not as information. atomos's own programs on the machine
already do -- the keyring, `atomos-dyndns` and `atomos-init` write each line
with its priority in front (`<3>` for an error), which journald reads. Caddy
cannot: it writes JSON lines, `"level":"error"` among their fields, and
journald files every line a service writes at "info". Debian's Caddy carries
no module that writes to the journal, and its log formats offer no priority
in front of a line.

So something has to read Caddy's lines and say each at its level. It is a
program, and it would be a new one -- which §5 asks the owner for:

a. **A small program of our own, `atomos-journal`**, a leaf crate depending
   on nothing: Caddy's logger writes to a socket it listens on (Caddy's
   `log { output net unix//run/atomos/caddy-log }`), and it says each line
   on to the journal at the level the line names, as `caddy`, with its
   message and its fields. A unit of its own, confined as tightly as the
   keyring: no network, no file but its socket.
b. **The same as a mode of a program the machine has already**, the keyring
   or `atomos-dyndns`: no new crate, and the keyring -- the program that holds
   the secrets -- or a program a machine without a domain does not have,
   reading what another program writes.
c. **Leave Caddy's lines at "info"**, and let the central tool Q-248 names
   for later read Caddy's JSON for its levels: nothing new now, and a renewal
   that fails is invisible to anybody who filters the journal by priority.

**My recommendation: a.** The journal is where Q-238 says everything is to be
found at its weight, and only a program can carry Caddy's levels there; the
keyring is the last program that should read another's output (b), and c is
the gap Q-248 asked to close.

## Q-277 — The image date, and two builds that are the same bytes

| Field | Content |
| --- | --- |
| **Date** | 2026-10-29 |
| **Area** | [`time`](modules/time.md), Q-244, CONTRIBUTING §13 |
| **Status** | open — nothing built yet: the image date waits for the answer; until then systemd starts the clock no earlier than the date it was built with, as Debian ships it |

Q-244 has the builder take the time over NTS at build time and write it into
the image as its date, which systemd never starts the clock before
(`clock-epoch`). §13 says everything atomos itself produces stays the same
bytes from the same inputs, with two exceptions named -- the packages, and
fresh keys -- and the `effect` stage builds the flagship example twice and
compares. A time taken at build time is a third exception: two builds a
minute apart differ in it, and in every byte that holds it, the squashfs and
the UKI among them.

There is a date already in every build that is as trustworthy and does not
move: the archive's. Every build that installs a package -- every build,
since every image has a kernel -- fetches Debian's `InRelease` files, checks
their signatures against Debian's keyring, and refuses one dated in the
future or past its `Valid-Until`. Each carries a `Date`, which Debian moves
on every few hours; the newest of them is at most that far behind the
build, and anybody who wanted it earlier would have to sign an older state.

a. **The newest signed `InRelease` date** is the image date. The same inputs
   give the same date and the same bytes; nothing new is fetched; the date
   is at most hours old. A build that cannot reach the archive and builds
   from the state it kept says so loudly already, and its date is that
   state's.
b. **The time over NTS, as Q-244 says**, and §13 names a third exception:
   the image date, and every byte that holds it. The `effect` stage then
   compares two builds with the date set aside. It needs an NTS client in
   the builder -- TLS 1.3 to the server's key exchange, then NTP with an
   AEAD -- which OpenSSL's AES-SIV makes possible without a crate.
c. **Both**: the archive's date in the image, and the NTS time checked
   against it at build time, a build refused where the two are more than a
   day apart -- a builder whose own clock, or whose archive, is not what it
   should be.

**My recommendation: a.** It gives Q-244 what it asks -- nothing before the
build is plausible, to within hours -- and keeps §13 whole; b spends the one
property the cache and the comparison of two builds rest on on a few hours
of precision a clock at boot does not need. c is worth it later, as a check
of the builder, once a NTS client is there for other reasons.

## Q-278 — NTS on a machine of an instance without a domain

| Field | Content |
| --- | --- |
| **Date** | 2026-10-29 |
| **Area** | [`time`](modules/time.md), Q-263, Q-201, [the vault](modules/keyring.md) |
| **Status** | open — built as recommended where there is a domain; without one, plain NTP alone, as before |

Q-263 has a machine that serves networks offer NTS first, plain NTP beside
it for the devices that speak none, and refuses one without a vault. NTS
needs a certificate a client can check, and the one atomos can issue is the
internal CA's: the keyring issues the machine one at every start, from the
root `atomos vault ca` made, for its names. That root vouches for names under
the instance's domain and nothing else (Q-201's name constraint) -- and an
instance without a `domain` has no root at all. So a router of an instance
without a domain has a vault and still nothing to serve NTS with.

a. **A machine that serves networks needs a domain as well as the vault**,
   and is refused without one, saying so: NTS is then offered everywhere it
   is served. A domain costs nothing to write -- it is the names the devices
   are told, which the resolver answers; it need not be anybody's on the
   internet -- but it is one more field a small network has to have.
b. **Without a domain, plain NTP alone, and a warning**: the router serves
   its devices' clocks unauthenticated, as it did before Q-263.
c. **A root without a domain, constrained to the networks' addresses**
   instead: certificates for the router's addresses, which a client names
   it by. Name constraints for addresses exist, but the root is made once
   for the instance while its networks change, and a client that names its
   time server by an address finds it renumbered.

**My recommendation: a.** Q-263 asks for NTS first wherever networks are
served, and a domain is the one thing between that and every router; b is
the gap Q-263 closed, and c ties a root that lives ten years to addresses
that do not. Built meanwhile: NTS where there is a domain, which now needs
the vault (Q-263); plain NTP alone where there is none, until this is
answered.

## Q-279 — Where an app's client intermediate keeps its key

| Field | Content |
| --- | --- |
| **Date** | 2026-10-29 |
| **Area** | [`caddy`](modules/caddy.md), Q-180, Q-181, the internal CA ([`atomos-keyring`](boot/atomos-keyring.md)) |
| **Status** | open — being built as recommended |

Q-180 and Q-181 have a site that wants client certificates name the client
intermediate it accepts, and the app that issues them get that
intermediate's key as a credential. The servers' intermediate is issued
afresh at every boot, with a new key: what it signs -- a server's leaf -- is
issued afresh as well. A client certificate is not: the app issues it once,
a device keeps it for weeks, and it verifies only against the key that
signed it. So a client intermediate's key has to be the same at every boot,
and the keyring keeps no state of its own.

a. **Derived from the root's key**: HKDF-SHA-384 over the root's private
   key, with the app's name as what it is for, gives a P-384 key that is
   the same at every boot and different for every app; the keyring issues
   the intermediate's certificate with it at every boot, as it issues the
   servers'. Nothing new is kept anywhere, a vault made today serves an app
   added tomorrow, and `atomos` on the build machine, which opens the same
   vault, can issue a device a certificate under the same intermediate -- the
   "nice to have" of Q-180, at no cost. An app renamed is another
   intermediate, and its devices' certificates stop: the name is the key's.
b. **An entry in the vault per app**, made by `atomos vault ca` beside the
   root and refused at build time where a site names an app without one: a
   key of its own, random, and one more command an operator runs whenever
   an app that issues is added.
c. **Made by the keyring at its first start and kept on the first pool**:
   no command, but a machine without a pool -- the stateless default --
   has none to keep it on, and a pool replaced loses every device.

**My recommendation: a.** It is the one that needs nothing kept and nothing
run, and it is how keys of one purpose are made from a key of another
everywhere (HKDF, RFC 5869): taking an intermediate's key from a machine
gives nothing of the root's, nor of any other app's. b is as safe and
costs a command each time; c loses the devices whenever the disk goes.

## Q-280 — How an app's build reaches the internet from the sandbox

| Field | Content |
| --- | --- |
| **Date** | 2026-10-29 |
| **Area** | Q-252, CONTRIBUTING [§15](../CONTRIBUTING.md#15-exceptions), [§15.5](../CONTRIBUTING.md#15-exceptions), the build sandbox ([`sandbox`](../crates/atomos-engine/src/sandbox/mod.rs)) |
| **Status** | open — W8 builds what needs no network first (the fields, a source by path, the artifact placed); a build that needs the internet waits on the answer |

Q-252 grants an app's build command a shell in the sandbox, from the build
image, **with the internet**. The sandbox gives every step a network
namespace of its own with nothing in it (§15.5): apt reaches no network,
because the build fetches for it. A build command -- `pnpm install`,
`cargo build` -- fetches itself, so it needs a way out. The sandbox is
rootless: it cannot make a pair of cards and route them without a privilege
the user does not have.

a. **The host's own network**, for that step alone: its namespace not
   unshared. Nothing new to run. But the build then reaches everything the
   host reaches -- its loopback, where this machine runs the owner's
   PostgreSQL, a web server on 8471 and more, and every network the host is
   on -- and a dependency's install script is code from the internet.
b. **`pasta`** (Debian's `passt`), the program rootless Podman uses for the
   same thing: the sandbox's own namespace, given one card that `pasta`
   connects to the host's sockets from outside -- outbound TCP and UDP, DNS
   through the host's resolver, and with `--no-map-gw` no way to the host's
   own loopback. One more program on a build path, so a tenth exception:
   invoked only for a build step that asks for the internet, from the path
   Debian installs it at, and nothing else.
c. **A network stack of atomos's own** in the sandbox's parent, relaying a
   TUN device's packets to the host's sockets -- what `pasta` does, in Rust
   (e.g. on `smoltcp`). No program run, every packet ours to refuse; and
   weeks of work, and one more thing to keep secure.

**My recommendation: b.** It is the path rootless containers already take,
it keeps the sandbox's namespace and the host's loopback apart, which a is
not, and it is one Debian program used for one purpose -- the same shape as
exception 4. c would be ours, but it reimplements a maintained tool for no
gain the owner asked for.

## Q-281 — How pnpm comes to a build on Node

| Field | Content |
| --- | --- |
| **Date** | 2026-10-29 |
| **Area** | Q-220 ("Node without pnpm" warns), Q-168, [decision 0043](decisions/0043-runtime-signing-keys.md), Q-280 |
| **Status** | open — a web app on Node is built, and warns [`node-without-pnpm`](warnings/node-without-pnpm.md) when its build runs no pnpm; until this is answered there is no pnpm in the environment to run |

The owner's line (Q-220) has a Node app built without pnpm warn: pnpm runs no
dependency's install script the project did not allow, and keeps each package
to the dependencies it names. But pnpm is not in Node's release -- Node 25
and later no longer carry corepack, which fetched it -- and atomos fetches
only Node. So a build that writes `pnpm install` finds no `pnpm`, and the
warning names a remedy nobody can take.

a. **atomos fetches pnpm as it fetches Node**: the `pnpm` package from npm's
   registry, its tarball held to the registry's ECDSA signature by a key
   whose id atomos carries (a row of decision 0043, like Node's releasers'),
   pinned in the lock file beside Node, and placed in the environment as
   `/usr/local/bin/pnpm`. Never in the image: the app runs on Node alone.
b. **Corepack, fetched with Node**: what older releases did. Node took it out
   because it fetches from the network at the moment it runs, unverified by
   anything atomos holds; a build would trust whatever the registry served.
c. **The app carries pnpm in its source**: nothing for atomos to fetch, and
   nothing it can vouch for -- a copy of somebody's, in the project.

**My recommendation: a.** It is the same mechanism as the runtimes: a pin, a
key atomos carries, a change that stops the build. Its use waits on Q-280
all the same: `pnpm install` fetches the dependencies, and the build has no
network until that is answered.

## Q-282 — How an app on a socket is told its path, and who may reach it

| Field | Content |
| --- | --- |
| **Date** | 2026-10-30 |
| **Area** | Q-208, Q-253, [`apps`](modules/apps.md), [`caddy`](modules/caddy.md), [the web-app research](web-apps/README.md) |
| **Status** | open — an app listens on its port, as built; `listen: socket` waits on the answer |

Q-208 lets an app that can listen on a Unix socket do so, "the socket in the
app's runtime directory, which Caddy alone may reach", and Q-253's sketch
writes it `listen: socket`. Two things are not decided.

**Which variable the path is in.** The frameworks do not agree:
SvelteKit's adapter-node reads `SOCKET_PATH`, Nuxt's Nitro
`NITRO_UNIX_SOCKET`, and most read none and want systemd to hand them the
socket (`LISTEN_FDS`, socket activation), which SvelteKit can and Nuxt
cannot.

**Who may reach it.** An app runs as a user systemd makes up, and creates its
socket with its own permissions: a socket only Caddy may connect to needs a
group they share, or the socket made by somebody else.

a. **`listen: socket` with the variable named**, `listen: { socket:
   SOCKET_PATH }`, and **systemd making the socket**: a `.socket` unit
   owned by root, group `caddy`, mode `0660`, at
   `/run/atomos-apps/<name>.sock`, handed to the app as socket activation
   *and* its path in the variable named -- an app reading the variable opens
   the path systemd already holds, so its own permissions never apply. Caddy
   reaches it by its group; nothing else on the machine does.
b. **`listen: socket` alone**, the path in both `SOCKET_PATH` and
   `NITRO_UNIX_SOCKET`, the app making it in its runtime directory with
   `UMask=0007` and Caddy given the app's group: one field, the two
   frameworks the research found -- and Caddy a member of every socket
   app's group, which a made-up user's group cannot have.
c. **No socket for now**: every app on `127.0.0.1`, as built; a TCP port on
   the loopback is reached by every process of the machine, which the
   firewall does not stop.

**My recommendation: a.** systemd holding the socket is the one way its
owner and mode are atomos's rather than the app's, and naming the variable
covers any framework without atomos keeping a list. It needs a test that
boots a socket app behind Caddy, which the merge tier's hour has room for
only once something else is paid for (followups, 2026-10-30).

## Q-283 — Rust's release key is bound to itself by SHA-1 alone

| Field | Content |
| --- | --- |
| **Date** | 2026-10-30 |
| **Area** | Q-168, Q-212, [decision 0043](decisions/0043-runtime-signing-keys.md), the OpenPGP check ([`openpgp`](../crates/atomos-engine/src/openpgp/mod.rs)) |
| **Status** | open — built as recommended: Rust's toolchain is fetched and held to its key by its fingerprint |

Q-212 has Rust's toolchain held to the Rust project's release key,
`108F 6620 5EAE B0AA A8DD 5E1C 85AB 96E6 FA1B E5FE`. Its manifests are signed
by that key's primary with SHA-512, which is sound. But the key's own
self-signatures -- what binds its user ID and its flags to it, including
that it may sign -- are SHA-1, from 2013, and nothing newer is published.
atomos counts no signature over SHA-1, its own key's included, and neither
does `sqv`, the verifier apt runs: as published, the key signs nothing, and
no Rust manifest verifies. Rust's own installer, rustup, checks no
signature at all by default.

a. **A key atomos pins by its fingerprint signs with its primary on that
   fingerprint alone**, whatever its self-signatures say: the fingerprint
   names the key material itself, which no SHA-1 collision changes -- a
   different key under the same fingerprint is a second preimage, which
   nobody can make -- and the signature on the manifest is SHA-512. Its
   self-signatures still say nothing atomos believes, so a revocation or an
   expiry on them is not seen; a key change is the commit decision 0043
   already asks for. Debian's keyring is not affected: no fingerprint of it
   is pinned this way.
b. **SHA-1 accepted on the self-signatures of a pinned key**: the same
   effect, with a SHA-1 signature counted for something, which the check
   says nowhere else.
c. **No signature for Rust**: the manifest over HTTPS, its components held
   to the hashes in it -- what rustup does. TLS says who served the file,
   not who made it (decision 0043's own reason).
d. **No Rust preset** until the Rust project re-signs its key.

**My recommendation: a.** It rests on what the pinned fingerprint is for,
counts no SHA-1 signature, and keeps Q-212's toolchain checked.

## Q-284 — The base image's packages, where the archive has moved past them

| Field | Content |
| --- | --- |
| **Date** | 2026-10-30 |
| **Area** | §13 (security updates flow in), Q-084, decision 0025, [`packages-without-checksum`](warnings/packages-without-checksum.md), the base image ([its page](build/base-image.md)) |
| **Status** | open — built as before; the acceptance tests now accept what the build says it could not check |

A build installs its packages from the archive as it is today, but the
packages the base image already has stay as the image was made, until a
step happens to install a newer one. Debian's container image is rebuilt
every few weeks, and the archive moves between: today the base image holds
`tzdata` 2026e, which trixie-updates has replaced with 2026f and no index
names any more -- so the record has no checksum for it, and every
acceptance test's check that each package has one failed, as the build said
in its warning. Where the old version is still in trixie's main index, no
warning comes at all: a security update to a package of the base image --
OpenSSL, say -- is in trixie-security and not in the image, and nothing
says so.

a. **Upgraded at the first step that installs packages**: `apt-get
   upgrade`, from the indexes the build verified, before anything is
   installed -- every package of the base image at the archive's current
   version, each with its checksum, and a security update in every image
   built after it. A build then differs from one a week before whenever the
   archive did, as §13's exception already says of packages.
b. **As now**: the base image's packages as Debian's image has them, the
   warning where an index no longer names one, and a security update
   arriving when Debian rebuilds its image.
c. **The base image refused while it lags the archive's security suite**:
   no image built that ships a package with a security update pending -- and
   every build stopped for the weeks Debian's image is behind.

**My recommendation: a.** §13 lets packages flow in for security's sake,
and an image built today should be as current as the archive it was built
from. It changes every image's package set and the base layer's cache, so
it is the owner's: until answered the build is as it was, and the tests take
what it says it could not check rather than fail on the archive's timing.

---

## Q-285 — What PostgreSQL trusts a client's certificate by

| Field | Content |
| --- | --- |
| **Date** | 2026-10-30 |
| **Area** | Q-264, Q-134, Q-279, [`postgres`](modules/postgres.md#a-client-over-a-network), the internal CA ([`atomos-vault`'s authority](../crates/atomos-vault/src/authority.rs)) |
| **Status** | open — built as recommended (a) until answered |

Q-264 lets a client reach the machine's PostgreSQL over a network by a
certificate of the internal CA's and nothing else, with `cert`. The server
checks what a client shows against `ssl_ca_file`, and it verifies through
OpenSSL, which takes a certificate as an anchor only where it is a root: an
intermediate alone in that file trusts nothing. With the instance's root
there, every certificate the root vouches for through any intermediate would
do -- and an app that issues its devices certificates holds its client
intermediate's key (Q-180, Q-181), so it could issue one named as any of
PostgreSQL's clients, and be let in as that role.

a. **An authority of PostgreSQL's clients of its own, its own root**: signed
   by itself, its key derived from the instance's root's for this purpose
   alone (HKDF, as an app's client intermediate's is, Q-279), issued afresh
   at every start by the keyring and given to the server as its
   `ssl_ca_file`, its key never on the machine. `atomos vault postgres`
   derives the same key on the build machine and issues a client's
   certificate with it. Nothing else of the instance's is trusted by the
   server, and the vault holds one root still.
b. **The instance's root, and a client intermediate for PostgreSQL**: the
   chain the rest of the CA keeps -- and every app's client a PostgreSQL
   client by its name, which only the names keep apart.
c. **A root of its own, made once and kept in the vault**: as (a) but a key
   of its own, an entry more to keep and renew.

**My recommendation: a.** It keeps the one root the vault holds, and makes a
client of PostgreSQL's one thing: a certificate of its own authority. It is
a root beside the instance's rather than under it, which is what OpenSSL
asks of an anchor; derived, it is as much the vault's as the root is, and
renewed with it.

Built with it: a client is let in from the ranges of the networks it names,
which the access file says -- a network whose address the machine is given
as it joins has none when the image is built, and is refused (a WireGuard
access is the way in from elsewhere); and the server listens on every
address, the firewall opening its port on those networks alone, as an
address given at boot is not there to bind to before it is.

---

## Q-286 — How a test's time is judged against its own

| Field | Content |
| --- | --- |
| **Date** | 2026-10-31 |
| **Area** | Q-269, [CONTRIBUTING](../CONTRIBUTING.md#the-test-stages-follow-the-level-hierarchy-not-cargos-target-kinds), `ci/judge-times.py`, [measurement 0074](measurements/0074-how-much-a-tests-time-varies.md) |
| **Status** | open — built as recommended (a) until answered |

Q-269 decided: no fixed limit, no line beside a test, each test's time a
statistic of the machine it runs on, a real outlier failing the run. What a
test takes moves on purpose now and then -- more claims, a disturbance added
-- and nothing in the numbers tells that from a test that waits for what it
did not wait for before. On this machine's kept times (measurement 0074), a
test's time strays about a tenth on its own, and every one that strayed
further had grown on purpose; held to its median and spread alone, a rule
fails a grown test run after run, 24 of 127 merges.

a. **A level that moves**: a test is held to the median of its last twenty
   passing runs since its level last moved, in the logarithm of its time,
   with a robust spread never below the machine's own pooled one. Six
   spreads above and a minute over fail the run; three spreads above are
   said; three runs in a row above the level that agree with each other move
   it, and are said. A test that grows on purpose fails at most twice. 4 of
   127 merges on the kept times.
b. **Its median and spread alone**, a run past five spreads failing: what
   grew fails until its median follows, 12 of 127.
c. **Said and never failed**: what was built before Q-269.

**My recommendation: a.** It fails what nobody meant and heals from what
somebody did without a line beside the test, which Q-269 ruled out; a
failed run says the test's level, its spread and how far it was. The
numbers -- six, three, three runs, a minute -- are what the kept times bear
out, and are the owner's to move.

---

## Q-287 — How the journal outlives a full pool

| Field | Content |
| --- | --- |
| **Date** | 2026-10-31 |
| **Area** | Q-265, Q-136, [`journal`](modules/journal.md), [`storage`](modules/storage.md), round 15's 3.4 |
| **Status** | open — nothing built; the merge tier fills no machine's disk until answered |

The first machine Q-265's disturbance filled -- the kept machine, its
journal kept on its pool (Q-136) beside `/srv/home` -- did not come back
whole. Its pool filled through `/srv/home`, journald could not write the
journal file it had open, said `IO error, rotating` and `Failed to create new
system journal: No space left on device`, and set that file aside. Once the
pool was emptied journald made a new file and wrote on, as it should; but the
file it set aside is corrupt, and journalctl ignores a corrupt file whole.
What the boot said before the pool filled is gone from the journal: the
kernel's lines at boot, atomos-init's word on the machine ID, journald's own
start. Six claims that read them failed (`journal:kept`,
`boot:machine_id_kept`, four `hardening:kernel/` claims). A service that
fills the pool takes the journal's past with it.

a. **Room kept for the journal**: btrfs's simple quotas on every pool, each
   subvolume but the journal's held below the pool's size by what journald
   keeps at most (`SystemMaxUse`), so that no writer but journald reaches the
   journal's room -- and a subvolume full says so in its own name, as a quota
   reached. A full service then disturbs neither the journal nor the others,
   as Q-265 asks of a service's bounded area. It costs every pool its quota
   accounting, which is not measured yet: round 15's 3.4 puts it to the owner
   before it is built.
b. **The journal's files kept small** (`SystemMaxFileSize=16M`): a full pool
   still corrupts the file journald has open, which holds a few megabytes of
   the past rather than up to an eighth of what it keeps.
c. **The claims ask the kernel**, not the journal, for what the boot said:
   they hold after a full pool, and the journal's loss goes unclaimed.

**My recommendation: a**, with b beside it as it costs nothing: what fills
a pool is a service's business and the journal's past is the operator's, and
only a bound on the others keeps the one from taking the other. Measured
first, as 3.4 says, on the vaulted machine and the kept one: what simple
quotas cost a write and a boot.

---

## Q-288 — How many acceptance tests the memory holds at once

| Field | Content |
| --- | --- |
| **Date** | 2026-10-31 |
| **Area** | Q-188, round 15's 3.3 and 3.4, [CONTRIBUTING](../CONTRIBUTING.md#the-test-stages-follow-the-level-hierarchy-not-cargos-target-kinds), measurements [0066](measurements/0066-acceptance-tests-four-at-a-time.md) and [0075](measurements/0075-what-each-acceptance-test-holds.md), `ci/run-all.sh` |
| **Status** | open — built as recommended (a) until answered |

Round 15's 3.3 sized the acceptance tests from the machine: as many at once
as the memory free when the stage starts holds at nine gigabytes each, four
kept for the rest of the machine, and four threads each. Nine gigabytes is
what the heaviest took at the fullest of four at a time (measurement 0066);
most take far less. On this build machine, its owner's desktop beside it,
the memory free at the stage's start was under forty gigabytes in three of
the last six merges, though forty were free minutes before: three at a
time, a stage of 52 to 54 minutes, and the merge tier past its hour (3,700 s,
3,828 s, 3,980 s) -- for room the lighter tests never used.

a. **Each test by its own need**: each runs in a scope of its own, which
   says the most it held at once -- its programs and its machines, not the
   page cache -- kept beside its times; the next test starts where the
   memory left holds what it held at the most in its last five runs, ten
   gigabytes where it was never measured, the next that fits where the next
   in order does not; four threads each as before, one at least. The scope
   is stopped when the test ends, and with it a machine the test left
   running. The heaviest four no longer stand in for the rest.
b. **As 3.3 has it**: a merge on a day the desktop takes more fails on the
   hour, and is run again.
c. **A longer hour, or four whatever the memory**: the owner's to decide;
   four in thirty gigabytes is the desktop's memory the tests take at their
   fullest.

**My recommendation: a.** It holds what 3.3 asked -- no more at once than the
machine has room for -- by what each test takes rather than what the
heaviest does; the first run measures, and until then every test counts as
a little more than the heaviest. A test whose need grows is held to its new
need after one run. Measured (0075): the tests hold 2.4 to 10.1 GiB at the
most, the four slowest 27 GiB together; the run that measured them, with
36.5 GiB to share, ran four at a time, the stage in 42 minutes. Since then (0076): three threads each, not
four -- a test takes under two -- so five at a time, the stage six minutes
shorter for seven per cent more work, as the merge tier had come within
twenty seconds of its hour. A change of threads, said here as 3.4 asks.

---

## Q-289 — The memory a machine needs to boot its image

| Field | Content |
| --- | --- |
| **Date** | 2026-11-01 |
| **Area** | Q-235, [`atomos test`](cli.md#atomos-test-file), the installer, the build's summary |
| **Status** | open — the test machines given three times their UKI and a gibibyte; nothing else built |

A machine boots its UKI whole: the firmware loads it, the kernel's EFI stub
copies the initrd out of it into one piece of the memory the firmware has
left, and the kernel unpacks the root filesystem out of that. The third
long tier booted two pairwise variants whose UKI is 569 MB in two
gibibytes and a quarter -- twice the UKI and a gibibyte -- and both were
refused their initrd as out of resources; one had booted the first time,
the same machine with the same image. The test machines now get three
times the UKI and a gibibyte. Nothing tells an operator what a machine of
theirs needs: a UKI of 569 MB on a machine of two gigabytes would not boot,
and nothing would say why but the firmware's console.

a. **Said and held to**: the build's summary says the memory the image
   needs to boot -- three times its UKI and a gibibyte -- and the installer
   refuses a machine with less, naming both.
b. **Said only**: the summary says it, nothing refuses.
c. **Nothing**: a machine that small is the operator's to notice.

**My recommendation: a.** It is a number atomos knows and the operator does
not, and the failure it prevents is a machine that does not start with
nothing but the firmware's words on its console. The summary's line costs
nothing and can be built now; the installer's refusal waits for the
installer.

---

## Q-290 — How an installed machine's pool of several disks is made

| Field | Content |
| --- | --- |
| **Date** | 2026-11-02 |
| **Area** | V4, [the installer](planning/the-installer.md) steps 2 and 5, [`storage`](modules/storage.md), [the btrfs writer](output/btrfs.md), CONTRIBUTING's ban on invoking commands |
| **Status** | open — the single-disk pool built with atomos's own writer meanwhile |

A virtual machine's pool is written by the build, byte for byte, by atomos's
own btrfs writer (Q-118): one device, the state `mkfs.btrfs` leaves. An
installed machine's pool is *n* disks by their serials (the settings file),
mirrored (`disks: 2` and more), and its disks are in front of the installer
alone. atomos's writer makes one device; nothing in atomos makes a filesystem
of several, and the ban on invoking a command covers atomos's own process.

a. **Written single, joined at the first boot**: the installer writes the
   pool on its first disk with atomos's own writer, as a virtual machine's
   is, and a unit of the image's own -- the storage module's, Debian's
   btrfs-progs in the image, as any of its services runs Debian's programs --
   adds the other disks at the first boot and converts the pool to a mirror
   (`btrfs device add`, `btrfs balance start -dconvert=raid1
   -mconvert=raid1`), on an empty filesystem a moment's work; claimed after
   (`storage:mirrored/<pool>`). atomos's process runs nothing.
b. **`mkfs.btrfs` by the installer**, the medium's own btrfs-progs, as the
   package module runs `apt`: a new grant beside the package module's, which
   CONTRIBUTING has to say.
c. **atomos's writer, of several devices**: a filesystem of *n* disks written
   as one, raid1 from the start -- its chunk tree and every device's
   superblock -- held to `mkfs.btrfs` as the single one is. The most work,
   and the cleanest.

**My recommendation: a.** It keeps the ban as it is -- atomos's own process
runs nothing -- and the machine does to its pool what btrfs is built to do
to a filesystem it runs; the mirror is a claim the test holds it to. c is
where this can go later without changing a disk's layout.

---

## Q-291 — Where an installed machine keeps the binding its installer wrote

| Field | Content |
| --- | --- |
| **Date** | 2026-11-02 |
| **Area** | Q-052, Q-130, V4, [the installer](planning/the-installer.md), [the live image](planning/the-live-image.md), `atomos install`, `atomos-init` |
| **Status** | open — `atomos install` builds the image bound, as a network-booted machine's is, meanwhile |

Q-052: the installer writes a machine's binding -- each network's socket, as
a `.link` file and a keyfile of its own beside the image's -- once, and no
unit regenerates anything at each boot. An installed machine's root is the
UKI's, read-only, and its writable layer is memory: nothing written there
outlives a boot. `atomos install` sidesteps this today the way a
network-booted machine does -- the image built with the settings, the
binding in the image -- which needs the configuration and a build where it
installs. The live image (its plan's step 2) carries images built before any
machine's settings exist, and installs one onto a machine it then binds:
somewhere, once, the binding has to be written where the machine finds it
at every boot.

a. **On the ESP, beside the machine's ID**: the installer writes the `.link`
   files and the keyfile under `EFI/atomos/`, and `atomos-init` copies them
   into the new root before systemd starts, as it writes the machine's ID
   from the ESP into `/etc/machine-id` (Q-130). Written once, by the
   installer; read at each boot, not regenerated -- the same files every
   time. An image built from a configuration and one carried on a live
   medium are installed the same way, the image unbound.
b. **Baked into the image**, as now: the live medium builds the machine's
   image where it installs it -- it would carry configurations and a build,
   and need the archive -- or carries one image a machine.
c. **On the first pool**, a subvolume of the bindings mounted before the
   network comes up: a network a pool waits for (an encrypted pool opened
   over it, Q-131) would then wait for itself.

**My recommendation: a.** It is Q-130's answer for the one other thing a
machine keeps of its own before systemd starts, it keeps one image for every
machine of a class or a fleet, and it makes the live medium's images and a
configuration's the same to install. `atomos install` then writes the
binding and no longer builds the image bound.

---

## Q-292 — Where the live medium carries the images it installs

| Field | Content |
| --- | --- |
| **Date** | 2026-11-02 |
| **Area** | V4, [the live image](planning/the-live-image.md)'s step 2, [the UKI](output/uki.md), [Q-289](#q-289--the-memory-a-machine-needs-to-boot-its-image) |
| **Status** | open — nothing built |

The live image boots a machine into the installer and carries finished
images for it to install, each with what it is. A UKI of today is some
250 MB, and the firmware loads a UKI whole into memory, beside the initrd
its stub copies out of it (Q-289): a live image carrying three would ask a
machine for gigabytes before it shows a menu.

a. **A partition beside the ESP**: the live medium is a disk -- written with
   `atomos write-image`, as every medium is -- its ESP the live system's own
   UKI, and a partition of its own holding the images and what each is, which
   the live system reads when the operator chooses one. The live system
   stays one file the firmware boots; what it carries is not loaded until it
   is installed.
b. **A section of the live UKI**: the medium one file, every image loaded
   with it whether it is installed or not.
c. **Fetched over the network** at install time: no medium carries them; a
   machine with no network is not installed.

**My recommendation: a.** "One file a machine boots" holds for what the
firmware boots -- the live system -- and a medium is a disk anyway; what it
carries costs nothing until it is chosen.

## Q-293 — Where a timer's record of its last start outlives a boot

| Field | Content |
| --- | --- |
| **Date** | 2026-11-02 |
| **Area** | V5, [health and long operation](planning/health.md)'s step 1, [`storage`](modules/storage.md) |
| **Status** | open — the timers are written persistent, which holds under every answer |

Every pool is scrubbed once a month, and its error counters are checked
every day, each by a timer written `Persistent=yes`: a start missed while the
machine was off is made up as it boots. systemd keeps what that needs, the
time of each timer's last start, in `/var/lib/systemd/timers/` -- and on
atomos nothing under `/var` outlives a boot but what is mounted from a pool.
With no record a timer waits for its date, as one that is not persistent
does: a machine that is off, or rebooting for an update, at the month's turn
and through the day the scrub is spread over, is scrubbed a month later, and
one that reboots at every month's turn is never scrubbed.

a. **A subvolume of atomos's own on the first pool, `atomos-timers`, mounted
   at `/var/lib/systemd/timers`**, made where the pool is made, as the
   journal's is: every persistent timer makes up what it missed, and a
   machine without pools starts its timers on the calendar alone, as it does
   today.
b. **The scrub's own record on the pool**: a file in a subvolume, read at
   boot by a service that starts a scrub where a month has passed since the
   one it names. For the scrub alone, and a second way to say what systemd
   says already.
c. **The calendar alone**: a machine is up at most months' turns, and a
   scrub a month late is rare and costs nothing at once.

**My recommendation: a.** One subvolume, mounted as the journal's is, and
`Persistent=` then means what it says for every timer on the machine; the
timers are written persistent now, which is c until it is answered.

## Q-294 — rasdaemon, where the kernel reports and keeps what it would

| Field | Content |
| --- | --- |
| **Date** | 2026-11-02 |
| **Area** | V5, [health and long operation](planning/health.md)'s step 3, [`health`](modules/health.md), [decided](planning/decided.md#health-and-long-operation) |
| **Status** | open — built as recommended: the kernel's own counters checked, no rasdaemon |

Round 15 decided on **rasdaemon** for memory and processor errors (EDAC,
MCE), reported early. Debian's `rasdaemon` 0.8.3 depends on `perl`, Perl's
modules and `sqlite3` -- its `ras-mc-ctl` is a Perl script -- some 56 MB
installed on every image, where the base image has `perl-base` alone; and a
machine holds its whole image in memory, as it boots it from its UKI. What
it adds on atomos is little:

- **The report is the kernel's already.** Debian's kernel has EDAC's drivers
  and decodes a machine check itself: every corrected and uncorrected memory
  error, every machine check, is in the kernel's log -- the journal -- at
  error level, rasdaemon or not; EDAC counts each per memory controller under
  `/sys/devices/system/edac/mc/`.
- **A page that keeps failing is taken out by the kernel**: Debian's kernel
  has `CONFIG_RAS_CEC`, the collector that offlines a page after repeated
  corrected errors, which is rasdaemon's `PAGE_CE_ACTION` done in the kernel.
- **Its record is lost at every boot**: rasdaemon keeps its events in a
  database under `/var/lib/rasdaemon`, which on atomos does not outlive one.
- **It needs `ProtectKernelTunables` lifted**: it turns the kernel's trace
  events on by writing under `/sys/kernel/tracing`.

a. **No rasdaemon: the kernel's counters checked.** A daily oneshot of
   atomos's, `atomos-memory-errors`, reads every memory controller's count of
   corrected and uncorrected errors and fails, naming it, where one is not
   nought; the kernel's own lines are the report. Nothing installed, run as a
   user of the moment with nothing granted.
b. **rasdaemon as decided**, on top of a: its decoding and its database, for
   some 56 MB and a lifted directive.
c. **rasdaemon alone**, as decided, without a's check.

**My recommendation: a.** The kernel reports, decodes and offlines; what is
left is that somebody hears of it, which a failed unit and its claim are.
Built so, b adds rasdaemon on top without changing a.

## Q-295 — Who hears what a machine says about itself

| Field | Content |
| --- | --- |
| **Date** | 2026-11-02 |
| **Area** | V5, [health and long operation](planning/health.md)'s last section, [`health`](modules/health.md), [`storage`](modules/storage.md), [`journal`](modules/journal.md) |
| **Status** | open — nothing built |

V5 has a machine look after itself: its pools scrubbed and balanced, every
device's error counters, every disk's SMART, every memory controller's
errors, its sensors and its watchdog. What any of them finds is in the
journal -- a failed unit, a line at the critical level -- and every one is a
claim `atomos test` asks. On a machine nobody sits at, nobody reads the
journal: a disk that says for a month that it is failing is heard of when it
has failed.

a. **One machine of the project collects every machine's journal**: each
   sends it with `systemd-journal-upload` over HTTPS, its client certificate
   from the instance's CA, to `systemd-journal-remote` behind Caddy on a
   machine the project names, as the backup's REST target is reached (round
   15, certificates only). There, one place to read, and the ground for a
   report of every machine's failed units and critical lines.
b. **A word sent where something fails**: every unit atomos writes, and the
   checks above, `OnFailure=` a oneshot that sends what failed to an address
   the project names -- mail, or a web hook. Nothing collected; a machine
   that cannot send says nothing.
c. **Nothing of atomos's**: the operator's monitoring asks each machine, over
   SSH, as it asks any other.

**My recommendation: a**, and b's word on top later from the collecting
machine, which sees every machine at once. The journal is where everything
already goes (Q-136), systemd sends and receives it, and a machine gone quiet
is itself something the collector sees.

## Q-296 — What else long unattended operation lacks

| Field | Content |
| --- | --- |
| **Date** | 2026-11-02 |
| **Area** | V5, [health and long operation](planning/health.md)'s last section |
| **Status** | open — 1 and 2 built as recommended: a pool's room checked daily, `kernel.panic=10` |

Round 15 asked what else long unattended operation lacks, proposed. Besides
who hears it (Q-295):

1. **A pool filling up.** btrfs refuses writes when a pool is full, and a
   pool that fills does so slowly. A daily check, as the device error
   counters' is, warning at 90 % of what the pool can hold, said in the
   journal and claimed. **My recommendation: build it.**
2. **A kernel that panics hangs for good.** Debian's kernel stays where it
   panicked (`kernel.panic=0`); the watchdog resets a machine that has one,
   and a virtual machine has none. `kernel.panic=10` reboots ten seconds
   after a panic, its message on the console and, where kept, in the pstore.
   **My recommendation: build it**, as a setting of the hardening's.
3. **Power lost.** A machine on a UPS shuts down cleanly when the battery
   runs low only if something asks the UPS: NUT, where a configuration names
   one. **My recommendation: later**, as a block of its own, the day a
   machine has one.
4. **The journal outliving a full pool**: Q-287, asked already.

## Q-297 — How a backup is written in the configuration

| Field | Content |
| --- | --- |
| **Date** | 2026-11-02 |
| **Area** | V6, [backup](planning/backup.md)'s step 1, [the schema](schema/README.md) |
| **Status** | open — built as recommended: targets once in the project's `backups`, the machine's `backup` naming one, or an SFTP address in a machine's file without a project |

Round 15 decided what a backup is; how a configuration says it is open. A
machine needs to name where it backs up, how it is let in there, the
repository's key, and how often.

a. **A `backup` block in the machine's file**: `to` -- an `sftp://` address,
   or the name of a machine of the project that serves the REST target --
   `host_key` for SFTP, `key` and `repository` from the vault, `every`
   (`daily`, `weekly`, or per pool beside the pool). A machine that serves
   the target says so in its own file, `serves_backups: true`, and the
   project knows which machines back up to it.
b. **Targets named once in the project file**, `backups: [{name, to,
   host_key}]`, and each machine's `backup: {to: <name>, ...}` naming one:
   a target shared by many machines written once.
c. **Everything in the project file**: which machine backs up where, as a
   list of pairs.

**My recommendation: b.** A NAS or a backup machine is the project's, as its
networks are, and written once; the machine's own file says only that it
backs up there, with its own keys -- and an atomos target needs no entry
beyond its name.

## Q-298 — How the atomos backup target confines each machine to its own

| Field | Content |
| --- | --- |
| **Date** | 2026-11-03 |
| **Area** | V6, [the backup](planning/backup.md)'s step 4, [`backup`](modules/backup.md), [`caddy`](modules/caddy.md) |
| **Status** | open — nothing built |

Round 15: a second atomos machine as target, through `restic-rest-server
--append-only` behind Caddy on 443, certificates only. rest-server keeps each
machine to its own repository with `--private-repos`, which needs HTTP basic
authentication -- a password per machine, which round 15 rules out. What
confines a machine to its own repository, then, is Caddy's, which sees the
client's certificate.

a. **Caddy matches the certificate's name to the path**: each machine's
   client certificate is for its name, issued from a client root of the
   target's own, derived from the instance's root and never on any machine,
   as PostgreSQL's clients' is (Q-285); Caddy lets a request through to
   `rest-server --append-only --no-auth` on a socket only where the path's
   first part is the name the certificate is for, and refuses any other. The
   machine's certificate and key are given to it by its keyring.
b. **rest-server's own TLS**, its `--private-repos` keyed by the
   certificate: rest-server 0.13 reads no client certificate, so this would
   be a patched rest-server, which round 15 rules out (Debian's, no build of
   our own).
c. **A password per machine after all**, from the vault, beside the
   certificate.

**My recommendation: a.** Caddy is already what holds a site to its
clients' certificates (Q-180, Q-181); the path is the repository, and the
name in a certificate only the instance's authority signs is the machine.

## Q-299 — Who prunes a repository, and what an unexpected shrink is

| Field | Content |
| --- | --- |
| **Date** | 2026-11-03 |
| **Area** | V6, [the backup](planning/backup.md)'s step 5 |
| **Status** | open — nothing built |

Round 15: pruning and forgetting run apart from backing up, with credentials
of their own, never from the machine that backs up; each run logs the
repository's size and its number of snapshots, and an unexpected shrink is an
alarm. restic prunes only with a key of the repository's: whoever prunes holds
one, and the machine that backs up must not be able to delete -- which an
append-only REST target gives it, and an SFTP account does not.

a. **The atomos target prunes, and an SFTP target is pruned by a machine the
   project names**: each repository carries a second key, the pruner's, from
   the project's vault and in no backing-up machine's; the backing-up machine
   adds it as it makes the repository -- given it once, by its keyring, for
   that -- and the pruner runs `restic forget --prune` daily on a retention
   the project writes (`keep: {daily, weekly, monthly}`). An unexpected
   shrink is one the backing-up machine sees between two of its runs -- fewer
   of its snapshots than it left, and no prune between, which the pruner says
   in the repository by a tag -- said at the critical level and claimed.
b. **The pruner makes every repository**, its own key the first, and adds
   each machine's: no machine ever holds the pruner's key; a machine's first
   backup waits for its repository.
c. **No pruning of atomos's**: the operator prunes, from somewhere of their
   own.

**My recommendation: b.** A machine that backs up never holds a key that
deletes, not even once; the pruner -- the atomos target, or a machine named
for an SFTP target -- makes the repositories it will prune, and the
retention is the project's, written once.

## Q-300 — Where a restore runs, and what it waits for

| Field | Content |
| --- | --- |
| **Date** | 2026-11-03 |
| **Area** | V6, [the backup](planning/backup.md)'s step 6, [the installer](planning/the-installer.md) |
| **Status** | open — built as recommended: `atomos-restore-<pool>.service`, started by the operator or the installer, and `atomos-restore-check-<pool>.service`, which the claims start |

Round 15: restic restores files, not the subvolume structure; atomos rebuilds
the pool's layout from the configuration, and restores into it. A restore
writes into the subvolumes the machine's services keep their state in, which
nothing may be writing meanwhile -- PostgreSQL least of all.

a. **On the machine, by a unit of its own, before its services start**:
   `atomos-restore-<pool>.service`, started once -- by the installer, which
   makes the pool empty and asks for a restore, or by the operator from the
   console with the services stopped -- restores the snapshot named, or the
   newest, into each subvolume, then lets the services start.
b. **On the build machine**: `atomos restore` fetches the files with restic
   and writes them into the pool's disk image before it is written to the
   machine.
c. **By hand**, with restic, following the docs.

**My recommendation: a.** The machine has its keys at boot and its pool in
front of it; the installer's restore is a boot that runs the unit before the
services, and the same unit restores a running machine from the console.

## Q-301 — Whether a desktop runs without Xwayland

| Field | Content |
| --- | --- |
| **Date** | 2026-11-03 |
| **Area** | V8, [measurement 0081](measurements/0081-a-minimal-gnome.md) |
| **Status** | open — nothing built |

Round 15 promises a desktop with no X server, no Xwayland and no X11
session, X libraries accepted. Measured on Debian 13's GNOME 48, three things
hold Xwayland in: `gnome-session` depends on `xwayland`; GDM offers a Wayland
session only where `/usr/bin/Xwayland` exists ("no session desktop files
installed" without it, though the session's file is there); and the login
screen's shell starts Xwayland at once -- a user's session starts it only
when an X client asks -- and is given up as failed where it cannot. Running
the shell with `--no-x11` keeps it from trying, but the login screen's
session under GDM did not start the shell as the systemd user unit a drop-in
reaches. Xwayland costs 4.8 MiB of packages.

a. **Find the way to run every shell `--no-x11`** as the module is built --
   the login screen's session and the user's -- and keep the promise as
   written; GDM's check for `/usr/bin/Xwayland` answered by a program of
   atomos's that says why it will not start, and a claim that no X server
   runs. If it cannot be done without changing Debian's packages, b.
b. **Ship Xwayland, and word the promise as it holds**: no X11 session and
   no X server of its own; Xwayland runs for the login screen, and in a
   user's session only when an X application asks.
c. **Another login than GDM**: the session started directly for the one user
   automatic login names, and no login screen -- which drops logging in.

**My recommendation: a, falling back to b.** The promise is the owner's and
worth keeping where it costs a drop-in and a stub; whether it holds is a
claim on the running machine either way, and b is what the module ships if a
cannot be made to hold.

## Q-302 -- Whether a build keeps owners as data, and needs no newuidmap

| Field | Content |
| --- | --- |
| **Date** | 2026-12-06 |
| **Area** | §14 "The build sandbox", §15 exception 4, [decision 0045](decisions/0045-owners-as-data.md) |
| **Status** | **answered 2026-12-06 (voice): a**, on three conditions, all built -- see below |

Since 2026-12 the Claude desktop app sets `no_new_privs`, which takes the
privilege from the set-user-ID `newuidmap`: no build can run from an agent
session. Leaving `no_new_privs` is escaping a safety control of the app, and
not an option. The prototype maps one id and keeps every other owner as data,
answered for through seccomp user notification (decision 0045): the same
images, owner for owner and mode for mode, PostgreSQL included; every sandbox
and apt test passing; about 3 s more a build.

a. **Accept decision 0045**: exception 4 struck from §15, §14's paragraph
   rewritten, the newuidmap code gone (it is, on the branch), `libseccomp`
   linked, §3's check taught the one path; landed gate-green on a branch of
   its own, about two to three days.
b. **Keep newuidmap**, and run builds from a service outside the agent's
   process tree (the gate runner of 2026-12-05): no rule changes, one more
   moving part, and still `/etc/subuid` on every build machine.
c. **Both**: owners as data where `newuidmap` cannot run, ranges where it
   can -- two sandboxes to keep the same, which §12's "one way" argues
   against.

**My recommendation: a.** It is what makes atomos build where an AI works --
in the app, in a CI container with `no-new-privileges`, on a machine without
`/etc/subuid` -- with one id, nothing set-user-ID, and the record on the file
itself, as rootless containers, containers/storage and QEMU keep it.

**Answer (Nick, voice, 2026-12-06 afternoon): a**, built so that it causes
no trouble later: no stopgaps, officially supported ways, easy to extend. Three
conditions, each built before landing:

1. A call newer than the kernel the filter was reviewed against is refused
   (`ENOSYS`, as Docker's default profile does), so a new kernel cannot let
   owners past it unseen.
2. A permanent check against the truth: the networked apt test holds the
   owners Debian's packaging gives (`dbus`, `chrony`, `man-db`).
3. Ubuntu's AppArmor restriction on user namespaces (24.04 on) answered the
   way Ubuntu supports: an AppArmor profile shipped with atomos, and a build
   refused before it starts, saying how, where the profile is missing.
