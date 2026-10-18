# Open questions

A log, not a rulebook. Anyone who hits something while building that is
missing, unclear, or contradictory records it here and carries on elsewhere —
nobody waits for an answer.

Round 14's questions, asked before any of it is built, are on a page of their
own: [the preflight questions](PREFLIGHT-QUESTIONS.md).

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
| Q-128 | The runtime vault in a subvolume of its own on the first pool, for the agent alone; its master key wrapped by a key derived from the build-time vault's with HKDF; SSH host keys Ed25519 alone, made by Debian, kept by the agent and handed to `sshd` as a systemd credential through the agent's socket — the general way the vault gives a service its files. Built — [decision 0033](decisions/0033-the-runtime-vault.md), [`ssh`](modules/ssh.md); the machine id, first put on the pool, lives beside it on the ESP — Q-130 |
| Q-129 | Rendering a configuration keeps its 16 MiB for text, and prints at most 100,000 values, the error naming the count — [decision 0021](decisions/0021-a-value-is-one-value.md) |
| Q-130 | The machine ID lives beside the pool, on the ESP the machine booted from: `atomos-init` reads it there before systemd starts, the installer writes it to every ESP, `atomos-init` a random one where there is none — Q-128's "on the pool" moved on purpose. Built in `atomos-init` — [its machine ID](boot/atomos-init.md#the-machines-id); the installer's half waits for the installer — [decided](planning/decided.md#q-130--the-machine-id-beside-the-pool-on-the-esp) |
| Q-131 | An encrypted pool's key is derived from the vault's master key with HKDF under a label per pool, stored nowhere: the installer derives it, and the agent at boot. Decided, not built — [decided](planning/decided.md#q-131--an-encrypted-first-pool-opens-with-a-derived-key) |
| Q-132 | A `wireguard` block written like `ssh`, each peer's address written; `exposure` names only what is not WireGuard, and without it only WireGuard is reachable from outside; `atomos vault wireguard` makes the server's key, its public half in the keys directory. Decided, not built — [decided](planning/decided.md#q-132--how-wireguard-and-the-exposure-block-are-written) |
| Q-133 | Debian's Caddy; a proxied thing is `<name>.<domain>`; a public certificate by ACME for what is exposed, the internal CA's for everything else. Decided, not built — [decided](planning/decided.md#q-133--the-reverse-proxy) |
| Q-134 | A root offline in the keys directory, a server intermediate in the vault for Caddy, a client intermediate in the keys directory for the build; `clients: certificate` with `users` in a `reachable_from` entry. Decided, not built — [decided](planning/decided.md#q-134--the-internal-ca-and-client-certificates) |
| Q-135 | dyndns2 and RFC 2136, in a `dyndns` block of its own. Built but for the prober asking the record (Q-169, Q-170) — [decided](planning/decided.md#q-135--dyndns), [the module](modules/dyndns.md) |
| Q-136 | The journal on the first pool, in a subvolume `atomos-journal`, in memory at most 64 MiB without one; ninety days unless `keep` says, journald's share unless `size` does; the file forwarder with the first program that needs it — and everything logs to the journal. Built — [`journal`](modules/journal.md), [§12d](../CONTRIBUTING.md#12d-everything-logs-to-the-journal); the forwarder is [decided](planning/decided.md#q-136--the-journal) |
| Q-137 | The operator's own Secure Boot keys where the firmware allows, Microsoft's beside them; shim and a MOK where it does not, the installer deciding per machine; no dm-verity, since the signature covers the root filesystem. Decided, not built — [decided](planning/decided.md#q-137--secure-boot) |
| Q-138 | The ESP is max(5 GiB, 3 × 1.5 × the UKI + 2 × the configuration files on it); an update writes only where there is room; a start counts once `multi-user.target` is reached with no image unit failed. Supersedes Q-097. The size is built, for every disk a build writes; the rest comes with updates — [decided](planning/decided.md#q-138--the-esps-size-follows-the-uki-replaces-q-097) |
| Q-139 | The installer: one screen per decision, networks to sockets by plugging in or chosen from a list, and `atomos install --settings <file>` beside it. Decided, not built — [decided](planning/decided.md#q-139--the-installer) |
| Q-140 | Web apps run on Bun, its LTS or newest stable release pinned at build time; atomos fetches the packages from the lock file and the app's build runs without network. Decided, not built — [decided](planning/decided.md#q-140--web-apps-run-on-bun) |
| Q-141 | Debian's PostgreSQL, no `version` field; a cluster of another major is left alone and not started. Decided, not built — [decided](planning/decided.md#q-141--postgresql) |
| Q-142 | A container's image is fetched at build time and carried in the UKI; the summary says what it costs. Decided, not built — [decided](planning/decided.md#q-142--container-images-are-in-the-uki) |
| Q-143 | The socket writes additions only, kept on the first pool; it speaks Varlink; the group `atomos-admin` and root may use it. Decided, not built — [decided](planning/decided.md#q-143--the-socket-interface) |
| Q-144 | A prober machine, one namespaced card per network, asks the claims only a network can answer: in the acceptance tests first, then in `build --test` and `atomos test`. Built in the acceptance tests — [the prober](planning/the-prober.md) — and as [`atomos test`](cli.md#atomos-test-image) (§15.9); the rest is [decided](planning/decided.md#q-144--the-prober) |

---

## Q-145 — The login records, under the rule that everything logs to the journal

| Field | Content |
| --- | --- |
| **Date** | 2026-10-17 |
| **Area** | the owner's journal rule (2026-10-17), the `apt` and `ssh` modules, the `journal` module to come |
| **Status** | open — the rest of the rule is built without it; the check that nothing writes a file under `/var/log` excuses these four by name until it is answered |

Looked for on a built image and on a booted machine of every module that runs
a daemon (2026-10-17): apt's and dpkg's own logs never reach the image, the
build takes them out, and nothing but the journal writes under `/var/log` —
except four login records, which are not a service's log but are files of
their own:

| File | Who writes it | Who reads it |
| --- | --- | --- |
| `/var/log/wtmp` | `agetty`, a record for each console at every boot | `last`, which an atomos machine does not have |
| `/var/log/wtmp.db` | `sshd`, at every SSH login and logout, through libwtmpdb (Debian's `/var/lib/wtmpdb/wtmp.db` links there) | `wtmpdb last`, not installed either |
| `/var/log/btmp`, `/var/log/lastlog` | nothing: Debian's `base-files` makes them empty, and they stay empty | `lastb`, `lastlog`, not installed |

The journal holds the same events already — `login` and `sshd` say every login
and every failed one, `systemd-logind` every session, and every boot is one.
The root filesystem is memory, so each record lasts one boot. `who` and `w`
read `/run/utmp`, which is the machine's state rather than a record, and no
answer touches it.

a. **Records, not logs.** They stay, and the check excuses them by name.
   Nothing to build; but "no file of its own" holds only by a definition.
b. **Out where it is clean, excused where it is not.** The build takes `wtmp`,
   `btmp` and `lastlog` out of the image: no package ships them, and the C
   library never makes `wtmp` itself, so `agetty` then writes nothing. Should
   a Debian update run `base-files`' script during a build, the files are taken
   out again after it. `wtmp.db` stays and is excused: `sshd` writes it with no
   setting that stops it.
c. **All of them.** As b, and `sshd`'s database kept from being made — a
   directory where the file would be, so that its write fails, which `sshd`
   ignores without a word. The rule holds to the letter, by a trick: a
   directory with a file's name, and a library that fails at every login.

**My recommendation: b.** Three files nothing reads go without a trick; the
fourth is `sshd`'s own accounting, one row per login, in memory, and the day
Debian's `sshd` takes a setting for it, it goes too.

## Q-146 — What `atomos build --test` does with an image `atomos test` cannot drive alone

| Field | Content |
| --- | --- |
| **Date** | 2026-10-17 |
| **Area** | Q-144's `build --test`, [`atomos test`](cli.md#atomos-test-image), the acceptance tests |
| **Status** | open — `atomos test <image>` is built; `build --test` still only builds the test fitting |

Q-144 decided that `atomos build --test` boots what it built beside the prober
and that a failed claim fails the build. `atomos test <image>` now does exactly
that run on any image, so `build --test` would be the build and then that run.
Three things meet it that the run cannot give by itself:

- **A vault that opens at boot.** A machine whose vault opens by a passphrase
  typed at its console, or handed by the hypervisor, waits at boot for the
  passphrase. The build carries the vault sealed; nothing in the run knows the
  passphrase.
- **What the prober does not stand for yet.** A PPPoE uplink, a trunk; a
  network bound to no socket. `atomos test` refuses what it cannot wire, and a
  PPPoE network would come up on nothing.
- **The acceptance tests** build their images with `--test` in order to boot
  them their own way: with a PPPoE concentrator, a passphrase typed on the
  serial line, a screen read back, a second disk. And a machine without KVM —
  a CI runner in a container — could no longer build a test image at all.

a. **Build, then the run, always.** The passphrase is asked once, as `vault
   set` asks it (or read from standard input with `--yes`), and handed to the
   machine the way its vault opens; what the prober cannot stand for is said
   per claim as not asked; what cannot be wired is refused before the build,
   as `atomos test` refuses it. A machine without QEMU and KVM cannot build a
   test image, and is told so before anything is built. The acceptance tests
   keep `build --test` and gain the generic run before their own boot — about
   a minute and a half each.
b. **Build, then the run where it can be run.** As a, but a machine without
   QEMU or KVM builds the test image and says, as a warning, that it was not
   run and why — the image is not what failed.
c. **Two verbs.** `build --test` stays the test fitting and nothing more;
   `atomos test` runs it; a build that runs it too is asked for in so many
   words (`atomos build --test --run`, or a verb of its own).

**My recommendation: a.** It is what Q-144 says, and it gives a test image only
to someone who will know whether it holds. The acceptance tests then prove the
generic run on every image they build, which is more testing for a minute and a
half; the runner in a container is the one place that loses, and it was never
going to boot anything.

## Q-147 — The user's own assertions: their shape in the configuration

| Field | Content |
| --- | --- |
| **Date** | 2026-10-17 |
| **Area** | the schema, the claims, the daemon and the prober; the owner's "Unit Test Your Operating System" (2026-10-17) |
| **Status** | open — nothing built |

The owner: the user can state assertions of their own. Every claim so far is derived
from what the configuration declares; the user's own is something only they
know: the intranet page answers with its title from the private network, a
backup job leaves a file, a name resolves to the address the office expects,
port 5432 does not answer from the uplink. Wherever it is written, it should
travel with the image the way the derived claims do — in `.claims` — be asked
by the daemon from inside or by the prober from a network, and fail the run
naming its line.

a. **Typed assertions, in the configuration's words.** A `tests:` block, each
   entry a name, where it is asked from (a network, or inside when absent),
   and one of the kinds the daemon and the prober answer — `port`, `route`,
   `resolves`, `http` (a URL, a status, text it contains), `file` (exists,
   contains), `unit` (active) — with what is expected:

   ```yaml
   tests:
     - name: the intranet answers
       from: private
       http: https://intranet.example.com/
       expect: { status: 200, contains: Lobby }
     - name: the database is not reachable from outside
       from: uplink
       port: tcp/5432
       expect: closed
   ```

b. **Commands only.** A program and its arguments (no shell, as §15.7 asks of
   a variable's command), run inside the test image, and the exit status or
   text it must print. The most powerful and the least meaningful: nothing is
   asked from a network, and a failure says only that a command printed
   something else.
c. **Both.** The kinds of a, and `command` from b for whatever has no kind —
   inside only, never through a shell.

**My recommendation: c.** The typed kinds are what makes an assertion
something atomos understands — the prober can ask it from a network, the
summary can say what was expected in the configuration's own words — and a
command is the way out for what nobody has written a kind for yet. Each
assertion is a claim like the derived ones: `test:<name>`, level 4, its line
as its origin.

## Q-148 — The derived variations: what the separate run varies

| Field | Content |
| --- | --- |
| **Date** | 2026-10-17 |
| **Area** | `atomos test`, the prober; the owner's "Unit Test Your Operating System" (2026-10-17), the master prompt's pairwise rule |
| **Status** | open — nothing built |

The owner: atomos also derives, from the context of the file, every sensible
test permutation by itself, and offers them in a separate atomos test. The
master prompt asks for pairwise combinations rather than all of them.
Two different things can vary:

- **The world around one image**: the uplink's DHCP slow or silent, the
  upstream resolvers down, a network unplugged and plugged back, a PPPoE
  session dropped and redialled, the machine rebooted, a pool full. One build,
  several boots; what is asked is whether the claims hold again afterwards —
  and the ones that cannot, say why.
- **The configuration**: each optional block and switch on and off — DHCP or
  a fixed address, tagged or not, a pool or none — pairwise, each combination
  built and tested.

a. **The world.** `atomos test <image> --variations` boots the same image once
   per derived condition, the prober changing the world between them.
b. **The configuration.** `atomos test <config> --variations` derives the
   pairwise combinations of its switches and builds and tests each.
c. **Both, the world first.**

**My recommendation: c, the world first.** It tests the user's own image in
the conditions it will meet, costs boots rather than builds, and the prober
already stands on every wire. Varying the configuration is mostly a test of
atomos — the second level of the owner's three — and belongs in our own test
suite first, where it costs no user a build per combination.

## Q-149 — What `atomos-first-boot.service` is for, now that the identity lives elsewhere

| Field | Content |
| --- | --- |
| **Date** | 2026-10-17 |
| **Area** | the `first_boot:runs_once` claim, Q-114, Q-128, Q-130, [the first boot](planning/the-first-boot.md) |
| **Status** | open — the claim is reported `unbuilt`; Q-130's half in `atomos-init` is built without it |

Every machine is claimed to have a unit, `atomos-first-boot.service`, with a
`ConditionPathExists=` where a pool can record that first-boot work happened,
and without one where nothing can. The claim is from the first schema
(September 2026), before anything about the first boot was decided; the unit
was never built, and the claim waited on Q-130. Since then each piece of
first-boot work found a home that asks about its own state rather than about
the boot:

- **The machine ID** is on the ESP: `atomos-init` reads it at every boot, and
  makes one there only where none is (Q-130).
- **The host key** is in the runtime vault, and made only when the vault holds
  none (decision 0033).
- **The runtime vault** is made by the agent where there is none.

Each of those holds after a pool restored from a backup, a disk moved to
another machine, or a first boot cut off halfway — which a marker saying "the
first boot happened" would not. No work is left for a marker to guard. Nor
does systemd's own first boot stand in for one: the image's `/etc/machine-id`
is empty, which systemd reads as a boot that is *not* the first, with an ID
made for the boot (`machine-id(5)`, rule 4) — every booted image says so,
`systemd-firstboot.service` skipped on `ConditionFirstBoot=yes` — and with the
ESP's ID in the file it stays not the first.

a. **Withdraw the unit and the claim**, and claim instead what the unit stood
   for: the machine's ID is the one on the ESP and the same on every boot —
   asked by the daemon against the ESP, and across two boots by the acceptance
   test.
b. **Build the unit as a marker**: on a machine with a pool it runs once and
   records it there; first-boot work to come orders itself before it.
c. **Leave the claim unbuilt** until some first-boot work needs a marker.

**My recommendation: a.** Work that asks whether its own result is there is
the sturdier design, and it is the one every piece of first-boot work already
has; a marker would be a second answer to a question nobody asks any more.

## Q-150 — Authenticated time: NTS, and whose servers

| Field | Content |
| --- | --- |
| **Date** | 2026-10-17 |
| **Area** | the `time` module, §12e's cut of it, every machine's clock |
| **Status** | open — the rest of the time cut is built without it |

Every atomos machine sets its clock from Debian's pool,
`2.debian.pool.ntp.org`, over plain NTP: anyone on the path between the
machine and the pool can tell it any time they like, and a machine whose
clock is wrong accepts expired certificates, refuses valid ones, and writes a
journal nobody can order. NTS (RFC 8915) authenticates the time with TLS, and
chrony on Debian 13 speaks it. The pool does not: an NTS server is a named
server, and the `time` module decided that choosing somebody's servers is not
this project's business — the distribution's pool, because nothing in the
configuration asked for a time source.

Servers with NTS and a public promise behind them: Germany's PTB
(`ptbtime1.ptb.de` to `ptbtime4.ptb.de`, the legal time of Germany), Sweden's
Netnod (`nts.netnod.se`), and Cloudflare (`time.cloudflare.com`).

a. **NTS by default, from PTB and Netnod**, two operators of national time in
   two countries — at least three sources, so that one that lies is outvoted
   — and a `time:` field to name others, NTS or not, for a network with its
   own clock.
b. **The pool, as now, and a `time:` field** to name servers, NTS among them,
   for whoever asks.
c. **The pool, as now**, and nothing to configure.

**My recommendation: a.** Time is what every certificate and every log on
the machine stands on; authenticated time from two national institutes is
the "secure by default" this project means, and a field for a network with
its own clock is what such a network needs anyway. The cost is a TLS
handshake per server at start and every few days.

## Q-151 — Validating DNSSEC on the machine that serves names

| Field | Content |
| --- | --- |
| **Date** | 2026-10-17 |
| **Area** | the `dnsmasq` module, §12e's cut of it |
| **Status** | open — the rest of the dnsmasq cut is built without it |

A machine that serves a network forwards its clients' questions to the
resolvers in `dns.upstream`, over plain UDP. Quad9 and its like validate
DNSSEC themselves and say so in their answer, but nothing checks the answer on
its way back: anyone on the path between this machine and its resolver can
change it. dnsmasq can validate DNSSEC itself (`dnssec`, with the root's trust
anchor Debian ships), so that a forged answer to a signed name is refused here,
for every client behind it. It needs the clock right, because signatures have
a validity period — and a machine with no battery-backed clock, or one far
off, starts up before its clock is set from the network, which it cannot do
without resolving the time servers' names.

a. **Validate**, with `dnssec-check-unsigned` off (a name that is not signed
   is answered as before), and with dnsmasq's `dnssec-no-timecheck` until the
   clock is set — it validates everything but the times, and is told to check
   those too once chrony has set the clock. Measured for what it costs a
   query.
b. **Validate, without the special case**: a machine whose clock is wrong at
   boot resolves nothing signed until somebody sets it.
c. **Do not validate**: trust the resolvers' own validation, and the path to
   them.

**My recommendation: a.** It protects every client of a served network
against a forged answer on the way from the resolver — the one place the
resolver's own validation cannot help — and the clock's special case is how
OpenWrt and others make it work on hardware without a clock.

## Q-152 — zbus 6 and the agent's synchronous D-Bus

| Field | Content |
| --- | --- |
| **Date** | 2026-10-17 |
| **Area** | `atomos-agent`, CONTRIBUTING §15.8, `deny.toml` |
| **Status** | open — the three advisories are an exception in `deny.toml`, naming this question |

The agent answers NetworkManager's requests for secrets over D-Bus through
`zbus` 5, under the eighth exception of §15, which grants it *because* zbus's
blocking API keeps the agent's own code synchronous: the async part runs
inside the library, on an executor of its own. On 2026-10-17 RustSec marked
three of zbus 5's parts unmaintained (RUSTSEC-2026-0370 to 0372): zbus 6 took
them in. zbus 6 has no blocking API any more: a program without an async
runtime of its own drives it with `zbus::block_on`, which means `async` code
in the agent, and a new runtime crate, `zruntime`, beside it. zbus 5 still
gets fixes upstream.

a. **Stay on zbus 5** while it is fixed, the advisories excepted as they are
   now; move when 5 stops being fixed, or when the exception is rewritten.
b. **Move to zbus 6**, and §15.8 says instead: zbus and its runtime, driven
   by `zbus::block_on` from one function of the agent, with no `async`
   anywhere else in it — checked by the `contract` stage.
c. **Our own D-Bus client** for the one peer and the one interface the agent
   speaks: the secret agent's three methods over a Unix socket, without zbus.

**My recommendation: b.** It is where zbus goes; one `block_on` at the edge of
one function keeps what §15.8 is for — the agent's code synchronous and
auditable — and the check can hold it to exactly that. c is the smallest
dependency, but D-Bus's wire format and authentication are a parser and a
handshake of our own to get right and to fuzz, for one peer.

## Q-153 — What Chromium 155 still sends to Google from a kiosk

| Field | Content |
| --- | --- |
| **Date** | 2026-10-17 |
| **Area** | the `kiosk` module, §12e's cut of it |
| **Status** | open — the rest of the kiosk cut is built without it |

Measurement 0042: with `--disable-background-networking`,
`--disable-component-update`, the cut's switch and every policy that bears on
it, a kiosk on Chromium 155 still reaches three of Google's services as it
starts, and keeps one connection open: `accounts.google.com` (the list of
signed-in accounts, asked by a metrics recorder), `update.googleapis.com` (the
check for the on-device model's component, registered at every start) and
Google's messaging service (`android.clients.google.com`, and
`mtalk.google.com` on port 5228, held open for news about a user's cloud
policy). The Playwright project, which drives the same Chromium, found no
switch and no policy for any of the three, and proposed fixes upstream. A
kiosk sends nothing of its page to them, but every one tells Google, and the
network, that a Chromium runs here, and the messaging connection never closes.

a. **Point Chromium's own endpoints for them nowhere**, with the switches that
   set them: `--gaia-url`, `--gcm-checkin-url`, `--gcm-registration-url`,
   `--gcm-mcs-endpoint`, and the component updater's `url-source`, each at the
   discard port on the loopback. They move Chromium's own services and not
   what a page loads — a page that uses Google's sign-in still reaches it —
   but they are switches for Chromium's tests, with no promise kept between
   versions; measured again with each Chromium Debian ships.
b. **Refuse the names in Chromium's own resolver**: `--host-resolver-rules`
   maps the three to nothing, except where the page or `allow` names one. A
   page that loads a script from one of them without going there — Google's
   sign-in library comes from `accounts.google.com` — loses it.
c. **Wait for Chromium**: the kiosk's page says what is sent, the measurement
   is repeated with each Chromium Debian ships (§12e's regular check), and the
   fixes are taken when they land.

**My recommendation: a, with c's measurement.** It is the one that leaves a
kiosk's network showing its page's origins and nothing else, which is what
Q-113 means a kiosk to be, without taking anything from a page; the switches
have kept their names for years, and the regular measurement is what notices
when one stops working.

## Q-154 — The kiosk's processes run outside its unit's cgroup

| Field | Content |
| --- | --- |
| **Date** | 2026-10-17 |
| **Area** | the `kiosk` module, `systemd-unit`'s session, §12 |
| **Status** | open — the pages say what holds and what does not |

Measurement 0042: Weston and Chromium do not run in `atomos-kiosk.service`'s
cgroup but in `session-c1.scope`, which logind makes for the session the unit
opens: `pam_systemd` moves the process there (`pam_systemd(8)`, systemd 257).
Everything systemd enforces when it starts a process — namespaces, the system
call filter, capabilities, `NoNewPrivileges`, the read-only file system — the
browser inherits wherever its cgroup is. What systemd enforces through the
unit's cgroup does not reach it, and of the kiosk unit's that is the device
policy: `DeviceAllow=/dev/tty1 rw` closes it on the unit, and nothing closes
it on the scope or the account's slice. The kiosk's processes may open every
device node their account may — `/dev/dri/card0`, which logind gives the
seat's session, and a camera or a sound card would be the same. Chromium's own
policy refuses a page the camera, the microphone and every device chooser; a
browser that a page has taken over is held only by the namespace and the
system call filter. A kiosk that runs as root and drives hardware has the same
gap, and the device policy as written would take its hardware away if it did
reach it.

a. **The account's slice carries the device policy**: a drop-in for
   `user-<uid>.slice`, with the uid the account got in the image, granting
   what the unit grants. Not for a kiosk that runs as root: root's slice holds
   every root session.
b. **The devices in the unit's namespace**: `PrivateDevices=yes`, with the
   console, `/dev/dri` and `/dev/input` bound in — Weston's seat library needs
   the nodes there to ask logind for them by number, and logind opens them —
   which every process inherits whatever cgroup it is moved to. A camera, a
   sound card, a USB device or a `hidraw` node is then not there to open. A
   kiosk that runs as root keeps every device, as it does now, and its page
   says so.
c. **No logind session**: the seat through `seatd` rather than logind, so that
   nothing moves the processes. A redesign of the session (Q-109).

**My recommendation: b.** It holds where the processes are, for every process
the unit starts, and needs nothing the build does not know; a, which keeps the
cgroup's policy, has to know a number the image decides and cannot cover
root. Either comes with a claim that asks the running machine where the
kiosk's processes are and what they can open, rather than what the unit says.

## Q-155 — A fast path for forwarded connections

| Field | Content |
| --- | --- |
| **Date** | 2026-10-17 |
| **Area** | the `firewall` module, §12e's cut of it |
| **Status** | open — the rest of the firewall cut is built without it |

Every packet a router forwards goes through routing, connection tracking and
the forward chain, every limit in it included. nftables' flowtable moves a
connection, once established, to a fast path at the ingress hook that skips
all of that. Measurement 0043 found two things against doing it the simple
way. A flowtable names its devices, and Linux 6.12 refuses
one on a device that does not exist yet — and with it the whole ruleset: one
boot of the measurement's router loaded it, another did not, and a VLAN, a
bond or a PPPoE session, which NetworkManager makes later, never would. And a
connection in the fast path no longer passes the forward chain, so the
limits of a route, a group or a client stop counting it. What it would save
the measurement could not show: on its virtual hardware 3.2 Gbit/s across the
router took a tenth of its processors, and the bottleneck was the wire.

a. **A fast path for what no limit applies to, kept apart from the
   ruleset**: a second table, loaded by a unit of its own once NetworkManager
   has brought the networks up, naming the devices they have; only between
   two networks no rate anywhere touches. If it fails to load, the router is
   as fast as it is now and as safe.
b. **No fast path**: every packet through the forward chain, as now.
c. **The card's own offload as well**, where a card can do it (`flags
   offload`) — after a, on hardware that has it.

**My recommendation: b now, and a once it is measured on hardware where
forwarding is the bottleneck** — a small router on a gigabit line, with
small packets. The ruleset that keeps the machine safe must never depend on
what appears later, and a speed nobody has measured is not worth a second
table to keep in step with the first.

## Q-156 — How many connections one client may have forwarded

| Field | Content |
| --- | --- |
| **Date** | 2026-10-17 |
| **Area** | the `firewall` module, §12 (every rate limit on by default) |
| **Status** | open |

Every connection a router forwards takes an entry in its connection-tracking
table, which the kernel sizes from memory: 65,536 on the measurement's 2 GiB
router (0043). The table is one for every client of every network. One
client opening connections as fast as it can — an infected laptop on the
guests' network, a peer-to-peer program — fills it, and from then on no new
connection is tracked anywhere: every network's new connections fail until
entries time out. What reaches the machine itself has a ceiling per client
(§12); what it forwards has only the rates the operator declared, which count
bytes or packets and not connections.

a. **A ceiling on the connections a client holds**: `ct count over N` per
   source address on every route, with N a share of the table — a sixteenth,
   say — so that no one client can take more than that.
b. **A ceiling on how fast a client opens them**: new forwarded connections
   per second per address, with a burst, as the openings into the machine
   have.
c. **Both**, each with a default nobody has to switch on and room for the
   operator to raise it for a group.
d. **Neither**: the table's size is the limit, and memory raises it.

**My recommendation: c**, with each number measured before it is chosen —
what an ordinary client holds and opens, and what fills the table — as the
openings' ceilings were. It is §12's own rule
applied to the one place it does not yet reach.

## Q-157 — How the prober stands for a provider the machine dials PPPoE to

| Field | Content |
| --- | --- |
| **Date** | 2026-10-18 |
| **Area** | the prober (Q-144), §3, §7 |
| **Status** | open — a PPPoE network's claims are reported as not asked until then |

The prober now stands on every kind of network but one: a network the machine
reaches over a PPPoE session. To stand for the provider there it has to answer
PPPoE's discovery and run the session — Ethernet frames of types the kernel
hands to no ordinary socket — and then carry the session's IP packets to the
world it stands for, the resolvers and the listeners on their addresses.
§7 has every simulator be our own Rust, and model the ugly cases: a session
that drops, and a different address when it comes back. The acceptance tests
have such a concentrator already, on the host side of a wire, through QEMU's
datagram sockets. In the prober it would need packet sockets and a TUN device,
which Rust's standard library does not offer; the test daemon uses the
standard library alone, and like every crate but `atomos-init` forbids
`unsafe` (§3).

a. **In the prober, through a dependency** that wraps the system calls —
   `nix`, for packet sockets and TUN — the daemon's first.
b. **In the prober, through a second exception to §3**: a system call module
   of the daemon's own with `unsafe`, as `atomos-init` has.
c. **On the host side of the wire**: the concentrator the acceptance tests
   have, moved into a crate both they and `atomos test` use, ends the session
   and hands its IP packets on over a second wire to the prober, which stands
   on it for the world as it does on any public network. No `unsafe` and no
   new dependency: it talks to QEMU's sockets. `atomos test` would carry it —
   a simulator in a program that ships, as the prober already is.
d. **Leave PPPoE networks unasked.**

**My recommendation: c.** One PPPoE simulator for the acceptance tests and for
`atomos test`, the one that already models the provider, made to model its
ugly cases once; §3 stays as it is, and the world past the session stays the
prober's, so a PPPoE gateway's routes, ports and resolvers are asked exactly
as an Ethernet gateway's are.

## Q-158 — What a generated WireGuard client configuration says

| Field | Content |
| --- | --- |
| **Date** | 2026-10-18 |
| **Area** | the `wireguard` block (Q-132), its `key: generate` peers |
| **Status** | open — the block, the server and the firewall are built without it; a peer's configuration file waits for it |

A peer whose key is `generate` is handed a configuration file by the build
(Q-132 3a): its private key, its address, the server's public key — and two
things Q-132 does not say.

**1. The endpoint**, where the peer sends its packets. The machine's public
address may be one it is handed (DHCP, PPPoE) and changes; the instance's one
`domain` names it if the operator points it there, which DynDNS (Q-135)
keeps current.

a. **The instance's `domain`**, and where there is none the public network's
   static address; a configuration with neither and a `key: generate` peer is
   refused, naming both.
b. **A field of its own**, `wireguard[].endpoint`, required with a
   `generate` peer.
c. **Leave it out** of the file, for the person to fill in.

**2. What the peer sends through the tunnel** (`AllowedIPs`). The peer is on
the network it joins, and that network's routes apply to it (Q-017); where
one of them leads to the public network, the peer *may* reach the internet
through the machine.

a. **The networks it may reach, and nothing else** — the network itself and
   every one a route from it leads to that is not public: the peer's own
   internet stays its own (split tunnel).
b. **Everything it may reach**, the internet included where a route leads
   there (full tunnel): every packet of the device through the office.
c. **A field**, per peer or per entry, choosing between the two.

**My recommendation: 1a and 2a.** The domain is the one name the instance has
for the outside, and what DynDNS keeps current; a static public address is the
one alternative that does not move. A split tunnel is what a person who joins
the office network expects, costs the office no bandwidth for their browsing,
and still lets the routes out apply to the peer when it sends through the
tunnel on purpose; a full tunnel, should someone want one, is a change to one
line of a file that is theirs.

## Q-159 — How the prober becomes a WireGuard peer

| Field | Content |
| --- | --- |
| **Date** | 2026-10-18 |
| **Area** | the prober (Q-144), the `wireguard` block (Q-132), step 6 of [its plan](planning/wireguard.md) |
| **Status** | open — the machine's side and its claims are built without it; the claims asked from outside wait for it |

What the machine says about an access is asked on the machine today: the
tunnel answers on its port, holds a key, lets each peer in from its own
address. Whether a peer **gets through** — a handshake from the public network,
then a connection through the tunnel to what the network's routes allow and
nothing else — can only be asked by a peer, from outside, which is the
prober's place. A peer is a private key whose public half the image holds, and
the image holds only public halves: the prober has to be given a private key
from somewhere.

a. **The file a `generate` peer is handed** (Q-158). `atomos test` is told
   where the configuration's keys are, and stands as each generated peer with
   the very file its person gets — so the file is proven as well as the
   machine. A peer whose key is written has no private half anywhere atomos
   is; its claims from outside are reported as not asked, saying why.
b. **A peer of the test build's own.** `atomos build --test` (Q-146) adds
   to every access one peer more, whose pair the harness makes, at an address
   it picks outside the pool and every declared one. Every test image is then
   asked, whatever its peers' keys; the image under test has a peer the
   production image does not.
c. **A key handed to the command**, `atomos test <image> --peer
   <network>/<name>=<private key file>`, for a peer whose key is written:
   somebody holding a device's private half lends it to the test.

**My recommendation: a, and c beside it.** The prober then asks exactly what a
person's device would do, with what a person is given, and nothing is added to
the image for the test. c covers the written keys for whoever wants them
asked, at no cost to anyone who does not. b tests every image without anybody
doing anything, which is its strength, but it puts a peer into the image under
test that the production image does not have — an access whose rules differ
by one entry from the one being vouched for.

## Q-160 — Whether a tunnel's peers reach each other

| Field | Content |
| --- | --- |
| **Date** | 2026-10-18 |
| **Area** | the `wireguard` block (Q-132), the firewall's forward chain (§11b) |
| **Status** | open — built as b until answered: nothing crosses from a tunnel back into it |

Hosts on one wire reach each other with nothing between them; the machine
never sees their traffic. Two peers of one access do not: every packet from one
to the other comes in over the tunnel and goes out over it again, through the
machine's forward chain — and that chain permits only what a route names, and
a route is between two networks. So today a peer reaches the machine, the
hosts on the wire it joins (beside a wire, the tunnel and the wire are let
through both ways, which is what joining a network means), and whatever the
network's routes allow; it does not reach another peer.

a. **Peers reach each other**, as clients of one network do (Q-017): the
   tunnel is let through to itself, for a network of the VPN's own and for one
   beside a wire.
b. **They do not** — a road warrior's VPN, where each device reaches the
   office and nothing of its fellow devices — and a configuration that wants
   them to says so with a field.
c. **Beside a wire they do, in a network of its own they do not**: beside a
   wire every host reaches every other already, peers through the machine
   included; a network of the VPN's own is the separate one.

**My recommendation: c.** Beside a wire, a peer already reaches the wire's
hosts and they reach it; keeping two peers apart there protects nothing a
host on the wire is not already exposed to, and surprises whoever expects the
network they joined. A network of the VPN's own is what somebody declares when
they want the devices kept to themselves — the laptops of the road, each
reaching the office — and there the stricter answer is the one that does not
have to be asked for.

## Q-161 — What a service's `reachable_from` means once the reverse proxy exists

| Field | Content |
| --- | --- |
| **Date** | 2026-10-18 |
| **Area** | `services` (Q-133, master prompt §13), the firewall's openings |
| **Status** | open — the reverse proxy waits for it; the internal CA (Q-134) does not |

Two places say two things. The master prompt (§13) and the schema's page say
a thing reachable from a network is reached **through the reverse proxy**, and
never gets an open port of its own unless the configuration says so
additionally. The code, built before there was a proxy, does what the services
page says: `port` is "the TCP port it listens on, for the firewall to open",
and the firewall opens it on each network in `reachable_from` — the
acceptance tests ask exactly that (`services:reachable/<name>/from/<network>`
on the port itself).

Once Caddy is there (Q-133), one of them has to give way, and the proxy cannot
carry everything: Debian's Caddy proxies HTTP, and a service speaking anything
else — MQTT, a database's own protocol, a game server over UDP — cannot be put
behind it.

a. **Through the proxy by default, a port by saying so.** A service with
   `port` and `reachable_from` is `<name>.<domain>` on 443 from those
   networks, Caddy forwarding to the port on this machine, and the port itself
   opened to no network. A service that is not HTTP says `proxied: false` and keeps
   today's behaviour — its port, from those networks.
b. **A port by default, through the proxy by saying so**: today's behaviour
   stays, and `proxied: true` puts a service behind Caddy.
c. **By protocol**: `protocol: http` (proxied) or `protocol: tcp` (its port),
   required with `port`, no default.

Either way the instance needs its `domain` for a proxied service, and a
configuration with a proxied service and no `domain` is refused, naming both.

**My recommendation: a.** It is what §13 and the schema promise — "there is
no second way to accidentally open a port" — and what most services are: a
web interface, an exporter, an API. The service's own port is then reached
by Caddy alone, and the service gets TLS, rate limits, size limits and
timeouts from Caddy without saying anything, and is named rather than
numbered. The non-HTTP service is the
exception, and the exception is the one that says so.

## Q-162 — How long the internal CA's certificates live, and how one is renewed

| Field | Content |
| --- | --- |
| **Date** | 2026-10-18 |
| **Area** | the internal CA (Q-134), `atomos vault ca` |
| **Status** | open — the CA is built with b's lifetimes until answered; renewing is not built |

Q-134 settled the shape: a root whose key never leaves the keys directory, a
server intermediate whose key is in the vault and handed to Caddy, a client
intermediate whose key signs each person's certificate at build time. It did
not settle how long each lives. Caddy's own local CA, for comparison, makes a
root for 3600 days and an intermediate for 7, renewing the intermediate itself
with the root's key (`modules/caddypki/ca.go` at v2.6.2) — which atomos does
not give it: the root's key is offline, so an intermediate that expires is
renewed by the operator, with the keys directory, and a new image.

The server intermediate's key is the one on the machine. Whoever takes it can
issue certificates for the instance's names — the CA restricts the
intermediate to the instance's domain (name constraints), so for nothing else
— until it expires: there is no revocation list anybody would check.

a. **Ten years each** (3600 days, as Caddy's root): nothing to renew within a
   machine's life; a key taken from the machine is good for the rest of it.
b. **The root ten years, each intermediate one**, renewed by `atomos vault ca
   <configuration> --renew` from the root's key, with a claim on the machine
   that fails sixty days before the server intermediate expires — loud, and
   early enough for a planned update.
c. **The root ten years, intermediates two years**, as b otherwise.

**My recommendation: b.** A year bounds what a key taken from a machine is
worth after the machine is cleaned up, and renewing once a year beside an
update is a routine an operator can keep; the claim makes forgetting it a
failed test long before it is a failed handshake. The client intermediate
signs only at build time, from the keys directory, and could live as long as
the root — kept equal to the server's here so that one renewal does both.

## Q-163 — How the Secure Boot keys are made

| Field | Content |
| --- | --- |
| **Date** | 2026-10-18 |
| **Area** | `atomos keys secure-boot` (Q-137), §4 |
| **Status** | open — the build signs with a db key it is given; making the keys waits for it |

Firmware verifies what it boots against X.509 certificates in its db, and
what every firmware takes is RSA — 2048 bits, the size the UEFI specification
asks every implementation to support; elliptic curves are optional there, and
many machines' firmware refuses them. The build signs with `ring`, which signs
with an RSA key it is handed but makes none. So whatever makes PK, KEK and db
is new:

a. **`aws-lc-rs`** as `rcgen`'s backend for these three: AWS's fork of
   BoringSSL, a C library built with its own CMake — rejected for X25519 in
   decision 0035 as a second build system for one function, and the same here.
b. **RustCrypto's `rsa`**, pure Rust, for making the keys alone, the signing
   staying `ring`'s. It carries an advisory (RUSTSEC-2023-0071, the Marvin
   attack: a timing side channel in its decryption) with no patched release as
   of 2026-09-12; making a key is not what it is about, and nothing would
   decrypt or sign with the crate — so `deny.toml` would carry a reasoned
   exception, as it does for zbus (Q-152).
c. **The operator's own**: `atomos keys secure-boot --import <directory>` takes
   keys made with OpenSSL, the command printed beside it, and atomos makes
   none.

**My recommendation: b**, with the exception written down. The keys are made
once, on the operator's machine, and no attacker times that; c moves the most
consequential keys of the machine into a hand-run step that atomos cannot
check was done well.

## Q-164 — What a build does without Secure Boot keys

| Field | Content |
| --- | --- |
| **Date** | 2026-10-18 |
| **Area** | the build's UKI (Q-137) |
| **Status** | open — built as a until answered |

Q-137 says the build signs every UKI with the db key. Until the operator has
made the keys, there is none.

a. **The build signs when the keys directory holds the db key**, and otherwise
   writes the UKI unsigned, saying so in its summary; the installer will not
   turn Secure Boot on for an unsigned image.
b. **Every build needs the keys**, and stops without them, naming
   `atomos keys secure-boot`.
c. **The build makes them** on its first run, as it makes the keys of
   `keys: generate` (decision 0013).

**My recommendation: a.** A virtual machine and a network-booted machine
mostly run without Secure Boot, and a first try of atomos should not begin with
key ceremony; the summary says which it is, every time. The installer is where
"this machine boots only what I signed" becomes true, and where its absence
has to stop something.

## Q-165 — What answers the power button on a machine without D-Bus

| Field | Content |
| --- | --- |
| **Date** | 2026-10-18 |
| **Area** | every image; the `vm` target above all |
| **Status** | open — found by the Secure Boot acceptance test; nothing changed until answered |

The kernel turns the ACPI power button into an input event, and on a systemd
machine `systemd-logind` is what acts on it, with `HandlePowerKey=poweroff`.
logind runs only where there is a D-Bus: its unit's conditions skip it
otherwise ("no trigger condition checks were met", on a booted image). A
machine with a network has D-Bus — NetworkManager brings it — and powers off
when its button is pressed. **A machine with nothing on it does not**: a
hypervisor's "shut down" (libvirt's, Proxmox's, QEMU's `system_powerdown`)
presses the button, and the machine goes on running until it is switched off
hard, journal unflushed.

a. **D-Bus on every image** — Debian's `dbus`, so that logind runs and the
   button is answered as on any Debian machine: a system bus and its daemon on
   machines that need nothing else of it.
b. **A unit of atomos's own** that waits for the power button's key on its
   input device and starts `poweroff.target`: no bus, a few lines of Rust
   beside `atomos-agent`, and one more thing of ours where Debian has one.
c. **Nothing**: a machine without a network is rare, and a hypervisor can stop
   one hard.

**My recommendation: a.** It is the one way Debian answers the button, already
on every machine with a network; one more daemon, confined like every other
(§12), is cheaper than our own reader of input events, and a machine that
ignores its hypervisor's shutdown is one whose journal is lost on every
update of the host.

## Q-166 — What atomos does where a framework does not fully work under Bun

| Field | Content |
| --- | --- |
| **Date** | 2026-10-18 |
| **Area** | `web_apps` (Q-140), [the research](web-apps/bun.md) |
| **Status** | open — `web_apps` is not built; this decides what its adapters do |

The research built and ran the seven frameworks' starters under Bun 1.4.3,
offline. Three things do not work under Bun that work under Node:

**1. Angular's SSR build** stops at route extraction (`Cannot find package
'memory:'`); what it builds runs under Bun.

a. **Build Angular SSR with Node**, fetched and checked as Bun is, at build
   time only — Debian's nodejs (20) is older than Angular 22 takes — and run
   it with Bun.
b. **Angular static only** until Angular or Bun fixes it: `ng build` without
   SSR builds under Bun, and an SSR configuration is refused, naming this.

**2. Vue's type-check** (`vue-tsc`) fails under Bun; Vue's build does not.

a. **Build only** — `vite build`, as the starter's `build-only` script does —
   type-checking being the developer's, before the commit.
b. **Type-check with Node**, as in 1a.

**3. SvelteKit's server cannot listen on a Unix socket under Bun**; Nuxt's can,
Next.js and Angular have no socket at all.

a. **Every app on TCP, on the loopback**, a port of its own the firewall opens
   to nothing (§12): one way for all seven, the way every one of them runs.
b. **A socket where the framework and Bun allow it**, TCP elsewhere.

**My recommendation: 1b, 2a, 3a.** A second JavaScript runtime in the build for
one framework's one mode is a second runtime to fetch, pin, audit and keep
working; static Angular is served by Caddy alone. A type-check proves nothing
about the built app that the build does not. And one way for every app to be
reached is one way to get right — the loopback is closed to every network by
the firewall's default, and a socket would be a difference between frameworks
the operator never asked for.

## Q-167 — A web app whose build fetches from the internet

| Field | Content |
| --- | --- |
| **Date** | 2026-10-18 |
| **Area** | `web_apps` (Q-140 2a), the build sandbox |
| **Status** | open |

Q-140 2a: atomos fetches an app's packages, checked against its lock file, and
the framework's build runs with no network. The Next.js starter — what
`create-next-app` makes by default — uses `next/font/google`, which fetches its
fonts from `fonts.googleapis.com` during the build, and fails offline.

a. **Refused, saying so**: an app whose build reaches the internet does not
   build, the message names what it fetched and the way out the framework
   documents (`next/font/local`, the font files in the app).
b. **An exception for fonts**: the build may reach `fonts.googleapis.com` and
   `fonts.gstatic.com`, and what it fetched is recorded in the build's record.
c. **atomos fetches them** before the build, as it fetches packages, and hands
   them to it.

**My recommendation: a.** A build that fetches is one whose result depends on
what a server answered that day (§13), and Google's font service learns of every
build; the framework's own message names the fix, and the fix is two files in
the app. c makes atomos follow one framework's font loader, which changes with
each release.

## Q-168 — Where atomos's trust in Bun's signing key comes from

| Field | Content |
| --- | --- |
| **Date** | 2026-10-18 |
| **Area** | `web_apps` (Q-140: Bun "fetched and checked against the project's signed checksums") |
| **Status** | open |

Bun's releases carry `SHASUMS256.txt.asc`, signed with the key `F3DC C08A
8572 C074 9B3E 1888 8EAB 4D40 A7B2 2B59` ("Robobun <robobun@oven.sh>").
keys.openpgp.org serves that key for that address, which it verified by mail;
Bun's installation page names no key at all.

a. **The fingerprint pinned in atomos**, recorded in a decision with how it was
   found, and changed only by a commit that says why — a key change upstream
   then stops builds until somebody looks.
b. **Fetched each time** from keys.openpgp.org by the address: whoever
   controls the mailbox controls the key.
c. **The hash of each Bun release pinned** in the lock file, the signature
   checked once, when the release is first taken.

**My recommendation: a, with c beside it as Q-140 already has** — the lock
file pins the release (§13); the pinned fingerprint is what a new release is
checked against before it is pinned.

## Q-169 — Whom a test image trusts for the HTTPS the prober answers

| Field | Content |
| --- | --- |
| **Date** | 2026-10-18 |
| **Area** | The prober (Q-144) standing for the world; DynDNS (Q-135) over dyndns2 and `address_from` |
| **Status** | open |

`atomos-dyndns` asks its provider and `address_from` over HTTPS, checked
against the machine's own trust store — Debian's `ca-certificates`, with no
exception and no switch (decision 0038). In the acceptance tests the prober is
the world on the public network, and no CA in that store will sign a
certificate the prober can present for `dyndns.example.net`. RFC 2136 has no
such problem: TSIG is the only trust it needs.

a. **A CA of the test's own in the test image's trust store**: the test
   fitting, which already adds the daemon and the serial console, appends one
   certificate to `/etc/ssl/certs/ca-certificates.crt` — a CA made for the run
   — and the prober's HTTPS answers with certificates it signs. Every later
   service that reaches the world over HTTPS (the reverse proxy's ACME, Q-161)
   is asked the same way. The test image then trusts one CA more than the
   image that ships, and says so in its report.
b. **`SSL_CERT_FILE` in the unit of a test image**, pointing at a bundle with
   the test's CA beside Debian's: the trust store stays as it ships, the unit
   under test does not.
c. **Neither**: dyndns2 and `address_from` are held to the in-process tests
   (a server on the loopback, plain HTTP) and to nothing booted; the prober
   asks RFC 2136 alone, and a dyndns2 claim fails as `not asked:`.

**My recommendation: a** — the unit, the program and the store are the ones
that ship; what differs is one certificate in a file the fitting already
writes beside, and the same answer serves every HTTPS client after this one.
An image tested without the fitting (`atomos test` on a shipped image) answers
these claims `not asked:` and says why.

## Q-170 — Whether the prober holds the provider's secret

| Field | Content |
| --- | --- |
| **Date** | 2026-10-18 |
| **Area** | The prober (Q-144) as the DynDNS provider; the vault (§12, decision 0033) |
| **Status** | open |

Standing for the provider, the prober believes an update the way the provider
does: the dyndns2 account's password, or the TSIG key the update is signed
with — both entries of the vault. The build never writes a secret outside the
vault, and the test image carries none the shipped one does not.

a. **Handed to the prober by the harness**: the acceptance test — and
   `atomos test`, where it is given the vault and its passphrase — reads the
   entry and hands it to the prober through QEMU's firmware configuration
   device, beside the claims and the world; never into either image. Without
   them, the claim is answered from what arrives alone and says that the
   signature was not checked.
b. **Never held**: the prober checks that an update for the domain arrived
   with the machine's public address, and not its signature or password; the
   signing is held to `nsupdate` in the program's own tests (decision 0038).

**My recommendation: a** — a provider that took any update would pass a
machine signing with the wrong key, which is the one failure a booted test
should find; the secret goes from the harness to the prober and nowhere else.

## Q-171 — What the `postgres` block says

| Field | Content |
| --- | --- |
| **Date** | 2026-10-18 |
| **Area** | PostgreSQL (Q-141, master prompt §20); [the plan](planning/postgresql.md) |
| **Status** | open |

Q-141 took `version` out of the planned `postgres: version, databases`. What a
database is, and who reaches it, is not said yet. Debian makes a cluster's
access `peer` over the socket — the operating system's account is the role,
and no password exists — and `scram-sha-256` over TCP, which is not offered
until network access is built.

a. **A database belongs to a service, by name**; the service's account is
   its role, over the socket, by `peer`:

   ```yaml
   postgres:
     subvolume: postgres          # where the cluster is kept, as a service's is
     databases:
       - name: intranet
         owner: intranet          # a service under `services` (later `web_apps`)
   ```

   The owning service is given local sockets even where it is `isolated`,
   and nothing else reaches the database. No secret anywhere.
b. **Roles of their own, with passwords from the vault** (`scram-sha-256` over
   the socket): `roles: [{name, password: vault:…}]` and `databases: [{name,
   owner: <role>}]`; any program that knows a password connects.
c. **Both**: a service by name, or a role with a password for a program that
   is not a service atomos runs.

**My recommendation: a** — the account systemd runs the service as is already
its identity, `peer` is how Debian makes a cluster, and a password that does
not exist cannot leak; b can be added later beside it without changing a.

## Q-172 — PostgreSQL on a machine without a pool

| Field | Content |
| --- | --- |
| **Date** | 2026-10-18 |
| **Area** | PostgreSQL (Q-141); stateless machines (Q-114) |
| **Status** | open |

A machine without a pool keeps nothing between boots (Q-114); its root file
system is the image in memory.

a. **Refused**: a `postgres` block needs a pool to keep its cluster on, and
   the check says so — a database that is gone at every boot is not what the
   block says.
b. **In memory, said so**: the cluster is made at every boot and lost at every
   stop, and the build's summary says it, as it says a journal kept in
   memory.

**My recommendation: a** — the one use of b, a scratch database for tests,
is a service of the test's own rather than a machine's database.

## Q-173 — How an addition takes effect on the running machine

| Field | Content |
| --- | --- |
| **Date** | 2026-10-18 |
| **Area** | The socket (Q-143, master prompt §28); [the plan](planning/the-socket.md) |
| **Status** | open |

Q-143 has the agent keep what is added and stop at boot over a clash. A peer
reaches NetworkManager over D-Bus, which the agent already speaks. A client
reaches the firewall's set and, bound to its hardware, dnsmasq's
reservations — neither of which the agent can touch today: it holds no
capability and opens local sockets alone (0.9).

a. **Files the services read, and systemd asked to reload them.** The
   ruleset includes `/run/atomos-agent/firewall/*.nft` — nothing there at
   early boot, which nft takes as no error — and dnsmasq reads
   `/run/atomos-agent/hosts/` as files appear. The agent writes them, asks
   systemd over D-Bus to reload `nftables.service`, and gains no capability;
   at boot it writes them before NetworkManager starts, as it opens the vault
   before. A reload replaces the ruleset as one transaction; established
   connections stay.
b. **The agent changes the running state itself**: the set's element over
   netlink, which needs `CAP_NET_ADMIN` and netlink sockets in its unit —
   faster than a reload, and the one root process that holds the keys gains
   the network's rights.
c. **A daemon of its own** with those rights, the agent keeping only the
   record and the clash at boot.

**My recommendation: a** — the agent stays without a capability, the ruleset
stays one file nft checks as a whole, and what is added is in a file anybody
can read on the machine.

## Q-174 — What an addition says

| Field | Content |
| --- | --- |
| **Date** | 2026-10-18 |
| **Area** | The socket (Q-143); WireGuard (Q-132); firewall groups |
| **Status** | open |

The YAML's own entries say more than an addition needs to.

a. **The YAML's fields, less the limits**: a peer is its access's network, a
   name, the account it is for, its address and its public key; a client is
   its group, its address and, where it is bound, its hardware. A rate stays
   the YAML's. An addition can be taken back over the socket; a declared
   entry never.
b. **The same, with rates.**
c. **The same as a, and nothing taken back** until the machine's YAML is
   rebuilt with the export folded in.

**My recommendation: a** — a limit is a decision about the network that
belongs where the rest of them are reviewed; taking back what was added by
mistake is the other half of adding it.

## Q-175 — Whose Podman runs a container

| Field | Content |
| --- | --- |
| **Date** | 2026-10-18 |
| **Area** | Containers (Q-142, master prompt §16); [the plan](planning/containers.md); §12 |
| **Status** | open |

The unit module has no `root` (§12), and a container's processes are
somebody's on the machine.

a. **Root's Podman, each container in a user namespace of its own**
   (Quadlet's `UserNS=auto`): the unit is a system unit like any other, the
   container's root is an unprivileged id range nobody else has, and a
   published port is the host's as a service's is.
b. **An account per container, and its own Podman (rootless)**: no root
   anywhere in the container's chain, networking through pasta in user mode,
   the account's systemd instance running the unit.
c. **Root's Podman, containers sharing root's id range.**

**My recommendation: a** — the isolation of b without a user session per
container on a machine nobody logs in to, and a unit the baseline and the
claims reach as they reach every other; c is what a gives up nothing for.

## Q-176 — A container's network and the one ruleset

| Field | Content |
| --- | --- |
| **Date** | 2026-10-18 |
| **Area** | Containers (master prompt §16); the firewall (one ruleset, one writer) |
| **Status** | open |

Podman's netavark writes nftables tables of its own for a bridge network: the
forwarding, the masquerade and every published port. atomos's ruleset is one
file with one writer, checked by `nft` as a whole. `containers.conf(5)`
offers `firewall_driver = "none"`: netavark then writes no rule at all.

a. **netavark without a firewall, atomos's ruleset with the rules**: the
   pod's network, its way out and each published port written beside every
   other rule, named as every other limit is, from `reachable_from`; one
   writer stays one.
b. **netavark's own table beside atomos's**: what Podman does by default —
   two writers, and a rule nobody reviewed opening a port.
c. **pasta, in user mode**: no kernel rule at all; a published port is a
   socket of pasta's, which the input chain opens on the named networks as it
   opens a service's — slower than the kernel's bridge.

**My recommendation: a** — the firewall is the one place what reaches the
machine is decided, and a published port is a forwarding the ruleset already
knows how to write and limit (`forwards-port`, the prober's).

## Q-177 — How a layer that takes files away is kept in the store

| Field | Content |
| --- | --- |
| **Date** | 2026-10-18 |
| **Area** | Containers (Q-142); [the plan](planning/containers.md); the squashfs writer ([decision 0005](decisions/0005-own-squashfs-writer.md)) |
| **Status** | open |

A layer takes away what a layer under it has with a whiteout. Podman's store
keeps each layer as a directory overlayfs stacks at run time, and overlayfs
reads a whiteout as a character device numbered 0:0 in the upper directory.
The image tree and the squashfs writer hold no device at all: the rootless
sandbox could not have made one, so an image holding one would describe
something the build never saw (decision 0005).

a. **One layer per image**: the image's layers folded into one tree, as the
   base image is folded today — no whiteout is left to keep. Nothing is shared
   between two images built on the same base; the store's one layer is
   atomos's own, its digest the folded tree's.
b. **A layer per layer, whiteouts as the devices overlayfs reads**: the tree
   and the squashfs writer learn one kind of device, a whiteout, as decision
   0005's one exception; layers two images share are stored once.

**Measured** (Podman 5.4.2): `redis:7-alpine`, seven layers, folded into one
and written into a store by hand — `layers.json` with the one layer's id,
digest and size, its `diff` and short link, the image's configuration and
manifests as Podman wrote them, still listing the seven — is listed read-only
by another root and runs (`redis-server --version`). Podman needs neither the
layer's tar-split nor its work directories to run it.

**My recommendation: a** — it runs, it changes nothing decided, and a
machine with containers enough on one base for b to matter says so in the
summary's line of what the images cost.
