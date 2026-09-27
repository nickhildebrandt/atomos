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
| Q-020 | Unprivileged is possible, [measured](measurements/0003-unprivileged-boot-harness.md). virtio-serial reaches the guest; an unreachable `/dev/kvm` is an honest skip |
| Q-021 | Two images from one build and one source: the shipped one and a test image identical but for the test fitting. The drift is accepted and kept minimal |
| Q-022 | The test stages follow the level hierarchy — `mechanism` for L1–L2, `effect` for L3–L4 — not cargo's target kinds. §10 |
| Q-023 | ACLs are never used. The packer keeps refusing and never drops anything quietly; the journal case is solved on the target system so that no ACL arises in the first place |
| Q-024 | 128 KiB, from the principle: compressed once, decompressed countless times, so reading wins. [Measured](measurements/0005-block-size.md): it costs 5.7 % of the image and buys half the decompression per random read |
| Q-025 | Measure against `mksquashfs`, baseline 7.0 s and 1.07 GiB, with the writer deliberately built to exploit caching and layer structure. If it loses and nothing is left to win, a conscious §3 exception for build time only |
| Q-026 | `atomos-testkit` owns every acceptance test and may depend on what it boots. §5 |
| Q-027 | All three confirmed: `execv` as a handover, a multi-line `SAFETY` block, `unsafe_code` at each crate root |
| Q-028 | Measured: [0004](measurements/0004-squashfs-writer-against-mksquashfs.md) against `mksquashfs` and [0005](measurements/0005-block-size.md) for the block size. What is left is the package step's own numbers, which the apt module unblocks |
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
| Q-059 | The settings become an input to the expectation set, so the name claim exists exactly when the name does. That brings `atomos build --settings` with it and opens the door for the installer's binding claims. A build with no settings file produces a machine with no `/etc/hostname` — `localhost` until the first boot — and no name claim |
| Q-060 | `atomos-settings` gets both: the declarations as a second file and the pure function that turns declarations plus bindings into keyfiles. It still depends on nothing, which is the consistent continuation of Q-054. The oracle stays `nmcli --offline connection modify` |
| Q-062 | Answered: a command that fills a variable runs **on the build machine**, never on the target, with every §15.7 condition but the sandbox — explicit argv, no shell, no `PATH` lookup, a fixed environment, the working directory overridable by the configuration, and the command in the build log. Variables live in the **central schema** as a top-level block and may be used anywhere in the file; the template module is one consumer of them. And the principle that follows: everything is resolved once at the start, then only executed — §14b, §15.7 |
| Q-063 | Answered: the data partition is **both** — buildable with or without, stateless and minimal when without, and several data partitions where asked for, with the disk size following from them rather than from a number in the tool. The kernel modules **all stay**: no module optimisation, no `depmod`, and no new class of boot failure for thirty megabytes — §12c |
| Q-064 | Module loading is **no longer locked**: hot-plug has to work, and a device that silently does nothing is not acceptable. Replaced by signed modules only (`lockdown=integrity`, `module.sig_enforce=1`) and a blocklist — protocols beyond TCP/UDP/ICMP, FireWire, the old filesystems, `vivid`; `squashfs` and Thunderbolt stay. Documented loudly as a guarantee given up — §12 |
| Q-065 | nouveau stays the open default; the hard block on `nvidia-driver` is gone, and NVIDIA's own driver from official Debian is to be offered as a deliberate choice — what stands in the way is Q-072 |
| Q-066 | The video path as built, the four diagnostics stay, and **no hard binding to the X server**: the display server is the operator's decision — §12c. The Xorg video drivers went with it, because they depend on the X server |
| Q-067 | The regulatory domain is derived from timezone and locale, with `system.country` as the optional override; the claim is what the kernel answers; the wifi backend stays as it is — [the schema](schema/README.md) |
| Q-068 | Both microcode packages on every image, loaded early from the UKI, with a claim reading the revision; `firmware-linux-nonfree` and `firmware-misc-nonfree` on every real machine and not on a VM; SOF stays with audio — §12c |
| Q-069 | The map with one of three keys and the phase in the engine stay; the name-only tag is overturned: the whole template language, values of any shape, arithmetic on detected numbers — [decision 0017](decisions/0017-the-whole-template-language.md) |
| Q-070 | One partition per pool in declaration order, the ESP a fixed size, the disk the sum, a size without a unit refused — and the sizes **at the level of the VM image**, not on the pool. The installer refuses disks that are too small — [the VM target](planning/the-vm-target.md), [the installer](planning/the-installer.md) |
| Q-071 | Derived: a VM with a data partition remembers its first boot, one without repeats it — and every derived decision is printed when a machine is built — §6a, §14a |
| Q-061 | The mount unit is enabled with a **short device timeout** — loud and fast — because a missing pool is a broken machine and should look like one; the acceptance test gets a named entry that falls away when the installer creates a pool. Mechanism as described: the pool's label is its name, `btrfs-progs` in the image, one mount unit per subvolume with a path escaper. And the precision that goes with it: only targets that *need* configuration fail visibly, while PXE and the VM target are deliberately unconfigured and boot through — §14a |

---

## Q-028 — Repacking an image that did not change

> The rest of this entry is measured.
> [0004](measurements/0004-squashfs-writer-against-mksquashfs.md) settled the
> writer against `mksquashfs`, [0005](measurements/0005-block-size.md) the
> block size, and [0006](measurements/0006-the-package-step.md) the package
> step and the sandbox boundary it runs behind.

| Field | Content |
| --- | --- |
| **Date** | 2026-09-24 |
| **Area** | `atomos-image::squashfs`; the cache; decision 0005's second advantage |
| **Status** | open — a measurement with a prerequisite, and the prerequisite is a writer that can be told what did not change |

Decision 0005 said the writer should be able to exploit what `mksquashfs`
cannot: **the cache and the layer structure**. One of the two is how a build
works now — registry to image without touching the disk
([decision 0010](decisions/0010-the-tree-is-data.md)). The other is not built:
the image is packed from scratch on every build, even when every step was a
cache hit and the tree is byte for byte what it was last time.

[Measurement 0006](measurements/0006-the-package-step.md) puts a number on what
that is worth: a warm build takes 2.3 seconds, of which about a second is
packing an image nothing changed.

**What it would take:** blocks are compressed independently, so a block whose
bytes did not change compresses to the same bytes — the compressed output could
be kept beside the step layer it came from and written straight through. What
makes it more than an afternoon is knowing *which* blocks did not change, which
means knowing where each file's blocks were, which is a second index over the
image.

**When:** not next — a second of a warm build is worth less than a boot path
that does not exist yet — but **planned rather than possible**. The owner has
said so explicitly: this gets built once the more fundamental pieces stand, and
it stays on the list until it does. It is not a "perhaps one day"; it is the
advantage decision 0005 asked for, deferred with a date-less but definite
commitment.

---

## Q-072 — NVIDIA's own driver, as a choice: three things stand in the way

| Field | Content |
| --- | --- |
| **Date** | 2026-09-28 |
| **Area** | `drivers`; §12 (signed modules); §12c (no X binding) |
| **Status** | open — nouveau is the default and works; the hard block is gone (Q-065); the proprietary driver is **not** built |

The owner wants NVIDIA's proprietary driver offered as a deliberate alternative,
from official Debian. Looking at what Debian actually ships for it (trixie,
`nvidia-driver` 550.163.01) turned up three things that each decide something:

**1. It is built on the machine, not shipped built.** `nvidia-driver` depends on
`nvidia-kernel-dkms` (or `nvidia-open-kernel-dkms`): the kernel module is compiled
by DKMS when the package is installed. Debian has no prebuilt, signed NVIDIA
module. In a build that means the sandbox needs `dkms`, the matching
`linux-headers-*` and a compiler inside the image while the package installs —
several hundred megabytes that either ship or have to be taken out again.

**2. A module built there does not load.** Every image boots with
`lockdown=integrity` and `module.sig_enforce=1` (§12, Q-064). Debian signs its own
modules with a key that exists only while Debian builds the kernel; a DKMS module
has to be signed with a key the **kernel trusts**, and on a machine booted
without shim the only such keys are the kernel's built-in ones and the UEFI
`db`. So the choice needs a signing key — generated by the build like
`keys: generate`, kept by the operator — **and** that key enrolled in the
machine's firmware (`db`), which is a step on each machine, with the firmware's
own setup mode or a vendor tool. The owner said a DKMS module would have to be
signed itself; this is what that means in practice.

**3. The metapackage binds to the X server.** `nvidia-driver` depends on
`xserver-xorg-video-nvidia`, which depends on the X server — exactly what §12c now
forbids a graphics category to bring. Installing the parts without the
metapackage (`nvidia-driver-libs`, `nvidia-kernel-dkms`, `nvidia-vdpau-driver`,
…) avoids it, and is a list this project then keeps in step with Debian's.

Three ways to go, for the owner:

1. **Build it**: a category `nvidia_graphics_proprietary` (or a field on
   `nvidia_graphics`), DKMS in the sandbox with headers and compiler taken out
   afterwards, a module-signing key generated and handed to the operator like SSH
   material, the enrolment documented as a per-machine step — and the component
   list instead of the metapackage.
2. **Build it, but only where the key is already trusted**: the same, refused by
   the check step unless the configuration names an enrolled key; nothing is
   generated.
3. **Not yet**: keep nouveau as the only NVIDIA driver until there is a
   first-boot or installer step that can enrol a key.

*Recommendation: 1*, with the enrolment as an installer step once the installer
exists — it is the only one that makes the choice real without weakening §12. It
is a sizeable piece (DKMS in the sandbox, key material, a new §15-like entry for
running a compiler at build time), which is why it is a question and not code.

---

## Q-073 — Parsing structured output from a command

| Field | Content |
| --- | --- |
| **Date** | 2026-09-28 |
| **Area** | `variables`; `atomos-template`; §4 |
| **Status** | open — splitting, trimming and number detection are built; structured parsing is not |

Q-069 asked for "string processing of command output, like parsing and
splitting". Splitting is MiniJinja's own (`split`, `lines`, `trim`, `int`,
`float`, `replace`), and a number printed by a command is detected as one. What is
**not** there is taking apart output that is itself structured — a command that
prints JSON, which is what most tools do when asked for machine-readable output
(`git`, `jq`, cloud CLIs).

Two ways, both small:

1. **A key on the variable**: `parse: yaml` beside `command` or `file`, and the
   output is read as YAML — which JSON is a subset of — with the parser this
   project already has (`serde-saphyr`). The value is then a table or a list like
   a literal one. No new dependency.
2. **A filter**: `{{ output | from_json }}`, in the template crate. It needs a
   JSON parser there (`serde_json`, or `minijinja-contrib`), which is a new
   dependency and a decision document (§4), and puts parsing in the one crate
   that is meant to do nothing but render.

*Recommendation: 1* — no new dependency, the parse happens in the resolution
phase where everything else is resolved, and a malformed output is an error at
the variable, naming the command, rather than somewhere inside a template.

---

## Q-074 — The edges of the module blocklist

| Field | Content |
| --- | --- |
| **Date** | 2026-09-28 |
| **Area** | §12's blocklist; `hardening` |
| **Status** | open — the named categories are built; these are what the research turned up around them |

The blocklist was researched against the Debian kernel itself (`modules.dep` of
6.12.107+deb13): each root the owner named, with every module that depends on it.
Two groups were deliberately **not** blocked, because blocking them is the silent
hardware failure the owner ruled out in the same answer:

**Protocol families that are also hardware.** "Only TCP, UDP and ICMP" reads as
blocking them; each is also how a real device talks:

| Family | Modules | The hardware behind it |
| --- | --- | --- |
| CAN | `can`, `can-raw`, `can-bcm`, `can-gw`, `can-isotp`, `can-j1939` | USB-CAN adapters, industrial buses |
| ATM | `atm`, `br2684`, `clip`, `lec`, `mpoa`, `pppoatm` | ADSL modems that speak PPPoA |
| IEEE 802.15.4 | `ieee802154`, `ieee802154_socket`, `ieee802154_6lowpan`, `6lowpan` and its `nhc_*` | Zigbee and Thread radios |
| NFC | `nfc`, `nfc_digital`, `hci`, `nci` | NFC readers |
| Phonet | `phonet`, `pn_pep` | Some cellular modems |
| L2TP | `l2tp_core`, `l2tp_eth`, `l2tp_ip`, `l2tp_ip6`, `l2tp_netlink`, `l2tp_ppp` | L2TP VPNs and some ISPs' access |

`qrtr` is not on either list: Qualcomm's `ath11k`/`ath12k` wireless cards need
it. `n_hdlc` (a TTY line discipline with a history of bugs) is not a network
protocol and was left alone.

**More old filesystems.** The owner's list — `cramfs`, `freevxfs`, `jffs2`, `hfs`,
`hfsplus`, `udf`, `gfs2` — is blocked. "Generously" could extend it to the other
filesystems no atomos machine mounts: `adfs`, `affs`, `befs`, `bfs`, `efs`,
`hpfs`, `minix`, `nilfs2`, `omfs`, `qnx4`, `qnx6`, `romfs`, `sysv`, `ufs`.

*Recommendation:* block the second list (nothing on a server reads an Amiga or
QNX disk), and keep the first unblocked — each is a device class somebody
plugs in — unless the owner wants the protocol rule literal. Either is a
list in one file and an oracle already checks every name against the kernel.

---

## Q-075 — The VM target's shapes, as built

| Field | Content |
| --- | --- |
| **Date** | 2026-09-28 |
| **Area** | `target: vm`; `vm`; `atomos-image::disk` |
| **Status** | built — confirm or overturn; each is one place to change |

Q-070 settled the design; these were mine to decide under it, and all are built
and boot:

- **The block**: `vm: { pools: { data: 8GiB } }` — sizes keyed by pool name, at
  the level of the image as the owner asked.
- **The ESP**: a fixed **1 GiB**. The UKI is the whole system and grows with it;
  a qcow2 stores only what is written, so the room costs nothing on disk.
- **The floor**: **128 MiB** per pool — btrfs refuses to make a filesystem at
  100 MiB and succeeds at 110 (checked with `mkfs.btrfs`, and an oracle keeps
  checking).
- **One disk per pool**: a VM pool must say `disks: 1`, and therefore — by the
  existing rule for single-disk pools — `enforce_integrity: false`. Two copies on
  one virtual disk would fail together.
- **Only a qcow2**: a VM is built as its disk and nothing else; `uki` and
  `live_installer` are refused for it, and `qcow2` for anything else. Left out,
  `output` follows the target, and the build says so.
- **The console**: `console=tty0 console=ttyS0` — a screen if the hypervisor gives
  one, and `/dev/console` on the serial line where a pipeline reads it.

---

## Proposed, not implemented — §7 oracle rows for what this round added

§7's table names the oracles the project keeps. This round added five that are
running in the `mechanism` stage and are not in the table. **Proposed rows, for
the owner to release or refuse:**

| What is generated | The tool that is asked | What it proves |
| --- | --- | --- |
| The module blocklist | `modprobe --showconfig` and `--dry-run` with the file, and the kernel's `modules.dep` | modprobe reads every line, a blocked module runs `/bin/false`, and nothing that depends on a blocked module was left out |
| A GUID partition table | `partx --show` | The partitions are where the table says |
| A qcow2 disk | `qemu-img check`, `info`, `convert` | No fault in the file, and the disk it describes holds exactly what was written |
| A whole VM disk | `qemu-img`, `partx` and `mtype` together | Firmware and a kernel would read it the way it was meant |
| A copied reference table (tzdata) | The build machine's own `zone.tab` and `iso3166.tab` | The copy has not drifted |

Nothing in `CONTRIBUTING.md` has been changed.
