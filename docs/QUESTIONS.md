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

## Q-064 — `kernel.modules_disabled=1` and hardware that is not there when the lock closes

| Field | Content |
| --- | --- |
| **Date** | 2026-09-27 |
| **Area** | §12's hardening baseline; `drivers`; `hardening` |
| **Status** | open — the graphics half is built and is safe either way; what the answer changes is audio, wireless, and everything plugged in later |

Building the drivers module made a tension in the baseline visible that was
there before it and is not the block's fault.

§12 sets `kernel.modules_disabled=1`, which is one-way: once it is applied, **no
module can be loaded for the rest of that boot**. What the boot order says about
when that happens:

| Unit | What it declares |
| --- | --- |
| `systemd-modules-load.service` | `Before=sysinit.target` |
| `systemd-sysctl.service` | `After=systemd-modules-load.service`, `Before=sysinit.target` |
| `systemd-udevd.service` | `Before=sysinit.target`, and **nothing about either of the two** |

So a module named in `/etc/modules-load.d` is loaded before the lock by
construction. A module udev would have loaded when it saw the device is in a race
it can lose — and on a machine quick enough to lose it, the symptom is that the
graphics card, the sound card or the wireless card does not work, with nothing in
the journal that looks like a policy decision.

The graphics categories therefore write their kernel modules down — `amdgpu`,
`radeon`, `i915`, `xe`, `nouveau`, five names that are certain to exist — and
that is safe whichever way this is answered.

What is **not** built, and why:

- **Audio and wireless module names.** The same reasoning applies exactly, but the
  list is neither short nor certain: a dozen SOF variants, `snd_hda_intel`,
  `snd_usb_audio`, and for wireless `iwlwifi`, `ath9k`, `ath10k_pci`,
  `ath11k_pci`, `mt7921e`, half a dozen `rtw88_*`. A name the running kernel does
  not have makes `systemd-modules-load.service` **fail**, which is a failed unit
  on every boot of every machine.
- **Anything hot-plugged.** A USB wireless adapter, a USB sound card, a USB
  network adapter, a card inserted after the machine is up: with the lock closed,
  none of them can ever work, whatever is written in `modules-load.d`. This is not
  about the drivers block — it is what the lock means.

Four ways out, and the choice is the owner's because it is a change to §12:

1. **Leave it exactly as it is.** An atomos machine has the hardware it had when
   it booted; anything plugged in later is not supported, and that is the price of
   a kernel nobody can extend. The drivers block then covers PCI hardware and
   says so in the documentation.
2. **Order the lock late.** A drop-in that makes `systemd-sysctl.service` run
   `After=systemd-udev-settle.service`, or a small unit of our own that writes the
   one key after udev has finished. The lock still closes on every boot, a few
   seconds later, and everything present at boot is loaded. `systemd-udev-settle`
   is deprecated, which is the cost.
3. **Load by category, comprehensively.** Write the full module list per category
   and accept the maintenance, with `modprobe`'s own "module not found" made
   harmless by listing the names in a way `systemd-modules-load` tolerates — which
   it does not today, so this needs a unit of ours.
4. **Drop the lock.** Cheapest to implement and the one thing this project should
   not do quietly: it is a §12 guarantee, and an image whose kernel can be
   extended at runtime is a different security claim.

*Recommendation: 2 for machines that have hardware — the lock is worth keeping and
a few seconds of boot is not worth a sound card — with 1's honesty about hot-plug
written down either way.* Both are §12 changes, so neither is built.

---

## Q-065 — What "the open-source NVIDIA driver" means

| Field | Content |
| --- | --- |
| **Date** | 2026-09-27 |
| **Area** | `drivers: [nvidia_graphics]` |
| **Status** | built as nouveau — confirm or overturn |

The instruction was: NVIDIA only when explicitly chosen, and then **only the
open-source driver, never the proprietary one**. There are two things that answer
to that name and they are not the same:

- **nouveau**, the driver in the kernel, with NVK for Vulkan and Gallium for
  video. Free top to bottom; its firmware (`firmware-nvidia-graphics`) is
  redistributable and in `non-free-firmware`. Slower than NVIDIA's own, and on
  the newest cards less complete.
- **`nvidia-open-kernel-dkms`**, NVIDIA's *open* kernel module. The kernel half is
  open; the userspace half it exists to serve — `nvidia-driver` and its libraries
  — is the proprietary stack, in `non-free`. Choosing it is choosing the
  proprietary driver with an open kernel module in front of it.

Built: **nouveau**, because it is the only one that is open all the way through,
and because "never proprietary" reads as a statement about what ends up in the
image rather than about one module in it. The image also claims it: an expectation
fails if a package named `nvidia-driver` is ever in there.

*Recommendation: keep it.* If the intent was NVIDIA's open kernel module, the
category can carry both paths, but then the block needs a field to choose with and
§12c's "only what is asked for" would be answering a question with two answers.

---

## Q-066 — How much of a display stack a graphics category is

| Field | Content |
| --- | --- |
| **Date** | 2026-09-27 |
| **Area** | `drivers`, the graphics categories |
| **Status** | open — what is built is the video path; the answer decides whether it is also a usable X server |

"For graphics all the needed backends belong with it" was the instruction, and
what is built is exactly that: the Mesa stack, Vulkan, VA-API, VDPAU, the
firmware, and the matching Xorg **video** driver.

That is a video path and not a display server. An Xorg server with a video driver
and no input driver starts and nobody can type into it; a Wayland compositor needs
none of Xorg at all and works with what is already here. So there are three
readings and the block behaves differently under each:

1. **The video path only** (built). Anything that draws — a compositor, a kiosk
   application, `ffmpeg` decoding on the GPU, a container with the device passed
   in — has what it needs. Whoever wants a display server names it under
   `packages`.
2. **A usable X server.** Add `xserver-xorg-input-libinput` and the fonts, at
   which point a category is also a decision about how somebody sits in front of
   the machine.
3. **Neither, unless asked.** Leave Xorg out entirely and let `packages` bring it,
   on the grounds that a headless machine with a GPU — a transcoder, a compute
   node — should not carry an X server for the sake of one driver package.

*Recommendation: 1, which is what is built* — it is the smallest thing that makes
the hardware usable, and an X server is a decision about a workplace rather than
about a card.

The same question, smaller: the graphics set includes four diagnostics —
`mesa-utils`, `vainfo`, `vdpauinfo`, `vulkan-tools` — on the same argument that
puts the manual pages in the image (Q-055): a machine where nobody can ask *does
this work* is a machine somebody debugs by rebuilding it. They are a few megabytes.
*Recommendation: keep them; say the word and they go.*

---

## Q-067 — The two things a wireless card needs that no configuration can derive

| Field | Content |
| --- | --- |
| **Date** | 2026-09-27 |
| **Area** | `drivers: [wifi]`; `networks`; `networkmanager` |
| **Status** | open — the firmware and the userspace are built; these two are not |

**The regulatory domain.** The kernel needs to know which country it is in before
it will use the channels and power levels that are legal there;
`wireless-regdb` is the database and is installed, but nothing selects a country.
Debian's own answer is `iw reg set <CC>`, or the `cfg80211.ieee80211_regdom=`
kernel parameter. Where should the country come from? It is not a driver fact —
it is the same kind of fact as the timezone and the keyboard, which are in
`system`. *Recommendation: `system.country`, a two-letter code, defaulted from
nothing and simply absent when nobody says — with the claim being what the kernel
answers, not what was written.*

**Whether `wifi` implies the backend.** A wireless card needs
`NetworkManager` to do anything with it, and today the backend is installed by
the module that knows there are `networks` (Q-052, D-31). So a configuration with
`drivers: [wifi]` and no networks gets firmware, `wpasupplicant` and no backend.
Two defensible answers: the category is about *hardware support* and a machine
with no declared network has nothing to connect to anyway; or a category that
cannot be used is a category that misleads. *Recommendation: leave it as it is* —
the drivers block adds hardware support and the networks block decides what the
machine does with it, which keeps each block about one thing (§11c).

---

## Q-068 — CPU microcode

| Field | Content |
| --- | --- |
| **Date** | 2026-09-27 |
| **Area** | `intel-microcode`, `amd64-microcode`; the UKI; §12 |
| **Status** | open — not built, and it is not the drivers block's to decide |

Neither `intel-microcode` nor `amd64-microcode` is installed today, and the
drivers block deliberately does not install them: a microcode update is not a
driver, it is a fix for the processor the machine happens to have, and almost
every one of them is a published vulnerability with a number.

Three things make it a question rather than a package to add:

- **It is not opt-in material.** Nobody sensibly says "this machine should run
  with known CPU vulnerabilities", so it does not belong in a block whose rule is
  that everything is asked for.
- **Both, or the right one?** Both are small and the wrong one is inert, so
  installing both on every image is simplest and correct.
- **It has to reach the kernel early.** A microcode update is loaded from an
  early-initramfs `cpio` archive prepended to the initrd, before the kernel
  unpacks the rest. This project builds a UKI, so this is a change to how the
  `.initrd` section is assembled — which is the kernel module's business and a
  piece of the UKI's contract, not a package list.

*Recommendation: both packages on every image, always, with the early `cpio`
prepended in the UKI builder and an expectation that reads
`/proc/cpuinfo`'s microcode revision on the running machine.* It is a §12
addition, so it waits.

---

## Q-069 — The shape of a variable, and where the phase lives

| Field | Content |
| --- | --- |
| **Date** | 2026-09-27 |
| **Area** | `variables`; §14b; §15.7; §5 |
| **Status** | built — [decision 0016](decisions/0016-the-resolution-phase.md); confirm or overturn |

Q-062 settled what a variable may do and where its command runs. Three things
under that were mine to decide, and all three are built, so they are here to be
overturned cheaply rather than to wait:

**One map with one of three keys.**

```yaml
variables:
  release:
    value: 2.4.1
  revision:
    command: [/usr/bin/git, rev-parse, --short, HEAD]
    working_directory: ../source
  licence:
    file: LICENCE.txt
```

Not `release: 2.4.1` beside `revision: {command: …}`, because a field that is
sometimes a string and sometimes a map is two syntaxes and two code paths — the
schema's own rule. The cost is three more characters for the common case.

**A tag holds a name and nothing else.** `{{ release }}` renders;
`{{ release | upper }}`, `{% for %}` and `{# #}` are refused by name, with a
message that says a configuration is not a program. Refusing them is a decision
rather than an omission: MiniJinja would render all of it.

**The phase lives in the engine.** The schema says what may be written, the
engine resolves, the template crate renders — which gives `atomos-engine` a new
edge to `atomos-template`. That is what §14b's own enforcement sentence
describes, so the table in `ci/run-all.sh` has the edge and nothing in
`CONTRIBUTING.md` changed.

*Recommendation: keep all three.* The one worth a second look is the first: if a
bare `release: 2.4.1` is wanted for literals, it is a small change here and a
permanent second shape in the schema.

---

## Proposed, not implemented — a §7 oracle row

The drivers module names about forty Debian packages. A typo in one is a build
that fails after it has downloaded a base image and installed half a system, and
nothing in the test suite would catch it, because every test that matters can be
written against a name that does not exist.

So there is now an oracle: every package name a driver category can produce is
asked of a real package index with `apt-cache show`, on the build machine's own
release, and a name without a `Version:` record fails the `mechanism` stage. It
runs on this machine today, unlike the nftables oracle beside it.

§7's table names the oracles this project keeps. **Proposed row, for the owner to
release or refuse:**

| What is generated | The tool that is asked | What it proves |
| --- | --- | --- |
| A package name this project asks for | `apt-cache show` against a real index | The name exists and is installable, rather than a name somebody typed |

## Proposed, not implemented — one sentence in §5

§5 says of `atomos-template`: *"**gathering** a value by running a command is a
module's work, **rendering** with it is this crate's"*. With Q-062 answered,
gathering is not a module's work: it happens in the **resolution phase**, before
any module exists, and no module may resolve anything at all (§14b's own
enforcement sentence says so).

The split the sentence is defending is unchanged and worth keeping — one crate
renders and can reach no process. Only the name of the half that gathers has
moved. **Proposed replacement for that clause, for the owner to release or
refuse:**

> gathering a value by running a command is the resolution phase's, rendering
> with it is this crate's

Nothing in `CONTRIBUTING.md` has been changed.

## Q-070 — How several data partitions are expressed, and how large they are

| Field | Content |
| --- | --- |
| **Date** | 2026-09-27 |
| **Area** | `target: vm`; `storage`; `atomos-image::gpt` |
| **Status** | open — the three encoders are built and tested; this is the piece above them, and it is the last thing between here and a bootable qcow2 |

Q-063 settled the behaviour: the VM target is buildable **with and without** a
data partition, several data partitions must be expressible, "the configuration
can already do this", and the disk size follows from the partitions rather than
from a number in the tool.

Two halves of that are not in the schema yet, and guessing either would be a
partition table somebody has to live with.

**Which construct expresses "several data partitions"?** The candidates, and what
each would mean:

| | What a partition would be | What is wrong with it |
| --- | --- | --- |
| One partition per `storage.pools` entry | A pool is a partition, its subvolumes are subvolumes in it | A pool declares `disks: [...]`, and on a VM the build decides what the disks are — so the field would be meaningless exactly where it is needed |
| One partition, one pool, several `subvolumes` | The existing way this project says "several places for data" | Then there is only ever one data partition, which is not what "several must be expressible" asks for |
| A block of the `vm` target's own | `partitions: [{name, size}]` beside `target: vm` | A second way of saying what `storage` says, which the schema's own rule forbids |

**Where does a size come from?** Nothing in the schema has one today: a pool has
disks, a subvolume has a name, and neither has a number of bytes. "It follows the
given partition sizes" therefore refers to a field that does not exist yet, and
adding one is a schema change rather than an implementation detail. A size also
needs a unit convention — `8G`, `8GiB`, or bytes — and the schema has no
precedent for one.

*Recommendation, for the owner to take or replace:* **one partition per pool, and
a `size:` on the pool** — `size: 8GiB`, powers of two, refused without a unit. A
pool on a VM then names no disks (the build owns the only one), which is the same
shape as everything else the target decides for itself; the ESP keeps its own
fixed size; and the disk is the sum of the partitions plus the two copies of the
table, rounded up to a cluster. Several pools are several partitions, in
declaration order, and `subvolumes` keep meaning what they mean inside each one.

What is waiting on this: the disk assembly, `target: vm`, and the `virtio` module
— which the plan deliberately ships together rather than as a target that produces
a `.efi` like the others.

---

## Q-071 — Whether a VM remembers its first boot

| Field | Content |
| --- | --- |
| **Date** | 2026-09-27 |
| **Area** | `target`; the first boot; §14a |
| **Status** | open — small, and it decides one line of the target's behaviour |

`target` decides one thing today: whether first-boot work is **remembered** or
happens **every time**. An installation has a disk to record it on;
`network_boot` has nowhere, so it repeats.

A VM is both, by Q-063's own answer. Without a data partition it is stateless and
there is nowhere to record anything; with one there is. So `target: vm` on its own
does not answer the question the field exists to answer.

Two ways round it:

1. **Derive it.** `vm` plus a data partition behaves like an installation; `vm`
   with none behaves like a network boot. Nothing new in the schema, and the rule
   is stated where the target is.
2. **Keep the field's meaning strict** and let a VM always repeat its first-boot
   work, even where it has a disk. Simpler to reason about and wrong for a runner
   that keeps a cache between boots.

*Recommendation: 1.* It is the same principle as §14a's own precision — only a
machine that was promised something fails for the want of it — and "is there
somewhere to write this down" is a fact about the disk rather than a preference.
