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
| Q-072 | **nouveau only.** NVIDIA's proprietary driver is neither built nor offered — DKMS on the machine, a signing key and per-machine firmware enrolment are not worth it. This withdraws Q-065's intention; the hard block on `nvidia-driver` stays gone |
| Q-073 | `parse: yaml` on a variable, beside `command` or `file`: the output is read as YAML (JSON included) with the parser the project already has, in the resolution phase — [the schema](schema/README.md) |
| Q-074 | The protocol rule is not literal: CAN, ATM, 802.15.4 with 6lowpan, NFC, Phonet, L2TP and `qrtr` stay loadable, because each is also hardware. The further exotic filesystems — `adfs` to `ufs` — are blocked |
| Q-075 | Confirmed as built: `vm.pools`, a fixed 1 GiB ESP, a 128 MiB floor per pool, one disk per pool with `enforce_integrity: false`, only `qcow2` for a VM, the console on `tty0` and `ttyS0` — [the VM target](planning/the-vm-target.md) |
| Q-076 | The folded base image is kept — in the **step store**, not the blob store, checked against a hash atomos records. It is atomos's own derived output, so a step result's trust level; somebody rewriting tree and hash together is already on the machine — [the base image](build/base-image.md) |
| Q-077 | **A sandbox per build**, and a lock only around a package step's apt run: different configurations must build at once on one machine; the downloads (base image, packages) stay shared, the working area does not. What a crashed build leaves behind is cleared — [the sandbox](build/sandbox.md) |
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

## Q-078 — The base image is not in any step's key

| Field | Content |
| --- | --- |
| **Date** | 2026-09-28 |
| **Area** | `atomos-engine::keys`, `plan`, `store`; §13's cache key |
| **Status** | open — a defect against a rule that already exists; not fixed, because the fix is a choice |

**What is wrong.** §13 and `keys.rs` both say a key depends on everything before
it — "a layer built on a different base is a different layer". But the chain
starts at a constant, `Key::root()` (`sha256("atomos layer 0")`), and the base
image's manifest digest goes into no key. The plan is derived *before* the base
image is fetched, on purpose ("a configuration no plan can be derived from
should not cost a pull"), so it cannot know the digest.

**What it does.** When Debian rebuilds `stable-slim` — which it does regularly,
for point releases among other reasons — a warm build fetches the new base image and then restores every step
from layers made on the old one. The package step's layer holds the whole of
what apt changed last time: the old versions of the packages it installed, and
the old `/var/lib/dpkg/status`, laid over a new base. The image is neither the
old one nor a new one, and nothing says so. Found by reading the code while
building Q-076; not reproduced, because it needs the tag to move.

**The ways it could go:**

1. **The digest into the chain's root**: `Key::root()` becomes a function of the
   manifest digest. Exactly what §13 describes. Costs: the plan's keys are only
   known after the registry has been asked, so `atomos validate --plan`, which
   prints them without a network, either asks the registry, prints no keys, or
   prints keys that are not the build's.
2. **The digest into the store's address, not the plan's key**: the plan keeps
   its keys as they are, and the cache stores and looks up a step under
   `sha256(digest || key)`. `validate --plan` stays offline and unchanged; every
   layer is still only ever served on the base it was made on. Costs: the key in
   the plan and in the manifest no longer names the file in the store on its own.
3. Plan twice: once without the digest to check the configuration before any
   pull, again with it after. The same as 1 for the build, with `validate`
   printing keys that are not the build's.

**My leaning:** 2. It fixes the defect completely, changes nothing a person
sees, and keeps `validate` free of the network. Whichever it is, every step
result kept so far becomes a miss once.

---

## Q-079 — A cached package step keeps its packages until something else changes

| Field | Content |
| --- | --- |
| **Date** | 2026-09-28 |
| **Area** | §13 ("no snapshot pinning … security updates should flow in"); the step cache; `apt` |
| **Status** | open — a question of policy, not a defect in the code |

§13 says there is no snapshot pinning because a pinned snapshot is a pinned
vulnerability, and that the package cache can never be the reason a build uses
something old. Both hold for the **package cache**: apt asks the mirror every
time it runs. But a package step whose result is in the **step cache** does not
run, so apt is not asked at all. A configuration that does not change keeps the
packages its first build installed for as long as the entry lives: weeks, until
the size ceiling pushes it out. That is a pin nobody wrote down.

Q-078, fixed either way, shortens it to "until Debian rebuilds `stable-slim`",
because a new base image changes every key. Security updates in between still do
not arrive.

**The ways it could go:**

1. **Accept it**, and say so in §13: the step cache pins packages until the
   base image moves or the configuration changes; `--fresh` is the way to take
   what the mirror has today.
2. **Key package steps on the mirror's state**: the digest of the signed
   `InRelease` files for the configured suites becomes an input to every step
   that installs packages. A security update changes `InRelease`, so the step
   runs again and nothing else does. Costs: asking the mirror while planning,
   from atomos itself rather than from apt in the sandbox — one small request per
   suite, verified against the archive key — and a mirror that changes several
   times a day makes a warm build rare for a package step.
3. **Let package step results expire** after a fixed time — a day, say. Simple,
   and a rule about time in a system that is otherwise a function of its inputs.

**My leaning:** 2, because it is the one where "never stale" is true of the whole
build rather than of one cache. But it puts a network request in front of the
plan and is a larger change than it looks, so it is yours to decide.

---

## Q-080 — The hash the base tree carries, on every step result?

| Field | Content |
| --- | --- |
| **Date** | 2026-09-28 |
| **Area** | `atomos-engine::store`; the step store |
| **Status** | open — small, and not built because it was not asked for |

The kept base tree now carries a hash atomos noted when it was kept, and is
checked against it on every read (Q-076). An ordinary step result carries none:
the store checks its header and length, and the layer format refuses what it
cannot parse, but a flipped byte inside a file's contents in a layer is served.
The same hash on every step result would cost a SHA-256 over each layer on the
way in and out — a few kilobytes for most steps, tens of megabytes for a package
step, about 30 ms per 79 MB. Owner's call whether that is "a check that is easy
to do" (Q-076's words) for every entry or only for the large one.

---

## Q-081 — May the acceptance tests use the shared download caches?

| Field | Content |
| --- | --- |
| **Date** | 2026-09-28 |
| **Area** | `crates/atomos-cli/tests/qemu.rs` and the other image-building tests; the performance log |
| **Status** | open — about what a test is for |

Each acceptance test builds its image with `Cache::none()` and no package
cache. Its comment says why: it "proves a build from nothing rather than a build
from whatever the last one left behind". So every `merge` run downloads the base
image and every package again, per test. Two builds can now share the download
caches safely (Q-077), and nothing in either can be stale — layers are checked
by digest, packages by the signed index.

**The ways it could go:**

1. **Keep them building from nothing.** The test proves exactly what it says,
   and the downloads are its price.
2. **Share the downloads, keep the step store empty**: a cache under `target/`
   for the base image's blobs and Debian's packages. Every step still runs, so
   the build is still proved from nothing but its downloads. The test would then
   no longer catch a defect in fetching itself — which the network tests of
   `atomos-oci` and the apt cache test catch separately.

**My leaning:** 2, with the comment changed to say what it proves now.

---

## Proposed, not implemented — §13 on what the step store holds

After Q-076 the step store holds one thing that is not a step's result. §13
names the two global caches and says what each is checked against; it says
nothing about the step store's trust level, which Q-076 settled. **Proposed, for
§13 after "Two caches across every build", for the owner to release or refuse:**

> The store of step results holds atomos's own derived output — a step's layer,
> and the base image folded into a tree — and is checked against nothing anyone
> else signed, because nobody else has seen those bytes. What it can check
> cheaply it does: a hash noted when an entry was kept, and every path back
> through the tree's own checks. Somebody who can rewrite an entry and its hash
> together is already on the build machine.

---

## Proposed, not implemented — builds at once, as a principle

The answer to Q-077 reads like a principle: builds of the same configuration at
once need not work, builds of different configurations at once must. It is in
the code and in [the sandbox](build/sandbox.md), not in CONTRIBUTING, because it
was not marked as one. **Proposed, for §14 after "The build runs linearly", for
the owner to release or refuse:**

> Linearly within one build. **Builds of different configurations run on one
> machine at once**, sharing the downloads — the base image and Debian's
> packages — and nothing else: each build's working area is its own, and the
> one thing that queues is apt in front of the shared package cache. Two builds
> of the same configuration at once are not a case this has to serve.
