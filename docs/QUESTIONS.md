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

## Q-057 — Where §12a's line runs: a drop-in, and a program taken away

| Field | Content |
| --- | --- |
| **Date** | 2026-09-26 |
| **Area** | CONTRIBUTING §12a; `atomos-modules::ssh` |
| **Status** | open — two practices that exist today sit on a line that was just drawn, and neither is a precedent until it has one |

§12a is now in the contract: a unit a package shipped stays as it was shipped,
whether it *starts* is ours, a configuration file is ours to rewrite entirely,
and a binary or data file a package installed is untouched.

Two things the `ssh` module does today are not obviously on either side of that,
and both were built for a reason that has not gone away:

**A drop-in that changes what a shipped unit does.** The module writes
`/etc/systemd/system/sshd-keygen.service.d/10-atomos.conf`, replacing
`ConditionFirstBoot=yes` with `ConditionPathExists=!/etc/ssh/ssh_host_ed25519_key`.
The unit file is untouched; what it does is different. It exists because the
image ships no host keys and the packaged unit asks a question about the
*machine* where the question is about the *keys* — found by booting an image
whose `sshd` said `no hostkeys available -- exiting` five times in a row.

My reading: a drop-in is the mechanism systemd documents for exactly this, it
leaves the package's file alone, and it is visible in one place — so it is
configuration in §12a's sense. But it *does* change behaviour, which is the
phrase the paragraph uses, so I am not deciding it.

**Removing a program a package installed.** The same module removes
`/usr/lib/openssh/sftp-server`, because the master prompt says SFTP only on
explicit request and there is nothing to request it with. It cannot be turned off
in a configuration file: `Subsystem` may be defined once, and a second
definition makes `sshd` refuse to start at all. So the choice was between the
program not being there and SFTP being on.

My reading: this one is over the line as §12a is written, and it is the sharper
case of the two — it is the only place in the project where a package's binary is
deleted. The alternatives are to accept SFTP where `ssh` is enabled, or to accept
that the rule has a named exception here (§15's shape), which is what I would
propose.

Three smaller things are decided by the paragraph as written and are recorded so
that nobody re-opens them by accident: disabling `apt-daily.timer`,
`apt-daily-upgrade.timer` and `dpkg-db-backup.timer` is configuration (a
`.wants` link is what `systemctl disable` writes); removing
`/etc/cron.daily/apt-compat` and `/etc/cron.daily/dpkg` is removing a file a
package shipped, which the paragraph does not permit — **so those two removals
are the third thing on this list**, and they are the only reason the cron half of
the daily upgrade is gone rather than merely inert.

---

## Q-058 — Where a service user is declared

| Field | Content |
| --- | --- |
| **Date** | 2026-09-26 |
| **Area** | CONTRIBUTING §12b; the schema; `atomos-modules::account` |
| **Status** | open — the pattern is in the contract; the one line that asks for it has three possible homes |

§12b now says what a service user *is*: a system account, a group of the same
name, no password, no shell, no home, nothing that could log in. The standard
library already has it — `Account::service` — and our own on-target programs are
the first customers.

What is not decided is where an operator says it, and the three answers are not
equally consistent with what the schema already promises:

| | |
| --- | --- |
| **`users:` with a marker** — `- name: backups` plus `service: true` | Keeps §11c: `users` is the home zone for accounts, and every account is declared in one place. The check step can then refuse `ssh_keys` or a shell on it as a contradiction |
| **`services:` creates it** — `own_user: true`, named after the service | Closest to "a user that exists only for its unit", and it puts an account outside the home zone `users` is supposed to be |
| **Nothing in the schema** — only the internal interface | Honest today: a declared service runs under systemd's `DynamicUser`, which needs no account at all. The shortcut would be for *our* programs only |

The third is what exists now, and it works: a service the operator declares gets
a user systemd invents and takes away again, and a state directory whose
ownership systemd manages across boots. A named service user becomes necessary
the moment something outside the unit has to own the same files — a second
service reading what the first wrote, or a directory an operator inspects.

**Recommendation: the first.** A user is declared where users are declared, one
line says what kind it is, and the service references it by name — which is also
the only one of the three that lets the check step catch "a service user with a
login key on it". It does mean a `user:` field on a service, and the services
block deliberately has none today ("a service runs as a user of its own and
there is nothing to choose"), so that sentence would need your word too.

---

## Q-059 — Moving the hostname out of the image, without a machine that has no name

| Field | Content |
| --- | --- |
| **Date** | 2026-09-26 |
| **Area** | `system.hostname`; `atomos-settings`; the expectation set |
| **Status** | open — the decision is made; the order the pieces land in needs one more answer |

You decided it: the hostname is not set in the image's YAML, it is the settings
file's, the installer always asks for one, and only a PXE-booted machine gets it
from DHCP. `atomos-settings` already has the field and refuses a name the kernel
would not take.

What is not decided is how a **claim** about the machine's name is derived once
the name is not in the configuration. Today `expectations::derive(config)` is a
pure function of the image's YAML, and `system:hostname` asks the running machine
`hostname` and compares. With the name in the settings file, the image cannot
know it.

Three ways, and the third is the one I would build:

| | |
| --- | --- |
| **Drop the claim** | The name stops being checked at all, which is the one thing §7 is against |
| **Ask the machine about itself** | `hostname` equals the contents of `/etc/hostname` — true on every machine and worth nothing |
| **The settings are an input to the expectation set** | `derive(config, Some(&settings))` where a build was given one, and the claim exists exactly when the name does |

The third means `atomos build --settings <file>` — which you have already decided
exists, because PXE has a fixed configuration written at build time and that is
where the wiring comes from. It also opens the door the installer will need
anyway: the bindings in that file are claims too ("this network is on that
socket"), and an expectation set that can see them can check them.

What it costs is a signature every test calls, and the answer to one question:
**what should a build with no settings file produce?** My recommendation is a
machine with no `/etc/hostname` at all — systemd calls it `localhost` until the
first boot writes the real one — and no name claim, rather than a default name
that two machines would then share. But an image that boots as `localhost` is a
visible change, so it is yours.

Until then the hostname stays in the image's YAML: a half-moved field would be
two sources for one thing, which is what §11c exists to prevent.

---

## Q-060 — Where the keyfile writer lives, and what the image hands the installer

| Field | Content |
| --- | --- |
| **Date** | 2026-09-26 |
| **Area** | §5; `atomos-settings`; `atomos-installer`; the network phase |
| **Status** | open — Q-052 settled who writes the keyfiles and when; this is the one thing left before they can be written |

Q-052 decided the shape: the installer writes the binding as a **self-contained
keyfile** that `NetworkManager` loads beside anything else, nothing is patched,
no unit regenerates anything at each boot, and PXE gets the same thing written at
build time — *the same pure function, run earlier*.

That function needs two inputs. The **bindings** are
[`atomos-settings`](settings.md), which exists. The **declarations** — the
address, the VLAN id, the SSID, the PPPoE username, that IPv6 is off — are in the
image's YAML, and `atomos-config` is a build-side crate that §5 does not let the
installer depend on.

So two things are undecided, and they are the same decision twice:

| | |
| --- | --- |
| **Where the function lives**, so that the build (PXE) and the installer can both call it | |
| **How the declarations reach the installer**, given that it may not read the image's YAML | |

Three ways:

- **`atomos-settings` grows both.** It becomes what its own justification already
  says it is — *the contract between sides that do not know each other* — and the
  contract turns out to include a second file (the declarations, written into the
  image by a module) and the function that turns declarations plus bindings into
  keyfiles. It still depends on nothing. Its name would then be slightly narrow
  for what it holds.
- **The installer depends on `atomos-config`.** One edge, and the smallest diff —
  and it is the edge §5 forbids, because it hands a target-side program the whole
  schema, the coherence level and the expectation derivation.
- **A module writes finished keyfiles for every possible binding** and the
  installer picks. There are as many as there are ports, and it is the answer
  that sounds cheap until somebody counts.

**Recommendation: the first.** The declarations are a second contract between the
same two sides, and a crate that already exists for exactly that is where both
belong. The oracle is ready either way: `nmcli --offline connection modify`
round-trips a keyfile with no daemon and no privilege, and a value it drops is a
value we got wrong.

Nothing is built on it yet. The image today carries the backend, the settings
file carries the bindings, and the keyfile between them is what this unblocks.

---

## Q-061 — The image's half of storage, and a machine whose pool is not there

| Field | Content |
| --- | --- |
| **Date** | 2026-09-27 |
| **Area** | a `storage` module; `atomos-modules::systemd`; the acceptance test |
| **Status** | open — the mechanism is decided by what already exists; what a boot without a pool should do is not |

[Installer step 2](planning/the-installer.md) is unblocked: the settings file
exists, and the derived claims already say how a pool is found —
`blkid -t LABEL=<pool>`. So the pool's **label is its name**, which makes the
image's half of storage hardware-independent and writable today:

- `btrfs-progs`, because the claims ask `btrfs filesystem show` and because a
  machine with a pool is one where somebody needs to look at it;
- one **mount unit** per subvolume: `What=/dev/disk/by-label/<pool>`,
  `Where=<mount>`, `Type=btrfs`, `Options=subvol=/<name>`. Master prompt D-30 is
  explicit that there is no `/etc/fstab` — the mount points follow from the
  layout — so these are units, which means the unit module grows a second kind
  and a path escaper (`/srv/data` is `srv-data.mount`, and systemd will take no
  other name).

What creating the pool needs is the disks, which is the installer's.

**The question is what a machine whose pool does not exist yet does at boot**,
because that is every machine this project builds until the installer lands, the
flagship example included:

| | |
| --- | --- |
| **Enabled, `WantedBy=local-fs.target`** | The honest answer: a machine whose data pool is missing *is* broken, and it says so. It also means a 90-second device timeout and a failed unit on every image built before the installer exists — one more named failure in the acceptance test, and a slow boot in it |
| **Enabled, with a short device timeout** | The same, loud and fast rather than loud and slow. `x-systemd.device-timeout` is an fstab option; the unit equivalent is a `JobTimeoutSec` on the mount, which is a detail to get right rather than a decision |
| **Written but not enabled** | The image is complete and inert, and the first boot enables what it finds. Nothing fails, nothing is slow — and a unit nobody pulls is a unit nobody notices is wrong |
| **`.automount` instead** | Mounted when something first touches it, so a missing pool fails at the moment somebody actually needs it. Elegant, and it brings its own semantics (idle timeouts) that nobody asked for |

**Recommendation: the second.** A missing pool is a broken machine and should
look like one, and the difference between ninety seconds and ten is the
difference between a boot somebody waits out and a boot somebody reports. The
acceptance test gains one entry naming why, exactly as it does for dnsmasq — and
it loses it the day the installer creates a pool.

Nothing is built on it: the mount unit is four lines once the answer is in, and
the escaper is worth a test either way.

---

## Q-062 — The template module: which side a command runs on, and how its value reaches a cache key

| Field | Content |
| --- | --- |
| **Date** | 2026-09-27 |
| **Area** | §15.7; a `template` module; the schema; §13 |
| **Status** | open — the library is built; the module needs four answers and two of them are yours |

[`atomos-template`](../crates/atomos-template) is done: MiniJinja, no process, no
filesystem, a name nobody set is a refusal, nothing escaped, no template reaching
another ([decision 0014](decisions/0014-minijinja-for-templates.md)). The first
hand-rolled substitution is already gone.

What is left is the half §15.7 grants — the operator's own templates, variables
in the YAML, and a variable filled by running a command or reading a file. Four
things have to be decided before it can be built, and the first two are not mine.

### 1. Which side does a command run on?

§15.7 as it went into the contract says *inside the build sandbox, from the image
being built*, which is the package module's shape. But the values an operator
actually wants come from the **build machine**: `git rev-parse HEAD` to stamp an
image with the revision it was built from, a file beside the configuration, the
name of the branch. None of that exists inside the image, and a command that ran
in the image would need the image finished first — which is circular for a value a
module needs in order to write a file into it.

| | |
| --- | --- |
| **In the sandbox, from the image** | Consistent with §15.5, and useless for every example anybody would give |
| **On the build machine**, with the same discipline — explicit argument list, no shell, no `PATH` lookup, a fixed environment, the configuration's own directory as the working directory, and the command and its arguments in the build log | Useful, and it is a program on a build path, which is exactly what §3 is about. What makes it defensible is that it is the *operator's* command, declared in their own file, and that the alternative is the wrapper script they write instead — which nobody sees at all |

**Recommendation: the build machine**, with every condition of §15.7 except the
sandbox, and §15.7 amended to say so rather than left to be read either way.

### 2. Does a command break §13?

No, and the reason is worth writing down: §13 promises byte-identity **from
identical inputs**, and a command's output is an input — like the contents of a
file a step reads. What it needs is to be *recorded*, the way package versions
are: the value goes into the build manifest, so an image is explainable after the
fact even though the command may answer differently tomorrow.

So no third exception. What would need one is a command whose output is *not*
recorded, and there is no reason to have that.

### 3. What it looks like in the YAML

A proposal, because the surface is curated (§11b) and this is the part an operator
reads:

```yaml
variables:
  release: trixie
  revision: { command: [git, rev-parse, --short, HEAD] }
  banner: { file: ./banner.txt }

templates:
  - from: ./motd.j2
    to: /etc/motd
    mode: "0644"
```

`command` is a list and never a string, which is what makes "no shell" a property
of the schema rather than a promise in a module. `file` is resolved the way
`files:` resolves its sources — inside the configuration's own directory, no `..`,
no symlink out.

### 4. How the value reaches the cache key

The mechanism exists twice already. Gathering happens where `plan::gather`
reads the files steps declare, and the value's digest goes into the step's key
the same way the generated key material does (`plan::Auxiliary`). A template
rendered with a variable that changed is a step that changed; without it, the
build would serve the previous file from the cache and nothing would look wrong
(§13, and the Q-040 defect).

That part is mine to build once 1 and 2 are answered.

### And then: our own writers

"Everything we already write as a configuration file moves onto this" is the
other half of the instruction, and it is a refactor rather than a decision: the
firewall's baseline with its `{sets}` and `{guards}` slots is the obvious next
one, and the acceptance test plus `nft --check` are what make it safe to do. It
waits only because it is worth doing in one piece rather than between two
decisions.

---

## Q-063 — The VM target: what is on the disk, how big it is, and what may be left out

| Field | Content |
| --- | --- |
| **Date** | 2026-09-27 |
| **Area** | `target: vm`; `atomos-image`; §14a |
| **Status** | open — the design is cut into steps in [the VM target](planning/the-vm-target.md); three answers decide what gets built |

A third target beside `installation` and `network_boot`, for a machine whose
hardware is known before the build starts — a runner for a pipeline above all —
with `virtio` instead of emulated hardware, the console on `ttyS0` where a
pipeline reads it, and **a qcow2 disk image as the only output**.

Most of it is work rather than decisions: a GPT writer, a FAT32 writer and a
qcow2 writer, each a pure function from bytes to bytes, each with an oracle that
is already installed on the machine this pipeline runs on (`sfdisk`, `mdir` from
mtools, `qemu-img check`). The ESP writer is shared with the installer, which
decision 0003 says writes one on every disk in a pool.

Three things are not work:

**Does a VM image have a data partition?** A CI runner gets its workspace from
the pipeline and is thrown away, which argues for one ESP and nothing else —
stateless, like a network-booted machine, with first-boot work happening every
time. Against that: a qcow2 *has* a disk, and a machine with a disk and nowhere
to keep anything is a surprise for whoever expects `/var` to survive a reboot.
*Recommendation: stateless in the first version*, and a data partition for a VM
as its own decision when something wants one.

**How large is the disk?** A qcow2 grows as it is written, so the size in the
header is a ceiling rather than an allocation: a gigabyte costs nothing and
leaves room for a kernel that grows. *Recommendation: a fixed ceiling in the tool
rather than a field* (§11b), until somebody has a reason to choose.

**Which kernel modules may be left out?** This is the one with a real cost
attached. A Debian kernel's modules are about eighty megabytes of a
hundred-and-eighty megabyte root filesystem and a virtual machine needs a handful
— so it is the largest saving this target has, and Q-041's reasoning for keeping
them all (*hardware changes, and a disk can move to another machine*) does not
apply to hardware the build chose. What makes it risky is that dropping the wrong
one is an image that does not boot, on somebody's pipeline, at three in the
morning. *Recommendation: build the target with every module kept, measure what an
allowlist would save, and take the ballast out as its own change with the boot
test as the gate.*

