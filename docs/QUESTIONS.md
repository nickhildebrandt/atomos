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

## Q-049 — A machine with no runtime vault, and the identity it cannot keep

| Field | Content |
| --- | --- |
| **Date** | 2026-09-26 |
| **Area** | the first boot; `atomos-modules::ssh`; Q-014, Q-016 |
| **Status** | open — a decision made rather than taken, recorded so it can be overturned before anything rests on it |

Your correction to Q-039 asks for two things to be solved cleanly. The first is
plain: `sshd` is ordered after the vault is open and after the unit that takes
the host keys out of it, and a machine whose vault does not open answers no SSH,
because it has no identity to answer with. That is written up in
[the first boot](planning/the-first-boot.md) and needs no decision from you.

The second does. **A network-booted machine has the encrypted vault and no
runtime half** (Q-016), so there is nowhere to keep a host key. What I have
written down as the fallback:

> The host keys are ephemeral, made by the distribution's own unit at each boot,
> and the machine says so every time — in the journal and in the expectation
> set. Not a failure: network boot is the recovery path, and a recovery image
> that refuses SSH is one nobody can reach.

The alternative is refusing to start `sshd` at all without a stable key, which
is more consistent and locks the operator out of the one boot mode they use when
something is wrong. I picked reachability over consistency and said so loudly,
which is the trade I would want — but it is a trade about what an operator
expects from their own machine, so it is yours.

Nothing is built on it: storage and the runtime vault are both unbuilt, and the
image behaves today as a diskless machine does.

---

## Q-050 — Where the operator's key material lands, spelled out

| Field | Content |
| --- | --- |
| **Date** | 2026-09-26 |
| **Area** | `atomos-cli`; [decision 0013](decisions/0013-generated-key-material.md) |
| **Status** | open — built, and easy to change while nothing depends on the spelling |

Your answer to Q-039 said one output directory for every cryptographic output
and that `--private-key <path>` falls away. Two details had to be chosen to
build it, and both are cheap to change now and awkward later:

- **The name.** `--keys <dir>`. The material is keys and certificates; `--keys`
  is what an operator would guess and does not collide with the vault, which is
  where *runtime* secrets live.
- **The default.** `<configuration>.keys/` beside the configuration, exactly as
  the vault is `<configuration>.vault`. It cannot be beside the *image*: a build
  with `--output` somewhere else would then silently start a new identity, which
  is the one thing the reuse rule exists to prevent.

`--output` keeps its meaning — the image file — because the qemu acceptance test
and every document that mentions it say so, and because "the image goes in the
directory too" would make `--output <file>` and `--output <dir>` two different
options with one name.

If you would rather the image and the material shared one directory, that is a
change to `--output` and to the tests around it, and worth doing now rather than
after the certificate work lands on the same route.

---

## Q-051 — §13 still says the cache epoch is raised by hand

| Field | Content |
| --- | --- |
| **Date** | 2026-09-26 |
| **Area** | CONTRIBUTING §13 |
| **Status** | open — a proposed correction to a rule, which I do not make myself |

The cache-key paragraph you released says the epoch is computed, never
maintained, and the `contract` stage refuses a module that answers with a
literal. The **Enforcement** line at the end of the same section still says:

> the `contract` stage fails when a change to a module's source does not raise
> its `CACHE_EPOCH` and the commit message carries no explicit
> `CACHE_EPOCH-UNCHANGED: <module>` justification.

That describes the mechanism that was replaced. There is no number to raise and
no justification to write; what the stage actually does is refuse a literal and
check that every module takes its epoch from its own sources. Proposed
replacement, for your word rather than mine:

> **Enforcement:** the `contract` stage fails when a module answers
> `cache_epoch` with anything but the computed table, and the build script that
> computes it fails the build if it cannot read a module's source.

It is a paragraph in CONTRIBUTING, so it stays as it is until you say
otherwise — even though the two halves of §13 currently contradict each other.

---

## Q-052 — Who turns a network into a NetworkManager profile, and where

| Field | Content |
| --- | --- |
| **Date** | 2026-09-26 |
| **Area** | `networks`; D-31; the installer's step 4; §5 |
| **Status** | open — the central question of the network phase, and nothing above it can be built without an answer |

The design is written out in [the network phase](planning/the-network-phase.md);
this is the decision it needs. In short:

Every network has to be a **kernel device with the network's name**, because
dnsmasq binds to `interface=private`, the ruleset says `iifname "private"`, and
the claims ask the machine about `private` by name. There are two ways such a
device exists: the physical port *renamed* (untagged), or a VLAN device on top
of it (tagged). Which of the two a given network is depends on the wiring, and
so does a tagged network's `parent` — which is the *untagged network of the same
port*, since the port rule gives every port exactly one.

So the image cannot hold a finished keyfile. It is not "one line missing", as
the installer plan says: the connection's **type** is missing too, and a
keyfile with a different type is a different file. Four ways out, costed in the
design:

| | |
| --- | --- |
| **A** | The installer writes the keyfiles from the image's declarations plus the bindings |
| **B** | The image ships incomplete keyfiles and something patches them at boot |
| **C** | A unit of ours writes them into the `/etc` overlay at every boot, from the declarations and the settings YAML |
| **D** | The build writes them, for the PXE case where the wiring is known at build time (`--settings`) |

**Recommendation: C, with D as the same function run earlier.** One source of
truth, a changed binding is a reboot rather than a reinstall, the network-boot
case is a machine that says it has no bindings instead of a machine whose
profiles cannot come up, and the function is pure — declarations plus bindings
in, keyfiles out — so the oracle below checks all of it without hardware.

**There is an oracle.** `nmcli --offline connection modify` reads and writes
keyfiles with no daemon and no privilege, which is the `nft --check` shape for
§7. Measured on 1.52.1: an unknown type or key is an error, a `manual` method
with no address is an error, and a value out of range is **silently dropped** —
so the test compares the canonical form rather than the exit status.

What C costs, and the reason it is a question rather than a commit: the writer
runs on the target, which means a target-side crate, and the declarations need a
small file format of our own in the image. That is Q-054, below.

---

## Q-053 — Nothing writes `/etc/resolv.conf`, and two answers are right

| Field | Content |
| --- | --- |
| **Date** | 2026-09-26 |
| **Area** | `dnsmasq`; NetworkManager's `dns=`; §11d |
| **Status** | open — found while designing the network phase; the machine cannot resolve a name today |

dnsmasq is told `no-resolv` on purpose — whatever `/etc/resolv.conf` says on a
machine with a DHCP uplink is a resolver nobody chose (Q-035) — and **nothing in
the image writes that file**. So the machine's own name resolution does not
work: not for `apt`, not for the ACME client, not for the dyndns client, not for
a container. It has not been noticed because no network comes up yet at all.

**Since this was written, one half turned out to be worse than "nothing".**
`debian:trixie-slim` ships an `/etc/resolv.conf` naming Cloudflare's resolvers,
so something *did* write it: every image shipped a third party as its resolver,
and every build resolved through that third party rather than through the
builder's own network. Both are fixed — the file is emptied when the base image
becomes a tree, and the sandbox binds the builder's resolver over it for as long
as a package install lasts — so what is left is genuinely the question below:
what the *machine* should end up with.

Two answers, each right for a different machine:

- A machine with a **provider** network runs the resolver, so it should ask
  itself — `nameserver 127.0.0.1` — which also means dnsmasq has to listen on
  the loopback. It currently does not: `bind-interfaces` with one `interface=`
  per served network binds exactly those.
- A machine that only **joins** networks has no resolver of its own and must
  take what DHCP or PPPoE offers, which is NetworkManager's `dns=default` and a
  file NetworkManager manages.

Both are derivable from the configuration — a provider network is a provider
network — so this can be decided by the build rather than configured. What I
have not done is pick one silently, because "the machine asks itself" and "the
machine asks whoever DHCP names" are different machines to be on.

**Recommendation:** both, derived. A machine that provides a network gets
`nameserver 127.0.0.1` and a dnsmasq that listens on the loopback; a
consumer-only machine gets NetworkManager's own management. The claim in each
case is a lookup on the running machine, which is what the daemon is for.

---

## Q-054 — The settings YAML has no crate, and the installer has none either

| Field | Content |
| --- | --- |
| **Date** | 2026-09-26 |
| **Area** | §5's crate table; master prompt sections 10 and 17; installer step 1 |
| **Status** | open — a §5 question, which is yours by definition |

[Installer step 1](planning/the-installer.md) is the settings YAML: the format,
a parser, a writer, a version, and nothing that uses it. It needs no hardware
and everything above it reads it, which is why the cut puts it first. It cannot
be built because there is nowhere to put it.

Master prompt section 10 says what is in it — pool → disks, logical network →
interface, the layout checksum, no plain-text secrets — and section 8 of this
project's own practice says it is YAML, which `serde-saphyr` and `Spanned`
already handle.

Who reads it:

- The **installer**, which has no crate in §5's thirteen. The live installer is
  master prompt section 17 and the TUI also appears on a normal first boot, so
  it runs on the target.
- Whatever writes the network profiles, if Q-052 lands on C — also on
  the target.
- The **storage** module, to know which disks a pool is — on the build side,
  through the settings that were exported? Or on the target, at first boot?
  That depends on Q-052's answer as well.
- `atomos build --settings`, for the PXE case (Q-034).

And §5 says the target-side crates — `atomos-init`, `atomos-testd`,
`atomos-vault`, `atomos-agent` — depend on **nothing** from the build side, with
`atomos-agent:` permitted no internal dependency at all in the table. So a
parser in `atomos-config` cannot be reached by the one program that needs it
most.

Three ways, and all three are a §5 amendment, which is why this is a question
and not a commit:

| | |
| --- | --- |
| **A fifteenth crate** — `atomos-settings`, depended on by the CLI, the agent and the modules | Honest about what it is: a file format two sides share. Costs a crate, and §5 says all the crates existed on day one |
| **`atomos-agent` owns it**, and the build side depends on the agent | Inverts the direction the master prompt draws, but the agent is the crate that already owns "networks, WireGuard profiles, access" at runtime |
| **`atomos-config` owns it**, and `atomos-agent` gains that one edge | Smallest diff. The edge is build-side-to-target, which is the direction §5 forbids — even though `atomos-config` knows nothing about building |

**Recommendation: the fifteenth crate.** The settings YAML is not the image
YAML — different lifetime, different author, different machine — and giving it
its own crate is what makes "the target side depends on nothing from the build
side" survive contact with it. But it is your table.

---

## Q-055 — The base image decides what our images contain, and nobody said so

| Field | Content |
| --- | --- |
| **Date** | 2026-09-26 |
| **Area** | `bootstrap`; the `apt` module's environment; §11b |
| **Status** | open — a decision about what an image contains, which is not one to make quietly |

Sweeping the finished image for things nobody put there found four fixed faults
(ldconfig's cache, D-Bus's machine id, Cloudflare as the resolver, the daily
`apt` upgrade) and one thing that is not a fault but is not ours either.

`debian:trixie-slim` ships six configuration files that change how `apt` and
`dpkg` behave in **our** builds:

| File | What it does |
| --- | --- |
| `etc/dpkg/dpkg.cfg.d/docker` | `path-exclude` for `/usr/share/doc`, man pages and locales — every package we install gets stripped |
| `etc/dpkg/dpkg.cfg.d/docker-apt-speedup` | `force-unsafe-io`: dpkg does not fsync |
| `etc/apt/apt.conf.d/docker-clean` | Deletes the archive cache after every install |
| `etc/apt/apt.conf.d/docker-gzip-indexes` | Keeps package indexes compressed |
| `etc/apt/apt.conf.d/docker-no-languages` | Skips translation files |
| `etc/apt/apt.conf.d/docker-autoremove-suggests` | Counts suggested packages when autoremoving |

Three things are true at once:

- **The effects are mostly what we would choose.** Smaller images, no fsync in a
  sandbox that is thrown away, no translations for a machine with one locale.
- **The decisions are not ours.** §3's reasoning is that a dependency we
  *resolve* is one we can reason about and a dependency we *hope for* is not;
  a `path-exclude` that decides whether our images have man pages is exactly
  that, and it changes when whoever builds the base image changes it. The apt
  module's own contract already says its environment is "fixed by the module".
- **They ship.** An operator reading `/etc/dpkg/dpkg.cfg.d/` on a machine this
  project built finds a file called `docker` on it.

**Recommendation: keep the effects, take the decision.** Write our own file with
the exclusions this project wants, remove theirs, and say in it why — then the
image contains what we decided, the size does not change, and the next base
image cannot change it behind us.

What makes it a question rather than a commit: whether an atomos machine should
have man pages and documentation at all is a choice about the product. Keeping
Docker's exclusions is the small image; dropping them is a machine where `man
nft` works. I would keep them, and I am not the one who answers to somebody
holding a console at three in the morning.

---

## Q-056 — Two rows for §7's table of oracles

| Field | Content |
| --- | --- |
| **Date** | 2026-09-26 |
| **Area** | CONTRIBUTING §7 |
| **Status** | open — a table in CONTRIBUTING, so it is proposed rather than added |

§7 lists which tool validates which generated thing: `unsquashfs` for the image,
`nft --check` for the ruleset, `systemd-analyze verify` for a unit. Two more now
exist, both already written and running:

| Generated | Oracle | Where |
| --- | --- | --- |
| An SSH key pair | `ssh-keygen -y` derives the public half from ours and the lines must match; `ssh-keygen -l` says what it is | `mechanism`, `atomos-engine/keys_oracle` |
| A `NetworkManager` keyfile | `nmcli --offline connection modify` round-trips it; a value it drops is a value we got wrong | not built — waits for Q-052 |

The first is in the pipeline today and is what makes "OpenSSH can read this key"
a fact rather than a hope. The second is waiting for the answer to Q-052 and is
listed so that the table and the code arrive together rather than a release
apart.

Nothing depends on the table being updated; the checks run either way. It is
here because the table is the place a reader looks for what is checked, and a
check that is not in it is one the next person writes again.

