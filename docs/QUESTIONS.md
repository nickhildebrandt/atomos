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

---

## Q-028 — What still has to be measured, once there is something to measure it on

> **Mostly answered.** [Measurement 0004](measurements/0004-squashfs-writer-against-mksquashfs.md)
> ran on a real Debian root filesystem pulled by v2's own pipeline. Fidelity is
> proven — 3,269 entries, zero content differences. Speed is answered too, in
> two steps: the writer as first built was 5.4× slower as each ships but only
> 1.3× slower per core, so blocks are now compressed on every core, and it
> packs the same tree in **0.73 s against `mksquashfs`'s 0.86 s**. Peak memory
> is 262 MiB against 240.6, which is the figure
> [Q-029](#q-029--a-base-image-is-read-into-memory-whole) asked for.
>
> The block size is measured too, in
> [measurement 0005](measurements/0005-block-size.md). What is left of this
> entry is one of the two advantages the writer was told to build: reusing
> packed output for unchanged layers. The other — registry to image without
> touching the disk — is how a build works now
> ([decision 0010](decisions/0010-the-tree-is-data.md)).

| Field | Content |
| --- | --- |
| **Date** | 2026-09-24 |
| **Area** | `atomos-image::squashfs`; decision 0005, Q-024, Q-025 |
| **Status** | open — not a question, a task with a prerequisite |

Two measurements are decided and cannot be run yet, because both need a **real
Debian root filesystem built by v2's own pipeline**, and v2 has no engine, no
OCI pull and no modules.

1. ~~**Block size.**~~ Done in [measurement 0005](measurements/0005-block-size.md):
   256 KiB is 5.7 % smaller and no faster to read sequentially, and 128 KiB
   halves the decompression a random read costs. 128 KiB stays. What that
   measurement could not do is read from a *mounted* image, which is the case
   the choice is actually about; the boot test is where that belongs.
2. ~~**Peak memory, ours and theirs.**~~ Done in measurement 0004: 262 MiB
   ours against 240.6 MiB `mksquashfs`, for a 75 MiB tree. That is what turns
   the design's limit in
   [Q-029](#q-029--a-base-image-is-read-into-memory-whole) from a feeling into
   a figure.
3. **The writer against `mksquashfs`.** Baseline 7.0 s and 1.07 GiB of peak
   memory ([measurement 0001](measurements/0001-squashfs-backhand-vs-mksquashfs.md)).
   The writer is to be built so that it can exploit what `mksquashfs` cannot —
   the cache and the layer structure — rather than merely matching it. If it
   loses and nothing is left to win, the answer is a deliberate §3 exception for
   `mksquashfs` **at build time only**; the runtime rule does not move. Same
   category as libzstd.

This entry exists so that neither is mistaken for done, and so that whoever
gets the first real root filesystem out of the pipeline knows what to run.

---

## Q-029 — A base image is read into memory, whole

| Field | Content |
| --- | --- |
| **Date** | 2026-09-24 |
| **Area** | `atomos-oci::layer`; `atomos-image::squashfs` |
| **Status** | settled: the memory approach stays, and the number its limit was waiting for is [measured](measurements/0004-squashfs-writer-against-mksquashfs.md) |

**What it is:** `layer::flatten` holds every file's contents in memory while it
works out what an image contains. A Debian root filesystem is around six
hundred megabytes, which is nothing on a build machine and is not nothing
forever.

**Why it is that way, deliberately:** the whole point of reading a layer as
data is that nothing decides what to do with ownership — running unprivileged,
no process here can give a file to `root`, and the squashfs writer takes
ownership as an *argument*. Keeping the tree in memory is what lets those two
meet without a sandbox in between.

**What the alternatives cost, so the next person does not re-derive it:**

- **Write files out and keep a metadata table beside them.** Bounded memory,
  and two things that can disagree — and the table is a second source of truth
  for something the filesystem already half-holds.
- **Write files out inside a user namespace with real ownership.** One source
  of truth and no table, at the cost of the sandbox being required before
  anything can be packed. That is what v1 did.
- **Stream layer by layer into the packer.** Bounded memory and no table, but
  the packer would have to accept entries in an order the image decides rather
  than the order squashfs wants, and a later layer replacing an earlier file
  means the packer cannot write anything until the last layer is read.

**Why it is not merely the simplest:** it is also the fastest of the four. Each
layer is read from disk once and everything after that is memory; every
alternative trades memory for disk work it then has to do again.

**Where it breaks, and how:** the only limit is absolute consumption, and it is
not a gradual one. Up to the point where the machine starts swapping this is
the quickest route; past it, it collapses rather than degrades.

**What it costs, measured:** **262 MiB peak for a 75 MiB tree**, against
`mksquashfs`'s 240.6 MiB on the same input
([measurement 0004](measurements/0004-squashfs-writer-against-mksquashfs.md)).
Roughly three and a half times the apparent size, and within a tenth of what
the tool that writes files out needs anyway. So the ceiling is real but distant:
a tree would have to be some gigabytes before a build machine noticed.

**When to act:** when a base image is large enough that a build machine
notices, or when the build needs a sandbox for another reason anyway — at which
point the alternative that writes files out costs nothing extra.

---

## Q-030 — Two hardening directives left out of the baseline

| Field | Content |
| --- | --- |
| **Date** | 2026-09-24 |
| **Area** | §12; `atomos-modules::systemd` |
| **Status** | open — left out deliberately, and worth confirming |

The unit baseline carries twenty directives no caller can turn off. Two that
systemd offers are **not** in it, and their absence looks like an oversight
rather than a decision, so it is written down.

**`MemoryDenyWriteExecute=yes`** stops a process making a page both writable
and executable. It also stops every just-in-time compiler, which is most
application runtimes — Java, Node, .NET, anything with a modern JavaScript
engine. §12 says hardening never goes so far that legitimate function breaks,
and a directive that has to be switched off for half the callers is a switch
rather than a baseline. A switch is what §12 forbids.

**`PrivateDevices=yes`** takes away `/dev/net/tun`, which is what a VPN needs,
and the block devices an installer needs. Device access looks like a
capability: something granted positively, in the caller's description, where it
is visible — rather than a blanket the caller then has to fight.

**What I would propose**, if it is wanted:

| | |
| --- | --- |
| `MemoryDenyWriteExecute` | In the baseline, with a **named §15 exception** for the runtimes that cannot live under it — so that turning it off is a decision somebody made and wrote down, not a field |
| `PrivateDevices` | Not in the baseline; a `devices:` grant in the internal interface, listing what a service may reach, the way capabilities already work |

Neither is built, because the first needs an exception only the owner can
grant and the second needs a caller that wants a device — and there is none
yet.

---

## Q-031 — Installing packages means running somebody else's shell scripts

| Field | Content |
| --- | --- |
| **Date** | 2026-09-24 |
| **Area** | §3, §15.4; the apt module; `atomos-engine` |
| **Status** | **open, and it blocks the apt module** — nothing is being built on an assumption here |

**What it is:** §3, as reversed, says linking an established C library is fine
and **invoking an external command is forbidden on every build path**, with two
named exceptions: `newuidmap`/`newgidmap` while the sandbox is set up (§15.4),
and `execv` as atomos-init's handover ([decision 0009](decisions/0009-exec-is-not-an-invocation.md)).

A Debian package is not data that can be unpacked. Every package may carry
`preinst`, `postinst`, `prerm` and `postrm` **shell scripts**, and dpkg runs
them; `ldconfig`, `update-alternatives`, `systemctl preset` and the whole
trigger mechanism run through them as well. A root filesystem assembled by
unpacking `.deb` archives and skipping the scripts is not a Debian system —
it is one with no dynamic linker cache, no alternatives, no unit presets, and
no `ca-certificates` bundle, and it fails at boot rather than at build.

So installing packages means running programs. There is no version of the apt
module that does not.

**What the options actually are:**

| | What it means | What it costs |
| --- | --- | --- |
| **A. A named §3 exception for the sandbox** | Inside the build sandbox (§15.4), atomos may invoke `apt-get` and `dpkg` **from the image's own root filesystem**, never from the host | One more exception, written down like the other two. The host is untouched: the binaries are the ones the base image shipped, under the digest the lockfile pins |
| **B. Implement dpkg** | We unpack `.deb` ourselves and keep the dpkg database ourselves — and still invoke a shell for every maintainer script | The exception is needed anyway, and now there is a second implementation of a database that dpkg, apt and every Debian tool on the image also writes to |
| **C. No packages** | The image is the base image plus what atomos writes | Not a system anybody asked for. `packages:` is in the schema |

**What I would propose:** A, phrased narrowly enough to be checkable — *inside
the build sandbox, from the image being built, with no network beyond the
configured mirror, and with the environment fixed (`DEBIAN_FRONTEND=noninteractive`,
no recommends, no interactive prompts).* Those conditions are the apt module's
§5a standards in any case, so the exception and the module's contract are the
same sentence.

**The sub-question, which is separate and smaller:** two builds from the same
YAML a week apart get different package versions, and §13 asks for byte
identity from identical inputs. The answer I would build unless told otherwise
is that **the lockfile records every package's name, version and digest**, and
a build that is given a lockfile fetches exactly those — so "identical inputs"
includes the lockfile, and a build without one resolves afresh and writes a new
one. What that does not solve is a version the mirror has since dropped;
`snapshot.debian.org` is the usual answer and it is a second source to trust.

**Why this is being asked rather than assumed:** it is a §3 exception, and §3
exceptions are the owner's. The apt module is the one thing on the current list
that cannot be built without the answer, so it is logged and the work goes
elsewhere until it comes.

**What else waits on it: the build sandbox.** §15.4's sandbox exists to run
something — `apt-get`, `dpkg`, the maintainer scripts — and if the answer to
the above is A it is the boundary those run inside, with a shape that follows
from it: materialise the tree, run, read the result back as entries
([decision 0010](decisions/0010-the-tree-is-data.md)). If the answer is B it is
a different boundary, and if it is C there is nothing for it to do. So the
sandbox is not being built on a guess; it is the next thing, and it is one
answer away.


---

## Q-032 — The tree a module writes into became data

| Field | Content |
| --- | --- |
| **Date** | 2026-09-24 |
| **Area** | §3, §13, §15.4; `atomos-modulekit::rootfs`, `atomos-engine::bootstrap` |
| **Status** | decided while the document was silent — [decision 0010](decisions/0010-the-tree-is-data.md) — and logged here to be confirmed or overturned |

**What was decided:** `Rootfs`, the handle a module writes through, holds the
image as data — path, contents, mode, **owner**, extended attributes — rather
than being a directory on disk. The base image is folded into it, modules write
into it, and the packer is handed it.

**Why it could not wait:** the next base module is the account module, and a
home directory belongs to the account. A build runs unprivileged and cannot
give a file to anybody, so a tree on disk would have needed an ownership table
beside it — two things that can disagree about one fact, which is exactly what
[Q-029](#q-029--a-base-image-is-read-into-memory-whole) rejected one level up,
for the layer reader.

**What it changes that is visible:** a build never touches the disk between the
registry and the image; a module gets `&mut Rootfs`; and a symbolic link the
base image shipped can no longer redirect a write, because the tree knows what
`/lib` is.

**What it leaves for later, deliberately:** the build sandbox now has an
explicit boundary — it materialises the tree it is given, runs, and reads the
result back as entries, the way a layer is read. That is more work than a
shared directory would have been, and it is the one place where something
outside our code touches the image, so it is worth seeing.

---

## Q-033 — The cache keeps everything, and the btrfs backend lost its reason

| Field | Content |
| --- | --- |
| **Date** | 2026-09-24 |
| **Area** | §5, §13; `atomos-cache`, [the cache](build/cache.md) |
| **Status** | open — the cache works and two things about it are deliberately unbuilt |

**Nothing is ever removed.** A step's result is stored under its key and stays
there. Most entries are kilobytes; the one that will not be is the package
step, and a machine that builds a few configurations a week will accumulate
several of those. A cache that grows without bound is one somebody eventually
deletes by hand, which is the worst of both worlds — no bound and no
predictability.

What it should be bounded by is a decision rather than a detail:

| | What it means |
| --- | --- |
| **Size** | A ceiling, oldest-unused first. Predictable disk, and a build that was cheap yesterday can be expensive today |
| **Age** | Anything not used in *n* days. Predictable behaviour, unpredictable disk |
| **Nothing** | `atomos cache clear`, and it is the operator's business. Honest, and it makes the tool's footprint something they have to know about |

I would build the first, with the ceiling as a number in the tool rather than a
field in the YAML (§11b) — but a cache that deletes things is a cache that can
delete the wrong thing, so it is worth saying out loud first.

**The btrfs backend has lost most of its reason.** §5 names two backends,
btrfs and tar, and the btrfs one was for a build whose tree lives on disk: a
subvolume snapshot makes "the image after step N" free. Since
[decision 0010](decisions/0010-the-tree-is-data.md) the tree is data and a
cache entry is a layer of a few kilobytes, so there is nothing for a snapshot
to be cheap about. What is left that btrfs would buy is reflinking large
entries, which needs an ioctl this crate cannot make under `forbid(unsafe_code)`
without a new dependency.

So the store is one backend today: a file per key, written atomically. If the
two backends are still wanted, the thing to say is what the second one is for
now that the first is not copying root filesystems around.

**A third thing that was a question and is now done:** the base image's layers
are kept under their digests, in a second store beside the first, and a build
asks the cache before the registry. What is still asked every time is which
digest a *tag* names, because that can move.

---

## Q-034 — A logical network has no device until somebody says which one

| Field | Content |
| --- | --- |
| **Date** | 2026-09-24 |
| **Area** | §11b; the network, firewall and storage modules; the installer |
| **Status** | **open, and it blocks the network block** — which the master prompt calls the largest functional block of the project |

**What it is:** the configuration names networks logically — `private`,
`external` — and never `eth0`, which is right: the file describes networks and
the machine in front of you decides which socket each one is. The master prompt
says the assignment "happens in the installer and lands in the settings YAML".

That settings YAML does not exist yet, and until it does, a build cannot write
a finished NetworkManager profile. A profile has to say which device it is for
— by name or by MAC — and an image that guessed would configure the wrong
socket on every machine but one. The same gap reaches further than it first
looks:

| What is blocked | Why |
| --- | --- |
| The network module | A connection profile with no device is a profile NetworkManager applies to whatever it finds first |
| The firewall module's rules | Rules bind to interfaces; the master prompt says they bind to stable connection names, which is the same unanswered question |
| The storage module | The same shape one layer down: a pool says what it needs and the installer decides which disks those are |

**What the options look like, so the next person does not re-derive them:**

| | What it means |
| --- | --- |
| **A. The image carries complete profiles, the installer writes them** | The build writes nothing about networks; the installer does, from the settings YAML. Simple, and it moves the whole network block out of the build and into a component that does not exist |
| **B. The image carries profiles with a hole, first boot fills it** | The build writes everything except the device binding; something at first boot reads the settings and binds. The build keeps the knowledge and the runtime keeps the one fact only it can know |
| **C. The configuration may name a device after all** | A field for `eth0`. Cheap, and exactly the thing §11b exists to refuse |

**What I would propose:** B, with the settings YAML read by a first-boot unit
that writes only the binding — so a profile in the image is readable, testable
and complete except for the one line that cannot be known at build time. It
also gives the test image something to bind against, which A does not.

**Why this is being asked rather than decided:** it settles what the installer
is, and the installer is a component with its own phase. Deciding it here would
be deciding the shape of something else from inside a module.

**What can be built without the answer**, and is therefore what happens next:
the parts of the network block that name no device — the DNS and DHCP
configuration for a network we serve, the hardening that turns IPv6 off, and
the firewall's baseline, which is the same on every machine and is what §11d
means by the firewall always being on.
