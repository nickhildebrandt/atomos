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

---

## Q-017 — How WireGuard is written down

| Field | Content |
| --- | --- |
| **Date** | 2026-09-23 |
| **Area** | The schema; master prompt section 26 |
| **Status** | open |

**Question:** What shape does the WireGuard block take?

**Context:** The specification is clear about the *behaviour* and leaves the
spelling open, and the spelling is what would have to be unwound if I guessed
wrong. Four things have to be expressible and they pull in different
directions:

- a network of its own **or** joined into an existing one, where joining means
  the peers inherit that network's access limits;
- several users and several endpoints, but **one access per network**;
- keys generated at build time and stored, **or** managed client-side with
  atomos creating them only in the image;
- the server's private key living in the vault and being fetched on first
  start, while a peer's key belongs to the peer.

**What I would propose**, written down so it can be argued with rather than
discovered later:

```
wireguard:
  network: vpn          # an existing network to join, or a new name to create
  endpoint: vpn.example.com:51820
  key: vault:wg_server  # the server's own key, always a reference
  peers:
    - name: nicks_laptop
      key: <public key>        # supplied
    - name: ops_phone
      key: generate            # made at build time, private half handed over once
```

**Why I have not built it:** the join-versus-create distinction is the part I
am least sure of. If `network:` names an existing network, the peers are
bridged into it and the firewall matrix already governs them; if it names a new
one, that network needs an address range, and the range has to come from
somewhere the schema does not currently offer. Guessing produces either a
field that is ignored in one mode or two blocks that mean almost the same
thing.

**Interim approach:** not implemented. Nothing depends on it.

---

## Q-018 — How external exposure is expressed, and how it meets `reachable_from`

| Field | Content |
| --- | --- |
| **Date** | 2026-09-23 |
| **Area** | The schema; master prompt sections 13 and 26 |
| **Status** | open — blocks the certificate contradiction check |

**Question:** Exposure to the outside is one global setting with two variants.
How does it compose with `reachable_from`, which already exists on a service?

**Context:** Two rules are both in force and they overlap:

- `reachable_from: [private]` on a service says which networks reach it. That
  is the only way to open a port, deliberately.
- Exposure is a **global** choice: services only over WireGuard, or WireGuard
  plus individually enabled services. It must be simple, and explicitly must
  not become a set of rules combined by hand.

If a service says `reachable_from: [external]` and `external` is the public
network, has it exposed itself — bypassing the global setting — or is that a
contradiction the check step should refuse? The first makes the global setting
advisory, which it is not meant to be. The second means `reachable_from` and
exposure are two mechanisms for one thing, which the schema rules forbid.

**What I would propose:** the global block names the exposed services, and
`reachable_from` stays about internal networks only. Naming a public network in
`reachable_from` then becomes a contradiction with a remedy pointing at the
exposure block. That keeps one mechanism per question: *which internal networks
reach this* versus *is this reachable from outside at all*.

**What this blocks:** the check the follow-up explicitly asked for — a public
certificate requested while exposure is "exclusively over WireGuard", where no
HTTP challenge can get through. It needs the exposure block to exist.

**Interim approach:** I have made `ssh.reachable_from` refuse a network marked
`public: true`, because leaving it silently permitted would contradict "nothing
is opened outward as a side effect" while the global setting does not exist. If
the exposure block later permits it, that check relaxes rather than being
rewritten.

---

## Q-019 — Where the address-tracking tool lives

| Field | Content |
| --- | --- |
| **Date** | 2026-09-23 |
| **Area** | §5; master prompt section 13 |
| **Status** | open |

**Question:** The tool that determines and updates the public address is
written in Rust here rather than taken from a dynamic DNS client. Which crate
is it?

**Context:** It runs on the target system, periodically, and talks to an
external service. The three existing on-target crates are `atomos-init` (PID
1), `atomos-testd` (test images only) and `atomos-vault` (secrets), plus
`atomos-agent` (the runtime socket). None of them is obviously it.

`atomos-agent` is the closest — it already runs continuously and already knows
about networks — but an agent that also makes outbound HTTP requests on a timer
is a different security proposition from one that answers a local socket.

**Options:** a fourteenth crate; inside `atomos-agent`; or a small binary
emitted by `atomos-image` the way the init and test daemons are.

**Why it matters now:** whichever it is will need the credential for the
external service from the vault, and that shapes what the vault has to expose
to a process that is not the builder.

**Interim approach:** not implemented.

---

## Q-020 — Can the test harness run entirely unprivileged?

| Field | Content |
| --- | --- |
| **Date** | 2026-09-23 |
| **Area** | `atomos-testkit`; master prompt section 21 |
| **Status** | measured; the shape of the harness is still open |

**Question:** The specification says an unprivileged harness "would be the
nicer variant" and asks for it to be investigated. Can QEMU plus the simulated
networks run without privilege?

**Context:** The pieces are: QEMU with KVM (needs `/dev/kvm`, which is a group
membership rather than root), network namespaces for the simulated networks
(unprivileged user namespaces can create them), and virtual interfaces between
them (`veth` pairs inside a user namespace work; a bridge in the *host*
namespace does not).

Measurement 0001 already established that the build sandbox's uid mapping needs
a setuid helper, and the same question arises here in a different form.

**Why it is not a preference:** an unprivileged harness is one a contributor
can run without being trusted with root, which changes who can reproduce a
failing test. That is worth measuring rather than assuming in either direction.

**Answered, in part:** [measurement 0003](measurements/0003-unprivileged-boot-harness.md).
On this machine an ordinary user can open `/dev/kvm`, create a user namespace,
create a network namespace inside it, create `veth` pairs and `tap` devices in
that namespace, and boot QEMU with KVM. So the pieces are reachable without
privilege.

What remains open is the shape of the harness rather than whether it can exist:
how it reaches the guest to make assertions — virtio-serial needs no network at
all, which may make the whole question smaller than it looks — and what a skip
should say on a machine whose `/dev/kvm` is not reachable, which is a group
membership and not something the harness can fix for itself.

**Interim approach:** no harness code is written yet, but the measurement is
done and the answer is not "no".

---

## Q-021 — What `atomos test <image>` needs from an image

| Field | Content |
| --- | --- |
| **Date** | 2026-09-23 |
| **Area** | `atomos-cli`, `atomos-testkit`; master prompt section 23 |
| **Status** | open |

**Question:** The expectation set is embedded in the image so that
`atomos test <image>` works on an image this machine did not build. In what
form, and where?

**Context:** Two claims already derived cannot be checked without something
beyond the image:

- `FileMatchesSource` needs the build tree the configuration came with;
- `ArtefactExists` is about what the build produced, not about the image.

Both are marked as reporting "not run" rather than passing, which is right —
but it means `atomos test` on a foreign image is honestly partial, and how much
of the set survives that is worth knowing before the embedding format is
chosen.

**Interim approach:** the expectation set is derived and printable
(`atomos validate --expectations`) but is not embedded anywhere.

---

## Q-022 — Where tests live, and whether the `unit` stage means anything

| Field | Content |
| --- | --- |
| **Date** | 2026-09-23 |
| **Area** | §7, §10; `ci/run-all.sh` |
| **Status** | open — the pipeline exits 2 until it is answered |

**Question:** Every test in the repository is an integration test under
`tests/`. The `unit` stage runs `cargo test --lib --bins`, finds nothing, and
now says so. Is that permanent?

**Context:** The stage used to print "unit tests passed" after running zero
tests, which is why this surfaced. It is now an honest skip, and an honest skip
is uncomfortable on purpose — but a stage that will skip forever is not
better than no stage.

Three ways out, and they are genuinely different positions:

1. **Tests stay in `tests/`.** Then `unit` and `integration` are one stage
   split along a cargo target boundary that means nothing here, and the stage
   list in §10 should say so.
2. **Private functions get `#[cfg(test)]` tests.** There are a few worth it on
   their own terms — the symbolic mode parser, the source-path resolver — but
   writing them *to clear a skip* is precisely the reason §7 says not to write
   a test.
3. **The split follows the level hierarchy instead of cargo's target kinds:**
   L1–L2 in one stage, L3–L4 in another. That matches what §7 actually
   describes, and would mean renaming both stages.

**Why I have not decided:** the third is the one I would pick, and it changes
the stage names that §10 fixes in a table. Renaming a paragraph of the contract
to fit an implementation detail is the wrong way round, so it waits.

**What has happened since:** the skip is gone, but not because the question was
answered. `atomos-image` has a `#[cfg(test)]` module because two things there
— the checksum as a function, and the size gate with a limit small enough to
cross — cannot be reached from outside the crate. That is position 2 arriving
one file at a time, for the right reason in that one case. Whether it is the
rule or the exception is still open.

**Interim approach:** tests go wherever they can reach what they need to
reach, and the question is revisited once there is more than one file with an
answer.

---

## Q-023 — A real Debian tree carries an attribute squashfs cannot store

| Field | Content |
| --- | --- |
| **Date** | 2026-09-23 |
| **Area** | `atomos-image::squashfs`; decision 0005 |
| **Status** | open — this one blocks packing a real root filesystem |

**Question:** POSIX ACLs are stored as `system.posix_acl_access`. squashfs
records an attribute's prefix as a *number* and has numbers for exactly three:
`user.`, `trusted.` and `security.`. There is no way to put an ACL in the
image. What should the build do about the one Debian ships?

**Context:** This is not hypothetical. [Measurement 0001] counted the extended
attributes in a real Debian root filesystem built by our own pipeline: two, and
both are POSIX ACLs on `/var/log/journal`. systemd puts them there so that
members of `systemd-journal` can read the journal.

The two available behaviours are both bad in different ways:

- **`mksquashfs` warns and drops it.** The image builds, the ACL is gone, and
  the only trace is a line in the output nobody read. §6a forbids that shape.
- **We refuse the tree.** Which is what decision 0005 says to do with anything
  outside the subset, and what the writer does today — so a real Debian
  filesystem cannot currently be packed at all.

**What I think the answer is, written down to be argued with:** the stripping
is a decision, so it should be made where decisions are visible — in the
configuration, or by whichever module owns `/var/log/journal`, and not by the
packer. The packer keeps refusing, because a packer that drops things is a
packer you cannot trust with the things it kept.

But that leaves the question of what happens to journal access on the running
system, and that is a question about the target system rather than about the
image format.

**Why I have not decided:** the answer changes what a real build does, and
getting it wrong means either an image that silently loses access control or a
build that cannot run at all.

[Measurement 0001]: measurements/0001-squashfs-backhand-vs-mksquashfs.md

---

## Q-024 — Which block size the image ships with

| Field | Content |
| --- | --- |
| **Date** | 2026-09-23 |
| **Area** | `atomos-image::squashfs` |
| **Status** | open — a measurement, not a preference |

**Question:** 128 KiB or 256 KiB?

**Context:** The writer uses 128 KiB, which is `mksquashfs`'s own default.
[Measurement 0001] ran at **256 KiB**, so its numbers — 7.0 s and 1.07 GiB of
peak memory — are not a baseline the current writer can be compared against
directly.

The trade is real and goes both ways. A larger block compresses better, because
the compressor sees more context, and it means fewer blocks and a shorter block
list in every large file's inode. It also means that reading one byte costs
decompressing a quarter of a megabyte, and the root filesystem here is read
block by block for the life of the system, out of a tmpfs overlay that is
already holding the decompressed pages.

**What it needs:** both, measured on the same tree, for image size and for the
cost of a cold read. Not a preference.

---

## Q-025 — The speed gate decision 0005 sets has not been run

| Field | Content |
| --- | --- |
| **Date** | 2026-09-23 |
| **Area** | `atomos-image::squashfs`; decision 0005, requirement 5 |
| **Status** | open — the writer is correct and unmeasured |

**Question:** Is our writer at least as fast as `mksquashfs` on our input, and
what does it cost in memory?

**Context:** Decision 0005 states it as a requirement with a number attached:
*"At least as fast as `mksquashfs` on our input, measured, with the numbers in
`docs/measurements/`. The 7.0 s and 1.07 GiB of peak memory from measurement
0001 are the baseline to beat."*

Nothing about that has been done. The writer is proven correct — by round trip
against a reader written from the format description, and across an
implementation boundary against `unsquashfs` — and entirely unmeasured.

**What it needs, and why it is not a five-minute job:**

- A real Debian root filesystem, built by our own pipeline. The one measurement
  0001 used came from a v1 build with the layer cache on btrfs, because the tar
  form is lossy. v2 cannot produce one yet: there is no engine, no OCI pull and
  no module.
- The same block size on both sides, which is Q-024 above.
- A way to hand the writer a tree of that size. Contents arrive as slices,
  which is what a memory map gives you — but nothing here maps files yet, and
  reading six hundred megabytes into memory would measure the reading.

**Until then:** the writer is not to be treated as meeting decision 0005. It
meets four of its five requirements and the fifth is unattempted.

---

## Q-026 — Where an acceptance test that spans two crates belongs

| Field | Content |
| --- | --- |
| **Date** | 2026-09-23 |
| **Area** | §5; `atomos-image`, `atomos-init`, `atomos-testkit` |
| **Status** | open — working around it, visibly |

**Question:** The test that boots `atomos-init` needs an image to boot, and
building one needs `atomos-image`. §5 says `atomos-init` "depends on nothing
from the build side" and that it must "stay small and independently
auditable". Does that include a development dependency used by a test?

**Context:** A dev-dependency never enters the shipped binary, so the
auditability argument does not obviously reach it. But §5's sentence is
emphatic and §16 says a rule one disagrees with gets changed by the owner, not
worked around — so the test lives in `atomos-image` instead, where it is out of
place: that crate now contains the acceptance test for another crate's binary,
and builds it by invoking cargo rather than by depending on it.

Three ways out:

1. **Dev-dependencies are outside §5**, stated in the paragraph. The direction
   check already reads only `[dependencies]` and `[build-dependencies]`, so the
   rule and the check would then agree with each other, which today they do
   only by accident.
2. **`atomos-testkit` owns every acceptance test**, which is what its row in the
   table already says: "Test harness, QEMU, level hierarchy". It would need
   `atomos-image` and `atomos-init` in its allowed set, which is a table change
   rather than a paragraph change.
3. **Leave it.** The test works where it is, and the oddity is one comment.

**Which I would pick:** the second. The table already names testkit as the home
for QEMU tests, and a harness that cannot reach the things it boots is a
harness in name only. But it is a change to the table §5 fixes, so it waits.

**Interim approach:** the test sits in `atomos-image/tests/qemu.rs` with a
comment saying why and pointing here.

---

## Q-027 — Three changes to the enforcement itself, for confirmation

| Field | Content |
| --- | --- |
| **Date** | 2026-09-23 |
| **Area** | §3, §15, §16; `ci/run-all.sh`, `Cargo.toml` |
| **Status** | open — done, and flagged rather than left quiet |

**Question:** Writing `atomos-init` needed three changes to how rules are
checked rather than to what they say. None of them is an exception I granted
myself — I think each is the check being wrong about its own scope — but §16 is
clear that a rule one disagrees with gets changed by the owner, so each is here
to be confirmed or overturned.

**1. `execv` in the syscall module is a handover, not an invocation.**
Written up as [decision 0009](decisions/0009-exec-is-not-an-invocation.md).
§3's concern is a build depending on another program being installed; PID 1
becoming the real init has no child, no `PATH` lookup and nothing to install.
Everything else stays banned there, checked by writing one.

**2. A `SAFETY` comment may span several lines.** The check wanted it on the
line immediately above the `unsafe`, which is a rule that pushes towards terse
justifications — the opposite of what it is for. It now reads the whole comment
block above. Verified still closed by removing a justification and watching it
fail.

**3. `unsafe_code` left the workspace lint table.** Cargo inherits such a table
whole or not at all, and Q-004 needs exactly one crate to say
`deny` where the others say `forbid`. The level is now at each crate root,
which the `unsafe` stage was already checking for by name — along with the
number of `allow`s, where they are, and the `SAFETY` comments. The attribute
and the stage together say more than the table did.

**What would change if any is overturned:** the first needs §15 to name a fifth
exception instead. The second and third are mechanical.
