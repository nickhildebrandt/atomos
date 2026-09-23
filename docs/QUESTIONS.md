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
| **Status** | open — this one is a measurement, not a preference |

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

**Interim approach:** no harness code is written. This is the first thing to
measure when the harness starts, and the result belongs in
`docs/measurements/`.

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
