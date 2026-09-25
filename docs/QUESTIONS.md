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
| Q-041 | The kernel comes out of the root filesystem — nothing on a UKI machine reads `/boot/vmlinuz` and the image is unpacked into RAM. The modules all stay: hardware changes and a disk can move to another machine |
| Q-042 | Separate files beside the binary, found by `atomos build` and never through a shell. `include_bytes!` is a comfort for later, not a must, and nobody is forced to install a musl target to compile this |
| Q-043 | No D-Bus. The timezone is asked of the C library — the time twice, once with the zone named — and the keyboard's live claim waits for something that applies a keymap (Q-045) |
| Q-036 | Both spellings: unit-less counts packets, a byte unit counts bytes. And the general rule — every service is rate limited, per client, high, and on without anybody switching it on — §12 |
| Q-037 | nftables may be installed as a test oracle. `nft --check -f` runs from the `mechanism` stage in a network namespace of its own, and the general rule that generated configuration is validated by the tool that reads it is §7 |
| Q-034 | Hardware assignment always comes from outside the YAML: with PXE the MAC is known at build time and the profile is complete; with the installer the build writes everything but the binding and the installer fills that line. The same shape for storage and for firewall rules |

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

## Q-038 — Nothing in the image gives an interface an address

| Field | Content |
| --- | --- |
| **Date** | 2026-09-24 |
| **Area** | `networks`; D-31 (NetworkManager); the installer's half of Q-034 |
| **Status** | open — three separate holes, two of which need an answer before anything can be written |

The serving half of a network is built: DHCP, DNS, the clock, the firewall
between networks, and forwarding. **The addressing half is not, and nothing in
the image supplies it.** A machine built today serves `private` on an interface
that has no address and does not exist. `dnsmasq` writes `interface=private`,
nftables writes `iifname "private"`, and nothing ever creates that name or puts
`192.168.10.1/24` on it.

The backend is decided — D-31, NetworkManager, not networkd — and the derived
expectations already ask `nmcli connection show` about it. So the shape is a
keyfile per network, `/etc/NetworkManager/system-connections/<name>.nmconnection`,
0600, named after the logical network.

**What is device-independent and can be written now.** An ethernet network with
a static address or DHCP: `[connection] id=private interface-name=private`,
`[ipv4] method=manual address1=192.168.10.1/24`, `[ipv6] method=disabled`. The
`interface-name` is not a binding — it is the logical name, and the *binding*
is the one line that makes some socket answer to that name, which is a systemd
`.link` file matching a MAC. That file is the installer's (Q-034), and this is
the neatest possible split: everything in the image is complete, and the
installer writes one file that never mentions an address.

**Hole 1 — the parent of a VLAN.** `vlan: 10` on `private` means a VLAN device
on top of a physical one. The keyfile needs `[vlan] parent=<something>`, and
the schema does not say what: it deliberately describes networks and not
sockets. The schema's own argument is that *several* VLANs share one physical
interface, so "the parent is this network's own link" cannot be right either.
Either a convention is needed (one trunk per machine, under a fixed name that
the installer binds, e.g. `trunk`), or the schema grows a way to say which
physical link a VLAN sits on — which is a socket in a file that is about
networks. **Recommendation: the convention.** One name, written down once, and
the installer binds exactly one socket to it; a machine with two trunks is not
a configuration this schema can express today and saying so is better than half
an answer.

**Hole 2 — PPPoE credentials.** `address: pppoe` is in the flagship example and
a PPPoE session needs a username and a password. The password is a secret, so
it is a `vault:` reference and never a literal — but there is no field for
either. A profile written without them is a profile NetworkManager will not
bring up. **Recommendation:** `pppoe: { username: …, password: vault:isp }`
beside `address: pppoe`, refused by the check step when `address` is `pppoe`
and the block is absent.

**Hole 3 — the WLAN passphrase.** `wlan.passphrase` is already a vault
reference, and the keyfile would have to carry the passphrase itself. It cannot
be written at build time: the point of the vault is that the image does not
hold the plaintext. So a wireless profile is written without the secret plus
something at boot that asks the vault for it and hands it to NetworkManager —
which is the first time a module needs the vault at runtime, and worth doing
deliberately rather than as a side effect of this.

**Now observed rather than predicted.** The acceptance test boots an image
this tool built, and `dnsmasq` is the one service that fails on it:
`dnsmasq: unknown interface private`. The test asserts that shape, so the day
this is built the assertion fails and somebody deletes it.

**What is blocked by what:** hole 1 blocks the flagship example (`vlan: 10`),
hole 2 blocks it as well (`address: pppoe`). So the simple ethernet case could
be built today and would not be exercised by the example that matters. Given
that, this is written down whole rather than built by thirds.

---

## Q-039 — The two halves of an SSH key this project does not yet have

| Field | Content |
| --- | --- |
| **Date** | 2026-09-24 |
| **Area** | `atomos-modules::ssh`; `ssh.users.keys: generate`; the first boot |
| **Status** | open — the `declared` half is built and works; both of these are refused or deferred rather than guessed |

### `keys: generate` — where does the private half go?

The schema has it and the check step already reasons about it: a pair is made
at build time, the public half goes on the account, and **the private half
never enters the image and never enters the vault** — it is handed to the
person running the build, once, and that is the only copy.

Two things are undecided, and neither can be picked quietly:

1. **How it is handed over.** Written to standard output, where it lands in a
   terminal scrollback and quite possibly in a CI log? To a file beside the
   image, which is then a private key sitting in a directory somebody will
   `rsync`? To a path the operator names, so the decision is theirs? The last
   is the only one that does not choose a hiding place on the operator's
   behalf, and it needs a flag on `atomos build` — which is a CLI decision.
2. **What generates it.** Nothing in the workspace can make an ed25519 key
   today. It means a dependency (`ed25519-dalek` plus something that writes
   OpenSSH's private key format, or `ssh-key`, which does both), and §4 wants
   a paragraph in `docs/decisions/` saying why that one. Shelling out to
   `ssh-keygen` is not available: §3 forbids invoking a program on a build
   path, and the §15.5 grant is the package module's alone.

Until both are answered, a configuration that says `keys: generate` is
**refused at planning time** with a message naming this question and pointing
at `keys: declared`. Nothing is half-built.

**Recommendation:** an explicit `--private-key <path>` on `atomos build`,
refusing to overwrite and writing 0600; and `ssh-key` for the format, because
the OpenSSH private key encoding is where a hand-rolled implementation would
quietly go wrong.

### Host keys — they are made on first boot, and then?

This is built, and it works: the host keys the package generated inside the
build sandbox are **removed** from the image (they would otherwise be the same
on every machine built from one configuration), and Debian's own
`sshd-keygen.service` is enabled, which makes a fresh set on first boot. That
matches master prompt section 25 exactly: machine-own keys are one of the two
things left for the first start.

**What is not settled is how long they last.** `/etc` is a RAM overlay over a
read-only image, and `ConditionFirstBoot=yes` is true whenever the machine ID
is uninitialised — which, with nothing persistent underneath, is *every* boot.
So every reboot produces a new host key, and every client says the host
identification has changed. For an operator that is indistinguishable from
being attacked, which is the worst possible way to spend that warning.

The fix belongs with storage and the first boot rather than here: the machine
ID and `/etc/ssh` host keys live on the data partition and are bind-mounted in,
or the first boot writes them there and the image links to it. Both need the
storage block, which is not built. **It is recorded here so that the first
storage work knows it has a customer**, and so that nobody reads "host keys are
generated on first boot" as "host keys are stable".

---

## Q-040 — A base module changes and nothing notices

| Field | Content |
| --- | --- |
| **Date** | 2026-09-24, built 2026-09-25 |
| **Area** | `atomos-modules/build.rs`; §13; the `contract` stage |
| **Status** | **built** — and §13 still describes the number that fell away. One paragraph needs your word |

Built as decided: the hand-raised epoch is gone, and each module's number is
computed at compile time from

- its own source,
- every module in this crate it calls, transitively (`use crate::x` and
  `crate::x::` in **code** — a doc comment that links to another module is not
  a call, which took one attempt to learn: doc links made six modules one
  cycle and collapsed them onto one number),
- the sources of the crates underneath, and
- the package version, which is the release epoch the operator's case needs.

Measured on the office gateway: a comment added to `time.rs` re-runs one step;
a comment added to `apt.rs` re-runs twelve and leaves the three that never
touch it cached.

The pipeline check is repaired and pointed at the mechanism: no module may
answer `cache_epoch` with a literal, which is what makes the old mistake
impossible to reintroduce. It fires — checked by putting a literal back.

### Two more checks that had never run

Looking for others of the same kind, as you asked, found two more keyed on
`crates/atomos-modules/src/modules` — a directory layout that has never
existed, so both reported "no modules yet" while twenty modules sat in the
directory above:

- **§7's "no module without tests"** now checks that every module is named by
  at least one test. Where an assertion has to *reach* is enforced where the
  levels live: the derived expectations, the daemon that answers them on a
  booted machine, and the test that refuses a setting with no live claim.
- **§8's module documentation** now checks that every module has a row on
  `docs/modules/README.md`, which is the shape of documentation this project
  actually keeps — one index plus the crate documentation a module author
  reads. The old check wanted a page per module under a layout that never
  arrived.

Both pass, and both were verified by breaking them on purpose.

### What needs your word

[§13](../CONTRIBUTING.md)'s "Cache key" paragraph still says:

> Every behavioural change to a module must raise that module's epoch. This is
> review-mandatory: whoever changes a module without touching its epoch must
> justify why the behaviour is identical.

That is the rule you removed. The proposed replacement, for the same place:

> The epoch is **computed, never maintained**: at compile time, from the
> module's own source, the modules it calls, the crates underneath and the
> package version. A change to a base module therefore invalidates every module
> that calls it, and a release never serves a cache from another release. A
> module that answers with a literal is refused by the `contract` stage —
> because a number somebody has to remember to raise is a number somebody
> eventually does not.

Nothing else in §13 changes.


---

## Q-044 — A package trigger can replace a file a module wrote

| Field | Content |
| --- | --- |
| **Date** | 2026-09-25 |
| **Area** | `atomos-modules::apt`; §11c; the build's own per-step knowledge |
| **Status** | open — two instances found by looking at one image, one of them a real defect |

Debian's `/usr/lib/tmpfiles.d/debian.conf` contains three `L+` lines, and `L+`
means *replace whatever is there*:

```
L+ /etc/mtab            - - - -  ../proc/self/mounts
L+ /etc/default/locale  - - - -  ../locale.conf
L+ /etc/vconsole.conf   - - - -  default/keyboard
```

`systemd-tmpfiles --create` runs on **every package install**, through a dpkg
trigger. So a module that wrote a file at one of those paths had it quietly
turned into a symbolic link by the next unrelated `apt-get install`.

Both of ours were hit, and the two outcomes are the interesting part:

- **The locale module was right by accident.** It writes
  `/etc/default/locale` as a link to `../locale.conf` — byte for byte what the
  rule writes — so the trigger changes nothing and the content survives under
  both names.
- **The keyboard module was wrong.** It wrote a *file* at
  `/etc/vconsole.conf` holding `KEYMAP=de`. The first package install replaced
  it with a link, and the keymap was gone. Nothing failed, nothing was logged,
  and every test in this repository agreed with the module, because they all
  look at the tree before the next `apt` run.

Both are fixed. What is not fixed is the **class**: nothing notices when
foreign software replaces something this project wrote.

**What a mechanism would look like.** The build already knows which paths each
step changed — that is what a cache layer is. After the sandbox hands the tree
back, the package module could compare the paths it received against the paths
earlier steps wrote, and refuse a build where a package replaced one of ours,
naming the file, the module that wrote it and the package run that took it.
Cheap, and it turns a silent class of defect into an error at build time.

**The design question in it:** some replacements are *fine* — the locale link
is identical, a package legitimately owns `/etc/mtab`, and an image may want a
package's version of a file a module only seeded. So the check needs a way to
say "this one is expected", which means a list somewhere, which means deciding
whether that list lives in the module that wrote the file or beside the package
module. Recommendation: **in the module that wrote the file**, because that is
where somebody reading the code asks "why is this path special".

Recorded rather than built, because it is a new mechanism in the middle of the
build and the owner's rule is that mechanisms which exclude a whole class of
defect are worth designing once rather than twice.

---

## Q-045 — Nothing applies the console keyboard layout

| Field | Content |
| --- | --- |
| **Date** | 2026-09-25 |
| **Area** | `atomos-modules::keyboard`; package discipline; §12's positive grants |
| **Status** | open — the layout is written correctly and nothing reads it |

Following Q-043,
the keyboard's live claim was replaced — and then the machine gave a more
interesting answer than expected: **nothing in the image can load a console
keymap at all.**

- `systemd-vconsole-setup.service` is **not in Debian's systemd package**.
  Debian leaves the console keymap to `console-setup`.
- There is no `loadkeys`, and no `/usr/share/keymaps`: `kbd` is not installed.
- So the console keeps the kernel's built-in US layout, whatever
  `/etc/default/keyboard` says. A person standing at the machine types with the
  wrong keyboard, which is the one situation this setting exists for.

The layout *is* written correctly now (`XKBLAYOUT` and `KEYMAP` in one file, and
`/etc/vconsole.conf` as the link Debian's own tmpfiles rule writes), so anything
that reads it will find it. What is missing is the thing that reads it.

**Three ways, and the second is the one I would take:**

1. **`console-setup`** — the Debian way. Its `setupcon` applies both the console
   keymap and the font, and `keyboard-setup.service` runs it at boot. It pulls
   `keyboard-configuration`, `xkb-data` and debconf: roughly ten megabytes, and
   debconf in an image that has no interactive anything.
2. **`kbd` and a unit of our own.** `kbd` is about two megabytes including every
   keymap, and one unit running `/usr/bin/loadkeys <layout>` does the whole job.
   Smaller, no debconf, and the unit is ours — which means it can be asserted
   about (`SubState=exited`), so the live claim comes back with it.
3. **Leave the console at US** and say so in the documentation: a machine that
   is only ever reached over SSH does not care.

**The hardening question attached to (2).** `loadkeys` needs
`CAP_SYS_TTY_CONFIG` and needs to open `/dev/tty0`, which is `0620 root:tty`. So
the unit needs either a capability grant plus a supplementary group, or root —
and the unit module's positive-grant list has neither `CAP_SYS_TTY_CONFIG` nor a
way to ask for a group. Adding both is a small, reviewable diff in one file
(§12's shape), but it is a hardening decision and therefore yours.

Until then the keyboard is the one setting that deliberately stops at level one,
named as such in the test that enforces §7's rule.

---

## Q-046 — Is a VLAN id required of every internal network, or offered to it?

| Field | Content |
| --- | --- |
| **Date** | 2026-09-25 |
| **Area** | `networks.vlan`; the installer's port assignment |
| **Status** | open — two readings of one sentence, and they differ by about fifty fixtures |

Your answer to Q-038 says:

> Interne Netze sind in der YAML reine Netzwerke, und jedes bekommt eine
> explizite VLAN-ID im Schema: nicht geraten, nicht abgeleitet, nicht vom
> Installer erfunden. Sie muss explizit sein, damit sie in Switches passend
> eingestellt werden kann.

and, two sentences later:

> Der Installer weist jedes Netz einem physischen Port zu, getaggt mit seiner
> VLAN-ID oder untagged.

The two readings are both consistent with the first sentence, and the second
sentence is what makes them differ:

**(a) Required.** Every internal network must carry `vlan:`. The check step
refuses one without it. "Untagged" then means the installer chose not to use
the id on this machine's port — the id still exists, because the switch on the
other side needs it.

**(b) Offered.** `vlan:` stays optional and is never invented: a network with
one is tagged, a network without one is untagged and says so by its absence.

I have not built either, because the difference is not small. Under (a) every
provider network in this repository — about fifty fixtures, four corpus files
and both examples — gains a line, and a machine with one internal network on
one untagged port has to write down a number it does not use. Under (b) a
network that *should* be tagged can be written without an id and nobody notices
until somebody looks at a switch.

**What I would take: (a).** The id is a property of the *network*, not of this
machine's wiring — two machines on the same network must agree about it, and
the file is where they agree. "Untagged on this port" is then a hardware
decision the installer records, which is exactly where Q-034 puts hardware
decisions. The cost is a mechanical change to the fixtures, which is a morning
and not a risk.

If (a), one follow-up: does an **external** network need one too? The same
sentence says external networks must be *able* to set one — "especially with
PPPoE, VLAN 7 at German providers" — which reads as optional there, and that
asymmetry is worth confirming rather than assuming.

---

## Q-047 — PPPoE needs two fields, and one of them is a secret

| Field | Content |
| --- | --- |
| **Date** | 2026-09-25 |
| **Area** | `networks`; the vault |
| **Status** | open — the shape is decided, the placement is not |

Your answer settles the substance: PPPoE needs a username and a password, the
password comes from the vault and never as a literal. What is not settled is
where the two fields sit, and there are two shapes with different consequences:

**(a) A block beside the address.**

```yaml
networks:
  - name: external
    role: consumer
    address: pppoe
    vlan: 7
    pppoe:
      username: ISP-user-12345
      password: vault:pppoe_isp
```

**(b) Fields on the network itself**, `pppoe_username` and `pppoe_password`.

(a) is what the rest of the schema does — `dhcp:` is a block, `wlan:` is a
block — and it puts the two fields that only mean something together in one
place. The check step then refuses `address: pppoe` without the block, and the
block without `address: pppoe`.

I would take (a) and it is a small piece of work, but it adds a schema block
and [§11c](../CONTRIBUTING.md) says a home zone is decided once — so it is
worth your word rather than my assumption, particularly as `wlan:` already
holds a `vault:` reference and the two should look the same.
