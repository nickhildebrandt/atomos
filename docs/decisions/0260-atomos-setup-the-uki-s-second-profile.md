# 0260 -- atomos Setup, the UKI's second profile

**Date:** 2026-12-22 · **Status:** amended; accepted 2026-12-22: Setup as profile
`@1` of every image's UKI is the owner's (Q-370 as amended, the night of
2026-12-18; storage design §9.1); the layout of the profiles, `.pcrsig` in
the system's profile alone, the target and the one parameter `atomos-init`
admits the builder's, within it; the scope of this first slice the
coordinator's (2026-12-22) · **Amends:**
[0065](0065-the-signed-pcr-policy.md) (PCR 11 worked out and signed for the
first profile alone; `.pcrsig` one of its sections),
[0102](0102-the-image-s-own-command-line.md) (the one parameter the
kernel's line may end in beyond the image's); confirms storage design §9.4
(PCR 12 at Setup's start, measured) · **Paragraphs:** §6a, §7, §12 · roadmap M8.24 ·
**Amended by:** [0283](0283-atomos-setup-gives-back-its-boot-counting-try.md);
D-20261224-1352 (2026-12-24: Setup the next step of a failed boot, and the
rescue shell's place, [below](#amendment-2026-12-24-d-20261224-1352))

## Context

atomos Setup is the installer every image carries (Q-370 as amended; there
is no installer image, [decision 0063](0063-one-machine-type.md) as
amended). The owner's design puts it in the image's own signed UKI, as its
second profile: one artifact, one version, one signature, so Setup always
matches the system it serves (storage design §9.1). systemd 257, Debian
13's, reads multi-profile UKIs: the sections before the first `.profile` are
the base, each `.profile` begins a profile whose sections take the place of
the base's of the same name, profiles are numbered from nought, and
systemd-boot lists each as an entry, the first under the file's name and
every other as `<file>@<ID>` -- by its `.profile`'s `ID=`, or its number
where it has none (measured on systemd-boot 257.13: `atomos_<version>.efi@setup`).

The design rested on one fact it had not checked (§9.4, "to be confirmed
against Debian 13's 257 `stub.c`"): that a start of a profile other than
the first leaves PCR 12 apart from noughts, so that a secret sealed with
PCR 12 at noughts never opens in Setup. Measured here, on OVMF under Secure
Boot with swtpm, Debian 13's systemd-boot and stub (`systemd-boot-efi`
257.13-1~deb13u1), and read out of the TPM's event log: at Setup's start
PCR 12 is extended twice -- by systemd-boot with the load options it hands
the UKI to choose the profile, `@1` (`EV_IPL`), and by the stub with the
number of the profile it started, `1` (`EV_EVENT_TAG`) -- each UTF-16 with
its nought; at the system's start it stays noughts. The fact holds. (An
earlier reading of the stub binary's messages for such a measurement found
none, and was wrong: the measurement says nothing where it succeeds.)

## Decision

1. **Every image's UKI carries two profiles**, laid out after the base --
   the build's sections and the initramfs, which the stub takes as the base
   since it precedes the first `.profile`:
   - **profile 0, the system's**: `.profile` `ID=system`, and `.pcrsig`,
     its one section of its own;
   - **profile 1, atomos Setup's**: `.profile` `ID=setup` and
     `TITLE=atomos Setup`, `.cmdline`, the image's line and
     `systemd.unit=atomos-setup.target` after it, and `.osrel`, the
     image's without its sort key (`IMAGE_ID=`, `ID=`), named `atomos`
     where nothing else names it -- *since 2026-12-23 (M24.56) nothing is
     added: the `identity` module writes `NAME` and `PRETTY_NAME`, atomos's,
     into every image, so the fallback could no longer run and was
     removed*. systemd-boot sorts an entry without a
     sort key after every entry with one, so every version's system comes
     first in its menu and is the one it starts by default.

   Every image, as the owner's words are "every image's signed UKI except
   atomos's own cluster VMs", and the schema has no such VM yet; a test
   image keeps both, its Setup's line the test's.
2. **The PCR policy is signed for profile 0 alone**, and `.pcrsig` is
   profile 0's own section, so a start in Setup is handed no signature at
   all. The stub measures a profile's `.profile` and its own sections with
   the base's others, so Setup's PCR 11 is a value of its own, which the
   policy never signs; and Setup's PCR 12 is not the noughts every seal of
   the image is bound to (decision 0065). **Under Secure Boot two guards,
   each enough alone, keep Setup from what is sealed to the image** -- the
   vault, the early key, the SSH host key -- and a secret for Setup reaches
   it only by an act-bound seal by value (§9.4), whose PCR 12 is Setup's
   measured one.
3. **`atomos-init` admits one departure** from the image's own line:
   `systemd.unit=atomos-setup.target` as the kernel's last parameter
   (`atomos_boot_disk::boot::SETUP_PARAMETER`); anywhere else, twice, or another
   target is a parameter added like any other, and stops the boot. Under
   Secure Boot the stub takes no line from its load options where the UKI
   carries `.cmdline`, so the line reaches a kernel only from Setup's own
   section, in a PCR 11 that opens nothing. Without Secure Boot a line
   given in the load options reaches the system's profile too, as any line
   does there (M8.23), and the stub measures it into PCR 12 -- so the two
   guards above are then PCR 12 and PCR 7, as for any start without Secure
   Boot. The parameter is not held to the profile the stub says it started
   (its `StubProfile` variable): without Secure Boot the variables are
   anyone's, and under it the line already is the profile's. The line it is
   held to stays the one the initramfs carries. The version is read from
   `atomos_<version>.efi@setup` as from the system's entry.
4. **`atomos-setup.target`**, written into every image by the `setup`
   module through the unit module's one writer (`atomos_modules::systemd::target`,
   §5a), shaped as systemd's `rescue.target`: `sysinit.target` -- its barrier among it --
   and nothing else, isolated to. Not `basic.target`, whose
   `sockets.target`, `timers.target` and `paths.target` would start the
   image's listeners (the update receiver's socket, `ssh.socket`) and its
   timers; nothing of `multi-user.target`: no keyring, no vault, no network,
   no login on a console. A unit `sysinit.target` wants that asks the TPM
   for a seal -- the SSH host key's opener -- is refused there, as it must
   be. Its first program, the installation itself, is roadmap M8.29.
5. **`atomos-init` hands Setup the public key alone.** `.pcrpkey` is the
   base's, so every profile's stub lays it into the initramfs, and
   `.pcrsig` profile 0's: in Setup the key is there without the signature,
   and `atomos-init` hands it on to `/run/systemd/` as it hands both in the
   system -- the key a staged credential is sealed to (M8.30; since
   2026-12-23 the key Setup seals the vault to, once, in its final form:
   decision 0258 as amended, D-20261223-0242). Setup's start
   is told by the kernel's line, held to the image's and ending in the Setup
   parameter (`boot::Options::setup`), not by which files are there: the key
   without its signature at the system's start -- a UKI whose system
   profile carries `.pcrpkey` and no `.pcrsig` -- is said as a warning and
   handed on to nothing, as the host key's sealer would seal to a key whose
   signature opens nothing. A signature without its key is refused at
   either.

## Alternatives

- **PCR 12 alone as Setup's guard, with one PCR 11 for both profiles.**
  A profile that overrides no measured section would share the system's
  PCR 11; Setup's own command line makes it differ anyway, and two guards
  hold where one is lost to a later systemd that measures otherwise.
- **A Setup profile with a `.pcrsig` of its own, signed by another key.**
  A standing seal Setup could open, which §9.4 rules out: keys reach Setup
  only bound to one act.
- **`.pcrsig` in the base.** Every profile would be handed the system's
  signature; it opens nothing in Setup, as PCR 11 differs, but a signature
  a profile cannot use is one it should not carry.
- **A kernel parameter of atomos's own (`atomos.setup`) that `atomos-init`
  turns into the target.** A second name for what systemd's
  `systemd.unit=` already says, and one more thing PID 1 decides.

## Consequences

- Every UKI is two entries in systemd-boot's menu. Until M8.29 lands, the
  "atomos Setup" entry starts a system that reaches its target and does
  nothing more; the coordinator queues M8.29 directly behind this block.
- **Setup started while a version is on trial takes its tries** (storage
  design §9.2). Both profiles are entries of one counted file,
  `atomos_<version>+3.efi`: an update on trial, started as Setup from the
  menu three times, reaches `+0-3` with no boot blessed, systemd-boot
  takes it for bad, and the machine falls back to the slot before. Setup
  gives its try back only with roadmap M8.32, which the coordinator queues
  with priority directly behind this block (2026-12-22); until then the
  hazard is a person choosing Setup from the menu during the trial, never
  anything the system does by itself. **Closed 2026-12-22** by [decision
  0283](0283-atomos-setup-gives-back-its-boot-counting-try.md): `atomos-init`
  gives the try back at Setup's start.
- **Setup's entry is ordered by its release, not its name.** systemd-boot
  257 (Debian 13's 257.13, and 258.1 too) takes the boot counts out of a
  counted file's entry IDs and, with them, Setup's `@setup`; it then
  compares the system's ID, without the counts, with the file name
  Setup's entry keeps, with them, and Setup's sorts first. Every version
  on trial started atomos Setup by default until Setup's `.osrel` carried
  no sort key (found by the QEMU tier on the review's request, 2026-12-22).
  Two things follow while that systemd-boot ships: a counted file's Setup
  entry is `atomos_<version>.efi`, as the system's is, so
  `LoaderEntryOneShot` names Setup by `@setup` only once the version is
  blessed and its file no longer counted -- the loader default that
  starts Setup on purpose is roadmap M8.24's; and the menu titles Setup's
  entry by the image's `PRETTY_NAME=` and `(atomos Setup)`.
- Every image's PCR 11 changes once, as profile 0 now measures its
  `.profile`: machines whose secrets are sealed to the image's key open them
  as before, as each image signs its own value.
- A secret meant for Setup reaches it only by an act-bound seal by value
  (§9.4, path 1 or 2), never by the signed policy.
- What the target starts is held here by its text and `systemd-analyze
  verify`; that no listener, timer or login runs in Setup is shown by a
  built image started into it, which M8.29 does as it runs the install
  program there. The SSH host key's opener, which `sysinit.target` wants,
  is refused in Setup and fails; M8.29 keeps it from starting there.

## Tests

- `atomos_image`: the writer and the reader of profiles, every refusal
  (`.profile` given as a section, a section twice in a profile, the
  headers' room, the size), the stub given back of a profiled image, each
  profile's PCR 11 worked out by hand, and a property over any number of
  profiles (`crates/atomos-image/tests/uki.rs`); the fuzz target
  `read_image` reads and measures every profile of any bytes.
- The oracles (`crates/atomos-engine/tests/deliver.rs`): each profile's
  PCR 11 held to `systemd-measure calculate --profile`, and a software TPM
  that opens, started as profile 0, what it refuses started as profile 1.
- `atomos_init`: the Setup line admitted only as the kernel's last word, by
  unit and property tests; `@<ID>` entries read for their version.
- `atomos_init::policy` and `boot`: the system handed the signature and its
  key, Setup -- told by its line -- the key alone, the key without its
  signature at the system's start and a signature without its key refused.
- `atomos_engine::deliver`: Setup's release without a sort key and with
  a name, by unit test, and every UKI the build, a test image and a
  run's own policy lay out carrying it (`tests/deliver.rs`); the
  acceptance tests that start a version on trial
  (`crates/atomos-cli/tests/qemu.rs`, the slots, floor and brake tests)
  start its system, not Setup.
- `atomos_modules::setup` and `atomos_modules::systemd::targets`: the
  target's directives, the writer's refusals, its golden copy, and
  `systemd-analyze verify` over it (an oracle).
- QEMU (`crates/atomos-testkit/tests/qemu/setup.rs`):
  `atomos_setup_starts_as_the_uki_s_second_profile_and_measures_apart_from_the_system`
  -- one UKI laid out by the build's own `deliver::signed_for`, with a
  policy key of the run's own, signed for Secure Boot and started on OVMF
  with swtpm, once by default and once as `atomos_<version>.efi@setup` by
  `LoaderEntryOneShot`; systemd-boot lists both, by those names in small
  letters; the shipped init holds each line; PCR 11 is the build's value
  for each profile; PCR 12 noughts at the system's start and at Setup's the
  value of exactly the two events above, whose records the event log
  carries (`EV_IPL` of `@1`, the stub's tag `0x13aed6db` of `1`);
  `StubProfile` `0` and `1`; `/run/systemd/` holds the signature and the
  key at the system's start and the key alone at Setup's; the version read
  from each entry.

## Amendment 2026-12-24 (D-20261224-1352)

The owner decided on 2026-12-24 at 13:52 (Nick, 2026-12-24 13:52) that the
rescue shell leaves the boot image and nothing takes its place there: a
version that does not start gives way to the version before, then comes
atomos Setup, and in Setup itself a rescue shell may be offered; Setup is
built by atomos throughout, nothing of it from Debian (Q-094 as amended,
roadmap M8.42). For Setup that means two things.

- **Setup is the next step a failed boot names** where no version starts
  by itself any more -- the version not on trial, or no version on the
  ESP with a try left. `atomos-init` leaves one sentence on the screen and the machine
  halts: "atomos cannot start: <doing> failed (<cause>); choose the
  version before or its atomos Setup in the boot menu, which holding the
  space bar shows as the machine starts; if neither starts, start the
  machine from an atomos installation medium." The version before comes
  first, and its Setup with it: Setup shares its version's root -- the
  same UKI, the same slot -- so this version's Setup fails as its system
  did, and the version before's has another root. Setup's own start
  failing before its root says the same, "atomos Setup cannot start: ...",
  the medium last
  ([atomos-init](../boot/atomos-init.md#if-it-fails-one-sentence-says-why-and-what-comes-next)).
  A Setup that starts where neither version's system does needs a root of
  its own; that is 06-setuprescue's (roadmap M8.42, second half), an open
  claim until it lands.
- **A rescue shell, where one is ever offered, is Setup's** (06-setuprescue,
  the second half of roadmap M8.42), built by atomos, never the boot
  image's: the initramfs carries no program but `atomos-init` and the
  loader and libraries it names.

The rest of this decision stands.
