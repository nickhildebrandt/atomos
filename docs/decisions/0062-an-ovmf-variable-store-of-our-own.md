# 0062 -- An OVMF variable store of our own, and a test run's own key

**Date:** 2026-12-13 · **Status:** amended; accepted 2026-12-13 · **Amended
by:** [0063](0063-one-machine-type.md) (2026-12-13): no machine starts on
plain OVMF, the harness's own boots included; and (2026-12-26, roadmap
M0.88) the foreign host, a vendor's cloud image the CI rehearses on, starts
on the same firmware with Debian's empty store, so enforces no Secure Boot,
and has no TPM · **Paragraphs:** §3, §5, §7,
§15.9 · roadmap M0.47

## Context

`atomos test` booted Debian's plain OVMF, which enforces no Secure Boot and
whose db holds nothing. An image's kernel runs under `lockdown=integrity` and
`module.sig_enforce=1`, and believes a module its built-in keys do not know
only when the UEFI db holds the signer: so a ZFS image could not load
`zfs.ko` under `atomos test`. The acceptance tests worked around it with
Debian's test artefact, the "snakeoil" store and its private key. A
project's own db certificate has to be in the firmware's db, which means
writing OVMF's variable store.

Two facts settle how. edk2's `AuthVariableLib` believes what is in the
store when it starts: a PK makes user mode, `SecureBootEnable` is read, and
no signature or time stamp of PK, KEK or db is verified -- the store sits in
flash only system management mode writes. virt-firmware writes Fedora's and
RHEL's pre-enrolled stores straight into the volume the same way. And a
test image carries a rescue shell and a daemon that runs what it is asked,
so it is never signed with the db key ([the UKI](../output/uki.md)).
*(Amended 2026-12-24, D-20261224-1352: the boot image carries no rescue
shell any more; the daemon that runs what it is asked keeps a test image
from the db key alone.)*

## Decision

- **A reader and writer of the store in `atomos-qemu`**
  (`atomos_qemu::variables`): the edk2 firmware volume of Debian's
  `OVMF_VARS_4M.fd` -- volume header, block map and checksum, the store of
  authenticated variables, each variable's header, name and padding, erased
  flash after -- read whole and written back byte for byte; what follows the
  store is carried as it is. `read(&[u8])` is pure (§5d rule 17) and fuzzed
  (`read_variables`). It belongs in `atomos-qemu`, the crate that names
  QEMU's and OVMF's files for both sides (§5): `atomos test` is product and
  may not link the harness, the harness uses it too, and it is no image
  encoder of `atomos-image`'s.
- **Enrolled by writing, not by an update**: the db certificate's signature
  list in PK and KEK, and in db with each certificate beside it, under the
  attributes the firmware gives them, with a time stamp of noughts -- the
  earliest, so any signed update after it is newer, and the same bytes for
  the same certificate (§13); `SecureBootEnable` 1, `CustomMode` 0. The
  signature lists name an owner GUID of atomos's own. PK and KEK hold the db
  certificate because a project has no other key yet (Q-163); they only have
  to be there for user mode.
- **A boot entry written the same way** (decision 0061, 2026-12-15): a
  variable of no authenticated kind, `Boot####` and `BootOrder`, written
  straight into the store (`Store::set`) as edk2 keeps one in a store of
  authenticated variables -- added, its count, time stamp and key index
  noughts -- every copy before it taken out. `atomos test` gives a disk
  installed beside another system's loader the entry `atomos install
  --beside` writes into a machine's firmware, first in the boot order.
- **The firmware built for Secure Boot**, Debian's `OVMF_CODE_4M.secboot.fd`
  (`atomos_qemu::SECURE_FIRMWARE`), which keeps its variables in system
  management mode: so a machine on it runs on QEMU's Q35 with `smm=on` and
  its flash secure. The last slot of Q35's first bus is its ISA bridge, so
  `atomos test` places nothing past slot `0x1e` on either machine.
- **Secure Boot always** (owner, 2026-12-13: every project has Secure Boot
  keys, and every machine, a test's included, boots with Secure Boot
  enforcing): `atomos test` starts the machine under test, each machine of
  its project beside it and the prober on that firmware, and says so. A
  machine whose keys hold no db key is refused before it is built, naming
  the two files that belong there (Q-137) -- `atomos init` makes no keys
  yet (M20); an image tested without `--keys`, too. `atomos test` has
  no plain-OVMF path left. *(Amended 2026-12-26, decision 0063, roadmap
  M0.88:)* every machine **of atomos's** boots so. The one machine that is
  not atomos's, the foreign host (`atomos_qemu::machine::foreign::Host`) -- Debian
  13's cloud image, on which the release tier rehearses the README's
  install, a gate host's slots and a release's install -- starts on the
  same firmware, but with Debian's empty variable store: no key enrolled,
  so the firmware is in setup mode and enforces nothing, as a vendor's
  image boots under its vendor's shim and not a project's keys; and it has
  no TPM. `atomos-qemu` still names no plain OVMF.
- **A test run's own key signs what the test makes**: RSA-2048 (Q-202),
  self-signed, made with OpenSSL in memory
  (`atomos_engine::secure_boot::Signer::of_a_test_run`) and gone with the
  run; its certificate sits in db beside the db certificate. It signs the
  test image and the prober's; the db key signs nothing a test makes, as
  before.
- **The acceptance tests** give every machine they hand `atomos test` a db
  key of the test's own, and the harness's own Secure Boot boots enrol it
  with the same writer (`atomos_testkit::qemu::Firmware::enrolled`); Debian's
  snakeoil store and key are no longer used. *(Amended 2026-12-13,
  decision 0063:)* every boot of the harness is such a boot -- the small
  images it makes itself are signed with a run's own key, which their
  firmware enrols -- and each machine has a TPM, swtpm. `Firmware` has no
  other constructor, and `atomos-qemu` names no plain OVMF.

## Alternatives

- **Debian's snakeoil store**: a key everybody has, and not the project's
  -- a project's own module would still not load.
- **Enrolling through the firmware**: booting `EnrollDefaultKeys.efi` or
  signed `PK`/`KEK`/`db` updates, as Debian's build does -- a QEMU boot to
  make a file, and an update chain signed with a PK private key the
  project does not have.
- **Signing the test image with the db key**: one firmware fewer certificate,
  and an image every machine trusting the key would start with a rescue
  shell -- refused.
- **The certificate's `notBefore` as the time stamp**, as virt-firmware does:
  needs the certificate read for a date nothing at boot reads.

## Consequences

A ZFS image loads `zfs.ko` under `atomos test`, every machine is tested as
it boots on hardware, and the acceptance tests depend on Debian's `ovmf`
alone, not on its test artefacts. A project without a db key cannot be
tested until it has one. The writer is held to Debian's own stores: its
empty one and the two edk2 enrolled by booting read and write back
unchanged, and the snakeoil key enrolled here gives the variables edk2 gave
it but for the owner GUID. Whether the firmware boots it is the acceptance
tests', in stage 3. Q35 keeps only 2 GiB below 4 GiB where PC keeps 3
([measurement 0089](../measurements/0089-the-memory-a-large-uki-boots-in.md));
a machine whose system is in its slot (decision 0061) boots a small UKI,
and the memory `atomos test` gives one that carries its system in its UKI,
3.5 GiB and twice the UKI, is above every total at which Q35 booted the
measured UKIs five times of five -- but a UKI near OVMF's 1 GiB limit is the
first place to look should one not boot.
Reversing it is the firmware's paths and one module.
