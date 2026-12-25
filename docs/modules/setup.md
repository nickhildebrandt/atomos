# setup

## Summary

atomos Setup's boot, on every image: the target the UKI's second profile
starts into, `atomos-setup.target`
([decision 0260](../decisions/0260-atomos-setup-the-uki-s-second-profile.md),
roadmap M8.24). Every image's UKI carries atomos Setup as a profile of its
own, whose command line is the image's and `systemd.unit=atomos-setup.target`
after it ([the UKI](../output/uki.md#two-profiles-the-system-and-atomos-setup));
this module writes the target that names, through
[`systemd-unit`](systemd-unit.md)'s `target`.

The target is shaped as systemd's own `rescue.target` is:

| Directive | Why |
| --- | --- |
| `Requires=sysinit.target`, `After=sysinit.target` | The system's initialisation -- the local file systems, the device manager, the journal, the firewall -- and nothing more. Not `basic.target`, whose `sockets.target`, `timers.target` and `paths.target` would start the image's listeners (the update receiver's socket, `ssh.socket`) and its timers |
| `Conflicts=rescue.service rescue.target`, ordered after both | systemd's rescue mode, and its shell, is stopped before Setup is reached, as `rescue.target` stops what it conflicts with |
| `AllowIsolate=yes` | systemd starts the unit the kernel's line names by isolating it: nothing else of the image's runs beside it |

So nothing of `multi-user.target` runs in Setup: no keyring and no vault, no
network, no login on a console. Nothing sealed opens there in any case --
Setup's profile measures another PCR 11 than the one the image's policy is
signed for, and its start leaves PCR 12 apart from the noughts every seal is
bound to. A unit `sysinit.target` wants that asks the TPM for a seal, the SSH
host key's opener, is refused there, as it must be. What Setup runs is
roadmap M8.29's.

## Parameters

None ([§11b](../../CONTRIBUTING.md#11b-the-surface-is-curated-not-configurable)):
every image carries atomos Setup (Q-370 as the owner amended it), so every
image carries the target it starts into.

## Prerequisites

[`system-file`](system-file.md) and [`systemd-unit`](systemd-unit.md), which
write the target.

## Declared ports

None.

## Hardening

Nothing runs of the module's own. The target is the hardening: what it does
not require does not start in Setup.

## Tests

| Test | Level | What it proves |
| --- | --- | --- |
| `setup::tests::the_target_is_atomos_init_s_and_holds_the_system_s_initialisation_and_nothing_more` | L1 | The name is the one `atomos-init` lets the kernel's line end in, and the target requires `sysinit.target` alone, isolatable, nothing of `basic.target` or `multi-user.target` |
| `setup_writes_its_goldens` (`tests/golden.rs`), and the gateway's case | L2 | What a build writes, byte for byte |
| `setup::tests::systemd_verifies_every_line_of_the_target` | Oracle | `systemd-analyze verify` reads every line |
| `systemd::targets::tests::*` | L1 | The unit module's writer: the directives, and every refusal (a name that is not a target's, a target that requires nothing, a unit that is not a unit's name, a line that is two) |

No claim yet: a machine started into Setup is shown running nothing of the
image's but its initialisation by roadmap M8.29, which starts a built image
there to run the install program.

## Pitfalls

- **Until M8.29 the target starts nothing of its own**: systemd-boot lists
  an "atomos Setup" entry that boots to it and waits.
- **A start of Setup counts against a version on trial**: both profiles are
  entries of one counted file, so Setup started from the menu while an
  update is on trial takes one of its tries, and gives none back until
  roadmap M8.32 ([decision 0260](../decisions/0260-atomos-setup-the-uki-s-second-profile.md#consequences)).
- **systemd-boot 257 names a counted file's Setup entry as the system's**:
  while a version is on trial its Setup entry is `atomos_<version>.efi`,
  without `@setup`, so `LoaderEntryOneShot` reaches Setup by that name only
  once the version is blessed. Setup's `.osrel` carries no sort key, so a
  system is still the entry started by default ([the UKI](../output/uki.md#two-profiles-the-system-and-atomos-setup)).

## Example

Every image, including the smallest:

```yaml
# gw01.atomos.yaml
```

## See also

- [The UKI's two profiles](../output/uki.md#two-profiles-the-system-and-atomos-setup)
- [atomos-init](../boot/atomos-init.md) -- the one parameter it admits
