# keyring

## Summary

What [`atomos-keyring`](../boot/atomos-keyring.md) — the one process on a
running machine that holds its vault open
([decision 0031](../decisions/0031-the-vault-opened-at-boot.md)) — needs of
the image: **the libraries it is linked against**, as Debian's packages
([decision 0039](../decisions/0039-linked-against-debian.md)): OpenSSL,
`libssl3t64`, which the vault derives, opens and seals with
([decision 0040](../decisions/0040-openssl-everywhere.md)); and the TPM
Software Stack -- ESAPI, its marshalling and the response codes, over
atomos's own transmission interface to `/dev/tpmrm0`, and the device's
TCTI systemd's measurements load (`systemd::TPM_STACK`) -- which it opens
the vault's seal through where the TPM opens the vault
([decision 0074](../decisions/0074-the-cryptography-crate.md) as amended
2026-12-23). The program is one build for every way a vault opens, so these
are installed for every way. The C library is every image's. NetworkManager is answered through atomos's own D-Bus
client, which links nothing
([decision 0150](../decisions/0150-atomos-dbus.md), amending
[decision 0041](../decisions/0041-libdbus.md)).

What the keyring issues and gives is said by the tables the build writes
under `/etc/atomos/credentials.d/`, each line a rule -- `give`, `keep`,
`issue`, `peer` and `pool`; [its page](../boot/atomos-keyring.md) explains
what it issues. `issue` is a server's certificate, issued at every start from
the machine's own issuing intermediate, `ca_issuing_<machine>`, which a build
issues from the project's CA root -- a root no machine's vault holds (Q-485). `peer` is a router pair's
member's certificate for its DHCP failover, for its own name under the
instance's domain, issued at every start from the pair's own root -- an
entry whose name begins with `pair_`, never the project's CA -- and the root
itself as the anchor the partner's must chain to ([decision 0128](../decisions/0128-a-router-pair-shares-its-leases-through-kea.md),
[`kea`](kea.md#a-router-pair)). It is the one thing issued that is also
kept, in the device vault, so that a vault that no longer holds
the pair's authority, or does not issue, gives the member the one issued
last, said as critical, rather than nothing.

The program and the vault file are not written here: the build puts them
into the image with the vault the configuration names, and refuses an image
that lacks a library the program asks for, before the machine could fail at
boot. This module makes sure the image has it by asking for the package —
rather than counting on a package somebody else asked for to bring it along,
which is what nothing in the shadow rules out (CONTRIBUTING §6a).

**The units that run it are this module's** (Q-115, Q-399), for a vault that
opens at boot -- by the TPM, a passphrase or the hypervisor. Each is written through the
[unit module](systemd-unit.md), under the baseline every unit of atomos's
carries, as one of its closed cases of root ([§12b](../../CONTRIBUTING.md)),
and the engine holds no unit text of them:

| Unit | What it is |
| --- | --- |
| `atomos-keyring.service` | `atomos-keyring <way>` -- told the keyboard layout first where a person is asked (`--keyboard <layout> passphrase`, the configuration's `keyboard`, which the question names) -- and the device vault's mount point where the machine keeps one. Root's (`Root::Vault`): the vault's keys are root's, and NetworkManager, which asks it for two of them, is root (Q-120). `Type=notify`, never restarted, ready with the vault open or without it, its cause on the console where it does not open (Q-499, replacing decision 0031's halt; it halts nothing, decision 0152 §7; [a vault that does not open](../boot/atomos-keyring.md#a-vault-that-does-not-open)). No capability, local sockets alone (`AF_UNIX`, `PrivateNetwork=yes`, `IPAddressDeny=any`), `@privileged` and `@resources` refused beside the baseline's call set, `PrivateDevices=yes` where it is granted no device (the TPM's way grants it the TPM), its runtime directory its own (`RuntimeDirectoryMode=0700`), nothing of its memory swapped or dumped (`MemorySwapMax=0`, `MemoryZSwapMax=0`, `LimitCORE=0`). It reads which unit asks it from `/proc/<pid>`, so it runs among the machine's processes and says so (`X-AtomosMachinePIDs=`), and keeps running. Of `/run` one of its own ([decision 0327](../decisions/0327-who-acts-on-the-service-manager.md)): its runtime directory, the notify socket, the bus's directory -- it restarts a unit whose credential it renewed and answers NetworkManager there, said as `X-AtomosManagerByBus=` -- the password agents' directory to write where a person types the passphrase -- the question and the socket it is answered on, root's alone, beside it -- and the early key's runtime directory, where what the person typed for the early key is given; where the TPM opens the vault the image's signed PCR policy, to read; never the manager's private socket. The bus's directory is bound always, and is there before the keyring starts whichever way: made by this module's rule `/etc/tmpfiles.d/atomos-keyring.conf` (`d /run/dbus 0755 root root -`), the keyring after `systemd-tmpfiles-setup.service` and wanting it (decision 0327 as amended 2026-12-28). A user namespace of its own (`PrivateUsers=yes`). In the trust layer, `base-trust.slice`. Where it asks a person at the console, before `systemd-ask-password-wall.service` -- no console has a login to wait for it (D-20261226-1715); before nothing where the hypervisor hands the passphrase over -- nothing the network is up by waits for it, and the LAN comes up with nobody at the console (decision 0152 §7, Q-499); where the TPM opens the vault, before `sysinit.target` and after every unit of systemd's that measures into a PCR before then, without default dependencies, with the TPM in its role (`DeviceAllow=/dev/tpmrm0 rw`, `SupplementaryGroups=tss`) and a minute to start, after the early unit and wanting it, which hands it the unlock key ([decision 0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md) as amended 2026-12-29); otherwise after `dbus.service`, so that it stops before the system bus, its secret agent never outliving it; wanted by `multi-user.target`; where the machine keeps a device vault, `-/var/lib/atomos-keyring/vault` writable, and its mount neither waited for nor wanted: the device vault is placed at the first question of the start's two units, each after that mount (the coordinator's K3 of 2026-12-30, roadmap M5.284), so that the vault it answers, NetworkManager's secrets among it, waits for no mount of it -- the keyring still follows systemd's tmpfiles, after `local-fs.target`, until atomos's own network manager replaces NetworkManager and its bus (M21.27; the coordinator's ruling (C) of 2026-12-30 14:55); where it asks a person, wanting and after `keyboard-setup.service`, the console's keymap, which the unit builder writes ([systemd-unit](systemd-unit.md), "What is typed at a console") |
| `atomos-keyring-ended.service` | The keyring's end said (decision 0152 §7 as amended 2026-12-31; the coordinator's ruling on speed-r15 D-1 (a)): `atomos-keyring ended`, a oneshot the keyring's unit starts as it fails (`OnFailure=`) and nothing else starts. From what systemd tells it of the end (`$MONITOR_SERVICE_RESULT`, `$MONITOR_EXIT_CODE`, `$MONITOR_EXIT_STATUS`, `$MONITOR_INVOCATION_ID`) it says `keyring-ended` once, critical, on the console and in the journal (`StandardError=journal+console`): what ended, that no secret of the vault is given until the machine starts again, the units the keyring's tables give a secret to as systemd starts them, which do not start again -- the NTS server's where the machine serves NTS --, those whose own program keeps what it took (the SSH host key agent), and the way back, naming the runtime catalogue's `unit-failed`. Where the keyring said its own stop -- `keyring-stopped`, exit status 1 -- it says nothing. The units are the keyring's tables' own, read at build -- `give`, `issue`, `peer` and `pool` the units given a secret, `take` those that keep what they took -- and handed on its command line (`ended given <unit>... keeping <unit>...`; fix round 1 2026-12-31, the coordinator's ruling on the review's decision 1 (c)), its step ordered after every writer of the tables' directory: it reads nothing at its start, and runs as a user of the moment (`DynamicUser=yes`); no socket of any family, `PrivateDevices=yes`, no credential, no vault, `@privileged` and `@resources` refused, ten seconds to run; `FailureAction=` stays empty on the keyring |
| `atomos-vault-opened.service` | The vault's gate (Q-499, roadmap M7.34): `atomos-keyring opened`, a oneshot that stays active, wanting and after the keyring -- a keyring stopped or started again takes nothing down that has its secret -- wanted by `multi-user.target`: it ends well where the keyring made its socket that gives secrets (`/run/atomos-keyring/give`), which it makes where the vault opened alone; ends with 69, declared its success (`SuccessExitStatus=69`), where the keyring left its mark that the machine's measured state keeps the vault shut (`/run/atomos-keyring/measured-state-changed`); and fails otherwise. Once a boot (`StartLimitIntervalSec=infinity`, `StartLimitBurst=1`): its verdict stands, and a start requested for each connection to the updater's socket runs nothing again. Every unit the keyring gives a credential it cannot start without, or that hands it something to keep, requires it, starts after it and only where the giving socket is there (`ConditionPathExists=`), by the unit module's rule. In the trust layer, `base-trust.slice`. Root's (`Root::VaultOpened`), as the keyring's directory is root's alone; no socket and no network, `PrivateDevices=yes`, `@privileged` and `@resources` refused, ten seconds to run. Its failure is a failed unit, which `systemd-boot-check-no-failures` counts, and where an administrator signs the machine's versions it starts `atomos-update-fallback.service` (by `OnFailure=` the target that wants it, `atomos-update-check-failed.target`; decision 0152 §7 as amended 2026-12-26): a version on trial whose vault does not open falls back to the one before, which may well open it -- but for the machine's measured state, never the version's doing, where no unit fails and the trial is marked good, atomos Setup's `recover-vault` reached from it (the coordinator's ruling of 2026-12-24 05:35) |
| `atomos-device-vault-kept.service` | Where a pool keeps the device vault, its gate (decision 0033 as amended 2026-12-27, as ported 2026-12-29; D-20261225-0413-3): `atomos-keyring kept`, asking whether the keyring holds the device vault open at this start, after the job of the device vault's mount, which it wants and never requires -- the keyring places the device vault at the first question of this unit or the record's, opened where it is then, refused as not open where its pool did not appear, never in memory in its place (the coordinator's K3 of 2026-12-30; D-20261230-0055) -- and after the pool's unit that reads its record, `atomos-device-vault-record.service` ([storage](storage.md)), which it wants. Ends well where it is open; with 69, declared its success (`SuccessExitStatus=69`), where the keyring refuses it -- lost (only where that unit said `lost`), not open (its directory not on its pool), unopened (its file on its pool does not open), not made (the making failed at this start) or not known (that unit said nothing) -- which the keyring says once at the error level on the console and in the journal as its own catalogue message (`keyring-device-vault-lost`, `-not-open`, `-unopened`, `-not-made`, `-not-known`), named in its status, with the way back; and fails where the keyring does not answer. What takes from the device vault -- a unit that hands the keyring something to keep, the SSH host-key agent and the SSH server -- requires it and starts only where the device vault is open: the agent and a unit that hands over on `ConditionPathIsDirectory=/run/atomos-keyring/kept`, a directory of the keyring's runtime directory, gone when the keyring ends; the server on the agent's public half, `ConditionPathExists=/run/atomos-ssh-host-key-agent/ssh_host_ed25519_key.pub`, which the agent writes once the keyring gave it the key and which outlives the keyring, so the server started again with the agent after the keyring ended starts ([ssh](ssh.md)): skipped, never failed, so the boot's assessment is reached and the console stays the way in. After the keyring and the vault's gate, conditioned as every unit that needs the vault; a oneshot that stays active, once a boot, ten seconds to run. In the trust layer. Root's (`Root::DeviceVault`), as the keyring's socket is in a directory root's alone: local sockets alone, shown the keyring's peer-checked socket `/run/atomos-keyring/device` and nothing else of `/run`, no device, a user and a PID namespace of its own, no bus, no capability |
| `atomos-early-unlock.service` | Where the first pool is encrypted (Q-399), and wherever the TPM opens the vault (roadmap M4.60, REQ-VAULT-117): `atomos-keyring early <way>` (`--keyboard <layout>` before it where a person is asked, and then wanting and after the console's keymap) -- `atomos-keyring early tpm without-early-key` where no dataset is the early key's --, confined as the keyring is (`Root::EarlyKey`), before the local filesystems (`DefaultDependencies=no`), before `atomos-early-key.service` where there is an early key, and bound to `atomos-keyring.service`, for which it holds the unlock key on every way (`BindsTo=`: a keyring that fails or is stopped stops it, the key with it); where a passphrase or the hypervisor opens the vault, requiring and after the pool's import; where the TPM does, after systemd's early TPM units and before `sysinit.target`, after nothing of a pool's: it opens the seal before any pool is read, and the barrier before the pools comes after it. It opens the vault the way it opens and derives the early key from the unlock key that opened it, which nothing keeps, reaching no device (`PrivateDevices=yes`) but, where the TPM opens the vault, the TPM in its role `VaultOpener`, whose seal it opens. Where it derives an early key, a key that does not open ends it without giving it, the alarm on its console (`StandardError=journal+console`), and fails it as the vault's gate fails (decision 0152 §7 as amended 2026-12-30, citing Q-499): `OnFailure=atomos-update-check-failed.target`, the target that wants the updater's fallback, where an administrator signs the machine's versions, nothing more otherwise -- never a halt; where the machine's measured state keeps the vault shut it says it is ready and ends with 69, declared its success (`SuccessExitStatus=69`), failing nothing; without one, nothing but the keyring waits for it, and it halts nothing. Never in atomos Setup (`ConditionKernelCommandLine=!systemd.unit=atomos-setup.target`). Of `/run` one of its own, as the keyring's, without the bus -- where the TPM opens the vault, the image's signed PCR policy shown to read -- and a user namespace of its own |
| `atomos-pcrphase-pools.service` | Where the machine keeps its device vault on a pool, whichever way the vault opens (roadmap M4.60; [decision 0065](../decisions/0065-the-signed-pcr-policy.md) as amended 2026-12-29): the barrier before the pools. It asks systemd's own measuring service, `systemd-pcrextend`'s Varlink service, to measure the phase word `atomos-pools` into PCR 11 -- which ends the moment the vault's seal opens in -- and into systemd's record of its measurements: `/usr/bin/varlinkctl call /run/systemd/io.systemd.PCRExtend io.systemd.PCRExtend.Extend {"pcr":11,"text":"atomos-pools"}`, which fails where the service answers with an error. Not `systemd-pcrextend` itself in this unit: in its own PID namespace it measures nothing and `--graceful` succeeds, and under the baseline's `ProcSubset=pid` it cannot read the boot's identifier and leaves systemd's record marked unfinished, every later measurement unrecorded. A oneshot that stays active, without default dependencies, after `tpm2.target`, `systemd-pcrextend.socket` (which it requires) and systemd's early TPM and PCR units and, where the TPM opens the vault, after the early unit; every pool's creation and import require it and come after it. It halts the machine where it fails (`FailureAction=halt`), as decision 0065's barrier at `sysinit` does; runs only where systemd's stub measured the image (`ConditionSecurity=measured-uki`) and never in atomos Setup; a minute to run. Root's (`Root::Barrier`), as the service answers root alone; no TPM of its own, a local socket alone, a `/run` of its own in which it is shown the service's socket alone, in a user and a PID namespace of its own, in the storage layer's slice; under its own AppArmor profile, compiled from its manifest and enforced -- `varlinkctl`, the libraries every program reads, the measuring service's socket to write, and what no mount of its namespace holds, which `varlinkctl` asks the kind of as it ends, attached beneath `/atomos-disconnected` and read there alone -- loaded before it by the one loader of the enforced profiles, `atomos-apparmor-profiles.service`, which it wants: where the profile is not loaded, systemd refuses its start, and the pools wait (D-20261230-0038-3) |
| `atomos-ask-password-serial.service` | Where a person types the passphrase: systemd's `systemd-tty-ask-password-agent --query --console=/dev/ttyS0`, which answers the questions there are and ends -- not one watching the whole uptime (archreview-r21) -- started by `atomos-ask-password-serial.path` while `/run/systemd/ask-password` holds a question (`DirectoryNotEmpty=`), as systemd starts its own wall agent; the path unit wanted by the keyring, where `/dev/ttyS0` is there and the kernel's console is not it (`ConditionKernelCommandLine=!console=ttyS0`), its conditions the path unit's, as a service skipped by its own would be started again at once. A question answered on the console is taken back, and the agent stops asking for it. Root's (`Root::PasswordAgent`), the serial line its one device, local sockets alone, among the machine's processes as it asks whether the process behind a question is still there; wanting and after the console's keymap, as every reader of a question is. Of `/run` one of its own: the password agents' directory alone, read-only -- the questions, and the sockets they name beside them; a user namespace of its own |
| `systemd-ask-password-console.service.d/20-atomos-keymap-atomos-keyring.conf`, and `20-atomos-keymap-atomos-early-unlock.conf` where the first pool is encrypted | Where a person types the passphrase: systemd's console agent wanting and after the console's keymap, laid by the unit builder with each unit that asks, one each, so that no two modules that ask write one file |

Nothing of the vault starts in atomos Setup, which runs no keyring and no
vault ([decision 0260](../decisions/0260-atomos-setup-the-uki-s-second-profile.md)
point 4), nor the early unit or the barrier before the pools: the
keyring's unit, the vault's gate, both device vault units, the early unit, the
barrier and the serial agent's path unit each carry
`ConditionKernelCommandLine=!systemd.unit=atomos-setup.target`, which skips
them there ([setup](setup.md#what-does-not-start-in-setup)). Each needs it
of its own: an encrypted pool's units, which Setup's local filesystems pull
in, require the early unit and the vault's gate, which wants the keyring --
and the early unit is bound to the keyring -- and systemd starts what a
unit requires, wants or is bound to even where that unit's own condition
skips it (systemd.unit(5), Conditions). Without its own, the early unit
finds no seal it opens in Setup and halts Setup's start.

Where the TPM opens the vault
([decision 0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md)
as amended 2026-12-29), the early unit opens the vault's unlock key from the
seal atomos Setup put on the ESP at installation, before any pool is read,
and hands it to the keyring, which never opens the seal itself: where it was
handed nothing it holds the seal to the moment to say why, and opens
nothing; no unit of this module seals. On a machine with a pool the
barrier before the pools then ends the moment, and only then is a pool
created or imported (roadmap M4.60). For that way both run in decision
0065's moment: without default dependencies,
after `tpm2.target` and systemd's early TPM and PCR units
(`systemd-tpm2-setup-early`, `systemd-tpm2-setup`, `systemd-pcrmachine`,
`systemd-pcrfs-root`), before `sysinit.target`, given `/dev/tpmrm0` and the
group `tss` through the TPM role `VaultOpener` (`DeviceAllow=/dev/tpmrm0 rw`,
`SupplementaryGroups=tss`). A passphrase is never asked for (Q-484).

A passphrase the hypervisor hands over is imported by systemd from its
SMBIOS credentials (`ImportCredential=atomos.vault`), the early unit given a
minute. Where the first pool is encrypted the early unit opens the vault
with it and hands the keyring the device's own key it reached -- the key
wrap on the ESP opened with the image's unlock key the passphrase gives
([atomos-keyring](../boot/atomos-keyring.md#where-a-passphrase-opens-the-vault)) --
so that a start stretches the passphrase once; the keyring opens with what it was handed,
and where that does not open the vault it says so and reads the credential
itself, as the passphrase's way asks again. A person at the console is
given as long as they take (`TimeoutStartSec=infinity`), and the keyring
writes the question into `/run/systemd/ask-password`, shown to it to write,
beside the device vault. What asks the keyring orders itself after it:
[networkmanager](networkmanager.md)'s drop-in, not a `Before=` of the
keyring's that names NetworkManager.

## Parameters

None of its own. It acts on the `vault` block: with one, the libraries'
step runs, and where the vault opens at boot, the step "Write the units that
run atomos-keyring", carrying the inputs `unlock` (the way), `device vault`
(`kept` or `none`) and, where the first pool is encrypted, `early key of`
(that pool), and, where the device vault is kept, `where a halt says
why` -- the barrier before the pools halts the machine where it fails, and
on a desktop puts the consoles back on the screen first ([decision 0269](../decisions/0269-the-start-flow-a-compositor-per-session-joined-by-one-handover-frame.md) point 3; the
[unit module](systemd-unit.md)'s `Halted`); the early key's unit halts
nothing (decision 0152 §7 as amended 2026-12-30); without one there is no keyring,
and nothing of it. Every way plans these two steps and no other. Where the
TPM opens the vault, the libraries' step also lays decision 0065's barrier
on `systemd-pcrphase-sysinit.service` (input `barrier`), and carries where a
halt says why with it -- unless the SSH module lays it, as it does where the
host key is sealed to the TPM too: one file, one writer.

## Prerequisites

- **Declares** [`apt`](apt.md), which installs the packages, and the
  [unit module](systemd-unit.md), which writes its units.
- **Needs** a `vault` block, which the check refuses unless something
  references a secret in it.

## Declared ports

None. The keyring answers a Unix socket and the system bus, and never a
network (its unit: [`atomos-keyring`](../boot/atomos-keyring.md#its-unit)).

## Hardening

**What each of its programs may do** is written from the program's
manifest, as its unit is, and laid beside the unit at
`/usr/share/doc/atomos/rights/<program>.md` ([decision
0411](../decisions/0411-rights-and-separation-of-every-program-as-one.md)):
[`atomos-ask-password-serial`](../rights/atomos-ask-password-serial.md),
[`atomos-device-vault-kept`](../rights/atomos-device-vault-kept.md),
[`atomos-device-vault-record`](../rights/atomos-device-vault-record.md),
[`atomos-early-unlock`](../rights/atomos-early-unlock.md),
[`atomos-keyring`](../rights/atomos-keyring.md),
[`atomos-pcrphase-pools`](../rights/atomos-pcrphase-pools.md),
[`atomos-vault-opened`](../rights/atomos-vault-opened.md).

Nothing here runs at build: packages are installed, decision 0065's barrier
laid where the TPM opens the vault, and up to three units written. The program's confinement is its unit's, written by this module
through the unit module ([above](#summary)) and described on
[its page](../boot/atomos-keyring.md#its-unit); `systemd-analyze security`
scores the keyring's, the early unit's, the device vault's gate's and the
unit that reads the device vault's record under the ceiling the unit builder
derives and writes into each (`X-AtomosExposure=`). Both device vault units
run under their AppArmor profiles, enforced, each loaded by its own loader
before it starts ([hardening](hardening.md#enforced-profiles)).

## Tests

| Assertion | Why it is there |
| --- | --- |
| Every package `keyring::LINKS` names is asked of apt with a vault | The library the program is linked against is in the image because this module asked for it |
| A machine without a vault has no step of this module | Nothing without the block |
| The build refuses an image without a library the keyring's binary needs (`deliver::loadable`) | What the module asks for is checked against what the program asks for, at every build |
| `the_keyring_opens_the_vault_the_one_way_its_unit_names` | The keyring's unit for each way: `Slice=base-trust.slice`, no `FailureAction=`, and `OnFailure=atomos-keyring-ended.service` alone -- the vault's gate falls back in its place --, `Before=systemd-ask-password-wall.service` where it asks a person and no `Before=` otherwise, after and wanting `systemd-tmpfiles-setup.service`, no other `Wants=` but the runtime vault's mount, nothing swapped or dumped, `@privileged` and `@resources` refused, its runtime directory 0700, after `dbus.service` (the TPM's, which opens the vault before `sysinit.target`, after nothing of the bus's, without default dependencies and with the TPM in its role), private devices where it is granted no device, one `X-AtomosMachinePIDs=` line and no `PrivatePIDs=`; the hypervisor's credential imported, or the question's directory writable and no time limit for a person |
| `the_vault_s_gate_and_the_early_key_fall_back_where_versions_are_signed_and_never_halt` | Where an administrator signs the machine's versions the vault's gate and the early unit say `OnFailure=atomos-update-check-failed.target` -- the target that wants the updater's fallback --, on any other machine neither; none says `FailureAction=`; the keyring no `FailureAction=` and `OnFailure=atomos-keyring-ended.service` alone (decision 0152 §7 as amended 2026-12-30, Q-499) |
| `the_keyring_s_end_is_said_by_a_user_of_the_moment_with_nothing_of_the_vault` | `atomos-keyring-ended.service` runs `atomos-keyring ended`, a oneshot of a user of the moment (`DynamicUser=yes`, no `User=`) whose standard error is the journal and the console, with no network, no device, no credential, nothing it requires or wants, nothing wanting it, no `OnFailure=` or `FailureAction=` of its own, never restarted, and nothing of the keyring's socket or of the tables' directory |
| `the_units_named_are_the_keyring_s_own_reading_of_its_tables` | The units the build names to `atomos-keyring ended` from tables of every verb and a comment are the keyring's own reading of them (`atomos_keyring::credentials::Table`): given a secret, and keeping what they took; its words read back by the keyring's own `ended::Named::of` |
| `the_end_s_step_reads_the_tables_and_writes_the_unit_naming_their_units` | The step that writes the unit reads the tables' directory (ordered after every writer of it), writes exactly what it declares, and the unit's `ExecStart=` names the tables' units, `given` and `keeping` |
| `where_the_machine_keeps_a_device_vault_the_keyring_is_told_where_and_waits_for_it` | The device vault's mount wanted and waited for, never required; one `ReadWritePaths=` line |
| `the_early_key_opens_the_way_the_vault_does_before_the_local_filesystems` | The early unit's `zfs get` before its start, `/dev/zfs` its one device, a minute for the hypervisor and none for a person, no `[Install]` |
| `a_passphrase_is_asked_on_the_serial_line_while_a_question_is_there` | The serial agent's `--query`, `/dev/ttyS0` its device, no `[Install]` and no condition of its own; its path unit's `DirectoryNotEmpty=` on the questions' directory, the two conditions, wanted by the keyring; neither where the hypervisor hands the passphrase over |
| `nothing_of_the_vault_starts_in_atomos_setup` | For every way, the keyring's, the vault's gate's, both device vault units and the early unit each carry `ConditionKernelCommandLine=!systemd.unit=atomos-setup.target`; so does the serial agent's path unit, beside its two conditions (decision 0260 point 4) |
| `the_vault_s_gate_looks_once_the_keyring_started_and_declares_the_machine_s_cause` | The gate's unit for each way, `SuccessExitStatus=69`, once a boot, and its one link `multi-user.target`'s |
| `the_tpm_s_way_is_as_many_steps_as_every_other_with_the_barrier_laid` | The TPM's way plans the two steps every way plans, the TPM's stack among the libraries, and no step that seals; the barrier laid where the TPM opens the vault and not where a person types |
| `the_keyring_the_tpm_opens_the_vault_for_runs_in_the_moment_with_the_tpm_alone` | The keyring's unit for the TPM's way: no default dependencies, before `sysinit.target`, after systemd's early TPM units, `/dev/tpmrm0` its one device and `tss` its group |
| `the_barrier_is_one_file_of_one_writer_where_the_host_key_is_sealed_too` | Where SSH seals its host key to the TPM as well, the barrier is written once |
| `the_early_unit_is_written_where_the_first_pool_is_encrypted_or_its_seal_is_the_tpm_s` | The step's inputs for every way against no pool, a plain one and an encrypted one; the early unit written where the pool is encrypted and wherever the TPM opens the vault, the barrier before the pools wherever there is a pool |
| `the_tpm_s_early_unit_without_an_early_key_opens_the_seal_for_the_keyring_alone` | The TPM's early unit without an early key, with a pool and without: `atomos-keyring early tpm without-early-key`, no halt, nothing of the early key's |
| `the_barrier_before_the_pools_measures_its_phase_after_the_seal_s_opening` | The barrier before the pools on every way: `varlinkctl call` of systemd's `io.systemd.PCRExtend.Extend` with `atomos-pools`, `FailureAction=halt`, `ConditionSecurity=measured-uki`, outside Setup, no TPM of its own, a local socket and of `/run/systemd` the service's socket alone, after and requiring `systemd-pcrextend.socket`, after the early unit where the TPM opens the vault; none without a pool |
| `the_tpm_s_seal_is_opened_and_closed_before_a_pool_is_read_and_the_key_loaded_after` (`tests/keyring.rs`) | The start's order as systemd reads it, a state transition over the units: the early unit, the barrier, the pool's creation and import, the early key, the early datasets' mounts, the keyring -- each failing where the one before it does; nothing of a pool's before the early unit; on a plain pool and where a passphrase opens the vault too |
| `the_units_step_writes_exactly_the_places_it_declares` | What the step declares it writes is what it writes, both ways round |

**Derived claims**: none of its own. That the keyring started and opened the
vault is what every claim of a secret from the vault shows on the booted
machine — `networks:secret_from_vault`, the SSH host key kept, the DynDNS
secret given.

**Who carries what it asks for** ([§7](../../CONTRIBUTING.md#generated-configuration-is-validated-by-the-tool-that-reads-it)):
the module writes nothing a program reads; it installs the packages of the
libraries the keyring is linked against. `atomos_keyring::LINKED` names those
libraries, and the program's own test holds it to them;
`debian_says_the_keyring_s_libraries_come_with_the_packages_its_module_installs`
asks Debian's package database, `dpkg -S`, which package carries each: every
one is in `keyring::LINKS` or the C library's own, which every image has. The
`mechanism` stage runs it.

## Pitfalls

- **A library added to the keyring is a package added here.** The build stops
  with the library's name when the image lacks it; the package that holds it
  goes into `LINKS`.
- **The TPM's way opens before `sysinit.target`, or never.** The image's
  signed PCR 11 holds only until `sysinit` is measured; a dependency that
  orders the keyring after `sysinit.target` -- a default dependency, a unit
  it waits for that starts later -- leaves the seal shut at every start.

- **A unit skipped by its condition still pulls its dependencies in.** In
  atomos Setup the pool's units are skipped, but what they require, want or
  are bound to is started unless it is skipped itself: every unit of the
  vault's carries the condition that keeps it out of Setup, never only the
  units that pull it in.

## Example

A machine that dials its uplink with a password from the vault, and so carries
the keyring and OpenSSL:

```yaml
# gw01.atomos.yaml
networks:
  - network: external
    socket: pci-0000:00:10.0
    tagged: false
    pppoe:
      username: isp
      password: vault:isp

vault:
  unlock: passphrase
```

## See also

- [atomos-keyring](../boot/atomos-keyring.md) — the program, and its unit
- [systemd-unit](systemd-unit.md) — the unit module its units are written through, and the cases of root
- [decision 0039](../decisions/0039-linked-against-debian.md) — why it links Debian's libraries
- [dyndns](dyndns.md) — the other program atomos ships for a machine, which does the same for its own
