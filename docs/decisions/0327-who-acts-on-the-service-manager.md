# 0327 -- Who acts on the service manager, by which path, judged by whom

**Date:** 2026-12-23 · **Status:** accepted 2026-12-23: the security finding
is oneunitbuilder's (its report of line E, "A pre-existing exposure"), the
block the coordinator's (the brief managersocket, with archreview-r22's
addendum R22-4 and the coordinator's reading of the owner's 22:27); how the
unit module keeps the manager out of reach the unit module's, within §12b;
the trace a user namespace of its own opens to the early key (point 4)
accepted by the coordinator 2026-12-24, measured; the serial agent root's,
a prompt of the machine, decided by the coordinator 2026-12-24 ·
**Amends:** [0031](0031-the-vault-opened-at-boot.md) (the keyring's units
see a `/run` of their own), [0067](0067-atomos-writes-its-own-updates.md)
(its rule "an empty `/run` of its own rather than a list of sockets taken
away" made every local-socket case's),
[0202](0202-atomos-s-own-power-service.md) (2026-12-27: the empty
battery's power-off over the system bus, no longer the private socket;
the coordinator's ruling on the power service, folds2) · **Paragraphs:**
§12, §12b · roadmap M4.132, M22.73, M19.69 · **Amended 2026-12-27**
(D-20261225-0413-3; as ported 2026-12-29 under the coordinator's
rulings): the device vault's gate a case of its own, narrower than the
keyring's, and the pool's act that reads its record a case of its own,
`Root::DeviceVaultRecord`, in the machine's user namespace -- point 4's one
exception -- shown the keyring's one socket
([below](#amended-2026-12-27-d-20261225-0413-3-a-narrower-case-for-the-device-vaults-gate))
· **Amended 2026-12-30** (roadmap M24.107, the block readinessbyact; the
coordinator's ruling on archreview-r126 R126-12 (b), 2026-12-29): a unit of
root's whose program says its act done over the notify socket is root that
may open a local socket, of any case, held to points 1 and 4 (point 4's
one exception kept); what path N reaches is said whole there, with the
coordinator's weighing of 2026-12-31 (roadmap M24.110)
([below](#amended-2026-12-30-roadmap-m24107-root-that-says-its-act-done))
· **Amended 2027-01-01** (archreview-r183 R183-7 (d), the coordinator's
ruling of that day): the host key's units, which open no socket, in a user
namespace of their own too
([below](#amended-2027-01-01-archreview-r183-r183-7-d-the-host-keys-units-in-a-user-namespace-of-their-own))

## Context

systemd's manager acts for whoever it takes for an administrator, and it
takes three ways of asking. Read in systemd 257.13's sources and measured
on an image of atomos (2026-12-23, below):

- **Its private socket**, `/run/systemd/private`. `bus_on_connection`
  (`src/core/dbus.c`) admits a peer by its credentials alone
  (`bus_check_peercred`: uid 0, or the manager's own), and nothing on that
  connection asks polkit. A process of root's that reaches the socket is an
  administrator whatever its capabilities, its bounding set or its
  `NoNewPrivileges=`: it may start a transient unit with every capability,
  outside every confinement.
- **The system bus**, `org.freedesktop.systemd1`. Every acting method asks
  `bus_verify_polkit_async_full` (`src/shared/bus-polkit.c`), which answers
  yes at once for a sender whose effective uid is root
  (`sd_bus_query_sender_privilege(call, -1)`), and asks polkit for any other.
- **Its Varlink services.** On 257 PID 1 serves two:
  `io.systemd.UserDatabase` for dynamic users, which reads, and
  `io.systemd.ManagedOOM`, which answers `systemd-oomd.service` alone
  (`src/core/core-varlink.c`). The systemd atomos will build (the owner,
  2026-12-23: the newest stable, compiled by atomos) adds `io.systemd.Manager` and `io.systemd.Unit`, which
  act.

Three of root's cases may open a local socket (§12b, `Root::local_sockets`):
the keyring, its early half and the serial line's password agent. Until
this decision each saw the machine's whole `/run`. A fourth came with the
power service (`Root::Power`, decision 0202), which powered the machine
off at an empty battery on the private socket; it is held to this
decision as the others are (the coordinator's ruling, 2026-12-27: no
exception).

**Measured** (QEMU, the `kept` machine with its first pool encrypted, its
vault opened by the hypervisor, systemd 257.13, atomos-build11; the log is
the lane's, `managersocket-measure1.log`): from inside the keyring's own
mount namespace, with its uid and its empty capability sets, under
`no_new_privs` (`nsenter --all`, `setpriv`):

| Asked | Answer |
| --- | --- |
| The private socket, the keyring's `/run` its own | not there: `systemd-run` "Host is down" |
| `StartTransientUnit` on the system bus, as the keyring | `rc=0`, the unit ran: root on the bus is an administrator, capabilities or none |
| A transient unit of root's with `AF_UNIX` and the machine's `/run` | the private socket there, by its path |
| `zfs get` in a user namespace of its own (`PrivateUsers=yes`) | "dataset does not exist": OpenZFS shows a pool's datasets to the machine's user namespace alone |
| In a user namespace of its own: the vault written, the bus, the notify socket, a credential, the runtime directory, `/proc/<pid>/cgroup` of another unit | each reached |
| `ReadWritePaths=` of a path the tmpfs over `/run` does not hold | the unit does not start (226/NAMESPACE) |
| `RestrictAddressFamilies=none`, as `systemctl show` says it | empty; a unit that restricts nothing: `~` |
| `/proc/<pid>/mem` opened and read, from a unit with the early key's confinement -- root, an empty bounding set, `no_new_privs`, the machine's user namespace and PIDs, its system call filter -- under Yama's `ptrace_scope=2` (2026-12-24, the `kept` machine opened by a passphrase, `managersocket-measure2.log`) | of the keyring (`PrivateUsers=yes`): read, its first 16 bytes the ELF header; of a unit of root's with no capability in the machine's user namespace: `Permission denied`; of one in a user namespace of its own: read |

And a second way to the socket, by the kernel: a process may open another's
root, working directory and descriptors through `/proc/<pid>` where it may
trace it (`ptrace_may_access`, `PTRACE_MODE_READ_FSCREDS`) -- for root and
root, where its effective capabilities hold the other's permitted ones.
The three cases hold none, and run among the machine's processes, which
they read by number (§12b): so every process of root's that holds no
capability and sees the machine's `/run` -- the updater's oneshots, the
units that seal to the TPM, each while it runs -- led them to the manager.

## Decision

1. **A case of root's that may open a local socket sees a `/run` of its
   own, whatever its caller says.** The unit module writes
   `TemporaryFileSystem=/run` for it, and binds into it what is named
   alone: the notify socket for a service systemd waits for (`Type=notify`;
   what arrives there is said of the sender's own unit), the bus's
   directory where the case acts on the manager over the bus (point 3), and
   what its caller shows (`Shown`, read-only or to write). The manager's
   private socket and its Varlink services are not there, nor any a later
   systemd adds: a list of what is shown, never of what is taken away (0067's
   rule). systemd binds a unit's own runtime directory and its credentials
   into it itself (257's `compile_bind_mounts` and `setup_namespace`). The
   keyring's question for a passphrase is answered on a socket beside the
   question, in the password agents' directory, as systemd's own askers put
   it, root's alone (mode 0600) before the question names it -- no longer
   in the keyring's runtime directory: the serial line's agent, started
   with the keyring and so before that directory is there, is shown the
   agents' directory alone.

   **Amended 2026-12-28** (the coordinator's ruling on the flagship's red
   in train S, its cause proven by QEMU): **the bus's directory is bound
   always, never left out where it is not there yet**
   (`BindReadOnlyPaths=/run/dbus`, no `-`), and the keyring's module makes
   it before the keyring starts. What the directory is for: the system
   bus's socket, `/run/dbus/system_bus_socket`, which `dbus.socket` binds
   in it -- the directory, not the socket, is shown, as a restarted bus
   makes its socket anew. Why the bind must not be optional: systemd makes
   a unit's binds once, as the unit starts, into a `/run` of its own that
   nothing else writes; a directory left out then is never there for the
   unit, whatever is made in the machine's `/run` later. Where the TPM opens
   the vault, the keyring starts before `sysinit.target` (decision 0258 as
   amended 2026-12-23), and `dbus.socket` makes `/run/dbus` only after it:
   the `-` left the directory out without a word, and the keyring's agent,
   which waits for the socket by its event (decision 0032 as amended
   2026-12-28), watched a `/run` in which the bus never appeared -- the
   flagship's 27 claims red, NetworkManager never answered (the QEMU runs
   of 2026-12-28 on the watch bind's tree: the wait said at 5.15 s, the
   socket listening at 10.25 s, nothing after). So the directory is a rule
   of `tmpfiles.d(5)` the keyring's module ships
   (`/etc/tmpfiles.d/atomos-keyring.conf`, `d /run/dbus 0755 root root -`:
   root's, `0755`, as `dbus.socket` makes it, `DirectoryMode=`'s default),
   which `systemd-tmpfiles-setup.service` makes at every start; the
   keyring's unit is ordered after that unit and wants it, whichever way
   the vault opens. Neither Debian's `dbus` (1.16.2-2: its rule makes
   `/var/lib/dbus` alone) nor systemd makes the directory before the
   socket. It is the one `tmpfiles.d` rule of a module but storage's, and
   CONTRIBUTING §12b names it beside them.
   `systemd-tmpfiles-setup.service` comes after `local-fs.target`, so the
   keyring the TPM opens starts after the local filesystems now, still
   before `sysinit.target`; nothing `local-fs.target` waits for
   waits for the keyring -- the mounts of a pool whose key the keyring
   gives come after the vault's gate and are wanted by `local-fs.target`,
   but have no default dependencies, so `local-fs.target` is not ordered
   after them (systemd 257's `unit_add_default_target_dependency`). The
   other unit shown the bus, the power service, starts after
   `sockets.target`, where the directory is there; its bind is not
   optional either. **Every `-` left among the binds of a `/run` of its
   own says why its path may be missing**: the image's signed PCR policy
   (an image that carries none hands none on, `atomos-init`), the early
   key's directory (no early key where the first pool is not encrypted),
   and what a unit the updater's units (0067) or a telemetry provider are
   not required by left -- each said by the program that finds it missing.
   logind's records, the brake's clock's directory for a writer, which
   requires that unit, and the restart's reasons for the admission, which
   starts on their directory's condition, are always there and bound
   without one. Weighed against: `dbus.socket` ordered before the keyring
   -- a cycle, the bus coming after `sysinit.target`; the agent split off
   into a unit of its own -- a second unit holding the vault's secrets;
   the machine's whole `/run` shown -- the manager's private socket with
   it.
2. **What of `/run/systemd` and the bus a caller may show is closed.** Of
   systemd's directory a caller shows the password agents' alone
   (`/run/systemd/ask-password`) and, to read, logind's records of the
   sessions and the users (`/run/systemd/sessions`, `/run/systemd/users`:
   files, no socket; each directory itself, nothing above it), by which
   the power service judges who is in front of the machine; the notify
   socket and the bus are the unit
   module's to show by kind and case; a path that names itself otherwise
   (`.`, `..`, an empty component) is refused, and so is anything of the
   users' runtime directories (`/run/user`), where each user manager's
   private socket is, root's among them; and a path of `/run` listed to
   write, to read or to hide beside a `/run` of its own is refused, shown
   instead.
3. **The bus is shown where the case acts on the manager, and the unit says
   why** (`Root::acts_on_the_manager`, `X-AtomosManagerByBus=`). Two
   cases: the keyring, which restarts a unit whose credential it renewed
   (`TryRestartUnit`) and answers NetworkManager; and the power service,
   which starts `poweroff.target` at an empty battery (`StartUnit`,
   `replace-irreversibly`). Its call has a bound of its own: a bus that does
   not answer within it is said at once, at the journal's highest priority
   (`emerg`), and the call is made again after its pause until the battery
   is gone, never given up after one try. **Its cost, taken** (the
   coordinator, 2026-12-27): while the bus hangs, no orderly power-off --
   the battery ends the machine as a power cut does: the pool stays whole,
   and unsaved work is lost.
4. **Such a case runs in a user namespace of its own** (`PrivateUsers=yes`):
   root is still root to everything it reaches -- the kernel maps it to
   root -- but no other process's root, working directory or descriptors
   open to it through `/proc/<pid>`. The early key was the one case left
   out while its start read its sealed key from a pool, which ZFS answers
   in the machine's user namespace alone; derived from the vault's unlock
   key since decision 0258's amendment of 2026-12-23, it reads no pool and
   runs in one of its own too. **Weighed against:** systemd makes the namespace as root, so
   root owns it, and a process of root's in the machine's user namespace
   holds every capability in it (user_namespaces(7)) -- Yama's
   `ptrace_scope=2` and the kernel's own check ask `CAP_SYS_PTRACE` there,
   not in the machine's namespace. Such a process may trace the case, read
   its memory; before, without `CAP_SYS_PTRACE` of its own, it could not.
   Read in the kernel's sources (`kernel/ptrace.c`, `security/yama`,
   `security/commoncap.c`) and measured (the table above: the keyring's
   memory read from the early key's confinement, where a unit of the
   machine's user namespace is refused). Taken -- the coordinator accepted
   it, 2026-12-24: every process of root's
   that sees the machine's `/run` reaches the manager already, and through
   it any unit with every capability -- the trace this opens is one it
   had; what it opens beyond is to the processes of root's without the
   manager, which share the machine's PIDs: the early key alone, for as
   long as it runs. **Its one exception** (2026-12-29, the port of
   vaultkept): `Root::DeviceVaultRecord`, the pool's act that reads the
   device vault's record and says one word to the keyring, runs in the
   machine's user namespace (`Root::machine_users`, said in its unit by a
   comment line in place of `PrivateUsers=yes`), as ZFS answers there
   alone; what this point closes stays closed by its PID namespace of its
   own and its `/run`, which shows it the keyring's one socket alone
   ([below](#amended-2026-12-27-d-20261225-0413-3-a-narrower-case-for-the-device-vaults-gate)).
5. **The claim `hardening:manager_out_of_reach`**, on every image (a
   security invariant, class S of decision 0279: the absence is the
   property): every running unit atomos wrote for the machine that is
   root's and may open a local socket is asked **from inside its own
   confinement** -- its namespaces entered, its uid, groups and bounding
   set taken, under `no_new_privs` -- whether it connects to any of the
   manager's sockets (those PID 1 holds that no socket unit listens on for
   another service, but the notify socket), by its path or through any
   process's root its `/proc` shows; and to the system bus only where its
   unit says why. It fails where it could not see what it asks: PID 1's
   private socket not among the sockets it found, a `/proc` it could not
   list inside, a process whose uid it could not read. The breaker: a unit
   of root's with `AF_UNIX` and the machine's `/run`, found reaching
   `/run/systemd/private`.

## Who acts on the manager

Paths: **P** the private socket, **B** the system bus
(`org.freedesktop.systemd1`), **V** a Varlink service of PID 1's, **N** the
notify socket, **S** a signal to PID 1, **O** a command outside a unit's
sandbox (`+`, `Outside::AsksTheManager`).

| Who | Account | Path | What | Judged by | State |
| --- | --- | --- | --- | --- | --- |
| An administrator, at the console or over SSH | root | P (`systemctl`) | anything | systemd: uid 0 | as it ships; run0 below for everyone else |
| The machine keyring (`atomos-keyring`, `Root::Vault`) | root, no capability | B | `TryRestartUnit` of a unit whose credential it renewed; NetworkManager's secret agent | systemd: uid 0 -- every method, not only this one | P, V: out of reach (points 1, 4). The machine keyring stays a service of the machine (the coordinator's reading of 22:27); B closes per unit with atomos's broker's policy (M22.37), which tells its unit apart, where dbus-daemon's tells uids |
| Its early half (`Root::EarlyKey`) | root, no capability | N | its own readiness | systemd: its own unit | P, V out of reach; in a user namespace of its own since the early key is derived and reads no pool (point 4 closed) |
| A unit of root's whose program says its act done (the unit module's kind `Act`, roadmap M24.107; first the minimum's check, `atomos-update-floor.service`, `Root::Update`), 2026-12-30 | root, no capability | N | its act done, from its main process alone (`NotifyAccess=main`) | systemd: its own unit | P, V, B out of reach; of `/run` the notify socket and what its caller names; in a user and a PID namespace of its own (points 1 and 4; [below](#amended-2026-12-30-roadmap-m24107-root-that-says-its-act-done)) |
| The device vault's gate (`Root::DeviceVault`, 2026-12-27) | root, no capability | none | -- | -- | P, V, B out of reach; of `/run` the keyring's one socket it asks at; in a user and a PID namespace of its own: narrower than `Root::Vault` in every respect (below) |
| The pool's act that reads the device vault's record (`atomos-device-vault-record.service`, `Root::DeviceVaultRecord`, 2026-12-29) | root, `CAP_SYS_ADMIN` (`zfs set` of the record), `/dev/zfs` alone of the devices, the machine's user namespace -- point 4's one exception (`Root::machine_users`) | none | -- | -- | P, V, B out of reach; of `/run` the keyring's one socket alone, where it says one of two words, `make` or `lost`, which the keyring admits from this unit alone, by its peer; a PID namespace of its own (`ProtectProc=invisible`), so no other process's root opens to it through `/proc` (below) |
| The serial line's password agent (`Root::PasswordAgent`) | root, no capability | none | -- | -- | P, V out of reach; of `/run` the password agents' directory alone, where the sockets it answers on are. **Stays root, a prompt of the machine** (the coordinator, 2026-12-24, as it read the machine keyring at 22:27; archreview-r22's F-8 "moves off root" not taken, A2's M1 "keep" taken): systemd's askers make their answer sockets root's alone (`umask 0177` at `bind`, `src/shared/ask-password-api.c`), and so does the keyring (mode 0600), so an agent under an account of its own would answer none of them |
| The power service (`atomos-power`, `Root::Power`) | root, no capability, a user namespace of its own | B | `StartUnit` of `poweroff.target`, `replace-irreversibly`, at an empty battery (decision 0202, M22.73) | systemd: uid 0 -- every method, not only this one | P, V: out of reach (points 1, 4); of `/run` the notify socket, the bus's directory and logind's records, read-only. While the bus hangs no orderly power-off: said at `emerg`, asked again until the battery is gone; the pool stays whole, unsaved work is lost (point 3). B closes per unit with atomos's broker's policy (M22.37), as the keyring's row |
| The keyring, its early half and the agent, by signal | root | S | `SIGRTMIN+3..6` halt, power off, reboot, kexec; `SIGTERM` re-execute | the kernel: the same uid | open while they share the machine's PID namespace (§12b); closes once they find who asks them without `/proc/<pid>` (a pidfd's `PIDFD_GET_INFO`, Linux 6.13) and take `PrivatePIDs=yes` |
| The updater's reboot and fall-back units | root | O | `systemctl reboot` | the unit's `Outside` reason, in the unit | as decided (0067, 0098) |
| `nftables.service`'s reload, the ingress program's udev rule | root, unconfined | P | `systemctl restart` of one unit | systemd: uid 0 | as written by their modules |
| Emergency and rescue mode (`atomos-init emergency` and `rescue`, systemd's own units with the hardening module's drop-in; M4.272) | root, unconfined, as systemd ships the units | P | `ListUnitsByPatterns` and `Get` to say what failed; `StartUnit` of the default target (or Setup's), `isolate`, on Enter | systemd: uid 0 | in place of `systemd-sulogin-shell`, which reached P the same way; no bus runs in either mode. Confined by M4.277. Row added 2026-12-29 with M4.272 |
| `atomos-testd`, test images alone | root, unconfined | P | `reset-failed`, `reboot`, a breaker's commands | systemd: uid 0 | the test's own slice; never in a shipped image |
| k3s, the container host of a site's cluster member (`Root::ContainerHost`, `Exception::ContainerHost`) | root, every capability, the machine's whole `/proc` | P, V by path and through `/proc/1/root`, B | (none asked) | systemd: uid 0 | reachable, under the owner's grant of 2026-12-21 (Q-550, CONTRIBUTING §15.17): a process that holds every capability and the machine's `/proc` reaches PID 1 whatever one socket hides, so a wall around one would be a wall in name only. `hardening:manager_out_of_reach` names it with its grant, from the configuration's `Excepted`, and says it not judged where its unit file says the grant (`X-AtomosWholeProc=`); no other unit gets out by it (the coordinator, 2026-12-26) |
| systemd-logind | root (systemd's own) | B | a session's scope | systemd: uid 0 | as it ships (§12's `AS_SHIPPED`) |
| NetworkManager | root, package | P, B reachable | (none asked) | systemd: uid 0 | open, its `/run` the machine's; retired by M21.27 |
| smartd, zfs-zed | root, package, `AF_UNIX` | P, B reachable | (none asked) | systemd: uid 0 | open; off root by 23-unitexposure's addendum (r22, its measurement) |
| atomos-login | its own account | B | `StartUnit` of `atomos-desktop@` | polkit, `manage-units`: refused today (no image has a polkit), then the authority's rule (00-greeter2's, compiled by 01-authority) | -- |
| atomos-authority (M4.125, 01-authority) | its own account | none | judges B for every caller not root | -- | queued |
| The elevation helper (`io.atomos.Elevate`, M4.126, 10-elevate; run0 over the authority) | the authority's account | B | `StartTransientUnit` of exactly the command shown | the authority's own rule: `manage-units` for transient units to its account alone | held on 0297's open question 3 |
| systemd's `run0`, an administrator | the administrator | B | a transient unit | polkit: the authority (Q-364, as amended 2026-12-23 08:18: project administrators alone) | until 10-elevate, if the owner answers yes |
| The dialog service (`atomos-prompt`, 0297 point 1) | its own account | none | -- | -- | P refused by uid; nothing of the manager's is its |
| A person's own units (01-sessionunits, 01-authority's r29 and r31 addenda) | the person; the person's bus account | B | start, stop, restart of their own units | the authority | queued |
| Any other service | not root | P, B | -- | P: systemd refuses by uid; B: polkit, today none, then the authority | -- |

## Amended 2026-12-27 (D-20261225-0413-3): a narrower case for the device vault's gate

The device vault's gate, `atomos-device-vault-kept.service`, asks the
keyring once, over its socket in the keyring's runtime directory, which is
root's alone, whether it holds the device vault open. Written as
`Root::Vault`, the keyring's case, it would share the machine's processes
and reach the bus; it needs neither. It is a case of its own,
`Root::DeviceVault`: local sockets alone, the one socket of the keyring's
it asks at shown of a `/run` of its own (point 2), a user namespace of its
own (point 4), a PID namespace of its own (`PrivatePIDs=yes`,
`ProtectProc=invisible`), no bus (point 3) and no capability -- every part
narrower than `Root::Vault`, a narrowing, which the unit module's tests
assert, so that nobody widens it unseen.

**Who reads the record** (as ported 2026-12-29; the coordinator's rulings
to the port of vaultkept, ruling R). Whether the device vault was made
before is the record's to say, the record of what its pool was given
(decision 0033 as amended 2026-12-27; `atomos_pools_model::datasets`). In a
user namespace of its own ZFS shows no pool (the measurement above, again
on 2026-12-27: `atomos-pools` there answered "no such pool"), so no unit of
the keyring's can read it, and none is widened to. The pool's program reads
it in the machine's user namespace, where ZFS answers: the act
`atomos-pools vault`, in `atomos-device-vault-record.service`, ordered
after the keyring and before the gate. Not in Storage's case, which opens
no socket at all (`RestrictAddressFamilies=none`) and would widen every
pool's unit were it given one: a case of its own, `Root::DeviceVaultRecord`
-- root with `CAP_SYS_ADMIN`, which `zfs set` of the record needs, `/dev/zfs`
alone of the devices, local sockets alone, a `/run` of its own that shows
the keyring's one socket and nothing else, a PID namespace of its own
(`ProtectProc=invisible`), no bus, nothing that falls back. It is point 4's
one exception: it runs in the machine's user namespace, not one of its own,
said by `Root::machine_users` and in its unit by a comment line in place of
`PrivateUsers=yes`, as ZFS answers there alone; what point 4 closes stays
closed by its PID namespace -- no other process's root, working directory
or descriptors open to it through `/proc/<pid>` -- and by its `/run`, which
shows it the one socket. It says there one of two words:
`make`, where the record holds the device vault planned, and `lost`, where
it holds it made or found, or holds nothing of it on a pool that has a
record; it then records the device vault made once the keyring answers that
it is made or kept. The keyring admits the two words from that one unit
alone, and `kept` from the gate alone, by the unit the peer's process runs
in, as the kernel names it by its pidfd (decision 0216) -- never by
anything the peer says -- and no word gives a secret, lists one or opens
anything: `make` makes a device vault where its file is not there and
refuses where one is, readable or not, leaving it as it is; `lost` moves
only a device vault not yet decided, and one that is open stays open.

Why the pool's program speaks to the keyring, rather than a fact laid under
`/run` that a unit of the keyring's would read: one program reads and
writes the record, so there is one source of what was made before and no
second copy of it that could say otherwise; the keyring's own units stay
narrow and read no pool; and a loss is the grave statement -- what a
person restores or installs over --, so it is said only on a witness, the
word `lost` from the one program that read the record. Where nothing is
said -- the pool's unit failed, was not started, ran out of its time or
could not reach the socket -- the gate refuses the device vault as not
known, never as lost.

## Amended 2026-12-30 (roadmap M24.107): root that says its act done

systemd may count a command that is the first of a PID namespace of its own
as done while its program still runs (roadmap M24.79, "the early count"),
and every unit of root's runs each command so (§12b). A unit whose one
command is a program of atomos's own may say its act done itself instead
(the unit module's kind `Act`): `Type=notify`, `NotifyAccess=main`, and
`READY=1` with `sd_notify_barrier(3)`'s barrier at the act's successful
end, so that the early count is a failed start (`Result=protocol`), never
a silent success. Its program then writes to the manager's notify socket,
path **N** of the table, which says nothing but its own unit's state, from
its main process alone.

Point 1 already names the notify socket among what a `/run` of its own
shows "for a service systemd waits for", whatever the case: so such a unit
is root that may open a local socket, whatever its case says of sockets
(`Root::local_sockets`), and is held to this decision whole -- `AF_UNIX`
alone, its network namespace its own; a `/run` of its own that shows the
notify socket and what its caller names, never the manager's private
socket or its Varlink services (point 1); and a user namespace of its own
(point 4, but for its one exception, `Root::machine_users`), in which no
other process's root opens to it through `/proc/<pid>`. What the unit
reaches of the manager is the notify socket alone, path N, which the early
key and the power service reach already; what the rest of its case's
units reach is unchanged.

**What path N reaches, and the coordinator's weighing of 2026-12-31.** A
message is taken from the unit's main process alone (`NotifyAccess=main`)
and is said of its own unit -- but for one: systemd takes a `MAINPID=` that
names a process outside the unit from a sender of uid 0
(`service_notify_message`, "does not belong to service, but we'll accept
it"), and root in a user namespace of its own is uid 0 to systemd. Said
plainly: **a floor process taken over can have systemd kill one other
process at the unit's next stop** -- it names that process its unit's main
process, and the stop (a shutdown, a restart) sends it `KillSignal=`; PID
1 and the manager itself excepted. In a PID namespace of its own and under
`ProtectProc=invisible` it sees no process of the machine to name, but a
number may be guessed. The reach is path N's for every unit of root's on
it -- the early key's and the power service's since they told their
manager -- and no directive of systemd's takes it away but
`NotifyAccess=none`, which ends the form. The coordinator weighed it on
2026-12-31 a weighing within §12b and this decision: a program of
atomos's own whose code would have to be taken over first, against a
silent early success at every start the race strikes. Roadmap M24.110
drops the reach once systemd offers a way to refuse `MAINPID=` from a
root sender. The first is the minimum's check, `atomos-update-floor.service`
(`Root::Update`), which reaches no other socket; the claim
`hardening:manager_out_of_reach` asks it like every such unit, where it
still runs when asked.

## Amended 2027-01-01 (archreview-r183 R183-7 (d)): the host key's units in a user namespace of their own

The units that keep a machine's SSH host key sealed to its TPM --
`atomos-ssh-host-key-open`, `-seal` and `-directory`, of the case
`Root::HostKey` -- open no socket, so point 4 did not reach them, while the
early key's and the keyring's units, which reach the TPM beside them, run
in a user namespace of their own. The coordinator ruled them the same
wall (R183-7 (d), 2027-01-01 11:08, as archreview-r183 recommended):
`Root::own_users` names the case, and the unit module writes
`PrivateUsers=yes` for it. Root is still root to what they reach -- the
key's place under `/run`, the ESP and the TPM's device, each root's -- and
holds no capability of the machine's user namespace; each command is the
first process of a PID namespace of its own already (`PrivatePIDs=yes`).

**Weighed against** (found by the block that built it, for the
coordinator's reading; not weighed by the review that proposed it): the
trace point 4 opens. A process of root's in the machine's user namespace
holds every capability in a namespace root owns, and so may read these
units' memory -- the host key as `systemd-creds` opens or seals it --
where it shares the machine's processes. Among the cases atomos confines
those are the container host and the console's holder, neither in a user
namespace of its own; a process of root's that sees the machine's `/run`
reads the key's place there already, a file of root's, with no capability.

## Alternatives

- **`InaccessiblePaths=` of the private socket.** A list of what is taken
  away: every Varlink service a later systemd adds would be there, as
  0067 found for the updater.
- **The keyring off root, or a bus policy that keeps root from
  `org.freedesktop.systemd1`.** The first is not decided (the machine
  keyring stays a service of the machine); the second cannot be said:
  dbus-daemon's policy tells uids apart, and systemd-logind, root as well,
  starts every session's scope over the bus. atomos's broker, whose policy
  tells units apart (M22.37), is where the keyring's row closes.
- **`PrivateUsers=yes` for the early key as well.** Measured: its start's
  `zfs get` answers "dataset does not exist" in a user namespace of its own.
- **A filter on `kill(2)` to PID 1.** systemd's `SystemCallFilter=` names
  calls, not their arguments; the way out of S is a PID namespace of the
  three's own (the table).

## Consequences

- A case of root's that opens a local socket can no longer be argued into
  the manager's private socket or its Varlink services by what its caller
  writes, and no `/proc/<pid>` opens a way around its `/run`. What it may
  ask the manager is one row of the table above.
- **What stays open, named:** the keyring and the power service on the
  bus as root (B, every method of `org.freedesktop.systemd1`), until
  atomos's broker judges by unit; the power service's power-off while the
  bus hangs (point 3); the three cases' signals to PID 1 (S); the early key's
  `/proc/<pid>` while it runs, and its trace of the keyring and the agent
  (point 4, weighed); the root package daemons
  (NetworkManager, smartd, zed), each with the row that ends it. The early
  key's sealed key read by `sh -c 'zfs get ...'` in its start is a
  makeshift that predates this decision; moving that read where ZFS's
  answer is the machine's (the pool's import, Storage's case) gives the
  early key a user namespace too -- done once the early key was derived
  from the vault's unlock key (decision 0258 as amended 2026-12-23): it
  reads no pool, and runs in a user namespace of its own (`PrivateUsers=yes`,
  every case of root's that may open a local socket alike). The claim asks the units running when
  it runs: the early key has ended by then, and is held by the unit
  module's tests and the encrypted pool's QEMU test, not by the claim. A
  question for a passphrase whose asker is killed while it asks leaves its
  answer socket (`sck.atomos-vault.<pid>`) in `/run/systemd/ask-password`
  until the next boot, where its runtime directory went with it before; as
  its question file did already, which the agents pass over, its process
  gone.
- A later systemd's sockets need nothing here: they are not shown.

## References

- systemd 257.13: `src/core/dbus.c` (`bus_on_connection`,
  `bus_check_peercred`), `src/shared/bus-polkit.c`
  (`bus_verify_polkit_async_full`), `src/libsystemd/sd-bus/bus-convenience.c`
  (`sd_bus_query_sender_privilege`), `src/core/core-varlink.c`,
  `src/core/exec-invoke.c` (`compile_bind_mounts`), `src/core/namespace.c`
  (credentials and the notify socket), `src/tty-ask-password-agent/`.
- Linux 6.12: `kernel/ptrace.c` (`__ptrace_may_access`),
  `security/commoncap.c` (`cap_ptrace_access_check`), `fs/proc/base.c`.
- systemd.exec(5): `TemporaryFileSystem=`, `BindPaths=`,
  `BindReadOnlyPaths=`, `PrivateUsers=`, `RestrictAddressFamilies=`.
