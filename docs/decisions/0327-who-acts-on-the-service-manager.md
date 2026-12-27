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
away" made every local-socket case's) · **Paragraphs:** §12, §12b ·
roadmap M4.132 · **Amended 2026-12-27** (D-20261225-0413-3): the device
vault's two units a case of their own, narrower than the keyring's
([below](#amended-2026-12-27-d-20261225-0413-3-a-narrower-case-for-the-device-vaults-units))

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
this decision each saw the machine's whole `/run`.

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
2. **What of `/run/systemd` and the bus a caller may show is closed.** Of
   systemd's directory a caller shows the password agents' alone
   (`/run/systemd/ask-password`); the notify socket and the bus are the unit
   module's to show by kind and case; a path that names itself otherwise
   (`.`, `..`, an empty component) is refused, and so is anything of the
   users' runtime directories (`/run/user`), where each user manager's
   private socket is, root's among them; and a path of `/run` listed to
   write, to read or to hide beside a `/run` of its own is refused, shown
   instead.
3. **The bus is shown where the case acts on the manager, and the unit says
   why** (`Root::acts_on_the_manager`, `X-AtomosManagerByBus=`). Today one
   case: the keyring, which restarts a unit whose credential it renewed
   (`TryRestartUnit`) and answers NetworkManager.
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
   long as it runs.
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
| The device vault's two units (`Root::DeviceVault`, 2026-12-27) | root, no capability | none | -- | -- | P, V, B out of reach; of `/run` the keyring's one socket they ask at; in a user and a PID namespace of their own: narrower than `Root::Vault` in every respect (below) |
| The serial line's password agent (`Root::PasswordAgent`) | root, no capability | none | -- | -- | P, V out of reach; of `/run` the password agents' directory alone, where the sockets it answers on are. **Stays root, a prompt of the machine** (the coordinator, 2026-12-24, as it read the machine keyring at 22:27; archreview-r22's F-8 "moves off root" not taken, A2's M1 "keep" taken): systemd's askers make their answer sockets root's alone (`umask 0177` at `bind`, `src/shared/ask-password-api.c`), and so does the keyring (mode 0600), so an agent under an account of its own would answer none of them |
| The three, by signal | root | S | `SIGRTMIN+3..6` halt, power off, reboot, kexec; `SIGTERM` re-execute | the kernel: the same uid | open while they share the machine's PID namespace (§12b); closes once they find who asks them without `/proc/<pid>` (a pidfd's `PIDFD_GET_INFO`, Linux 6.13) and take `PrivatePIDs=yes` |
| The updater's reboot and fall-back units | root | O | `systemctl reboot` | the unit's `Outside` reason, in the unit | as decided (0067, 0098) |
| `nftables.service`'s reload, the ingress program's udev rule | root, unconfined | P | `systemctl restart` of one unit | systemd: uid 0 | as written by their modules |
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

## Amended 2026-12-27 (D-20261225-0413-3): a narrower case for the device vault's units

The device vault's two units -- `atomos-device-vault-made.service`, which
asks the keyring to make the device vault at the start that created its
pool, and `atomos-device-vault-kept.service`, its gate -- each ask the
keyring once over its socket in the keyring's runtime directory, which is
root's alone. They were written as `Root::Vault`, the keyring's case, which
shares the machine's processes and reaches the bus; they need neither.
They are a case of their own, `Root::DeviceVault`: local sockets alone,
the one socket of the keyring's they ask at shown of a `/run` of their own
(point 2), a user namespace of their own (point 4), a PID namespace of
their own (`PrivatePIDs=yes`, `ProtectProc=invisible`), no bus (point 3)
and no capability -- every part narrower than `Root::Vault`, a narrowing,
which the unit module's tests assert, so that nobody widens it unseen.
In a user namespace of its own ZFS shows no pool (the measurement above,
again on 2026-12-27: `atomos-pools` there answered "no such pool"), so
the made unit reads nothing of ZFS: whether the pool was created at this
start is read by the pool's import, Storage's case, in the machine's user
namespace, and handed on as a mark in the import's own runtime directory
that the made unit's condition reads -- the way point 4's Consequences
name for the early key, taken by the coordinator's ruling of 2026-12-27
over a wider sandbox for the asking unit.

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
- **What stays open, named:** the keyring on the bus as root (B, every
  method of `org.freedesktop.systemd1`), until atomos's broker judges by
  unit; the three cases' signals to PID 1 (S); the early key's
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
