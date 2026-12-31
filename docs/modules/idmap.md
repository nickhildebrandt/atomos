# idmap

## Summary

What a person's user namespaces need of an image: the map service
`atomos-idmap`, which writes the users and groups maps of a namespace of
the person's ([decision 0325](../decisions/0325-no-file-of-an-image-raises-a-privilege.md)
point 7 and [decision 0298](../decisions/0298-development-environments.md)
section 6, both as amended 2026-12-30; roadmap M3.306), and its client at
`newuidmap(1)`'s and `newgidmap(1)`'s interface. It is a base module
([§5a](../../CONTRIBUTING.md#5a-shared-logic-is-a-module-not-a-copy)): the
configuration cannot name it, and every image that declares a person
carries it, beside the person's range of subordinate ids, which
[`users`](users.md) writes -- and lays it, by the first of its steps, so
that no module of its own plans legacy steps (`ci/legacy-modules.tsv`).
No file of it carries a set-ID bit or a file capability.

| File | What it says |
| --- | --- |
| `/etc/systemd/system/atomos-idmap.socket` | `/run/atomos-idmap/de.ts13.atomos.IdMap`, a stream socket every account may connect to -- who may be served is the service's to judge, per connection --, with `Accept=yes`, a bound on the connections at once and on each account's own, and no trigger limit, which the bounds on connections make needless |
| `/etc/systemd/system/atomos-idmap@.service` | One instance per connection, the connection its standard input, a failed one collected at once (`CollectMode=inactive-or-failed`, its line in the journal): `/usr/lib/atomos/atomos-idmap` as the account `atomos-idmap`, with `CAP_SETUID` and `CAP_SETGID` ambient and as the whole bounding set, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateNetwork=yes`, `RestrictAddressFamilies=none`, `ProtectProc=invisible`, under the rest of the baseline |
| `/etc/apparmor.d/atomos-idmap` | The program's AppArmor profile, from its manifest, enforced |
| `/usr/lib/atomos/atomos-newuidmap`, `/usr/lib/atomos/atomos-newgidmap` | The clients, mode `0755`, no bit and no capability, in the directory the release ships beside `atomos` from (`/usr/bin/newuidmap` and `/usr/bin/newgidmap` link to them) |
| `/usr/bin/newuidmap`, `/usr/bin/newgidmap` | Links to the clients, the names every rootless tool executes |
| `/etc/passwd`, `/etc/group` | The account `atomos-idmap`, through [`account`](account.md) |

**One request, one instance.** An instance judges its caller by the
peer's credentials through `atomos-peer`'s admission -- never uid 0, and only a person whose range
`/etc/subuid` and `/etc/subgid` record -- and reads that record before
anything else. It then confines itself to the caller: its seccomp
allow-list lets `setresuid` and `setresgid` take only the caller's
effective uid and gid, `(-1, <id>, -1)`, and refuses every other change of
an id, `execve`, `socket` and `connect`; its profile lets it open `/proc`
and its records alone (no Landlock domain, in which it could see no
process of its caller's). Only then does it read the one Varlink call,
`de.ts13.atomos.IdMap.Map`, take the caller's ids, and judge the process
the call's pidfd names: alive, all of its ids the caller's, its user
namespace the caller's, a direct child of the machine's first one and not
mapped yet; every extent non-empty, overlapping no other, the caller's own
id alone or inside their range, never host 0. A groups map with no extent
of the range is written after `setgroups` is set to `deny`. It writes the
map in one write and ends. Every refusal is the interface's typed error,
which the client says.

**The judgement is equivalent to root.** A map written wrongly gives a
person another account's files; the judgement is pure, every partition and
boundary of it tested and a property over it, and the class-S breakers
below attack it on a booted image.

## Parameters

None. A person declared in [`users`](users.md) is what lays it; a machine
with no person carries neither the service nor its clients.

## Prerequisites

- A person's range in `/etc/subuid` and `/etc/subgid`, which
  [`users`](users.md) writes from the person's name: a block of 65 536 ids
  between `0x70000000` and `0x7FFE0000`. Two persons whose names lead to
  one block are refused by the check, naming both.
- `/etc/nsswitch.conf` naming no library for `subid:`; a range a directory
  serves through SSSD is refused by the service, naming the source. A
  directory person's range comes with atomos Identity (decision 0325's
  amendment).
- On the machine: user namespaces, which every atomos kernel has.

## Declared ports

None. The service listens on a Unix socket alone, has a network namespace
of its own and may open no socket at all.

## Hardening

- **No set-ID program anywhere** (decision 0325): shadow's `newuidmap` and
  `newgidmap` and Debian's `uidmap` are never laid, and a configuration that
  declares the package `uidmap` is refused at its line, naming decision
  0325's amendment of 2026-12-30.
- **Two capabilities, from the unit**: `CAP_SETUID` and `CAP_SETGID`, which
  the kernel asks of a map's writer in the namespace's parent
  (user_namespaces(7)); no root, no `CAP_DAC_OVERRIDE`, no `CAP_SYS_ADMIN`
  and no `CAP_SYS_PTRACE` in its bounding set. Its profile grants
  `capability sys_ptrace` and `capability sys_admin`, which the kernel's
  own check gives it only in a namespace its caller owns, once it took the
  caller's ids (a trace's read of the process under `ProtectProc=invisible`,
  the write of the map and of `setgroups`); AppArmor asks its profile for
  each capability in any namespace. A breaker holds the bounding set
  (`crates/atomos-modules/tests/idmap.rs`), and the list test holds
  ptrace(2) off the seccomp list.
- **Confined before it reads**: the allow-list as data
  (`crates/atomos-idmap/data/system-calls`, each call with its reason), its
  conditions on `setresuid`, `setresgid` and `ioctl`, and resource limits,
  laid by `atomos-confinement` before the request is read.
- **The first namespace told by the kernel's number for it**:
  `ProtectProc=invisible` hides `/proc/1` from the instance, so the parent
  of the process's namespace is compared with the namespace file
  system's inode of the first user namespace, `PROC_USER_INIT_INO`.
- **The process named by a pidfd**, checked to be one and alive after its
  `/proc/<pid>` is opened, so a number reused in between is no other
  process.
- **No state**: the instance keeps nothing between requests, and none runs
  between them.

## Tests

| Test | Level | What it proves |
| --- | --- | --- |
| `judgement::tests` (`crates/atomos-idmap/src/judgement.rs`) | L1 | The caller and the extents' judgement over every partition and boundary -- uid 0, no range, an empty or wrapping extent, host 0, an id outside the range, overlaps inside and outside, the most extents and the longest text the kernel takes -- and the property that an accepted map is injective, the caller's own id and range alone, never 0 |
| `confinement::tests` (`crates/atomos-idmap/src/confinement.rs`) | L1 | The allow-list as data: every call with its reason, the id changes held to `(-1, <id>, -1)`, the refused calls absent |
| `crates/atomos-idmap-interface/tests/client.rs` | L1 | The refusals are exactly the errors the interface's description declares; the call carries the map and the process's pidfd; each refusal, a service gone and one not there, as the client reads them |
| `crates/atomos-accounts/src/subid.rs` | L1 | subuid(5) read as `newuidmap` reads it, and a range written reads back as itself (property) |
| `crates/atomos-config/tests/accounts.rs` | L1 | Two persons on one block refused, naming both; ranges never meet (property) |
| `fuzz/targets/read_map_arguments.rs`, `fuzz/targets/read_subordinate_ids.rs` | L1 | The client's arguments and the range record, read from any bytes |
| `crates/atomos-idmap/tests/confined.rs` | L2 | The instance's own confinement laid on a process of the test's and attacked: the caller's own ids taken as the effective ones; the machine's root as the effective user and group, another real or saved user, `setfsuid`, `setfsgid`, `setgroups`, `capset`, a socket and a program each ended by the filter (`SIGSYS`) |
| The workflow suite's `user-namespace` case and its breakers, and the map service's own test (`crates/atomos-cli/tests/qemu/`) | L3 | On a booted image: `unshare --map-auto` maps through the client; a caller of uid 0, another person's process, a namespace of another user, a nested namespace, one already mapped, a process ended, an extent outside the range, host 0 and a descriptor that is no pidfd (the test's daemon's `ask-map`, as no tool of the image hands one) refused; one person holding connections, and one asking in a loop, while another is served and the socket stays active; a caller under `no_new_privs` served, no instance between requests, the instance's seccomp mode and capabilities read from its status. The filter's refusals are L2's: no program of the image makes the calls it refuses |

## Pitfalls

- **A range of a directory's is refused.** A person whose range SSSD
  serves (`subid: sss`) has no map written: the instance reaches no socket
  and loads no library. A directory person's range comes with atomos
  Identity, which carries it; until then the service reads `/etc/subuid`
  and `/etc/subgid` alone, and a caller's name from `/etc/passwd`, as
  `atomos-user-database`, the one source of persons it would ask, is not
  there yet (decision 0325's amendment).
- **A burst of connections delays others.** Connections one person makes
  and closes unasked wait in the socket's backlog, which systemd drains at
  about 75 a second; 2,000 of them held another person's map past the
  client's patience of 10 s (measurement 0575). The socket stays active
  and the other person is served once the burst is drained; roadmap
  M3.395 bounds the delay.
- **Shadow's `fd:N` form is refused.** atomos's client takes the
  process's number alone and opens its pidfd itself.
- **A tool inside a development environment needs no client**: the
  person is root there over their range already, and the socket is not
  in the environment.

## Example

Any machine with a person carries it; with Debian's util-linux, a person
maps a namespace of their own with their range beside them:

```text
$ unshare --user --map-auto --map-root-user cat /proc/self/uid_map
         0       1000          1
         1 1995571200      65536
```

## See also

- [users](users.md) -- the person and their range of subordinate ids
- [account](account.md) -- the service's account
- [systemd-unit](systemd-unit.md) -- the socket and the unit it writes
- [hardening](hardening.md) -- the AppArmor profiles enforced
- [Decision 0325](../decisions/0325-no-file-of-an-image-raises-a-privilege.md) -- no file raises a privilege
- [Decision 0298](../decisions/0298-development-environments.md) -- the environments' privileged service
