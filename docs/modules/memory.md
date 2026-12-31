# memory

## Summary

What an image does with its memory, on every image: half of it is swap to
compressed memory, zRAM with zstd (round 14, the system's defaults), what
a login may hold is bounded (Q-229), and memory is in transparent huge
pages only where its program asked for them (decision 0443).

Everything an image writes without a pool lands in memory: `atomos-init` lays
a RAM overlay over the read-only root ([atomos-init](../boot/atomos-init.md)),
and the journal, the device vault, `/tmp` and every login's files are there
too. Those are pages zRAM compresses well — configuration, logs, text — so
half the memory is a compressed swap device the kernel moves what is not used
to, and a machine runs on with more written than it has memory for.

systemd's own generator, Debian's `systemd-zram-generator`, makes the device
at every boot from one file, `/etc/systemd/zram-generator.conf`: half the
memory, zstd, and preferred to any other swap. zstd because it compresses text
best of what the kernel offers, at a speed nothing on these machines notices.

udev leaves the device alone (`/etc/udev/rules.d/59-atomos-zram.rules`).
systemd's own rules watch it: as `swapoff` closes it, udev probes it again,
and the kernel resets no device that is held open, so the setup's stop failed
where the probe was in its way, and the swap did not start again (ESC-113).
Without the watch no probe follows. The rule keeps udev from making the links
by the swap's UUID and label too, which would name a signature the device no
longer holds once it is made anew; nothing reads them, as the generator names
`/dev/zram0` itself. zram-generator's maintainers know the failure
([issue 226](https://github.com/systemd/zram-generator/issues/226)) and have a
retry proposed, which waits for the probe rather than keeping it away.

**A login holds a fifth of the memory at most, and all of them a quarter**
([measurement 0052](../measurements/0052-what-a-login-can-take.md)). Before
this, an account without a single right took a machine of 1 GiB down by
writing what does not compress to `/tmp` and `/dev/shm` — each within the half
of the memory Debian bounds it to — and the kernel, out of memory, killed
NetworkManager, the clock and the console, while the files that caused it
stayed. Now:

| What | How | Bound |
| --- | --- | --- |
| Each login is a session logind knows, in a cgroup of its own under `user.slice` | Debian's `libpam-systemd` | — |
| Each login | A drop-in, `session-.scope.d/20-atomos-login.conf`, over the scope logind makes each session | A fifth of the memory, `MemoryMax=20%`; none of it in swap |
| Each account: its logins and its own service manager, which a login can start a unit in | A drop-in, `user-.slice.d/20-atomos-account.conf`, over the slice logind makes each account | A quarter of the memory, `MemoryMax=25%`; none of it in swap |
| Every login together | A drop-in, `user.slice.d/20-atomos-logins.conf` | A quarter of the memory, `MemoryMax=25%`; none of it in swap, `MemorySwapMax=0` |
| Each login's `/tmp`, `/var/tmp` and `/dev/shm` | `pam_namespace`: a tmpfs of its own on each, in the login's own namespace, gone with it | A tenth of the memory each; nothing run from it |

**What the bound is follows from what the machine runs.** Where it runs a
seat session, a quarter starved it. A seat session is a desktop session or a
kiosk -- whatever the
machine's screen, keyboard and pointer are given to, logind's session with a
seat -- one fact that two blocks say, `desktop` and `kiosk`, which the check
step refuses together (`atomos_config::seat::SeatSession`). A desktop's
compositor, its session's services and every app run as logins do, in
`user.slice`, and on the desktop test machine (2.8 GiB) the six apps of the
kit and the compositor held more than the quarter's 718 MiB together, so the
kernel killed the Calculator and the compositor kept the windows of apps that
had stopped. A kiosk's compositor runs in its login session there too, and
its page's browser or its program in its account's slice under `user.slice`,
as a person's programs live in the person's user slice (D-20261223-0720-3;
the [kiosk](kiosk.md) module); before 2026-12-24 the browser ran among the
services, unbounded, with nothing kept for them. So a machine with a seat
session — derived from its configuration, never a label (Q-465), and tuned
per image (Q-340) — holds its logins to everything but **the services'
floor**, one memory model for both
([measurement 0193](../measurements/0193-the-memory-of-a-desktop-session.md),
amended 2026-12-24):

| What | How | Without a seat session | With one |
| --- | --- | --- | --- |
| Every login together, in memory | `user.slice.d/20-atomos-logins.conf`, `MemoryMax=` | A quarter | Three fifths |
| … and in swap | the same, `MemorySwapMax=` | None | Three twentieths of the memory |
| … protected from the machine's own background work | the same, `MemoryLow=` | — | Three tenths |
| The services' floor: what no login may take, in memory or in swap | what the two above leave | Three quarters | A quarter |
| What the services are guaranteed of it | `system.slice.d/20-atomos-services.conf`, `MemoryMin=` | — (the floor is theirs by the bound alone) | 8 % of the memory |
| Each login, an SSH login among them | `session-.scope.d/20-atomos-login.conf` | A fifth, none of it in swap | The same |
| Each account, its logins and its service manager | `user-.slice.d/20-atomos-account.conf` | A quarter, none of it in swap | The same, but the seat session's |
| The account the seat session runs its programs as: a desktop session's person, a kiosk's `user`; and a desktop session's person's session slice, where the shell's parts run | `user-<uid>.slice.d/30-atomos-seat-account.conf`, and `user-<uid>-session.slice.d/30-atomos-seat-account.conf` for a desktop session's person, by the id the image gives it | — | What every login together may: three fifths, three twentieths in swap, three tenths protected |
| Each service that must survive: logind, the journal, NetworkManager, the time service's synchronising process and its steerer | `<unit>.d/20-atomos-survives.conf`, `MemoryMin=` | — | Its measured working set with a quarter to spare, to a power of two: 4, 16, 16, 8 and 8 MiB -- the time service's two not measured yet, each kept the 8 MiB the clock's former keeper, one process for both, was given. No console has a login to keep (D-20261226-1715) |
| Each login's `/tmp`, `/var/tmp` and `/dev/shm` | `pam_namespace` | A tenth each | The same |

The logins' memory and swap together stay below the floor in the worst case
— what does not compress costs in compressed swap all it holds — so no login,
the person's own included, takes from the kernel and the services what they
run in; what is cold of the session goes to compressed swap before the
kernel kills anything, and a program of the session that grows past it all
is killed inside `user.slice` -- the kernel kills the largest by its
badness score, size and `oom_score_adj` together, which an app shares
with every unit of the person's service manager: 200, where the session's
own processes -- the compositor and the shell's parts, units of the
system's -- are weighed at 0, `OOMScoreAdjust=` of their units, so that an
app falls before the session it runs in. The services'
guarantee is not reclaimed from them as long as it holds what they use; the logins' protection is reclaimed
only once nothing unprotected is left — so an update writing the other slot,
or the journal, does not push the person's session out of memory first.
systemd works every share out on the machine itself; systemd 257 takes
`MemorySwapMax=`'s share of the memory, not of the swap as its manual says,
and the claims hold it as the kernel reads it.

**Each account holds a quarter**, none of it in swap — its logins and its
own service manager together. A login is no account's service manager: an
SSH login can start a unit in its account's manager (`systemd-run --user`),
which no login's fifth holds, and where every login together holds three
fifths, a second account's pieces would meet the bound the person's session
shares, and the kernel would weigh each against an app of the session —
whose `oom_score_adj` of 200 adds two tenths of the bound to its score —
and kill the app. Held to its account's quarter, it is killed among its own
processes. A quarter, not a fifth: a login's bound must be below its
account's, as measurement 0052 found for the logins' below theirs together,
or the account's slice is met first and the kernel picks among everything
of the account, its manager among it. The account a seat session runs its
programs as -- a desktop session's person, a kiosk's account -- holds what
every login together may instead, protected as they are: a step of the
[desktop](desktop.md) or the [kiosk](kiosk.md) module lays it once the
account is made, through this module's one function for it, as its slice's
name is the id the image gives it, which must be the id the plan named
([measurement 0193](../measurements/0193-the-memory-of-a-desktop-session.md)).

**The services that must survive are each guaranteed what they run in** on a
machine with a seat session: logind, the journal, NetworkManager, the
time service's synchronising process and its steerer -- the two that keep
the clock, not its waiter, which ends once the clock is set, nor its
server, which keeps other machines' clocks. No console's login is among
them: no image has one (D-20261226-1715). Each a size, what it held at most in measurement 0193 with a quarter
to spare, rounded up to a power of two — what it runs in does not grow with
the machine — kept beside the services' 8 %, which the kernel would
otherwise share out among every unit in `system.slice` by what each holds, a
large service's cache among them.
NetworkManager and chrony stand in the network's layer
([layers](layers.md), decision 0152), in `base-network.slice` under the
base's floor rather than in `system.slice`: their own size is kept inside the
floor, which the kernel shares out among the base's units by what each holds
(`memory_recursiveprot`), and the services' 8 % is left to what stays in
`system.slice` -- the journal and logind. These shares and the
layers' are **one rule** (decision 0152 §5, Q-229 amended 2026-12-23): each
slice is given a share of the memory the machine has, worked out on it at
each start -- these by systemd from their percentages, the base's floor and
the workload's bounds by `atomos-init` -- all written by the unit module's
one drop-in writer.

**The protected list is out of the kernel's killer's reach**, on every
machine ([decision 0354](../decisions/0354-oomd-one-rule-on-every-device-and-a-protected-list.md)
as amended 2026-12-30): where the machine as a whole runs out of memory,
the kernel's out-of-memory killer picks among every process by size and
weight, whatever its slice, and the vault's keyring and the SSH host key's
agent went with the rest once (speed-r8). Every service of the list --
one table, `atomos_config::memory::protected`, with each unit's children
in [the protected list](../boot/exhaustion-attacks.md#the-protected-list)
-- weighs -1000, which the kernel never picks, or -999 where its unit
bounds its memory itself (`MemoryMax=`: the host key's agent), so that
its own bound still ends it. Where atomos writes the
unit, the module that writes it says so in its program's description;
where a package ships it -- logind, journald, the system bus,
NetworkManager, zed -- this module lays it over the package's unit in
`<unit>.d/95-atomos-out-of-memory.conf`, read after every other drop-in,
for each such unit the machine runs, and refuses any unit the list does
not name. Claimed by `memory:protected/<unit>`. The bus, out of reach,
keeps for others only what its limits let it -- atomos's
`/etc/dbus-1/system.d/atomos-limits.conf`, which the bus module writes:
1 MiB a connection's queue, what is read from it and a message, 96
connections an account and 192 in all -- claimed by `memory:bus_bounded`.

What fills one of its directories is told the disk is full, and nobody else
is. What fills all three meets its fifth, and the kernel kills that login's
processes — the ones in its own scope, not even its account's user manager;
its directories go with its namespace, so the next login has them empty. A
login's bound is less than all of theirs together because the kernel picks
what to kill among the processes under the bound that was met, by their size:
a file in memory is no process's, and under a bound the logins shared, the
biggest might be another login's. **The writable layer holds half of the memory**, which `atomos-init` lays
under the root with the size the kernel's command line gives it
(`atomos.upper_size=50%`): filled by root with what does not compress, it left
a machine of 1 GiB a hundred megabytes and every service running, where the
80 % it was before left none, and the kernel killed NetworkManager and the
clock. **zRAM is no way round it**: a
page swapped there is memory too — no smaller when it does not compress — and
the kernel counts none of it as the slice's, so a login has none. **Root is
not bounded by its directories**: the one account that cleans up after the
rest sees the machine's own.

The profile that puts `pam_namespace` into every login's session,
`/usr/share/pam-configs/atomos-logins`, is read by `pam-auth-update`, which
`libpam-systemd`'s own script runs as the package is installed — so the
module writes it first, and every module whose packages bring it runs after
this one: the [kiosk](kiosk.md), whose session needs it, and the
[media](media.md) stack, whose WirePlumber, `pipewire-pulse` and GStreamer
plugins depend on it. Installed first, they would bring it before the
profile is there, its script would run then and never again, and no login
would have directories of its own -- which the claims
`memory:logins/tmp`, `…/var_tmp` and `…/dev_shm` showed on the desktop
machine. Writing Debian's
`/etc/pam.d/common-session` itself would be a second writer of a file
`pam-auth-update` owns. The same step lays, just before, the
[users](users.md) module's profile of a person's mask,
`/usr/share/pam-configs/atomos-persons-mask` (REQ-PERM-295): the users
module holds its text, and a step that only writes files runs after every
step that runs a program (Q-106), after which a profile would be in no
session.

**Root's login into an account is every login's.** No image carries `su`
([decision 0325](../decisions/0325-no-file-of-an-image-raises-a-privilege.md)),
so root opens a login of another account with `runuser -l`, as the claims
below do. Debian's stack for it, `/etc/pam.d/runuser-l`, opens the session
through `pam_systemd` alone, without Debian's sessions, and so without the
profile above; the module writes it as a login's: root authenticates as
Debian's `runuser` lets it, `pam_keyinit` and `pam_limits` as Debian's, and
the session `@include common-session`.

**PAM's fallback refuses.** Linux-PAM reads the stack of the service
`other` for every service a program names that has no stack of its own
(pam.d(5)). Debian's, libpam-runtime's, includes Debian's common stacks,
whose `auth` begins `pam_unix.so nullok`: every such service took the
account's password, an empty one where the field is empty, and opened
Debian's sessions. On every image laid from Debian's packages the module
lays `/etc/pam.d/other` in the same step, before any package of it is
configured, from one text
(`atomos_config::expectations::PAM_FALLBACK_STACK`): for each of `auth`,
`account`, `password` and `session`, `pam_warn`, which says the service,
the account and the facility to the journal, then `pam_deny`, which
refuses it (the coordinator's rulings of 2026-12-25 and 2027-01-01;
roadmap M4.353). dpkg never unpacks libpam-runtime's file
([`apt`](apt.md)'s `path-exclude`), so a package installed after the step
cannot put it back. The build refuses an image that carries Linux-PAM
without exactly that file, and one whose unit opens a session through a
service with no stack in `/etc/pam.d` or `/usr/lib/pam.d` (REQ-LOGIN-192):
such a unit would fail at the account on every machine. Two services a
program names have none and are refused: run0's `systemd-run0`, which
Debian's systemd 257 ships no stack for and whose stack comes with
atomos's authority (roadmap M4.125), and the login daemon's
`atomos-login`, laid with the daemon by its wiring (M22.16). An image of
the base line carries no Linux-PAM and lays none. The fallback leaves the
images with PAM.

**Memory is in huge pages only where its program asked for them**
([decision 0443](../decisions/0443-which-memory-gets-huge-pages-what-a-program-asks-for.md),
[measurement 0535](../measurements/0535-which-memory-transparent-huge-pages-back.md)).
Every image boots with `transparent_hugepage=madvise`, one word of the
kernel's command line, the module's own list after the hardening's, signed
in the UKI with the rest and in force before the first process. The kernel
then backs a program's anonymous memory with 2 MiB pages only where the
program advised it (`MADV_HUGEPAGE`) or collapsed it (`MADV_COLLAPSE`).
Under the kernel's default, `always`, a heap that grew into a 2 MiB range
got a huge page whatever it touched of it: 20 to 28 MiB of the idle
desktop's processes, a different set each boot, and no workload an image
runs measured faster for it. QEMU advises every guest's memory itself, so
the guests of a cluster's members and of the tests keep their huge pages,
which make a guest's build 7 to 10 % faster. Every other setting of the
kernel's huge pages stays its default, written out here so that nobody has
to look it up:

| Setting | Value | What it means |
| --- | --- | --- |
| `transparent_hugepage/enabled` | `madvise` | the word above: only advised memory |
| `transparent_hugepage/defrag` | `madvise` | only an advised region waits for the kernel to compact memory for a huge page |
| `transparent_hugepage/khugepaged/max_ptes_none` | 511 | khugepaged collapses an advised region whole, however little of it was touched |
| `transparent_hugepage/hugepages-<size>kB/enabled`, below 2 MiB | `never` | no folios between a page and a huge page |
| `transparent_hugepage/shmem_enabled` | `never` | shared memory and tmpfs in small pages |

The word is on the command line rather than written to
`/sys/kernel/mm/transparent_hugepage/enabled` at boot, which would leave
every process started before the write the pages it had by then. While
khugepaged may run -- for the advised memory -- the kernel keeps more of the
memory free for huge pages (`min_free_kbytes`, 67,584 kB on a machine of
3 GiB against 6,824 kB with huge pages off).

## Parameters

None ([§11b](../../CONTRIBUTING.md#11b-the-surface-is-curated-not-configurable)):
a machine whose memory fills with what it wrote and stops is not one this
project builds, and one a login can take down is not either. What the logins
may hold follows from whether the machine has a seat session, a desktop
session (`desktop`) or a kiosk (`kiosk`), and `atomos validate` and
`atomos build` say so (§6a).

## Prerequisites

- **Needed by** [`desktop`](desktop.md), [`kiosk`](kiosk.md) and
  [`media`](media.md) on their machine (Q-464): this module's package opens the
  login session the desktop and the kiosk start in, and its profile must be
  in place before media's packages are installed (Q-229). This module plans
  its step on every image, so the need always holds ([`atomos module show memory`](../../manual/src/concepts/how-a-configuration-is-checked.md#modules-pulled-in)
  names them).

[`system-file`](system-file.md) for the generator's file, the profile and
`pam_namespace`'s file; [`systemd-unit`](systemd-unit.md) for the slices'
bounds and the services' guarantee; [`apt`](apt.md) for the two packages.

## Declared ports

None.

## Hardening

Nothing runs but the generator at boot and the kernel's own device. The
logins' bounds are hardening in themselves: a login is the one thing on these
machines that runs what somebody types.

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `memory:zram/swap` | L3 | `swapon --show` lists `/dev/zram0`, whole | The kernel swaps to the compressed device. Broken by stopping systemd's own unit for it, `dev-zram0.swap`, and the generator's setup of the device it requires, `systemd-zram-setup@zram0.service`, both held stopped while it is asked (the setup started by a start that pulled the held swap in made the device anew and stayed active over the mend's reset, so that the swap's start found an empty device, 2026-12-28) -- a unit's start that pulled the swap in swapped to the device again 12 to 40 ms after the stop, on 2026-12-24 and 2026-12-25 ([how each claim is broken](../boot/testd.md#how-each-claim-is-broken)) -- and mended by starting it on a device made new: stopping the unit resets the device except where something still has it open, and the generator does not make again a device that is made -- a start right after a stop failed 39 times in 50. The mend resets it until it is, waits for udev and starts the unit, the start limit forgotten as `atomos-testd` forgets it before every mend: 0 in 50 |
| `memory:protected/<unit>`, a claim for each service of the protected list the machine runs | L3 | The unit's `OOMScoreAdjust` is its row's weight (-1000, or -999 where its unit bounds its memory), and every process of its group, its main process among them, which must run, weighs it as the kernel reads it (`/proc/<pid>/oom_score_adj`); a template's -- the update's writers, a push at a time -- by the unit systemd makes of it, its weight alone; the bus's besides: every service of the system bus names a unit of systemd's (`SystemdService=`) or is systemd's own, which runs `/bin/false`, so that the bus starts no program of its own, which would be out of reach with it | The kernel's killer never ends the service, nor a child it started ([the protected list](../boot/exhaustion-attacks.md#the-protected-list)). Broken by its main process weighed 0, as root may weigh it, and mended by its weight given back; a template's by `OOMScoreAdjust=0` in a drop-in |
| `memory:bus_bounded` | L3 | `nobody`, sent eight queues' worth (8 MiB) by a connection of its own to another it never reads from, is kept at most two queues (2 MiB: the queue's limit, the socket's buffer and one message beyond), another connection of its is answered meanwhile, and the bus admits at most 96 of its connections (`atomos-testd bus-hoard`) | The system bus, out of the killer's reach, bounds what it keeps of an account that reads nothing, and serves the others meanwhile ([the protected list](../boot/exhaustion-attacks.md#the-protected-list)). Broken by the limits file set aside and the bus reloaded: it then keeps all of it, and admits a 97th |
| `memory:protected_child/zfs-zed.service`, where the machine has a pool and zed runs | L3 | A zedlet of the claim's own, laid in `/etc/zfs/zed.d` for every event and zed told to read its zedlets again (`SIGHUP`), writes its own `oom_score_adj` as zed runs it for the event a scrub of the first pool makes, and weighs -1000; the zedlet is taken away again | A script zed runs for a pool's event is out of the killer's reach with zed, as the [protected list](../boot/exhaustion-attacks.md#the-protected-list)'s table says of its children. Broken by zed's main process weighed 0, which its next child inherits |
| `memory:zram/zstd` | L3 | `/sys/block/zram0/comp_algorithm` brackets `zstd` | The device was made with zstd, as the kernel says — not as the file asks. Not broken: only making the device again changes it, which neither the generator's service nor the kernel's reset did on a running machine, and all that was swapped to it would have to come back first |
| `memory:zram/half` | L3 | `/sys/block/zram0/disksize` is half of `MemTotal`, within a percent either way | The device is half the memory the kernel says the machine has. Not broken, for the same reason |
| `memory:huge_pages_asked` | L2 | `/sys/kernel/mm/transparent_hugepage/enabled` brackets `madvise` | The kernel took the word: it backs memory with huge pages only where a program asked. Broken by writing `always` there, which the kernel takes for every fault and collapse after it, and mended by writing `madvise` back -- the mode, not the window: a huge page made while it was open stays until its memory is freed, and each write has the kernel raise `min_free_kbytes` again to what khugepaged recommends. Level 2 and no more: a reading of every mapping's `smaps` would refuse a region `MADV_COLLAPSE` collapsed, which the decision allows and which sets no `hg`. What it means for the machine's processes -- none of the desktop machine's in a huge page, for nothing there asks -- the desktop test reads of every process's `smaps_rollup` |
| `memory:upper` | L3 | The root is an overlay whose size, as the kernel answers for it, is 49 or 50 percent of `MemTotal` | The writable layer is bounded at half the memory, below what the machine needs to run. Not broken: `atomos-init` mounted its file system before the root it lies under, and no path on the running machine reaches it |
| `memory:logins/session` | L3 | Inside a login `runuser -l` opens for `nobody`, through Debian's sessions as every login's ([decision 0325](../decisions/0325-no-file-of-an-image-raises-a-privilege.md): `su` is on no image, and the module writes `runuser -l`'s stack, below): `/proc/self/cgroup` is a session's scope under `user.slice` | Each login is a cgroup of its own, which the kernel counts it in. Broken by moving `pam_systemd.so` aside — PAM's `optional` goes on without it — and mended by moving it back |
| `memory:logins/tmp`, `…/var_tmp`, `…/dev_shm` | L3 | Inside such a login: the directory is a tmpfs of nine or ten percent of `MemTotal` — the machine's own `/tmp` and `/dev/shm` are tmpfs too, of half of it | Each login has its own, bounded. Broken by taking the directory's line out of `/etc/security/namespace.conf`, mended by putting it back |
| `memory:logins/each` | L3 | Inside such a login: its own scope's `memory.max` is 19 or 20 percent of `MemTotal`, and its `memory.swap.max` is `0` | Each login holds a fifth. Broken by taking the scope's drop-in away and reloading systemd — the next login's scope is made without it — and mended by putting it back |
| `memory:logins/bounded` | L3 | Inside such a login: `user.slice`'s `memory.max` is the logins' share of `MemTotal` or the percent below — 25, or 60 with a seat session | Every login together holds what the machine leaves its logins. Broken by `systemctl set-property --runtime user.slice MemoryMax=infinity`, mended with the share |
| `memory:logins/swap` | L3 | Inside such a login: `user.slice`'s `memory.swap.max` is `0` — or, with a seat session, 14 or 15 percent of `MemTotal` | What of it may be in swap. Broken and mended the same way, with `MemorySwapMax` |
| `memory:logins/protected` | L3 | With a seat session, inside such a login: `user.slice`'s `memory.low` is 29 or 30 percent of `MemTotal` | The logins are protected from the machine's own background work. Broken by `MemoryLow=0`, mended with `30%` |
| `memory:logins/account` | L3 | Inside such a login: its account's slice's `memory.max` is 24 or 25 percent of `MemTotal`, and its `memory.swap.max` is `0` | Each account holds a quarter. Broken by `systemctl set-property --runtime user-<id of nobody>.slice MemoryMax=infinity`, mended with `25%` |
| `memory:seat/<account>` | L3 | With a seat session, for each account it runs its programs as -- a desktop session's people, a kiosk's `user`: the account's slice, by the id the plan gives it, holds `MemoryMax`, `MemorySwapMax` and `MemoryLow` at the logins' shares of `MemTotal` as systemd reads its drop-ins (`systemctl show`), whether or not anything of the account runs; while it does, and the kernel has the slice, its `memory.max`, `memory.swap.max` and `memory.low` are the same; and the mount has `memory_recursiveprot` | The account holds what every login together may, not an account's quarter. Broken by `MemoryMax=25%` over the slice, mended with `60%` |
| `memory:services/guaranteed` | L3 | With a seat session: `system.slice`'s `memory.min` is 7 or 8 percent of `MemTotal` | The services are guaranteed their share of the floor. Broken by `systemctl set-property --runtime system.slice MemoryMin=0`, mended with `8%` |
| `memory:services/survivors` | L3 | With a seat session: each service that must survive that runs -- NetworkManager only where the machine has networks -- has a control group whose `memory.min` is its size in bytes | Each is guaranteed what it runs in. Broken by `MemoryMin=0` over logind, mended with `4M` |

All of them but four are made about every image, from no field ("from memory (default)"); `memory:logins/protected`, `memory:services/guaranteed`, `memory:services/survivors` and `memory:seat/<account>` only where there is a seat session. What follows from it is said to come from it: `memory:logins/bounded`, `…/swap`, `…/protected`, `memory:services/guaranteed` and `memory:services/survivors` from `desktop` or `kiosk` and its line, and `memory:seat/<account>` from the account's place in `desktop.users` or `kiosk.user`. What is kept for a slice reaches the units in it only because systemd mounts the control group hierarchy with `memory_recursiveprot` -- every page is a unit's, none the slice's own -- so the claims of a share kept for a slice, `memory:logins/protected`, `memory:services/guaranteed` and `memory:seat/<account>`, ask the mount for it too; `memory:services/survivors` asks each unit's own `memory.min`.

`a_login_that_fills_memory_takes_itself_down_and_nothing_else` drives a login
past every bound on a machine of 1 GiB, over SSH: fifty megabytes in `/tmp`
are kept; two hundred are refused at a tenth, `No space left on device`; all
three directories filled together are killed at a fifth, and every kill the
kernel reports is inside a login's own scope; the next login finds its three
directories empty, and every claim of the machine holds again.
`a_desktop_machine_keeps_its_person_s_session_when_logins_fill_its_memory`
drives the desktop test machine's logins past every bound with the
compositor and every app of the kit running: first a program of the session
that reads what does not compress, without end, goes to compressed swap
first — `user.slice`'s swap peak, 0 before it, grows and the apps have pages
in swap — and is killed at the logins' bound, alone; then an SSH login of
the person's own that fills its three directories is killed at its fifth,
inside its own scope, and the session keeps every process; then a second
account's service manager — root's, its login held open from the first
readout to the last, so that both read the one slice — that runs six pieces
of 250 MiB each is killed at its account's quarter, every kill inside
`user-0.slice`, whose `oom_kill` grows. The program's step comes first
because it alone judges the swap, by its peak rising, and a peak rises only
while the swap has room: with every app open the session holds 1.3 to
1.5 GiB at rest, so the two other steps press it into swap too, and run
before it they left the peak at the swap's bound (chancereds4,
2026-12-28). The second account's step therefore meets a session partly in
swap; a second account beside a full session at rest is roadmap M22.717's
test. After each step the compositor and every app are the processes
they were, `system.slice` reports no `oom_kill`, and after the program its
`memory.current` is within 32 MiB of what it held before; then every claim
of the machine holds again. Everything the kernel says of the memory around
each step is printed and read back.
`a_kiosk_s_page_holds_what_its_seat_session_may_and_meets_its_bound` does the
same for a kiosk on the test machine of 4 GiB: every process of Chromium's
unit is in the kiosk account's slice under `user.slice`; a page that holds
1.25 GiB written with a sequence that does not compress -- more than a quarter
of the memory -- holds it in the browser's group, nothing is killed for it,
and it answers a key, how soon said for the record; then a page that holds
without end is killed whole at the seat session's bound, every kill inside
`user.slice` and among the browser's processes until the page is shown again,
`system.slice` reports no `oom_kill`, the compositor and logind, the journal,
NetworkManager and the time service's two keep their processes, and every claim of the machine
holds again.
`systemd_reads_a_slice_s_bounds_as_a_share_of_this_machine_s_memory` is the
oracle for the drop-ins: systemd, in test mode, reads `user.slice`'s as a
quarter of the memory of the machine it runs on and no swap — and, with a seat
session, as three fifths, three twentieths of it in swap and three tenths
protected — `system.slice`'s as 8 % guaranteed, every account's quarter over
`user-.slice` with the seat session's account's own drop-in after it, and a
template's 4 MiB over its instance.
`a_service_without_a_stack_is_refused_and_said_on_a_server` and
`…_on_a_desktop` run a unit whose `PAMName=` names a service with no stack:
it fails at the account (`Result=exit-code`, status 224) and pam_warn's line
naming the service is in the journal. They make an account with an empty
password field and ask the same service for it with an empty password, by
`atomos-testd pam-asks`, a transaction over the machine's own `/etc/pam.d`:
refused at authentication (`PAM_AUTH_ERR`), pam_warn's line naming the
account. With Debian's `other` put back, the breaker, the same unit runs and
the empty password is admitted (`PAM_SUCCESS`, by `pam_unix nullok`).

## Pitfalls

- **A login's home is not one of its directories.** It is on the overlay,
  counted against its login while it is there and against `user.slice` after,
  and kept until the next boot: a login that fills its home holds the other
  logins to what is left of the quarter. The services are untouched.
- **A login's `/tmp` is its own**, so two logins of the same account do not
  see each other's, and what a login left there is gone when it ends.
- **The person's own service manager is their session.** A unit the person
  starts over SSH with `systemd-run --user` runs beside their apps, in the
  account that holds what every login together may; were it to fill that in
  pieces smaller than an app, the kernel would weigh each against the apps
  and might kill an app. That is the person's own work against itself, as
  on any desktop; another account cannot do it.
- **The compositor is held to a login's fifth.** It runs in logind's scope
  for the seat session, with no swap and nothing kept for it; moving it into
  a unit of its own with its protection is roadmap M22.182. A kiosk's
  compositor runs as an account of its own, `atomos-kiosk-screen`, whose
  slice holds an account's quarter.
- **A kiosk's program on the console is its session's leader.** On
  `display: text` logind moves it into its session's scope, which holds a
  login's fifth, none of it in swap: the account's slice above it holds what
  every login together may, but the scope's bound is met first. A program on
  a graphical display, a page's browser among them, has no session of its
  own and is held by the account's slice alone.
- **The floor is a share.** On a machine of 2.8 GiB a quarter is what the
  kernel and the services need with room to spare; on one of 32 GiB it is
  8 GiB the person's session does not get. A floor in bytes for the very
  hardware is Q-340's next step.

**There is no block to turn it off or size it**, and writing one is an
unknown field:

```yaml refused syntax
# gw01.atomos.yaml
memory:
  zram: false
```

## Example

Every image, including the smallest:

```yaml
# gw01.atomos.yaml
```

## See also

- [journal](journal.md) — kept in memory without a pool
- [measurement 0052](../measurements/0052-what-a-login-can-take.md) — a login
  that took a machine down, and the bounds that hold it
- [what every image has](../build/what-every-image-has.md)
