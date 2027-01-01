# 0139 -- The desktop's helpers: started by one primitive with an explicit map of descriptors, confined by themselves, their system calls traced

**Date:** 2026-12-20 · **Status:** amended; accepted (the owner's decision of
2026-12-20 on the archive reader, Q8: the new formats wait for the
mechanism, built early; roadmap M12.24) · **Paragraphs:** §3, §5, §7 ·
**Amends:** [0125](0125-atomos-syscall.md) (the preconditions SC-12 and
SC-13, and the crate's first calls of its own beyond rustix's) · **Settled:**
[Q-541](../QUESTIONS.md), by the coordinator under the owner's standing
rules (2026-12-20) · **Amended by:** [0247](0247-the-decode-helper.md)
(`clone` for a thread, `clone3` answered `ENOSYS`, SC-12's new kinds;
2026-12-23: `fcntl` with `F_GETFD` alone, a helper's last line),
[0293](0293-the-graphics-device-s-five-rules.md) (SC-12's load of the low
half of a call's second argument),
[0254](0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
(the PDF renderer helper's threads, as the decode helper's); the amendment
of 2026-12-24 below (roadmap M21.6: a call restricted by its arguments,
SC-12's loads of any argument, and the Network Manager's engines confined
by these layers); amended 2026-12-24
[below](#amended-2026-12-24-a-program-action-confined-by-the-same-layers)
(a program action of the build confined by the same layers; SC-12's
answers of a socket refused); the amendment of 2026-12-23 below (the
coordinator: coverage counted per process, settled; measurement 0243,
roadmap M0.225); amended 2026-12-26
[below](#amended-2026-12-26-the-calls-of-the-floor-kernel-and-the-machine-of-a-recipe-answered-by-a-listener)
(the floor kernel's calls alone, the descriptors' and the stack's limits,
and SC-12's one answer of a value, a recipe's machine); [0350](0350-where-a-function-several-programs-need-lives.md)
(2026-12-29: the parent's side of a helper,
[below](#amended-2026-12-29-the-parents-side-of-a-helper-decision-0350));
amended 2026-12-30
in its paragraph on the hosts' tests (tracescope: Yama's scope 1 where a
desktop session is configured, Q-577) and in item 3 of "Starting a
helper" (the signals a caller names kept ignored, for the Shell's job
start, POSIX XCU 2.12; roadmap M24.63), and 2026-12-31 in the paragraph on
the hosts' tests (attack-r48-1: undumpable holds of a helper executed in
the machine's user namespace, or in one root owns); amended 2026-12-30
[below](#amended-2026-12-30-no-confined-program-maps-new-memory-it-can-run)
(every filter holds the calls that give memory a protection to words that
make nothing runnable, REQ-PERM-293; the image's two claims lay the
helpers' own layers and ask what they refuse; the asked kind of the one
mapping); amended 2026-12-31
[below](#amended-2026-12-31-the-thumbnailer-speaks-through-a-crate-of-its-own)
(Files's thumbnailer links nothing of Files's model); amended 2027-01-01
[below](#amendment-2027-01-01-block-foreignbytesconfined-roadmap-m4341-services-parse-foreign-bytes-as-apps-do)
(a service, and `atomos scan`'s reading of its feeds, parses foreign bytes
in a confined helper as an app does; the table of exempt parses)

## Context

The atomos Desktop's apps parse what they must not trust: an archive a
download brought, an image, a document. The owner decided on 2026-12-20
that archives are read in a process of their own -- one per open archive,
able to reach nothing but the archive it is handed -- and that the new
formats wait for the desktop's mechanism of confined helpers rather than
for an exception that would let an app start a sibling binary
(desktop-unification §5.4, Q8). The mechanism is the first slice of the
per-app confinement of roadmap M22.3, never a second one beside it.

Three things stood in the way:

- **CONTRIBUTING §3 forbids external commands**, and the research found
  that the most secure designs of the desktop -- a supervisor starting the
  image's own programs, a sandbox helper executing its program -- read as
  forbidden without an explicit clause (desktop-quality §13, row 7).
- **There was no safe way to start a program with exactly the descriptors
  it is given.** The standard library's `Command` copies every descriptor
  the parent has not marked close-on-exec -- a C library's, a GTK app's --
  and starts the child with the parent's environment; `pre_exec` is
  `unsafe` and runs in a forked copy of a threaded process (US-20).
- **`atomos-syscall` had no Landlock, no seccomp and no spawn**, and
  `libc` declares neither Landlock's constants nor glibc 2.39's
  `pidfd_spawn(3)`.

## Decision

**A helper is a program of the image's own, started by its parent through
one primitive with an explicit map of descriptors, that confines itself in
five layers before it reads a byte of its work, or ends; its list of system
calls is the trace of its work, and never names a call of one refused set.**
The mechanism is a crate of its own, `atomos-confinement`, over
`atomos-syscall` and the journal's leaf.

### The name

The crate was first called `atomos-sandbox`. That word is taken: the
engine's build sandbox owns it (§15.4, §15.5, `atomos-engine/src/sandbox`,
its thread named `atomos-sandbox`), and roadmap M3.96 plans a crate of that
name for it -- one concept, one word (§5d rule 14). The crate is named for
what it holds (rule 28): *confinement*, the established term since Lampson's
confinement problem (1973) for keeping a program from passing on what it
was given, and the word M22.3's row already uses for the same mechanism --
"per-app confinement". Its module of layers is `layers`, its function
`confine`.

### Starting a helper

1. **`atomos-syscall::spawn::pidfd_spawn`**, the C library's
   `pidfd_spawn(3)` (glibc 2.39; Debian 13 has 2.41): `posix_spawn(3)`'s
   child -- `clone3` with `CLONE_VM | CLONE_VFORK | CLONE_PIDFD`, the C
   library's own careful path between fork and exec -- answering a pidfd.
   No `PATH` is searched; the environment is the caller's, whole.
2. **The map of descriptors is the child's whole table.** The parent hands
   `(source, number)` pairs; the child's file actions first copy every
   source to a free number above the highest target -- one that is no
   source, so that no copy overwrites a source another still needs: a map
   that swaps 3 and 4 is right -- then each to its number, close every
   number below the highest that is not one of them, and close every number
   above it (`close_range`). The staging numbers are counted from the
   targets, never from the sources: a GTK app holding hundreds of
   descriptors near its soft `RLIMIT_NOFILE` hands one of them as number 3
   all the same, where staging above the highest source would answer
   `EBADF`. A descriptor the
   parent left open across `exec` -- a library's, without close-on-exec --
   never reaches the helper. A property test holds the actions against a
   model of the kernel's table for every map.
3. **The child starts clean**: no signal blocked, every signal's action the
   default (`POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF`). *(Amended
   2026-12-30, the coordinator's ruling on the review of processcallsshell,
   roadmap M24.63.)* But those its caller names, which stay ignored in the
   child where the parent ignores them: `pidfd_spawn`'s `kept_ignored`, a
   set of signals the caller names, empty by default, so that every helper
   still starts clean. The reason is the standard's own behaviour: POSIX
   XCU 2.12 has a shell keep the signals it was started with ignored
   ignored in the commands it runs (`nohup sh -c ...`), and the atomos
   Shell is held to it. The one caller that names any is the Shell's job
   start (03-aoshu1); a signal named but caught in the parent is reset to
   its default by the `execve` all the same, and one named but at its
   default stays so.
4. **`atomos-confinement::launch::Helper`** has the launcher's starting
   thread -- made the first time a helper is asked for, the parent of every
   helper -- start the file at an absolute path
   -- a relative one is refused before anything runs -- with the
   environment its parent writes whole (`Program::environment`, `NAME=value`
   entries; nothing of the parent's is passed on) and its path as its name, holds the pidfd, waits for it
   with a deadline (`waitid(P_PIDFD)`, `poll` on the pidfd; a deadline past
   what the clock can hold is no deadline, never a panic), and ends it by
   `SIGKILL`. Dropped, it ends its helper and waits for it: none outlives
   the value that started it, none is left a zombie.
5. **The clause** (CONTRIBUTING §3): a helper is no external command, the
   primitive is defined in two files and called from one, the launcher, and
   the `contract` stage refuses `pidfd_spawn` anywhere else, with `Command`
   and the `exec` family still refused in the launcher.

### The layers a helper lays

`confinement::confine`, first thing in the helper's `main`, while it has
one thread -- it counts them and refuses a process with another, since
Landlock and seccomp confine the thread that asks and those it starts after,
never one already running:

1. **Limits**, soft and hard alike: the address space (the reader's decoder
   budget, 1 GiB, and a margin), a file's size (nought: a write into a
   given file ends the helper with `SIGXFSZ`), the descriptors (eight), a
   dump's size nought, and **processor time** (`RLIMIT_CPU`: the kernel
   ends a helper at its hard limit with `SIGKILL`) -- and the **parent-death
   signal**, `SIGKILL` (`PR_SET_PDEATHSIG`). A helper stuck computing on
   hostile input ends at its budget; one whose parent crashed ends with the
   thread that started it, rather than computing on until it reads an end
   of file it never reaches. The kernel sends the signal when the *thread*
   that created the child ends, not its process, so the launcher starts
   every helper from one thread of its own that lives as long as the
   process: a GTK app that asks from a pool's thread, which the pool
   retires seconds later, keeps its helper, and the helper ends with its
   parent process. A tracing run starts its helper from its own starting
   thread, under the tracer's filter, which waits until the trace is
   finished.
2. **No capability** (amended 2026-12-23, the review of the D-Bus
   broker's program, buslauncher1, finding 1: four layers until then, and
   none dropped a capability): every capability taken out of the
   effective, permitted and inheritable sets -- the ambient set with them
   -- and, where the helper holds `CAP_SETPCAP`, out of the bounding set.
   A helper started by a privileged process, or as the root of a user
   namespace, holds none after it; one started without any holds none
   already, and its bounding set stays as the kernel leaves it to a
   process without `CAP_SETPCAP` -- past `no_new_privs` and its list of
   system calls it runs no program that could regain one. The broker's
   test starts it as the root of a user namespace, every capability
   held, and reads all five sets nought from the kernel.
3. **No new privileges, and no dump**: `no_new_privs`, which the next two
   layers need unprivileged; and `PR_SET_DUMPABLE` 0, beyond the roadmap's
   row -- no other process of the user may trace the helper or read its
   memory (what it decoded, a password it was handed for an encrypted
   archive), its `/proc` entry is root's, and no core of hostile data is
   written.
4. **Landlock**, ABI 6 or refused -- never confined by less than ABI 6's
   rights: a domain that handles every right of a file, binding and
   connecting TCP, and scopes abstract Unix sockets and signals, and grants
   none. The helper opens and makes no file, executes nothing, binds or
   connects no TCP port, reaches no abstract socket and signals nobody
   outside. What ABI 6 does not handle, Landlock lets through: UDP, a
   Unix socket connected by its path, a file's metadata read by `stat`,
   `readlink` or `chdir` -- and a right a later ABI adds, which this
   domain does not ask for. The seccomp list stops those: they are calls
   no helper's list holds unless its trace shows them.
5. **seccomp, last**, so that the layers' own calls need not be on the
   list: the helper's allow-list compiled to a classic BPF program -- a
   call of any architecture but x86-64, or of x32's ABI, ends the process;
   so does any call not listed; a listed call runs, and so does
   `restart_syscall`, listed or not, which the kernel itself has a helper
   make to go on with a wait after it was stopped and continued or its
   cgroup frozen and thawed (a session suspended); no trace shows it until
   that happens. The answer depends on
   the call's number alone, so the kernel's action cache decides each
   allowed call once and the filter costs nothing after. The default is
   `SECCOMP_RET_KILL_PROCESS`, as desktop-unification §5.4 has it for the
   reader: a helper that strays is ended, its parent sees `SIGSYS`.

Each layer is a public function, so that a breaker can lay every layer but
the one whose attack it shows succeeding (rules R22.52); a helper calls
`confine` and nothing else. **`confine` returns nothing:** where a layer
cannot be laid -- a second thread, a kernel below ABI 6, a limit refused --
it says why to the journal (priority critical) and ends the process with
exit 71 (`EX_OSERR`). No caller can ignore an error and go on to its work
unconfined, and the parent sees a helper that ended rather than one that
works.

The breakers, each with its control -- the same attack with the layer left
out, which succeeds:

- the x32 and foreign-architecture branches of the filter, by real calls:
  a hand-built 64-bit program that makes x32's `getpid` (`0x40000027`) and
  a 32-bit one that makes i386's `exit` by `int 0x80`, each executed under
  the filter and ended by `SIGSYS`, each exiting 0 without it; the
  helper's own architecture runs;
- the dump-off and undumpable layers, by the attack they stop: a process of
  the same user opens the helper's `/proc/<pid>/mem` and
  `/proc/<pid>/environ` -- refused with `EACCES` when the layers are laid,
  opened when they are left out;
- the parent-death signal: a helper asked for from a thread that ends at
  once works on; one whose parent process ends without ending it -- its
  own end of the channel held by the helper too, so that no end of file
  tells it -- ends, and without the signal lives on;
- processor time: a helper that computes ends with `SIGKILL` at its limit,
  and without the limit finishes;
- the failure path: a helper with a second thread ends with 71 and never
  says its first word; with one thread it works.

Three of them need a host that lets the control succeed, and say so by
name where it does not: 32-bit programs run (`ia32_emulation`), Yama's
`ptrace_scope` 0 or 1, and the test started without `no_new_privs`. The
project's hosts are such; atomos's own images are not, by their
hardening, which is why these run on the hosts and the image is held by
its claims (below). (**Amended 2026-12-30**, tracescope: an image whose
configuration has a desktop session runs Yama's scope 1, Q-577, so there
the second holds; the first and the third still do not, and the tests
stay on the hosts. A helper is undumpable from its confinement on, before
it reads a byte of its work: from then on no process of the person's
attaches to it, the app that started it included.) (**Amended
2026-12-31**, attack-r48-1: that holds of a helper executed in the
machine's user namespace, or in one root owns, as every app the session
starts executes its helpers. In a user namespace the person made she holds
`CAP_SYS_PTRACE`, which the kernel's undumpable check asks in the namespace
the program was executed in, so a helper of an app she started inside one
of hers is hers to trace; the conclusion stands for atomos's own, and
[the hardening module](../modules/hardening.md#who-may-trace-a-process)
states the kernel's rule.)

**A confined helper does not end by itself.** It says it is done on its
channel and waits; its parent ends it. Whatever runs at a process's exit
may open a file -- an instrumented build's profiler writing its counters --
which the filter would end it for with `SIGSYS` in place of its status.

*(Amended 2026-12-23 by decision 0247, roadmap M0.278.)* A helper whose
work ends -- its channel failed, or its parent closed it without ending
it, or its descriptors could not be taken -- says why on its standard
error, at the journal's priority of an error and with every cause
(`layers::ended`), before its exit ends it: a `SIGSYS` alone names no
cause, and the parent learns only the signal. Its list holds `write` for
that line, a margin entry with that reason, where its trace has none.
That gives a helper taken over one reach it lacked: its parent's standard
error, the journal's stream, which it can then write as it likes -- any
priority, any words, until the journal's rate limit -- as the decode
helper, whose trace has `write`, always could. Its parent reading the
line from a pipe of its own and saying it under its own name would take
that away; a later row.

### The list, from the trace

A helper's list is a text file compiled into it: a call by its manual
page's name on each line, the margin -- a call the trace need not show --
with its reason after a `#` (`system_calls::AllowList::read`, fuzzed as
`read_system_calls`). It is **made from a trace, never written by hand**, and **one refused set
is the project-wide rule over every list** (`system_calls::REFUSED`, each
call with its reason): the calls that run another program (`execve`,
`execveat`), reach another process (`ptrace`, `process_vm_readv` and
`writev`, `pidfd_getfd`), mount or change a namespace (`mount`, the new
mount API, `pivot_root`, `chroot`, `setns`, `unshare`), load into the
kernel (`bpf`, `init_module`, `kexec_load`, `perf_event_open`), make a
process or a thread by `clone3`, whose flags, namespaces among them, are
in memory no filter reads,
change the segment table (`modify_ldt`), reach another process's memory or
objects (`process_madvise`, `move_pages`, `migrate_pages`, `kcmp`), reach the
kernel's key store (`keyctl`, `add_key`, `request_key`), open a file by its
handle, change the personality, or are the surfaces most of the kernel's
exploits have gone through and seccomp cannot see into (`io_uring_*`,
`userfaultfd`). `clone` was refused too, a helper working on one thread,
until decision 0247 (2026-12-22) let the decode helper filter its frame
on four: a list may hold `clone`, and its filter then lets it run only
with a thread's flags as the C library makes one (`CLONE_VM`, `FS`,
`FILES`, `SIGHAND`, `THREAD`, `SYSVSEM`, with or without `SETTLS`,
`PARENT_SETTID` and `CHILD_CLEARTID`, nothing in the high word) and ends
the process at any other `clone` -- a process, a `vfork`, new namespaces
-- while it answers `clone3` with `ENOSYS`, so that the C library falls
back to `clone`, which the filter can read. A list that names a refused
call does not read, so a trace that shows
one fails its helper's tests rather than allowing it. And however a list
was made -- read, made in code, made again from a trace -- the layer that
installs its filter refuses one that names such a call, before anything is
installed (`layers::restrict_system_calls`), so that the rule holds by the
type, not by a reading of the source (CONTRIBUTING §3). A tracing run's list
is every call but the refused ones; a test that must see the filter judge
an executed program installs its own filter through `atomos-syscall`.

- `trace::traced` starts the helper from a thread of the tracer's own that
  first put itself under a seccomp filter answering every call
  `SECCOMP_RET_USER_NOTIF`; the helper inherits it, and a second thread
  receives every call it makes, notes it and lets it run
  (`SECCOMP_USER_NOTIF_FLAG_CONTINUE`). The helper is not changed -- no
  mode, no switch, no `ptrace` -- and needs no privilege; the trace is its
  every call from its first in the child on.
- Filters stack and the stricter answer wins, so a run with the helper's
  own list sees only allowed calls; the list is therefore made from a
  *tracing run*, the helper confined with a list of every call, and the
  part after its last `seccomp` call is what its list must hold.
- A helper's test traces its reference work and compares: a call the work
  made that the list lacks fails the test (`ATOMOS_BLESS=1` writes the
  list again), and so does a call of the list without a reason that the
  work no longer makes. A second test runs the work under the list itself,
  where a new call would end it. The trace also holds `confine`'s order:
  the threads counted, five limits, three `prctl`s (the parent-death
  signal, `no_new_privs`, no dump), Landlock's ABI asked and its domain
  made and entered, the filter.

The probe of the crate's tests -- a reader in small: a request read, an
8 MiB window filled, an answer written -- makes four calls once confined:
`mmap`, `munmap`, `recvfrom`, `sendto`.

### What `atomos-syscall` gained (amends 0125)

`spawn::pidfd_spawn`; `landlock` (the ABI, a ruleset, `restrict_self`);
`seccomp` (the filter installed, with or without a listener, a
notification received and let run, the instructions a filter is made of,
and the table of Linux 6.12's 375 calls of x86-64 by name and number, held
to `linux-raw-sys`); `process::waitid_pidfd` with `ChildStatus`,
`set_dumpable` and `dumpable`, the limits of memory, a file's size, a
dump and processor time, `set_parent_process_death_signal` and
`parent_process_death_signal`; `thread::gettid`; `Errno::CHILD`. Two preconditions join SC-1 to
SC-9:

- **SC-12**: a filter is made of the instructions `seccomp::Instruction`
  makes -- loads of the call's number and architecture, jumps on constants,
  returns of `Allow`, `KillProcess` or `Notify` -- and of no other, so that
  no filter can make a call seem to succeed that never ran (`RET_ERRNO`
  with nought, or a returned accumulator, would answer `mmap` with address
  nought); a notified call is answered only by letting it run. Decision
  0247 (2026-12-22) adds three kinds, for `clone`'s flags: loads of either
  half of the call's first argument, an `and` with a constant, and the
  return `Unsupported`, `RET_ERRNO` with `ENOSYS` and never another
  number. The reason holds as it was: a fixed, nonzero error is a call
  failing as one the kernel lacks, which no caller takes for success, and
  the C library answers it by its older call; no value a filter computed
  is ever returned. Decision 0293 (2026-12-22) adds a load of the low half
  of the call's second argument, for `ioctl`'s request, which the kernel
  reads as an `unsigned int`: the compositor's filter against switching
  the consoles.
  Decision 0247 as amended 2026-12-23 holds `fcntl`'s command by the
  same load.
- **SC-13**: an object of the C library's that an `_init` function
  initialises is owned by one value from then on and destroyed once by its
  `Drop`; its error is the number the function returns, never `errno`.
  The spawn is therefore the one raw function that makes more than one
  call through the C library -- its file actions and attributes built
  before the call that starts the child -- and §3 names it so.

Every call is held by a test against the running kernel: the success path
and its refusals (`EACCES` without `no_new_privs`, `EINVAL` for a program
that jumps out of itself, `EBUSY` for a second listener, `EINPROGRESS` or `ENOENT` for a
notification answered twice (which of the two is the scheduler's), `ENOMSG` for a ruleset that handles nothing,
`EBADFD` for a descriptor that is no ruleset), constants and layouts held to
`linux-raw-sys` 0.12.1 (its `landlock`, `prctl` and `ptrace` features for the
tests).

### On the image

Two claims every image carries ask the running kernel for the layers only
it lays, by a process as unprivileged as a helper -- `atomos-testd
confinement`, run by `systemd-run` in a transient unit of a user of its own
(`DynamicUser=yes`: no capability, `no_new_privs`):
`hardening:confinement/landlock`, that `landlock_create_ruleset` asked for
the version answers 6 or later, and `hardening:confinement/seccomp`, that
the process installs a seccomp filter. A process that holds a capability is
refused, its install proving nothing of a helper's. Neither layer can be
taken from a running kernel, so each breaker takes the call from the
claim's process -- a drop-in over its units by their prefix (each run is a
unit of a name of its own), `SystemCallFilter=~<call>` with `EPERM`, which is what a kernel without the layer would leave a helper --
and takes it away again. The QEMU test that answers and breaks every claim
of an image (`atomos_test_answers_every_claim_an_image_carries_and_fails_on_an_untrue_one`)
asks both. The tracing run itself stays on the build hosts (their Debian 13
kernel and C library are the image's); the claims are what holds the image
to the same kernel facts, not a trace in its place.

### Coverage

The confined process cannot open a file, so a profile written at its exit
is lost, and a helper ended by `SIGKILL` writes none. The coverage stage
therefore measures in LLVM's continuous mode (`%c` in `LLVM_PROFILE_FILE`,
with `-runtime-counter-relocation`, which Linux needs): every process maps
its profile before `main` and counts into the mapping, so `confine`'s lines
and its failure path are counted like any other. There is no coverage
exception for this crate.

*(Amended 2026-12-22, measurement 0180, M0.126.)* A process ended inside a
call -- by `SIGKILL`, or by `exit` in a callee -- keeps its counters, but
rustc states most regions' counts as expressions that hold only for calls
that returned, and such a process counts a region below zero. The coverage
stage therefore evaluates each profile alone first and sets apart one with
a region below zero, which joins the report by the lines it counted.

Every profile of a coverage run must name, by its binary ID, a program the
run's build linked: only such a profile can be evaluated alone, and one that
names none fails the stage. The machines' profiles, copied off their
shares, name the release programs the images were built from. A test that
builds and runs an instrumented program of its own -- a cargo build inside a
test -- therefore gives that program a `LLVM_PROFILE_FILE` outside the
run's directory: the measurement counts what the run's build linked, and
not what a test compiles.

## Measured

[Measurement 0128](../measurements/0128-the-start-of-a-helper.md): the four
layers of then (the capabilities' layer, two calls more, came after) take 54 µs at the median and 61 µs at the 95th percentile in a
release build on the development host (52 µs and 63 µs on the build VM),
against desktop-quality SE-3's budget of 3 ms at the 95th percentile; a
helper is started, confined and has said its first word 0.55 ms after its
parent asked (0.66 ms on the build VM). The budget is a gate in the crate's
tests: the 95th percentile of 40 confinements at most 3 ms.

## Alternatives

- **An exception for the app to start its own sibling binary** (Q8 b):
  refused by the owner -- the first of its kind and soon redundant.
- **`Command` with `pre_exec`**: `unsafe`, a forked copy of a threaded
  process, and every descriptor not marked close-on-exec inherited.
- **`clone3` and `execve` of atomos's own**: the C library already does it,
  carefully, in `posix_spawn`; a second implementation of the most delicate
  code between fork and exec buys nothing.
- **A deny-list filter, or `SECCOMP_RET_ERRNO`**: a deny-list lets through
  every call nobody thought of (glycin's, desktop-unification §5.4); an
  error lets a compromised helper probe the kernel at leisure.
- **The trace by `ptrace`, by the audit log, or by `SECCOMP_RET_LOG`**:
  `ptrace` needs `unsafe` and changes the traced process's timing; the
  audit log and `RET_LOG` need root to read and are rate-limited, so a trace
  could silently lose a call. The listener loses none and needs nothing.
- **The trace in QEMU in place of claims on the image** (rules R22.15's
  words): refused (Q-541) -- a trace on the build hosts says nothing of the
  image's kernel. The trace runs on the hosts, which have the image's
  kernel and C library, and the image's own kernel is held to the two
  layers by the claims above; a helper's QEMU test traces it in the image
  as well once one ships (M12.26).
- **A coverage exception for `confine`**: refused (Q-541); continuous mode
  counts the confined process instead.
- **`confine` returning its error to the caller**: a `let _ =` would run
  the work unconfined. A helper that cannot confine itself has nothing
  else to do.
- **The layers in a namespace sandbox now** (user, mount, PID, network
  namespaces, a tmpfs root): M22.3's, for apps that need a file system
  view; a helper with no path at all needs none of it, and Landlock without
  paths and seccomp without `open*` are stronger than a view.

## Consequences

- The archive reader (M12.26) is a helper crate: it confines itself by
  `confine` with the reader's limits and its traced list, and its parent
  starts it through `launch`.
- M22.3 builds every app's confinement on this crate: the same launcher,
  the same layers, the namespaces and the per-app profiles added.
- Every process of the coverage stage counts in continuous mode, which
  costs each counter one indirection through the bias the runtime sets.
- `atomos-testd` depends on this crate for the Landlock ABI a helper
  needs, and starts no helper.
- The name `atomos-sandbox` stays the engine's (M3.96).

## Amendment (2026-12-24, block netengines, roadmap M21.6): a call restricted by its arguments, and the Network Manager's engines

**What changes.** A program's allow-list may restrict a call on it by its
arguments, in the program's code and never in the list's file:
`system_calls::Restriction` names the call and, for some of its six
arguments, the 64-bit values each may have; the filter lets the call run
only where every such argument has one of its values, and ends the process
at any other making of it, as at an unlisted call. A restriction of a call
the list does not hold, of `clone` (whose rule is the list's own), with no
condition or a condition of no value, with an argument held twice, or
longer than an 8-bit jump of classic BPF passes, is refused. SC-12 gains
the loads it needs: either half of any of a call's six arguments
(`Instruction::load_argument`, in place of the three loads of the first and
second argument it had).

**Why.** The atomos Network Manager's engines (research
atomos-network-manager §4.4) are programs of atomos's own that parse what a
link's parties send, with sockets the reconciler made for them -- the same
kind of process as a helper, so they confine themselves by these layers,
one mechanism. A packet socket is bound to its card for what it hears,
never for what it sends: `sendto` and `sendmsg` naming another card's
address send by that card, and `bind` moves it, neither needing a
capability (`packet_snd`, measured by the Network Manager's
`tests/engine.rs`). A filter that reads only a call's number cannot keep an
engine from that; one keyed by the descriptor a call is made on -- its
first argument -- and by the address it names can. systemd's
`SystemCallFilter=` reads no arguments.

**How an engine is keyed.** Every descriptor of an engine sits at a number
fixed before it reads a byte of its link (its *slot*,
`atomos_syscall::io::dup_at_slot`, which never replaces an open number),
and its list holds no call that makes a copy at another number (`dup`,
`dup2`, `dup3`; `fcntl` restricted to `F_GETFD`, which the standard
library asks of a descriptor it closes in a build with debug assertions),
so a number means one descriptor for the engine's life; the reconciler
hands descriptors beside its one call alone and takes none from an engine,
so that no later descriptor lands at a number an engine closed. Its list
holds no `bind`, `connect`, `sendto`, `sendmmsg`, `setsockopt` or `ioctl`,
holds `sendmsg` restricted to its connection and `write` restricted to its
standard error, and so the packet sockets of its slots are only read. A
slot that sends (DHCP's, ARP's, PPPoE discovery's) is to get `sendto`
restricted to its numbers with the fifth and sixth arguments nought -- no
address named -- when its engine comes (roadmap M21.8, M21.9).

**What stays.** The layers, their order, the list's file and its trace,
`REFUSED`, and every helper's filter: a list without restrictions makes the
same program as before. The research's suggestion of `seccompiler` for
the engines' filter is not taken: decision 0125 makes `atomos-syscall` the
one way to the kernel, and this crate the one way to confine.
## Amended 2026-12-24: a program action confined by the same layers

Roadmap M15.93 (the study `foreignsoftware`'s S-1 and S-16): every
program the build sandbox runs whose code atomos did not write -- a
package's maintainer scripts, a recipe's tools, the cache builders, a
project's command -- runs confined by this crate's layers, laid by the
same functions, never a second mechanism (`atomos_confinement::program`).
What differs is what a program action is:

- **Limits:** each process's data (`RLIMIT_DATA`, counted as a writable
  mapping is made, not a reservation a runtime makes of address space it
  may never use, which `RLIMIT_AS` would count), a file's size, the
  processes and threads of each user (`RLIMIT_NPROC`, counted in the
  sandbox's user namespace), and no dump. Each bound is a process's or a
  user's, never the sandbox's in total: one over the whole sandbox, its
  processes and its memory, is a delegated cgroup scope's (roadmap
  M15.129). Time is the step's limit (decision 0051); space and inodes the
  bound of the upper layer (Q-308, roadmap M15.11).
- **Landlock:** reading, listing and running beneath the root, writing
  beneath the places the action may write -- for dpkg, a recipe and a cache
  builder the whole tree -- and no device made anywhere, at ABI 3 (Linux
  6.2), below the build machine's floor of Linux 6.6 (Q-308): what later
  ABIs scope, the sandbox's namespaces hold. Writing the whole tree, the
  domain adds little today but the refusal of a whiteout, the one device
  the kernel lets the sandbox make; it narrows for a project's command,
  which writes beneath the paths it claims (roadmap M3.147).
- **A deny filter, not a list:** no list can be traced of programs atomos
  did not write. Every call runs but `system_calls::REFUSED`'s calls less
  running a program (`execve`, `execveat`) and making one (`clone3`, whose
  namespaces the next reasons refuse), less `chroot` (a root of its own
  beneath the tree, which the Landlock domain holds by the files, not
  their paths) and less the calls of the mount table and the namespaces,
  which the sandbox's withheld capabilities and its user namespaces'
  limit already refuse (one refusal each, held by the sandbox's own
  test); `socket` and `socketpair`, which makes its sockets by the same
  code of the family, run for `AF_UNIX`, `AF_INET`, `AF_INET6` and
  netlink's route protocol alone. A denied call is answered
  `Unsupported`, never ended: a program probing io_uring or the keyrings
  falls back, as it does on a kernel without them. A socket refused is
  answered as by a kernel built without its family (`EAFNOSUPPORT`) or,
  for netlink, without its protocol (`EPROTONOSUPPORT`): what programs go
  on from, where `ENOSYS` from `socket` reads as a broken system --
  shadow's `useradd` and `groupadd`, which packages' scripts run, go on
  without the kernel's audit on the first and end on the second. A call of
  another ABI ends the process, as a helper's filter ends it.
- **SC-12** gains two kinds. `socket`'s protocol is read by the load of
  any argument the amendment above made (`Instruction::load_argument`, the
  low half of the call's third argument, which the kernel reads as an
  `int`). And two returns,
  `Action::FamilyUnsupported` (`RET_ERRNO` with `EAFNOSUPPORT`) and
  `Action::ProtocolUnsupported` (`RET_ERRNO` with `EPROTONOSUPPORT`), for a
  socket refused. The reason holds as it holds for `Unsupported`: each is
  one fixed, nonzero error, a socket failing as one the kernel lacks,
  which no caller takes for success; no value a filter computed is ever
  returned.

The layers' errors say what failed without naming a helper, as the same
functions now lay a program action's; a Landlock ABI below a domain's need
names the ABI and the first release of Linux that speaks it.

## Amendment (2026-12-23, block coveragemerge, roadmap M0.225): a line counts as reached only where one process's own counts reach it

Continuous mode counts a process however it ends, as the coverage section
above says, and that stays: a helper ended by `SIGKILL` is measured. But
LLVM keeps a counter for only some of a function's blocks and derives
every other region's count from them by flow conservation -- what enters
a block leaves it -- which holds only for a process that left each
function it entered. A process ended inside one, by `SIGKILL`, by a
signal, by `exit` below it, with a thread still running, or by a forked
child's new program, counts a region it reached below what it ran, even
below zero, and one it never reached above zero. Summed with the run's
other processes, the first cancels another's reaching of a line: the
reaper's orphan arm went red by chance in 45 lanes' stage 2 (measurement
0210, section 5). The second makes a line no test ran read as covered.

So the coverage stage settles each run before it reports it
(`cargo xtask conservation`, `atomos_ci::conservation`): every profile is
read as its process's alone, each function's regions are counted from that
process's counters alone by the program's own mapping, and a function
counted below zero anywhere -- the process's own proof that it never left
it -- has its counts in that process set aside. Every other count stays,
so killed processes are measured still (this decision, and decision
0277's machines, whose every program is settled as the host's are); the
sum llvm-cov then makes is positive on a region exactly where one
process's own counts are, and a line counts as reached only where one
process's own counts reach it. What was set aside is the run's
`settled.tsv`. It replaces measurement 0180's evaluation of each profile
by LLVM's tools, which set such a process apart whole and joined every
line it counted above zero -- the false green inside the function it never
left among them (0180, section 8).

A process ended inside a function without any count below zero -- held in
the call of an `if`'s condition, so that the `else` reads as reached --
cannot be told from one that ran the `else` by any count of its profile,
nor can the frames below the function set aside: a caller of it counts
the regions after the call as reached. Only that one function is set
aside; the process's other frames may still read a line as reached that
it never ran. Measurement 0243 shows both (its section 2), and that no
profile holds what would tell them. rustc's
counters cannot be placed without derived counts on the stable toolchain
(`-Z coverage-options` takes only `block`, `branch` and `condition`, each
nightly's), so the settlement is the sound part a profile allows (CONTRIBUTING
§7, roadmap M0.225).

## Amended 2026-12-26: the calls of the floor kernel, and the machine of a recipe answered by a listener

Roadmap M24.72 (brief hermeticsandbox; the owner's one build environment
the same on every host, [0056](0056-the-build-sandbox-a-central-facility.md)
as amended 2026-12-24, D-20261224-0027): what a program action sees of
the kernel is the same on every build machine.

- **The floor's calls alone.** The deny filter answers `Unsupported`
  for every number the floor kernel, Linux 6.6 (Q-308, the oldest a build
  machine runs; `atomos_syscall::seccomp::FLOOR`), has no call of -- the
  numbers between its last legacy call (`rseq`, 334) and the first of the
  64-bit table's second run, which a later release filled with
  `uretprobe` (335, Linux 6.11) -- which a kernel that has it runs before
  any filter sees it, named in the sandbox's documentation --, and every
  number past its last call
  (`map_shadow_stack`, 453), up to x32's bit --, before any other test, so
  that a program probing a newer call falls back on a kernel that has it
  as on one that has not. The ranges are worked out from the crate's one
  table and the release each later call came with (`SystemCall::since`,
  `of_the_floor`), never written twice; the same constant gives a recipe's
  build its release and refuses a build machine below it by name. No
  recipe of the base line's needs a call of 6.7 to 6.12 to build: their
  sources were searched on 2026-12-27, and the only uses -- `glibc`'s two
  tests of `mseal` and `util-linux`'s helpers of `statmount` and
  `listmount` -- fall back on `ENOSYS`. What a filter cannot see stays as the kernel answers it
  and is named, not hidden: a newer flag of a floor call, those in a
  structure (`clone3`'s, `openat2`'s) and the vDSO's `getrandom` and
  clock.
- **Limits:** the descriptors a process may hold (`RLIMIT_NOFILE`,
  soft 1024, select(2)'s `FD_SETSIZE`, and hard 524288, systemd's pair)
  and its stack (`RLIMIT_STACK`, soft 8 MiB and hard unlimited, the
  kernel's pair), beside the others: pairs held exactly, a build machine
  whose hard limit of either is lower refused by name, never lowered
  (the coordinator's ruling of 2026-12-27); the other bounds lowered to
  the build machine's hard limit where that is less, as before.
  **Amended 2026-12-30** (linegrounds; acts-r9's addendum of 07:42, the
  coordinator's ruling on hole (5) of D-R12-1 (c): a host is never
  refused for its settings): a pair above the build machine's hard limit
  is lowered to it, soft and hard, as the other bounds are, and the
  sandbox's description says it; no build machine is refused for a
  limit.
- **A recipe's machine.** In a recipe's build the filter hands `uname`,
  `sysinfo` and `sched_getaffinity` to a listener
  (`SECCOMP_FILTER_FLAG_NEW_LISTENER`), a thread of the process that
  starts the programs, started before the filter and confined by a
  filter of its own -- the programs' calls without the listener -- and
  `no_new_privs`, which writes the machine the sandbox describes into the caller's buffer and
  answers. A listener answers one way, this crate's `notify` -- the
  trace's listener takes its calls through the same step and lets each
  run --, never a second loop beside it (the coordinator's ruling of
  2026-12-26). **SC-12** gains its one answer of
  a value: `seccomp_notify_answer`, a value of nought or more and no
  error, given only after what the call returns was written through
  `/proc/<pid>/mem`, the notification found still valid after the file
  was opened, so that the memory written is the caller's (seccomp_unotify(2),
  "Design goals; use of SECCOMP_USER_NOTIF_FLAG_CONTINUE"). The reason
  SC-12 refused a value holds for every other call: these three write a
  buffer the caller gave and return nought or its length; none returns
  an address or a descriptor that a caller would use. A call that cannot
  be answered so is let run and fails the build when its program has
  ended, never answered from the build machine silently.

## Amended 2026-12-29: the parent's side of a helper (decision 0350)

The block helperstart, on [decision
0350](0350-where-a-function-several-programs-need-lives.md). "Starting a
helper" above says how the launcher starts one; what a program does
around it -- the channel, the map of descriptors, the wait, the failure,
the end -- each parent wrote for itself, four times. From this date it is
written once, in `atomos-confinement`:

- **The start** is `atomos_confinement::parent::Started::start`, with one
  map of descriptors for every helper: **0** its input, **1** its end of
  the one framed channel (`atomos_confinement::channel`, a
  `SOCK_SEQPACKET` pair), **2** the parent's standard error, **3** and on
  further typed inputs counted in `ATOMOS_HANDED`; the environment the
  launcher's (point 4 above), written once. The launcher's
  `Helper::start` is a row of the owners table: the parent's side calls
  it, and the bus's launcher, whose broker is its supervised child and no
  helper, is its one other caller in a product.
- **The wait** is one: the channel, the helper's pidfd and the caller's
  cancel watched together; a deadline per request, absolute or idle,
  never asked whole again after a signal; a message sent before the
  helper ended read before its end is said.
- **The failure** is one type, `parent::Failure`; the helper's end by its
  filter (`SIGSYS`) is said as such ("Starting a helper", point 4's
  `Ending`). Every failure but a send the kernel refused ends the helper
  and empties the channel.
- **The helper's side** is `atomos_confinement::helper`: descriptors 0
  and 1 taken, the helper confined, its requests served, and its work's
  end said on standard error before its exit, the call off its list at
  which its filter ends it -- as "the layers a helper lays" have it. A
  helper never ends by itself otherwise.


## Amended 2026-12-30: no confined program maps new memory it can run

Block helpersnoexec (attack-r1-6; the claims' part, archreview-r140
R140-11 (b)); REQ-PERM-293, REQ-PERM-186 and REQ-PERM-126 as amended.

**Why.** Seven programs of atomos's that read what they must not trust
confine themselves with a list that holds `mmap` -- the archive reader,
the D-Bus broker, the calculator's answers, Files' thumbnailer, the
picture loader (`mprotect` too), the Network Manager's link engine and the
intrusion detection's capture engine -- and their filters read no argument
of it. A program taken over by a crafted file could map memory it can run:
new memory written and then made runnable by `mprotect`, written and run
at once, or -- with no writable mapping at all -- the crafted file it holds
mapped with `PROT_READ | PROT_EXEC`. A write-xor-execute flag of the
kernel (`PR_SET_MDWE`, systemd's `MemoryDenyWriteExecute=`) refuses the
first two, not the third: it refuses a mapping writable and runnable at
once and a protection that gains execution, never a file mapped runnable
as it is. So the rule is no execution at all, and it is the filter's.

**What changes.** Every filter made of a list holds the calls that give
memory a protection (`system_calls::PROTECTING`) -- `mmap`, `mprotect` and
`pkey_mprotect` by their third argument, the protection; `shmat` by its
third, its flags -- to the words that make nothing runnable, read whole as
64 bits: `PROT_NONE` and `PROT_READ | PROT_WRITE` (`PROTECTIONS`), and for
`shmat` no flag or `SHM_RDONLY` alone. Any other word -- `PROT_EXEC` in
any combination, a bit no protection has, anything in the high half --
ends the process as an unlisted call does. The rule is laid by the filter
in `clone`'s form: wherever a list holds such a call, read, made in code,
traced or made again; a program may not restrict one itself
(`Restricted::Protecting`, as `Restricted::Clone`), and none may be said
unrestricted, since none is a call of `COMMANDED`. The list's file still
names a call and its reason alone. The `PROT_*` and `SHM_*` words are
`atomos-syscall`'s (`memory`), never numbers in this crate.

**Measured, not guessed.** The set is what the programs give. The tracer
(`trace`) notes each call with its six arguments now, and
`Trace::protections` says the protections a helper gave memory once
confined. The run a list is traced from (`AllowList::traced_run`) leaves
the four calls unheld, so that its trace sees every protection rather
than a helper killed at one; and `Trace::after_confinement` refuses a
trace that shows one the helper's own filter would refuse
(`trace::Error::Runnable`), so that every program's test of its list --
"the list is the trace of its work" -- measures again, on every run,
that its programs give nothing else. Traced on 2026-12-30 on a build VM
(Linux 6.12.122, glibc 2.41), in a build with debug assertions and as it
ships alike: the archive reader, the broker, the thumbnailer and the
crate's probe map `PROT_READ | PROT_WRITE` alone; the picture loader maps
and protects `PROT_NONE` and `PROT_READ | PROT_WRITE` (its threads' stacks
and guards, its allocator's arenas); the calculator's answers and the link
engine map nothing in their reference work.
`PROT_READ` alone was never given -- no program maps a file once confined --
so it is not allowed. The capture engine has no trace; its confined
tests (`tests/capture.rs`) ran under the rule on 2026-12-30 on a build VM,
in a build with debug assertions and as it ships (`--release`) alike,
every one passed: the engine, confined, gave memory no protection its
filter ends it at, in its work as in its breakers.

**How the rest is judged.** `mmap`'s flags (`MAP_*`) are not restricted:
none of them makes a page runnable -- `VM_EXEC` comes of `PROT_EXEC`
alone, or of the personality's `READ_IMPLIES_EXEC`, which `personality`'s
place in `REFUSED` keeps a helper from setting and which Linux has not set
for a 64-bit program since 5.8 -- and `MAP_FIXED` over a mapping only
replaces it with one no more runnable. `mremap` has no protection: a
mapping it moves or grows keeps its own, and the only runnable mappings a
confined program holds are its own code and the vDSO, laid before it
confined itself, never bytes it wrote. `brk`'s heap is never runnable, and
`remap_file_pages` takes no protection but nought and keeps the mapping's.
A restricted call is no longer decided once by the kernel's cache of
actions: each `mmap` runs the filter's few instructions, as `fcntl` and
`sendmsg` of the engines already do.

**What it does not reach.** The Network Manager's
`engine-start-system-calls` is no filter of this crate's: it is the oracle
for the engine's unit's `SystemCallFilter=`, which reads no argument, and
the program it covers is still loading its libraries, which the dynamic
loader maps runnable. Its unit's `MemoryDenyWriteExecute=` is that wall's.
The two layers stand together: a `PR_SET_MDWE` layer of this crate's
(05-ownlayers) refuses for every process what it refuses, this rule what
only an argument filter can. So each program's breaker asks the mapping
only this rule refuses -- its file, or for a program that holds none new
memory, mapped `PROT_READ | PROT_EXEC` and never written
(`runnable::Asked`) -- beside new memory mapped to be read and written,
which runs. Its control lays the program's layers but its filter, in one
of two forms: the broker, the link engine and the capture engine lay
`layers::all_but_the_filter`, which `confine` itself lays before the
filter; the picture loader, the archive reader, the thumbnailer and the
calculator's answers lay their probes' words `limits,privileges,access`,
the same three layers by name. In both, the kernel makes every mapping
asked; once 05-ownlayers lays `PR_SET_MDWE`, the `executable` row, read
and run and never written, stays made, which is why it is this rule's
alone.

**`mprotect` filtered, not yet tried.** The refusal of `mprotect` and
`pkey_mprotect` -- memory made runnable after it was mapped -- is in every
filter with `mmap`'s, and today's evidence of it is the filter's own unit
tests, which run the compiled program against the BPF interpreter for
each call and word (`system_calls`'
`the_filter_lets_memory_be_given_only_a_protection_that_makes_nothing_runnable`
and the property `every_list_s_filter_lets_no_protection_make_memory_runnable`).
No breaker and no claim asks a kernel for it: no code of atomos's calls
`mprotect(2)`, whose place (`libc::mprotect`, `ci/owners.tsv` row 86, the
one mapping's ruling of 2026-12-27) is the owner's to grant, asked as
mpr-1. Until it is granted, the breakers and the claim make no memory
runnable after it was mapped (the coordinator's ruling of 2026-12-31 on
this block's lay).

Nor does the rule reach the code a program already holds: `mremap` may
move or grow the program's own code, which stays as runnable as it was --
none of it bytes the program wrote. Writing into runnable pages through
`/proc/self/mem`, which the kernel lets past their protection, is
Landlock's to refuse: the domain grants no path, `/proc` among them.

**On the image** (the section above, amended). The claims ask now what the
layers refuse, not only that they install: `atomos-testd confinement`
starts itself again as a child by the one start of a helper
(`parent::Started::start`, the amendment of 2026-12-29); the child sets
`no_new_privs`, lays the library's own layers in a helper's order and
makes one call they must refuse. `hardening:confinement/landlock` lays
`layers::restrict_access` -- the domain of ABI 6 that grants nothing --
and a directory that opens in a child with no layer is refused `EACCES`
under it, so that the refusal is the domain's and not the unit's;
`hardening:confinement/seccomp` lays that domain and then
`layers::restrict_system_calls` with the subcommand's own list
(`data/confinement-system-calls`, read as every helper's is, `mmap` on
it), and a call off the list and its program mapped to be run each end
the child by `SIGSYS`, read from its wait status, while new memory mapped to be read and written runs. The
wait status is the proof, the kernel's own answer: the audit record the
kernel writes of a `SIGSYS` is not read, since the claim's unit, without
a capability, cannot read the journal's audit lines, and a host-side read
would prove no more (the coordinator, 2026-12-30). The record is no
proof, but it is a refusal, and `hardening:nothing_refused` counts every
refusal the kernel records: so the claim declares the two ends it
provokes -- the filter's `kill_process` at `gettid` and at `mmap`, each a
`provoking` around the claim -- and the daemon excuses exactly them
while it is asked. Landlock's claim declares none: the image's kernel,
Debian's 6.12, records no refusal of Landlock's. Each claim asks its own layer's refusal: the
Landlock child lays no filter, since its list holds no `openat`, and a
`SIGSYS` is the filter's alone. The subcommand's list is written by hand,
every entry in the margin with its reason -- the one list of this crate's
not made from a trace, since its child makes a few calls and ends, and a
trace of it would be the list itself; `mmap` is on it so that the
refusal of runnable memory is the protection's, not the call's.
A kernel whose Landlock lacks a right the domain names, or that reads the
filter for another architecture, fails the claim.
The hand-built filter that allowed every call is gone. The breaker on the
build hosts is the same child with no layer laid, whose every call runs.

**The asked kind.** The breakers and the claim map through the one
mapping of atomos, `atomos_syscall_process::mapping::map`, by a kind of
its own (`Kind::Asked`, under SC-19): private, where the kernel chooses,
of a file or of new memory, readable and either writable or runnable,
never both, owned by one `Mapping` that reaches none of it and unmapped
once by its `Drop`. It adds no call of its own -- no second `mmap`, no
`mprotect` -- and no row of `ci/owners.tsv` or `clippy.toml` (the
coordinator's ruling of 2026-12-31 on this block's lay).

## Amended 2026-12-31: the thumbnailer speaks through a crate of its own

Roadmap M3.262 (the coordinator's ruling for the train foldtrainsys3): a
helper that reads what it must not trust links no more than its work
needs. Files's thumbnailer took the protocol it answers in -- the request,
the answer, their bounds and their readers -- from Files's model, and so
linked the model's library, which is to link the walk of a folder through
`openat2(2)`. The protocol moved, unchanged, into a pure crate of its own,
`atomos-files-thumbnailer-interface`, on which Files's model, the
thumbnailer and Files depend (CONTRIBUTING §5d rule 4); the thumbnailer
links nothing of the model. The model keeps Files's side: which files get
a thumbnail and at what size, and the helper started, asked, waited for
with a deadline and ended. The helper's descriptors, layers, limits and
list are unchanged.


## Amended 2027-01-01: the thumbnailer retired with its crate

Decision 0247 as amended 2026-12-30 (roadmap M22.140, picturehelper2):
Files asks its thumbnails of the decode helper, `atomos-picture-loader`,
through `atomos-picture`'s client, and `atomos-files-thumbnailer` is gone
with the protocol crate the amendment of 2026-12-31 gave it,
`atomos-files-thumbnailer-interface`. What that amendment held stays held
by the helper Files now asks: it links nothing of Files's model, whose
side keeps which files get a thumbnail and at what size, and the helper
is started, waited for and ended through `atomos-confinement`'s one
start (decision 0350).

## Amendment (2027-01-01, block foreignbytesconfined, roadmap M4.341): services parse foreign bytes as apps do

A program of atomos's own that runs as a service, and `atomos scan`'s
reading of its feeds, parses bytes a third party wrote and atomos has not
verified in a helper by this decision's mechanism, as an app does: started
through the one start and channel ([decision
0350](0350-where-a-function-several-programs-need-lives.md)), confined by
the five layers before it reads a byte, handed the bytes as a descriptor,
answering typed values its parent judges (the coordinator, ruling S1 of
2026-12-27 20:03). Two shapes are allowed: atomos-archive-reader's
protocol where the work is an archive's members, and the program's own
confined child where the work is records; the Network Manager's engines
([amendment of 2026-12-24](#amendment-2026-12-24-block-netengines-roadmap-m216-a-call-restricted-by-its-arguments-and-the-network-managers-engines))
were the first such child. There is no third form: no unit walls alone
around an in-process parser, no second launcher, no parse kept in the
parent because it is fuzzed or bounded. A program's own unit walls (M1)
and its own layers ([decision
0411](0411-rights-and-separation-of-every-program-as-one.md) §3, M2) stay;
they wall the program, and this wall is the parser's. Input the kernel
parsed is exempt by nature. Bytes signed and verified by atomos's own keys
before any parse, or from a peer atomos's keys authenticate, are exempt
only with that proof named in this amendment's table of exempt parses
(program, parse site, the proof as file:line) (the coordinator, ruling Q2
of 2026-12-27 20:20). (Proposed by block foreignbytesconfined, for the
coordinator's confirmation in his intake: a digest pinned by atomos's own
keys and checked before the parse counts as signed; a peer authenticated
by the one authority the project's settings name counts as proven.) A
confined program never reads a device itself; where a service parses a
device's structures, its parent reads them and hands the child the bytes
(D-20261223-0640-5, read so by the coordinator in coretech-r30 batch 3,
R2, 20:31: "the parent reads the sectors, the child judges the bytes";
the decision keeps every device out of confined programs, not handed
bytes). Other steps of the command-line tool are not reached until the
coordinator extends it.

**The scan's child.** The scan
runs from no image and as no unit, in the one binary of atomos's command
line, so its reader is that binary started again at its own absolute path
with a first argument of its own (`atomos_scan::confined::ENTRY`), which
`main` reads before anything else but its refusal under the sandbox's
profile, which comes first (REQ-SEC-11); every feed -- OSV's archives and their
records, Debian's tracker, NVD's feeds and their `.meta`, CISA's
catalogue, FIRST's scores, Google's listing of Chromium's releases -- is
read in it, one reader per document, and the gzip the fetch once unpacked
on arrival is unpacked there. The scan keeps the fetch, the store, the
digest of each feed as it came and the matcher, and calls no feed's
reader: it reads the reader's answer, CBOR in the deterministic form, by a
total reader of its own, and takes a document's value only where the
reader held it to the digest the store keeps it under. That the command
line ships as one binary is why the dependency direction cannot keep the
readers from the scan's process; a test keeps them out of its path
(`crates/atomos-scan/tests/confined.rs`).

**The table of exempt parses.** Each row is read on the tree the
amendment was laid on; a row whose proof moves is read again where it
moves, and a parse whose proof no longer holds leaves the table and moves
into a helper.

| Program | Parse | Exempt by |
|---|---|---|
| atomos-init, atomos-hotplug, atomos-connection-table, atomos-power, atomos-ingress | sysfs attributes, netlink and conntrack messages: what the kernel formats | its nature: the kernel wrote the bytes (ruling Q2). Not the ESP's FAT or a stick's USB attributes, which atomos-init reads and which move (block 05-initparsers) |
| atomos-update: `atomos-update receive` and the writer | the update manifest (`crates/atomos-update/src/written.rs:656`, its lines read only after its signatures hold, :615-617) and an administrator's approval (`crates/atomos-update/src/braked.rs:716`) | a peer atomos's keys authenticate: mutual TLS at `crates/atomos-update/src/receive.rs:269` (`receiver.accept`), admitting the administrators' keys the image declares alone (:126, :265) for the machine's `update:` and `report:` principals alone (:266); the writer reads only what that receiver relays (`crates/atomos-update/src/push.rs:384`) |
