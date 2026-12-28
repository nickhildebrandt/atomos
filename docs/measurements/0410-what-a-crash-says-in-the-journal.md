# 0410 -- What a crash says in the journal

**Date:** 2026-12-26
**Question:** Does a crash on an atomos machine leave a secret in the
journal -- the program's environment, its arguments, the names of its
files -- though systemd-coredump is told to keep nothing (`Storage=none`,
`ProcessSizeMax=0`, roadmap M4.133)? And if it does, can systemd's own
configuration stop it? (The brief crashsecrets; the owner's rule: no
secret, no document's content or name in a log, at debug level either,
D-20261225-0413.)
**Answer:** **It does, and no setting of systemd's stops it.** A unit with
a token in its environment, a document's name in its argument, that
document open and a folder of a marked name as its working directory,
crashed by `SIGSEGV`, had all four in its one journal entry: in
`COREDUMP_ENVIRON`, `COREDUMP_CMDLINE`, `COREDUMP_OPEN_FDS` and
`COREDUMP_CWD`. systemd-coredump gathers them from `/proc` as root before
it reads its configuration, and nothing in its configuration reaches that
code.
**Consequence:** the kernel hands every crash to atomos's own handler,
`atomos-crash-handler` (roadmap M4.208), which reads only what names the
crash and says it; `systemd-coredump` is no longer installed
([a crash keeps no core](../modules/hardening.md#a-crash-keeps-no-core-and-is-said-without-its-secrets)).

## The machine

A pooled atomos machine booted by the QEMU testkit on the build VM
atomos-build2 (an Azure build VM, KVM): Debian 13's systemd
`257 (257.13-1~deb13u1)`, kernel `6.12.122+deb13-amd64`, the tree of
train B's pin 3 (f8a7f300c2), which holds kernelsettings' configuration.
What the machine said of itself, before the crash:

```text
systemd 257 (257.13-1~deb13u1)
6.12.122+deb13-amd64
|/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h %d %F
16
0
1
[Coredump]
[Coredump]
Storage=none
ProcessSizeMax=0
```

-- `kernel.core_pattern`, `kernel.core_pipe_limit`, `fs.suid_dumpable`,
`debug.exception-trace`, and `systemd-analyze cat-config
systemd/coredump.conf` without comments: the package's file and atomos's
drop-in, both in effect.

## The command

Run as root over the test's SSH, in a test of
`crates/atomos-cli/tests/qemu/crashed.rs` that existed for this
measurement alone (`cargo test -p atomos-cli --features qemu --test qemu
-- crashed::crashsecrets_proof_of_what_systemd_coredump_says --nocapture`,
through `vm-qemu.sh`):

```sh
mark=crashsecretsproof
mkdir -p /var/tmp/folder-$mark-cwd && echo doc > /var/tmp/document-$mark-fd.txt
cursor=$(journalctl -n 0 --show-cursor --no-pager | sed -n 's/^-- cursor: //p')
systemd-run --expand-environment=no --unit=crash-proof --description='crash proof' \
  -p Environment=TOKEN=token-$mark-environment \
  -p WorkingDirectory=/var/tmp/folder-$mark-cwd \
  /bin/sh -c 'exec 7</var/tmp/document-crashsecretsproof-fd.txt; sleep 1; kill -SEGV $$' \
  sh argument-$mark-arg
sleep 8
journalctl -b --no-pager -o export MESSAGE_ID=fc2e22bc6ee647b6b90729ab34a250b1 \
  COREDUMP_UNIT=crash-proof.service | cat -v
journalctl --no-pager -o export --after-cursor="$cursor" | cat -v | grep -n "$mark"
```

`--expand-environment=no` keeps systemd from reading `$$` as a variable of
its own; the first run, without it, ended the shell with status 2 before
it crashed and proved nothing.

## The raw result

The entry, `journalctl -o export`, its binary fields as `cat -v` shows
them, cut to the fields that matter (the full output is in the run's log):

```text
SYSLOG_IDENTIFIER=systemd-coredump
_EXE=/usr/lib/systemd/systemd-coredump
COREDUMP_PID=57572
COREDUMP_UID=0
COREDUMP_SIGNAL=11
COREDUMP_SIGNAL_NAME=SIGSEGV
COREDUMP_COMM=sh
COREDUMP_EXE=/usr/bin/dash
COREDUMP_UNIT=crash-proof.service
COREDUMP_CMDLINE=/bin/sh -c $'exec 7</var/tmp/document-crashsecretsproof-fd.txt; sleep 1; kill -SEGV $$' sh argument-crashsecretsproof-arg
COREDUMP_OPEN_FDS
...
7:/var/tmp/document-crashsecretsproof-fd.txt
pos:	0
flags:	0100000
...
COREDUMP_PROC_STATUS, COREDUMP_PROC_MAPS, COREDUMP_PROC_LIMITS,
COREDUMP_PROC_MOUNTINFO, COREDUMP_PROC_AUXV ...
COREDUMP_CWD=/var/tmp/folder-crashsecretsproof-cwd
COREDUMP_ROOT=/
COREDUMP_ENVIRON
...LANG=C.UTF-8
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin
...
[the variable TOKEN, its value token-crashsecretsproof-environment]
MESSAGE_ID=fc2e22bc6ee647b6b90729ab34a250b1
PRIORITY=2
MESSAGE=Process 57572 (sh) of user 0 terminated abnormally without generating a coredump.
```

Every entry after the cursor that holds the mark, by its line of the
export:

```text
140:COREDUMP_CMDLINE=/bin/sh -c $'exec 7</var/tmp/document-crashsecretsproof-fd.txt; sleep 1; kill -SEGV $$' sh argument-crashsecretsproof-arg
163:7:/var/tmp/document-crashsecretsproof-fd.txt
318:COREDUMP_CWD=/var/tmp/folder-crashsecretsproof-cwd
329:[the variable TOKEN, its value token-crashsecretsproof-environment]
```

-- the argument, the open file's name, the folder and the environment
(the environment's line is written here in words, not as the export
writes it, `TOKEN`, `=` and the value, which the repository's scan of
secrets reads as a real one);
line 163 is inside `COREDUMP_OPEN_FDS`, line 329 inside
`COREDUMP_ENVIRON`. The unit's own lines say nothing of them; systemd's
manager said `code=dumped, status=11/SEGV`.

## Each field, from the source and the manual

systemd's `src/coredump/coredump.c`, as Debian 13's 257.13 ships it:

- `gather_pid_metadata_from_procfs` (line 1444) puts every one of them,
  with no condition but that it could be read:
  `COREDUMP_CMDLINE=` (`pidref_get_cmdline`, line 1495),
  `COREDUMP_OPEN_FDS=` (`compose_open_fds`, every descriptor's link and
  its `fdinfo`, line 1501), `COREDUMP_CWD=` (line 1537),
  `COREDUMP_ENVIRON=` (`get_process_environ`, line 1553), and the
  `COREDUMP_PROC_*` files, `COREDUMP_CONTAINER_CMDLINE`, `COREDUMP_EXE`,
  `COREDUMP_COMM`, `COREDUMP_UNIT`, `COREDUMP_USER_UNIT`,
  `COREDUMP_SESSION`, `COREDUMP_OWNER_UID` and `COREDUMP_SLICE`.
- It runs in the helper the kernel starts, as root with every capability,
  before the crash is handed to the service and before any privilege is
  dropped (`process_kernel`).
- The configuration's table (`parse_config`) has eight keys: `Storage`,
  `Compress`, `ProcessSizeMax`, `ExternalSizeMax`, `JournalSizeMax`,
  `KeepFree`, `MaxUse`, `EnterNamespace`. None reaches the function above.
  With `Storage=none` and `ProcessSizeMax=0` the handler says "Limits for
  coredump processing and storage are both 0, not dumping core." (line
  493) and its message ends "terminated abnormally without generating a
  coredump." (line 927): no stack trace, no package metadata -- and every
  field above.
- `coredump.conf(5)`: "Setting `Storage=none` and `ProcessSizeMax=0`
  disables all coredump handling except for a log entry." The log entry
  is the one above.
- systemd's NEWS from 258 to 264 and its main branch add fields
  (`COREDUMP_DUMPABLE`, `COREDUMP_BY_PIDFD`, the thread's ID,
  `COREDUMP_CODE`, `COREDUMP_ID`) and the kernel's socket of Linux 6.17,
  and no setting that leaves the gathered ones out.

So there is no documented configuration that closes it.

## The two ways compared

**(a) No handler, an empty `core_pattern`.** Linux 6.12 takes an empty
pattern as a file to write, which it cannot open: no core is kept, and
nothing is said. The kernel's own line names only a crash by a fault
(`segfault at ...`, `debug.exception-trace`) -- never one by `SIGABRT`,
which is how a program ends itself on a failed assertion, or `SIGQUIT` --
and that line shows the bytes around the instruction and the thread's
name, which a program may have set to a document's. A developer gets
nothing to find the crash by.

**(b) A small handler of atomos's own**, which says the program's name,
its unit, the signal, atomos's version and the build identifier, and reads
nothing else. Started by the kernel as its helper, as systemd-coredump's
helper is: `|/usr/lib/atomos/atomos-crash-handler %P %I %s %u %F` (the
process, the crashed thread, the signal, the user, a pidfd of the process,
`core(5)`; `%F` is in Debian's 6.12 since 6.12.32). It reads:

- the crashed thread's `stat`: that it is dumping its core (`PF_DUMPCORE`,
  so the files are the crash's), and its instruction pointer, which the
  kernel shows for a thread that dumps its core alone
  (`fs/proc/array.c`, `do_task_stat`);
- the `exe` link: the program's file name, and its build identifier from
  the file's own notes -- the file, not the process's memory;
- the one line of `maps` that holds the instruction, and, where that line
  maps a file's instructions, that file through `map_files`: the module
  the crash is in, its build identifier, and the instruction's address in
  it, from the file's own program headers -- named only where the file
  reads as a program's or a library's, and never a document mapped to be
  read nor memory the kernel names like a file (`/memfd:`, `/SYSV`,
  `/dev/`);
- the process's `cgroup`: its unit, or the person's.

Never the core the kernel writes to its standard input, `environ`,
`cmdline`, `fd`, `cwd` or `comm`. A developer finds the binary and its
debug information by the build identifier and the function and line by
the address: the crash site. A backtrace beyond that frame would read
the stack, which is memory, and is not said.

The crash site goes beyond what the brief named for (b) -- the program's
name, its unit, the signal, the version and the build identifier -- under
its third point: a backtrace of addresses where it can be had without the
memory's content. Its first frame can: the instruction pointer is a
register the kernel shows in `stat`, and the module and its build
identifier come from a file on the image's disk, not from the process.
The frames below it are on the stack, in the memory, and are not read.
The module's name is a library's or a program's file name the image
installed, which names no person's document.

(b) is built: it keeps the crash seen, with what finds it, and says
nothing a person put into the program. `kernel.core_pipe_limit` stays
`16`, so the kernel holds the crashed process until the handler has read
it -- with `0` its number could go to another process while the handler
reads -- and `debug.exception-trace` is `0`, since the kernel's line
shows memory and the thread's name. What that line said beyond the
handler, the address of the fault, is lost; the instruction's address
finds the place.

*(Amended 2026-12-27, crashsecrets2, the block re-laid on train B: the
handler finds its own account, `atomos-crash`, by asking systemd's user
database for it by name, as every program on a machine finds an account
([decision 0317](../decisions/0317-programs-ask-systemd-s-user-database.md)),
no longer by reading `/etc/passwd` and `/etc/group`, and takes it only
where the database names a system account other than root's; where the
database does not answer within its five seconds, inside the handler's
own ten, or names none, the crash is said by the kernel's words alone,
and why -- a crash before `systemd-userdbd.socket` listens, early in the
boot, or after it stopped, late in a shutdown, among them, where the files
answered from the moment the root was mounted. systemd's recipe (roadmap M24.78) builds no systemd-coredump
(`coredump=false`), for the reason this measurement gives.)*

*(Amended again 2026-12-27, crashsecrets2's review, finding 1: the lookup
above is gone. The pattern carries the account's user and group as its
last two words -- the number its name leads to, which the build gives the
account and its own group or refuses the image -- so the handler asks no
service, and a crash before any service answers, early in a boot or late
in a shutdown, is said whole
([decision 0317](../decisions/0317-programs-ask-systemd-s-user-database.md)
as amended 2026-12-27).)*

## What remains

- The kernel's own lines of a crash it could not hand over still name the
  thread by `comm`, fifteen bytes a program may set: `coredump:
  <pid>(<comm>): over core_pipe_limit, skipping core dump` when sixteen
  crashes wait at once, and the line of a
  handler that could not be started (Linux 6.12 `fs/coredump.c`). Rare,
  and not to be changed without a patch to the kernel.
- Every entry a program says itself while it runs carries journald's own
  `_CMDLINE` (`systemd.journal-fields(7)`, "trusted fields": "the command
  line of the process the journal entry originates from"), so a person's
  program started with a document's name says that name in each of its
  own entries, crash or not; `journald.conf(5)` has no setting that leaves
  a trusted field out. The desktop test of this measurement's work saw it
  in the Text Editor's own entry, none in the crash's. It is a question
  of how the session hands a program its documents -- by D-Bus
  activation's `Open` (`org.freedesktop.Application`) rather than by its
  command line -- and is work of its own, roadmap M22.439 (block
  documentnames). **Until it is built, the owner's rule -- no document's
  content or name in a log, at any level (D-20261225-0413) -- is not met
  on a desktop**: the crash's own entry carries no document's name, but
  the app's own entries do. The crash tests leave the crashed process's
  own entries out of their look for the mark for that reason, and print
  them.
  *(Amended 2026-12-26, documentnames, roadmap M22.439: the desktop test
  started the Text Editor by its path with the document as its argument,
  which no launcher of atomos does; every launcher hands an app its
  documents by `Open`, and no app's entry takes them on its command line.
  The crash tests now hand the editor its document that way and look for
  the mark in every entry, the crashed process's own among them, and find
  none; [measurement 0416](0416-a-document-s-name-and-the-command-line.md)
  says what stays.)*

## How to repeat it

Check out train B's pin 3 (f8a7f300c2), add the test above to
`crates/atomos-cli/tests/qemu/crashed.rs` with the testkit's
`booted_on_its_pool` and `as_root`, and run it as the command says. On a
tree with atomos's handler the same script's entry is atomos's
(`MESSAGE_ID=e8f49f592c9c4cb4be4ecc0560ac0900`) and the `grep` finds
nothing; the claim `hardening:core_dumps/said` asks it on every machine.
