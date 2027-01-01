---
type: how-to
---

# Debug a program

Run a program of yours under a debugger or a tracer from a terminal of
your desktop session: stop it at a breakpoint and look at its frames with
GDB, or watch its system calls with strace.

## Before you begin

- A machine with the atomos Desktop, and you signed in to it. Only there
  may a program of yours trace another: on a machine without a desktop
  session a debugger you start is refused. Inside a user namespace of your
  own (`unshare --user --map-root-user`), where you hold every right within
  it, strace traces what you start there, but GDB only runs the program: it
  sets no breakpoint, as nobody may write into a program's code through
  `/proc/<pid>/mem` on such a machine.
- GDB and strace on the machine: its configuration lists them under
  `packages`, for example `packages: [gdb, strace]`, as Debian names
  them.
- A terminal of your session: the [Console](../../desktop/console.md).
  The commands below are typed there.

## Start the program under the debugger

A debugger traces what it starts. Start your program under GDB, with the
arguments it takes after `--args`:

```text
gdb --args ./my-program --its-option its-argument
```

At GDB's prompt, set a breakpoint and run the program; `bt` prints the
frames of the stopped program:

```text
(gdb) break my_function
(gdb) run
(gdb) bt
```

To watch a program's system calls instead, start it under strace, which
prints each call with its arguments and its answer:

```text
strace ./my-program --its-option its-argument
```

## A program that is already running

A debugger cannot attach to a program that is already running, even one
of yours: `gdb -p <process>` answers `ptrace: Operation not permitted.`,
and `strace -p <process>` `Operation not permitted` too. On a machine with
a desktop session a process may trace only the processes it started
itself, so that no program of yours can read the memory of one it did not
start, such as the store of your passwords -- and no program you started
in another terminal is one GDB started.
Becoming root to get around it is not a way either: only an administrator
may. The one exception is a program you started inside a user namespace
of your own (`unshare --user`): you hold every right within that
namespace, so your debugger attaches to it from any terminal of yours
([the hardening module](https://github.com/nickhildebrandt/atomos/blob/main/docs/modules/hardening.md#who-may-trace-a-process)
says why).

Start the program under the debugger instead, as the preceding section shows,
and make the fault happen again there.

The programs of your session that hold secrets -- the desktop itself, the
clipboard history and the store of your passwords -- refuse every debugger,
GDB started by you included. The machine starts each of them, outside any
user namespace of yours; a program that guards itself the same way but
that you start inside a namespace of your own does not refuse your
debugger.

## Verify

GDB stopped the program at your breakpoint when it says so, with the
function it stopped in:

```text
Breakpoint 1, my_function () at my-program.c:12
```

and `bt` prints the frames of the stopped program, the innermost first, as
`#0`. Where GDB or strace instead says `Operation not permitted` of a
program it started, the machine has no desktop session: no program of a
person's traces another there, outside a user namespace of their own, and
inside one GDB stops at no breakpoint.

## Related

- [The hardening module](https://github.com/nickhildebrandt/atomos/blob/main/docs/modules/hardening.md#who-may-trace-a-process)
  says which machines let a program trace another, and why.
- [The test of these commands](https://github.com/nickhildebrandt/atomos/blob/main/crates/atomos-cli/tests/qemu/traced.rs)
  runs them on a machine with a desktop session and on one without, and
  shows what each prints.
- [Users, permissions and capabilities](../../foundations/linux/users-and-permissions.md)
  explains `CAP_SYS_PTRACE`, which an administrator holds and a person does
  not.
