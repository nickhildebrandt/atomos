# 0183 -- A call inside GLib's connection start: the standalone editor's critical

**Date:** 2026-12-22
**Question:** QA's coverage runs of 2026-12-22 failed the Text Editor's
`a_standalone_process_keeps_no_session` twice, each time on
`GLib-GIO-CRITICAL **: check_unclosed: assertion 'flags & FLAG_INITIALIZED'
failed` in the launched program's errors. Is that a race in the program --
a bus connection closed or dropped before its start had ended, as the
brief supposed -- or the one the flake hunt traced (measurement 0154,
roadmap M0.105)? Can it be forced, and does the mend hold under coverage
and load?
**Answer:** **It is the flake hunt's cause, and it is the test's, not the
program's.** The test asked the program at its unique name as soon as the
bus listed it; the bus lists a connection at its `Hello`, before GLib's main
thread has read the answer and ended the connection's start, and a call in
between is answered by GLib's worker thread with that critical and no
answer at all. Forced by holding the bus's answer to `Hello` back, a call
laid into the window brings the critical in 300 of 300 runs; the mended
test calls the program only once it has announced itself by a signal, and
failed 0 of 900 runs where the old one failed 17 of 900, each with the
critical.

All runs are on atomos-build8 (64 processors, AMD EPYC 9V45), with
coverage-instrumented builds (`cargo llvm-cov show-env`) of the Text
Editor and its window test, six copies at once pinned to processors 0-3
with `taskset`, as the flake hunt ran them.

## 1. The cause, read in GLib's source

GLib 2.84.4 (Debian 13's `libglib2.0-0t64` 2.84.4-3~deb13u5),
`gio/gdbusconnection.c`:

- `check_unclosed` (line 714) fails with exactly this message when the
  connection's `FLAG_INITIALIZED` is not set, unless the caller passes
  `MAY_BE_UNINITIALIZED`. Three functions call it: `g_dbus_connection_flush_sync`,
  `g_dbus_connection_close_sync` and `g_dbus_connection_send_message_unlocked`.
- `initable_init` starts the worker thread, sends `Hello` with the
  start's own flag, and sets `FLAG_INITIALIZED` (line 3038) only after the
  main thread has read the answer.
- The worker dispatches every message it reads at once
  (`on_worker_message_received`). A method call for an object that is not
  registered -- none is before the start ends -- is answered by
  `distribute_method_call` with an error, and `org.freedesktop.DBus.Peer`
  by `handle_generic_unlocked`; both send it through
  `g_dbus_connection_send_message_unlocked` with
  `G_DBUS_SEND_MESSAGE_FLAGS_NONE`. Between the bus's answer to `Hello`
  and `FLAG_INITIALIZED`, that send fails the check: the critical, and the
  answer dropped, so that the caller waits out its timeout.
- GLib's `main` branch (`gio/gdbusconnection.c` as served by
  gitlab.gnome.org on 2026-12-22) is the same: `check_unclosed` with
  `MAY_BE_UNINITIALIZED`, and the replies of `distribute_method_call` sent
  without it.

No other path fits. The Text Editor makes no D-Bus connection of its own:
its one connection is `GApplication`'s, made by `g_bus_get_sync`, which
returns only after the start has ended. GTK 4.18.6's sources (`gtk/`,
`gdk/`) call neither `g_bus_get` nor `g_dbus_connection_new_for_address`,
the asynchronous starts; GLib flushes only connections it got started
(`gdesktopappinfo.c`, `gapplicationimpl-dbus.c`) and closes none of
another's. The flake hunt's preloaded stack (measurement 0154) shows
the same: the worker, `on_worker_message_received`, replying.

**Every other connection the workspace's programs make** was swept for
the brief's shape, a start abandoned at teardown. The programs make four:
`atomos-clocks/src/alarm_service.rs` by `g_bus_get_sync`, and three
asynchronous starts by gio-rs's `bus_get_future` --
`atomos-files/src/launcher.rs` (awaited before the bus is used),
`atomos-shell/src/application.rs` (awaited in a future of the main loop)
and `atomos-polkit-agent/src/program.rs`, whose system bus start `serve`
races against `SIGTERM` and drops where the signal wins. Every other
`bus_get_sync` and `for_address_sync` is in a test or in the desktop test
kit (`atomos-desktop-testkit`). None of the four can bring the critical:

- A dropped `bus_get_future` cancels its `GCancellable`. `GDBusConnection`
  takes `GAsyncInitable`'s default (`async_initable_iface_init`, line 3053:
  `initable_init` run on a thread), whose `Hello` is sent without the
  cancellable (line 3001); a cancel that comes while the address is
  reached or the authentication runs is not cached (line 3019): the worker
  is stopped, the stream let go, `FLAG_INITIALIZED` left unset, and
  nothing sent.
- `bus_get_async_initable_cb` (line 8094) only returns the error and drops
  its reference; `g_dbus_connection_dispose` (line 744) stops the worker;
  finalize purges signal subscriptions and filters, which a connection
  that never started cannot have (`g_dbus_connection_signal_subscribe` and
  `g_dbus_connection_add_filter` require the start to have ended).
- So no path of an abandoned or cancelled start reaches
  `g_dbus_connection_flush_sync`, `g_dbus_connection_close_sync` or
  `g_dbus_connection_send_message_unlocked`, the three callers of
  `check_unclosed`.

The test's call: `standalone` found the program's unique name by its
process (`ListNames`, then `GetConnectionUnixProcessID`) and at once asked
`org.gtk.Actions.List` of its first window. The bus answers both questions
from the moment it has answered `Hello`.

## 2. Forced

A relay between the program and the test's bus passes the
authentication's lines, holds back the bus's first message after `BEGIN`
-- the answer to `Hello` -- and passes every later one ahead of it: the
bus lists the program, the program does not know its name yet, and stays
so until the test releases the answer. GLib waits 25 s for that answer, so
the window is held for well under that.

- **GLib alone** (a `Gio.Application` in Python, a private `dbus-daemon`,
  on the development host): a call at once gives the critical and the
  caller's `Timeout was reached`; a caller that waits for the
  application's `org.gtk.Actions.Changed` first is answered, and the
  application says nothing.
- **The Text Editor:** the test `a_process_is_called_only_once_its_connection_has_started`
  with a one-second `org.gtk.Actions.List` laid into the held window failed
  300 of 300 runs, each with the program's critical and one call counted
  ahead of the answer to `Hello`. Held a whole answer's bound instead, the
  program's `Hello` timed out, `GApplication` went on without a bus, and
  its window never came on it (2 of 2).

## 3. The mend

The program is called only once it has said it is there: by a signal of
its own after `Hello`, which GLib sends only on a connection whose start
has ended. `GApplication` exports its actions on its connection as it
registers and sends `org.gtk.Actions.Changed` as the program adds its
actions at `startup`; any connection that subscribes hears it -- no bus
monitor and no bus statistics, the two signs M0.105 named to be measured,
are needed. The test subscribes before it starts the program, makes sure
the bus has its match (an answer to a call sent after it), and takes the
first announcer the bus says is the program's process.
`a_process_is_called_only_once_its_connection_has_started` holds the
window open, looks once inside it, then releases it: the program announces
itself, shows its window, quits when asked, no call reached it before its
`Hello`'s answer was released, and its errors are empty -- which covers the
rest of its start, where a call would bring the critical. The relay holds
only the bus's first message, and refuses to prove anything where that is
not a method's answer. CONTRIBUTING §5d rule 44 says it for
every GLib program a test starts.

Not chosen: a well-known name the standalone process takes once it is up
(M0.105's other option) -- a change of the product for a test's sake, and a
standalone process owns no name by design; GLib patched -- the defect is
GLib's, but no atomos program calls a unique name it has only found on the
bus, so nothing in the product meets it.

## 4. Counts

| test | build | runs | failed |
| --- | --- | --- | --- |
| `a_standalone_process_keeps_no_session`, develop's | coverage | 900 | 17, each with the critical |
| `a_standalone_process_keeps_no_session`, mended | coverage | 900 | 0 |
| `a_process_is_called_only_once_its_connection_has_started` | coverage | 900 | 0 |
| the same, a call laid into the window | coverage | 300 | 300, each with the critical |

The old and the mended test ran in alternating blocks of 50 and 100
under the same load; 300 runs of each mended test were made again after
the review's changes (the relay's first-message check, its shallow
directory, the wait in two steps). A further 300 runs of the mended
standalone test, in the binary with the call laid in, failed none.
