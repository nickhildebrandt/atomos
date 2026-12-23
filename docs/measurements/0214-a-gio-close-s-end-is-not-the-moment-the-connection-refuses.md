# 0214 -- A GIO close's end is not the moment the connection refuses to send

**Date:** 2026-12-23
**Question:** `atomos-shell-interface`'s serving test
`a_list_dropped_is_served_no_more` failed once under coverage, in the
dmabuf lane's stage 2 of 2026-12-22, with "a closed connection sends
nothing": after `close_future()` on a connection had returned, the
provider's `Served::set` still emitted `ItemsChanged` without an error. It
passed 20 runs of 20 alone. Can a client hear a list after its connection's
close, a defect of the serving code; or does the test ask GIO for an order
GIO does not give?
**Answer:** **The test asked too much of GIO; no client hears the list.**
- GIO returns a close when its worker thread has closed the stream. It marks
  the connection closed, the one flag a send checks, when that worker's
  read fails (or one of its writes). These are two events of the worker's
  thread, and nothing orders them.
- With a read provoked in flight as the close begins and `closed` not
  awaited, the close returned before the mark in 367 of 20,000 rounds --
  `scratch_close_order`'s 82 and 180 of 10,000, and
  `scratch_close_listener`'s 0 and 105 of 10,000 -- and `set` then
  succeeded each time: the red, reproduced. (With `closed` awaited it
  returned early in 118 more of 10,000, 485 of all 30,000 provoked rounds.)
- Waiting for GIO's `closed` signal, which GIO emits after the mark, after
  the close's return: `set` was refused in all 10,000 rounds, the 118 among
  them where the close had returned before the mark. The refusal's kind,
  `G_IO_ERROR_CLOSED`, is read in the source; the test holds it.
- A signal taken in that window never reaches the bus: a listener on the
  bus heard none of the 105 such signals of one run, and the source says
  why (section 1). So the serving code needs no change. Its documentation
  now says what `Ok` and an error mean at a close.

## 1. The order, read in GLib's source

GLib 2.84.4 (Debian's `libglib2.0-0t64` 2.84.4-3~deb13u5, the build
machines' and the images'), `gio/gdbusconnection.c` and
`gio/gdbusprivate.c` of the tag 2.84.4, as served by gitlab.gnome.org on
2026-12-23. Debian's 54 patches of that version (`debian/patches/series`,
read on sources.debian.org the same day) touch GDBus's authentication,
introspection and message parsing, but none of these two files, `gtask.c`
or `gsocketconnection.c`.
- `g_dbus_connection_close` hands a task to `_g_dbus_worker_close`
  (gdbusprivate.c:1732). That cancels the worker's cancellable, so its
  pending read fails, and schedules the close on the worker's thread.
- On that thread, `continue_writing` (gdbusprivate.c:1448) starts
  `g_io_stream_close_async` ahead of any message queued to send, where the
  input stream has no read pending (1466). Reads of a socket go through
  `_g_socket_read_with_control_messages`, which never marks the stream
  pending, so the close does not wait for the read. Its callback,
  `iostream_close_cb` (gdbusprivate.c:1379), returns the caller's task (so
  `close_finish` succeeds) and discards every message still queued to send.
- `FLAG_CLOSED` is set in one place only, in `on_worker_closed`
  (gdbusconnection.c:2778, the flag at 2805), which the worker calls when a
  read fails (`_g_dbus_worker_do_read_cb`, gdbusprivate.c:687; also 642,
  715, 737 and 768 on an end of file or a message it cannot parse) or a
  write fails (`write_message_cb`, 1358). After a close, it is the read that
  fails: GLib's own comment at gdbusprivate.c:831 says "only failing a read
  causes us to signal 'closed'".
- `g_dbus_connection_emit_signal` sends through
  `g_dbus_connection_send_message_unlocked`. That refuses with
  `G_IO_ERROR_CLOSED` only where `check_unclosed` (gdbusconnection.c:714)
  finds `FLAG_CLOSED`. Otherwise it queues the message and succeeds.
- Both callbacks are completed through idle sources of the same priority
  on the worker's thread. Their order is the order in which they were
  attached. The read's is attached first when the read waits on the socket
  as the close begins. It is attached second when the worker is reading a
  message of this connection at that moment, and then starts its next read
  after the close was scheduled. A connection to a message bus receives
  `NameAcquired` right after `Hello`, so a close soon after the connection
  is made can find the worker reading. The return of the close task wakes
  the caller's main context at once. The read's callback needs another
  iteration of the worker's loop.
- What a send hands the worker in that window never reaches the bus. Queued
  before `iostream_close_cb` runs, it is discarded there. Queued after it,
  it is written to a socket already closed; the write fails, and the worker
  reports the connection closed by its peer (1358). Where that comes before
  the read's failure, `closed` says `remote_peer_vanished` true, and a
  connection with `exit-on-close` set, as a process's shared bus connection
  is, raises `SIGTERM` (`g_dbus_connection_real_closed`,
  gdbusconnection.c:929-934). That is GIO's way with a send on a connection
  its own process closed, not a path of the serving code: a provider closes
  no connection it serves on.
- `schedule_closed_unlocked` (gdbusconnection.c:1516) emits `closed` in the
  connection's construction context, from an idle source it attaches only
  after `FLAG_CLOSED` is set. So a `closed` heard means a refused send. That
  is what GIO's documentation of `g_dbus_connection_close` promises: "Once
  the connection is closed, operations such as sending a message will
  return with the error G_IO_ERROR_CLOSED", and "When connection has been
  closed, the GDBusConnection::closed signal is emitted".

## 2. The runs

**The input.** A scratch test in `crates/atomos-shell-interface/tests/serving.rs`,
added to the harness's list as `scratch_close_order` and removed again. For
each of four variants it ran 5,000 rounds in one process, on the harness's
private bus (`dbus-daemon` 1.16.6-0+deb13u1). Each round:
- opened a connection, served a list on it and connected to its `closed`;
- where the read is provoked, had a second connection send it four unicast
  signals of a 64 KiB string, then flush;
- awaited `close_future()`, and counted `is_closed()` false at that moment;
- where `closed` is waited for, iterated the main context until it came;
- counted `set` of a new list answering `Ok`, then dropped the list and
  drained the main context.

A second scratch test, `scratch_close_listener`, ran 5,000 rounds of the
provoked variant without waiting for `closed`, with a third connection
subscribed to every `ItemsChanged` at the path. After the rounds it waited
500 ms, made a round trip to the bus (`GetId`) and drained the main
context; then a list served on an open connection sent one change, and the
test waited until the listener had heard it, the run's positive control.

Both functions are printed as they ran, wrapped for the page. They stood
in `tests/serving.rs`, whose `connection()`, `until`, `items()`, `PATH` and
imports they use, with `std::sync::{Arc, OnceLock}`. In place of
`let runs = 5000;` the first read `SCRATCH_RUNS` with a default; the
harness does not pass that variable on to its tests' process, so the
default applied: 300 in its first two runs, then 5,000.

```rust
fn scratch_close_order() {
    let client = connection();
    let runs = 5000;
    for provoke in [false, true] {
        for wait_closed in [false, true] {
            let (mut sent_after_close, mut flag_unset_at_return) = (0, 0);
            for _ in 0..runs {
                let closing = connection();
                let served = Served::on(&closing, PATH, Interface::DateMenu).expect("served");
                let vanished = Arc::new(OnceLock::new());
                closing.connect_closed({
                    let vanished = Arc::clone(&vanished);
                    move |_, v, _| { let _ = vanished.set(v); }
                });
                if provoke {
                    let big = "x".repeat(65_536);
                    for _ in 0..4 {
                        client.emit_signal(closing.unique_name().as_deref(), "/p",
                            "org.test.P", "S", Some(&(big.as_str(),).to_variant()))
                            .expect("emitted");
                    }
                    client.flush_sync(gio::Cancellable::NONE).expect("flushed");
                }
                glib::MainContext::default().block_on(closing.close_future()).expect("closed");
                if !closing.is_closed() { flag_unset_at_return += 1; }
                if wait_closed { until("closed", || vanished.get().is_some()); }
                if served.set(items()).is_ok() { sent_after_close += 1; }
                drop(served);
                let context = glib::MainContext::default();
                while context.iteration(false) {}
            }
            eprintln!("SCRATCH provoke={provoke} wait_closed={wait_closed} runs={runs} \
                is_closed_false_at_close_return={flag_unset_at_return} \
                set_ok_after_close={sent_after_close}");
        }
    }
}

fn scratch_close_listener() {
    let client = connection();
    let listener = connection();
    let heard = Rc::new(std::cell::Cell::new(0_u32));
    let _subscription = listener.subscribe_to_signal(None, Some(DATE_MENU),
        Some(ITEMS_CHANGED), Some(PATH), None, gio::DBusSignalFlags::NONE, {
            let heard = Rc::clone(&heard);
            move |_| heard.set(heard.get() + 1)
        });
    let _ = listener.call_sync(Some("org.freedesktop.DBus"), "/org/freedesktop/DBus",
        "org.freedesktop.DBus", "GetId", None, None, gio::DBusCallFlags::NONE, 2000,
        gio::Cancellable::NONE).expect("round trip");
    let (mut window, mut taken) = (0, 0);
    for _ in 0..5000 {
        let closing = connection();
        let served = Served::on(&closing, PATH, Interface::DateMenu).expect("served");
        let big = "x".repeat(65_536);
        for _ in 0..4 {
            client.emit_signal(closing.unique_name().as_deref(), "/p",
                "org.test.P", "S", Some(&(big.as_str(),).to_variant()))
                .expect("emitted");
        }
        client.flush_sync(gio::Cancellable::NONE).expect("flushed");
        glib::MainContext::default().block_on(closing.close_future()).expect("closed");
        if !closing.is_closed() { window += 1; }
        if served.set(items()).is_ok() { taken += 1; }
        drop(served);
        let context = glib::MainContext::default();
        while context.iteration(false) {}
    }
    std::thread::sleep(Duration::from_millis(500));
    let _ = listener.call_sync(Some("org.freedesktop.DBus"), "/org/freedesktop/DBus",
        "org.freedesktop.DBus", "GetId", None, None, gio::DBusCallFlags::NONE, 2000,
        gio::Cancellable::NONE).expect("round trip");
    let context = glib::MainContext::default();
    while context.iteration(false) {}
    // The listener hears a signal that does reach the bus: one sent open.
    let open = connection();
    let served = Served::on(&open, PATH, Interface::DateMenu).expect("served");
    served.set(items()).expect("sent");
    until("the open connection's signal heard", || heard.get() > 0);
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    eprintln!("SCRATCH2 rounds=5000 window={window} set_ok_after_close={taken} \
        heard_including_one_open={} loadavg={}", heard.get(), load.trim());
}
```

**The hardware.** atomos-build and atomos-build12, each 64 processors (AMD
EPYC 9V45), kernel 6.12.122+deb13-cloud-amd64, 125 and 251 GiB of memory,
local NVMe scratch (no storage is in the path: the bus and the test talk
over Unix sockets). Both were shared with other gates. Their load averages
(1, 5 and 15 minutes) were read after the `scratch_close_order` runs over
ssh: atomos-build 67.5, 53.8 and 80.2, atomos-build12 79.9, 57.1 and 64.1.
`scratch_close_listener` printed its own at its end.

**The command line**, from the worktree, once for each machine:

```
VM_HOST=<machine> ~/tcc/atomos-coordination/vm-run.sh <worktree> -- \
  cargo test -p atomos-shell-interface --test serving -- \
  --exact scratch_close_order --nocapture
```

and the same with `scratch_close_listener`.

**The raw numbers**, of 5,000 rounds each:

| Read provoked | `closed` awaited | Machine | `is_closed()` false at the close's return | `set` answered `Ok` |
|---|---|---|---|---|
| no | no | atomos-build | 0 | 0 |
| no | yes | atomos-build | 0 | 0 |
| yes | no | atomos-build | 82 | 82 |
| yes | yes | atomos-build | 75 | 0 |
| no | no | atomos-build12 | 0 | 0 |
| no | yes | atomos-build12 | 0 | 0 |
| yes | no | atomos-build12 | 180 | 180 |
| yes | yes | atomos-build12 | 43 | 0 |

An earlier run of 300 rounds a variant on atomos-build12 gave 2 and 2 with
the read provoked and `closed` not awaited, and 7 and 0 with it awaited;
its other counts, and every count of a run of 300 rounds a variant on
atomos-build, were 0.

`scratch_close_listener`, 5,000 rounds each:

| Machine | Load averages at its end | Close returned before the mark | `set` answered `Ok` | Signals the listener heard |
|---|---|---|---|---|
| atomos-build | 11.7, 44.2, 73.2 | 0 | 0 | 1, the open connection's |
| atomos-build12 | 85.3, 74.0, 69.7 | 105 | 105 | 1, the open connection's |

## 3. The conclusion

- A test that needs a GIO connection to refuse a send waits for its
  `closed` signal. The close's return is not that moment.
- With no read provoked the window was never seen in 20,000 rounds. It
  needs the worker reading this connection's message as the close begins,
  and comes more often on a busier machine: 0 of 5,000 provoked rounds at a
  load of 12, 105 of 5,000 at 85. That is consistent with one failure under
  coverage, beside other gates, and 20 passes of 20 alone; the red itself
  was not reproduced under coverage.
- None of the 105 signals sent in the window reached the listener, which
  heard the open connection's: no client hears a list after its
  connection's close.
- The serving test now waits for `closed`, holds that the close was the
  test's own (`remote_peer_vanished` false), and holds the refusal's kind
  (`G_IO_ERROR_CLOSED`) (M0.210).
- The same holds for `close_sync`: it waits for the same task.
- GIO's documentation is accurate but easy to misread: "Once the connection
  is closed" means the `closed` property, not the close's completion. It
  could say that the two differ.
