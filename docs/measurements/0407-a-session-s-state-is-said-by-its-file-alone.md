# 0407 -- A session's State is said by its file alone

**Date:** 2026-12-25
**Question:** Does logind send a signal when a session's `State` changes
(`opening`, `online`, `active`, `closing`; org.freedesktop.login1(5))? The
answer decides how the relay for the USB admission service learns that
the seat's active session has finished opening (roadmap M4.176, decision
0310, "The latch"). Until this block, `atomos-hotplug` asked logind again
every two seconds while that session was `opening`. If a signal names
`State`, the ask goes. If none does, it stays as a row of `ci/polls.tsv`
that cites logind's source -- unless some other event says the change.
**Answer:** **No signal names `State`; logind's file of the session
does.**

- *The source, systemd 257.13 and 263* (`src/login/`): no
  `session_send_changed` names `State`. 257.13 sends `Active` in
  `logind-seat.c:247,253`, and `IdleHint`, `LockedHint`, `Type`, `Class`,
  `Display` and `TTY` in `logind-session.c:1168-1253`. 263 sends the same
  set in `logind-seat.c:259,525` and `logind-session.c:1237-1322`.
- *Where logind does write the state:* `session_save`
  (257.13 `logind-session.c:278`, 263 `:339`) writes `STATE=` (`:307`,
  `:368`) into `/run/systemd/sessions/<id>`. It writes a temporary file
  and renames it over the old one. That rename is what
  `sd_login_monitor` watches.
- *In the QEMU world:* while a session of `ada`'s opened, was locked and
  closed, a monitor of every logind signal on a session's object heard
  that session's `Lock` and logind's `SessionRemoved`, and no signal
  naming `State`.

**Consequence:** the two-second ask is gone, and so is its row. The relay
watches `/run/systemd/sessions` with inotify (`IN_MOVED_TO`, `IN_CREATE`,
`IN_DELETE`). At each change it asks logind again for the seat's active
session and that session's state, so the end of `opening` is heard as an
event. The relay's unit binds that directory read-only into its own
`/run`, beside the system bus socket. This is the brief's rule "no
polling where an event exists", chosen over both of the brief's options
(a signal, or a polls row): there is no signal, but there is an event.

## Setup

- **The image:** the desktop machine of the QEMU claim
  `admitted::at_a_locked_desktop_a_new_usb_device_gets_no_driver_and_its_confined_service_fails_closed`
  (crates/atomos-cli/tests/qemu/admitted.rs), built from this block's
  tree on base `fef835938424a699539281104b997efe1f511873`. Debian 13's
  systemd 257.13, its kernel, in QEMU through `vm-qemu.sh`: run
  `atomos-admissionrelay-qemu-20261226T010759-3213138` on atomos-build10
  (2026-12-26), and first `atomos-admissionrelay-qemu-20261225T221634-3488858`
  on atomos-build8.
- **The session:** opened by a transient unit of the system manager,
  `systemd-run --wait --pipe --quiet --uid=ada -p PAMName=atomos-desktop
  -E XDG_SESSION_CLASS=user`, so `pam_systemd` registers it as it does
  the desktop's own session. The class is `user` because logind locks no
  `background` session ("Session does not support lock screen", measured
  in an earlier run). The unit lists `/run/systemd/sessions`, says the
  session's id, runs `loginctl lock-session "$XDG_SESSION_ID"` as `ada`,
  and ends, which closes the session.
- **The monitor:** `busctl monitor --system`, a transient unit of its own
  whose lines are the journal's, matching signals from
  `org.freedesktop.login1` under the path namespace
  `/org/freedesktop/login1/session`, plus its `SessionRemoved`. It
  started before the session -- its line `Monitoring bus message stream`
  waited for -- and was stopped once the `SessionRemoved` naming the
  session's id came (amended 2026-12-26, the review's finding 5: the
  waits are the journal's, bounded by the test kit's `Timeout::Answer`,
  no loop in the machine's shell; and the test's own logins end sessions
  too, so the session's end is told apart by its id). The counts: the
  session's `SessionRemoved`, lines `Member=Lock`, lines `Type=signal`,
  and `STRING "State"` (a property name in a `PropertiesChanged`).
- **Earlier attempts, not counted:** `runuser -l ada` opened no logind
  session at all (no signal, no `SessionRemoved`, `loginctl` refused).
  The unit of class `background` opened one but could not be locked.

## Results

| what | count |
|---|---|
| entries in `/run/systemd/sessions` while the session was open | 12 |
| the session's `SessionRemoved` heard | 1 |
| `Lock` signals heard | 1 |
| signals heard in all (the session's `Lock`, and the `SessionRemoved` of it and of the test's own logins) | 5 |
| signals naming `State` | 0 |

The first run of 2026-12-25 (the monitor in the machine's shell, stopped
at the first `SessionRemoved`) read 12, 1, -, 2, 0. The claim asserts at
least 2 files, exactly one `SessionRemoved` of the session, at least one
`Lock` and no `State`, in every run of the QEMU claim.

## Evidence

`~/tcc/offload-logs/evidence/admissionrelay-fix1-qemu11-green.log` (the
run above, 2026-12-26, its `MEASURED 0407` lines);
`admissionrelay-qemu8-0407-20261225.log` (the first run);
`admissionrelay-qemu5-20261225.log` and `admissionrelay-qemu6-20261225.log`
(the two earlier attempts).
