# 0138 -- Alarms ring in a service of the person's, and the machine wakes by a broker

**Date:** 2026-12-20 · **Status:** amended 2026-12-26 by 0399 (the alarm's
sound); accepted (the owner, 2026-12-20, by
voice: alarms and timers ring with Clocks closed, through a tiny per-user
service, D-Bus activated, and the machine wakes from suspend through a
narrow system broker that alone holds `CAP_WAKE_ALARM`, fitting the
standby rules; stopwatches and their laps survive a restart, Q9; the
design is the block's) · **Amends:** [0110](0110-the-clocks-clock-is-the-kernel-s-timers.md),
whose alarms rang on the app's minute tick · **Paragraphs:** §3, §5, §12,
§12b · roadmap M12.20, M12.34, M12.35 · Q-540 · **Amended by:**
[0399](0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md) (the alarm's sound);
the block uiportinterfaces, 2027-01-01 (the files and the interface off GLib)

> **Amended 2027-01-01** by the block uiportinterfaces (roadmap M22.537,
> [decision 0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)'s
> phase P1; for the coordinator's acceptance). The two files leave
> `GVariant`: each is one CBOR data item in RFC 8949's deterministic form,
> written and read by `atomos-cbor` (decision 0322) -- `stopwatches` an
> array of records, `alarms` a map of the alarms' and the timers' lists --
> each record a map of its keys to a text, an integer or an array of
> integers. The form is open to keys added later: a key the reader does
> not know, in a record or beside the two lists, is passed over, not
> refused, so that an alarm's later inputs (its anchor, whether it was set
> on a clock known to be set) ride in its record as keys of their own.
> A file is read under one bound, `files::ADMISSION` (its size,
> four levels, no tag, no float, the deterministic form), and one outside
> it, or not of its file's shape, is refused whole, said, and written anew
> at the next change; written whole, mode 0600, by `replacement`. No file
> of the `GVariant` form is read: there is no compatibility before 1.0.
> The interface `de.ts13.atomos.Clocks.Alarms` keeps its names, signatures
> and meaning, described once and spoken by `atomos-dbus` (decision 0150):
> its `Introspect`, `Properties` and `Peer` answered from that one
> description; GDBus only carries the bytes in the two GLib programs until
> they leave GLib. `atomos-clocks-interface` links neither GLib nor GIO.
> Where this decision says `GVariant` of the files or the records, read
> CBOR for a file and the D-Bus value `aa{sv}` for the interface.

> **Amended 2026-12-26** by
> [decision 0399](0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md)
> (the owner, 2026-12-26 22:40 and 22:50, D-20261226-2240 and -2250:
> atomos Media in GStreamer's place). The alarm service plays its sound
> through atomos Media's short sounds, `atomos_media::sounds`: atomos's
> own sound held in memory as PCM and played by its role, `alarm`, to the
> sound server through `atomos-pipewire`'s stream client, with no codec
> and no worker (the brief 04-soundevents); looped until stopped, once
> for a timer's end, started only when something rings. The service links
> no GStreamer: the GStreamer of "What it is" and "Ringing" in section 1,
> and the plugins of "What it costs" (base: `ogg`, `vorbis`, `gio`,
> `audioconvert`, `audioresample`; `autoaudiosink`), go. GLib and GIO are
> the study glibexit's. The port onto the engine (the brief
> uiportclocksalarms) deletes the GStreamer code in the same block.

## Context

GNOME Clocks rings an alarm only while its process runs: upstream keeps the
app running hidden once its window closes, and asks the background portal
to start it again at login (`--gapplication-service`). Nothing wakes a
machine that sleeps, so an alarm set for the morning on a laptop whose lid
was closed at night does not ring (upstream issues #1, #100, #161, #177,
#293; the porting record's D31). Its timers and its stopwatch are not kept
across a restart (D22, D26).

Three things have to be true at once:

- something rings at the alarm's time while no window of Clocks is open,
  with a sound and a notification that can stop or snooze it;
- a machine that sleeps is woken for it, and only a process with
  `CAP_WAKE_ALARM` can ask the kernel for that (`timerfd_create(2)` on
  `CLOCK_REALTIME_ALARM` or `CLOCK_BOOTTIME_ALARM`); a person's session holds
  no capability, and giving it one would let every program of the session
  wake the machine;
- the clock may be set, the zone may change, and daylight saving time
  begins and ends, before and while the machine sleeps.

## Decision

**Three processes, each with one job: the app is the interface; a service
of the person's owns the alarms and timers and rings them; a system broker
holds the one capability and nothing else.**

### 1. The alarm service: `atomos-clocks-alarms`, one per person

- **What it is.** A `gio::Application` with `G_APPLICATION_IS_SERVICE`,
  named `de.ts13.atomos.Clocks.Alarms` on the session bus, started by D-Bus
  activation (`/usr/share/dbus-1/services/de.ts13.atomos.Clocks.Alarms.service`,
  `SystemdService=atomos-clocks-alarms.service`) and with the session, as a
  user unit in `session.slice` (R22.46). It links GLib, GIO and GStreamer,
  and no GTK. It holds itself (`hold`) while an alarm is on or a timer runs,
  and exits ten seconds after the last is off and the last call answered:
  a session with nothing set pays one start at login.
- **What it owns.** Every alarm and every timer of the person, in one file,
  `$XDG_STATE_HOME/atomos-clocks/alarms`: a `GVariant` of the type
  `(aa{sv}aa{sv})` in normal form, the records of the porting record's §2.4
  read by the model's one reader (`atomos_clocks_model::record`), written
  beside its place and renamed over it, readable by the person alone. A
  record that does not read is left out and said to the journal; the rest
  are kept. A file not in its type's normal form is refused whole, said,
  and written anew at the next change. A file that is there but cannot be
  read (`EACCES`, `EIO`) stops the start: the service ends failed rather
  than write an empty schedule over it, and Clocks, likewise, keeps no
  stopwatches over a file of theirs it cannot read. An alarm's record keeps its state
  (`ready`, `ringing`, `snoozing`, `missed`), so that the service, started
  again, and Clocks, reading it, see an alarm ringing as one. Started, the
  service first rings or misses what came while it did not run, by the
  instants kept; then sets every alarm still waiting for its wall-clock
  time in the zone and on the clock of now, which may have changed
  meanwhile; and shows an alarm the file says rings -- the service ended
  while it rang -- again with its Stop and Snooze, and rings it. Clocks
  that fire and cannot be read (the boot's identity unread for want of a
  descriptor, say) are read again five seconds later and caught up with
  the same way, rather than wait for the next command. The bell rings for
  the alarm that rings with a sound, the last to begin; an alarm whose
  sound is silence never takes it from another, or from a timer that
  ends. A running timer is
  kept with its deadline on both clocks (below), so that it outlives a
  restart of the service or of the machine (D26). The settings' `alarms` and
  `timers` keys go: one writer, one place.
- **Its interface**, `de.ts13.atomos.Clocks.Alarms` at
  `/de/ts13/atomos/Clocks/Alarms`, through GDBus (R14.1, its introspection a
  `const` a test holds to the method enum): `Get` returns every alarm and
  timer, `Changed` says them all again after any change, whole -- a few
  records, never a delta a late subscriber could misread; the commands
  are `SetAlarm`, `RemoveAlarm`, `SetAlarmActive`, `StopAlarm`,
  `SnoozeAlarm`, `SetTimer`, `RemoveTimer`, `StartTimer`, `PauseTimer` and
  `ResetTimer`, each by the item's identifier. The app shows what `Changed`
  says and keeps no copy of its own. A refusal is a D-Bus error of the
  interface's own names (`de.ts13.atomos.Clocks.Alarms.Error.Unknown`,
  `NotRinging`, `Full`, `Malformed`, `Failed`); only a ringing alarm is
  stopped or snoozed, so a button pressed as the ringing ended moves no
  ring time. The interface, the records' `GVariant`
  form and the files' form are one library both programs depend on,
  `atomos-clocks-interface`, as neither may depend on the other's library
  (CONTRIBUTING §5d rule 4).
- **Who may call it**: any process of the person's session, which the
  session bus already restricts to the person. Its methods are not
  privileged (R22.35): setting an alarm grants nothing the person cannot do
  in Clocks, and a check by unit would refuse every app while apps are
  started in transient scopes.
- **Its clocks**, as decision 0110's: one `timerfd` on `CLOCK_REALTIME`,
  absolute, with `TFD_TIMER_CANCEL_ON_SET`, set to the next instant an
  alarm changes state -- it rings, or its ringing ends as missed; one on
  `CLOCK_BOOTTIME`, set to the next timer's end, which counts sleep; the
  zone by a file monitor on `/etc/localtime`. What follows a reading of the
  clocks is the model's ([`atomos_clocks_model::schedule`]): it is a pure
  function of the alarms, the timers and the time, tested across daylight
  saving time, zone changes and a clock set back and forth.
- **Ringing.** An alarm rings with its sound, looped, until it is stopped,
  snoozed or missed; a timer's end plays its sound once. The sound is
  played through GStreamer (`giostreamsrc`, the sound's bytes from the
  Clocks' GResource, `oggdemux`, `vorbisdec`, `autoaudiosink`), started only
  when something rings. The notification is a `GNotification` of urgent
  priority with **Stop** and **Snooze** buttons, which are the service's own
  actions: they reach it whether Clocks is open or not. Clocks open shows
  the ringing page as before, its buttons the service's methods; there is
  one bell in a session, the service's. Where several alarms ring, the bell
  rings the sound of the last to begin, and that of another still ringing
  once it is stopped; a timer's end rings once where no alarm rings. The
  service is held while a sound plays, so that it does not exit mid-sound.
  Its notifications' texts are the Clocks' own messages in their domain,
  but untranslated for now (Q-540 (d)).

### 2. The wake: asked for by the service, set by the broker

- The service asks for **one instant on the boot clock**, the earliest of
  its alarms' ring times and its running timers' ends (Q-540 (b)), less a
  lead that covers the resume, 30 seconds -- or the instant itself where
  the lead has begun ([measurement 0127](../measurements/0127-the-wake-s-latency.md)).
  An alarm's ring time is a wall-clock instant: it is turned into the boot
  clock at the moment of asking, and asked again whenever the clock is set
  (`ECANCELED`) or anything changes.
- **The broker, `atomos-wake`**, socket-activated (`atomos-wake.socket`,
  `SOCK_SEQPACKET` at `/run/atomos-wake/socket`), its service a user of the
  moment (`DynamicUser=yes`) whose one capability is `CAP_WAKE_ALARM`,
  ambient and bounding, with no network and the whole hardening baseline.
  It keeps **one `CLOCK_BOOTTIME_ALARM` timer per person**, set absolute to
  the instant asked for; the kernel programs the real-time clock with the
  earliest of them when the machine suspends (`alarmtimer`), and nothing
  else of the broker's is involved in the wake.
- **The protocol** is one message of eight bytes, a little-endian `u64`:
  nanoseconds of `CLOCK_BOOTTIME` to wake at, or zero to wake for nothing;
  the answer is one byte. A wake is held for as long as the connection is:
  the service connects when it first needs a wake and keeps the connection
  while it runs, asking for none by zero -- so that a burst of changes is
  no burst of connections against the broker's bound -- and sends at most
  one message a second, the latest wake wanted; a service that ends, a
  person who logs out and a broker that restarts leave no wake behind. Its reader is a `read` with a fuzz
  target. The service writes the eight bytes by a copy of its own, held to
  the same vectors as the broker's writer: a program's library is no
  other program's dependency (CONTRIBUTING §5d rule 4), and the format is
  this paragraph's. *Amended 2026-12-25 (block interfacecrates, roadmap
  M3.262; archreview-r3 R3-7, the coordinator's structure under Q-339):*
  the broker and the service write and read the eight bytes and the answer
  by one definition, `atomos-wake-interface`, which both depend on, with
  the socket's place and the one unit the broker answers; the copy is
  gone. The reason the copy gave -- a program's library is no other
  program's dependency -- holds, and is met by the interface crate, which
  is neither program's library; the licence boundary it also cited (§11)
  never forbade it, as a GPL crate links atomos's Apache crates. A broker that ends the connection -- restarted, or
  refusing a service that asks too often -- is asked again five seconds
  later, for the wake wanted then, a dozen times a minute at most, within
  its own bound. A broker that cannot be reached is tried again five
  seconds later, the wait doubling with each try that fails up to 320
  seconds, while a wake is wanted: a broker restarting is reached within
  seconds, and a machine without one is said to the journal once, is not
  woken every few seconds to look, and its alarms ring while it is awake.
- **Its bounds**: an instant at most eight days ahead (a weekly alarm
  across a change of daylight saving time is seven days and an hour; a
  timer at most 99:59:59) and not in the past, measured on the boot clock,
  which no setting of the wall clock moves; one connection per person, a
  second one replacing the first; at most 60 messages a minute on a
  connection; a message of any other length refused and the connection
  closed.
- **Who may ask** (R22.35), at the connection, before a byte is read: the
  peer's pidfd from the kernel (`SO_PEERPIDFD`), never its number alone;
  its uid (`SO_PEERCRED`); a person logind says is logged in
  (`/run/systemd/users/<uid>`); its cgroup exactly the unit
  `atomos-clocks-alarms.service` in `session.slice` of that person's own
  service manager; and the pidfd still alive after all of that, so that a
  process that exited and a number given to another were never what was
  judged. systemd refuses a transient unit under the name of a unit that
  has a fragment, so no `systemd-run` takes the service's place; a process
  of the person's that joins the running service's group passes all the
  same (What it costs).
- **As built** (refined with the broker, 2026-12-20): the socket is
  `Accept=no` and comes as the service's standard input
  (`StandardInput=socket`), so no descriptor number is taken on trust; one
  process serves every person, waiting in `poll(2)` on the socket, the
  connections and the timers, and never waking idle; in a round, the
  timers that expired are taken before the requests read, so that a wake
  asked anew as the old one expires -- the service's ask on resume -- is
  held. The answer is `0` held, `1` past, `2` beyond the eight days, `3`
  too often, `4` malformed, `5` unset (the kernel would not arm the
  timer, and nothing is held); the timer is armed before `0` is answered.
  A request refused as past or too far changes nothing held, while too
  often and malformed end the connection and its wake. Answers are sent
  without waiting, on connections with the least send buffer: a client
  that does not read its answers is ended, rather than stop the one
  process that serves every person. A person may also
  connect at most 60 times a minute -- counted before the check, so that
  a flood costs no file read -- and the broker holds at most 256
  connections. The process is named by the pidfd's `Pid:` in
  `/proc/self/fdinfo`; it is still there when the pidfd is not readable
  (`poll` with no wait), as a user of the moment may not signal another
  user's process. Of logind's record only `STATE=` is read, as
  `sd_uid_get_state` reads it: `online` and `active` are logged in;
  `lingering`, `closing`, `offline` and no record are not. A socket hung up
  ends the broker, for systemd to start again. Its unit leaves out the
  baseline's `ProtectClock=yes`, which takes `CAP_WAKE_ALARM` from the
  bounding set (measurement 0127, run 2); the clocks stay closed to it all
  the same, their system calls outside `@system-service` and the real-time
  clock's device under `DevicePolicy=closed`. A socket-started service's
  output goes to the journal, not to its socket.

### 3. Standby (SP-18, DQ-6)

An alarm's wake is an ordinary resume: the lock screen first (R22.48),
then the service's timer fires and it rings. The broker holds no
inhibitor and decides nothing about sleep. The power-off after an hour of
standby that DQ-6 proposes would end a suspended machine's `alarmtimer`
timers with it; keeping the next alarm across that power-off is the
question Q-540 asks.

### 4. Stopwatches, in the app

Stopwatches stay in the app: they ring nothing. Several, each with a name,
kept with their laps in `$XDG_STATE_HOME/atomos-clocks/stopwatches`
(`aa{sv}` in `GVariant`'s normal form, the model's records again, 100
stopwatches at most), written half a second after the changes settle --
a burst of laps is one write -- and once more as the app ends. A file that
does not read is said to the journal and left as it is until the
stopwatches change; without the boot's identity nothing is kept.
A running stopwatch is kept with the moment it started on both clocks --
the boot's identity (`/proc/sys/kernel/random/boot_id`) and the time since
boot, and the wall clock's instant -- and counted on: within the same
boot by the boot clock, which no setting of the time moves; across a
restart of the machine by the wall clock, the only one left, never below
what it had counted. Laps are exported as tab-separated values in the
locale's format to the clipboard, and as RFC 4180 CSV with a `.` decimal
mark to a file.

## The alternatives

- **The app running hidden**, as upstream (`--gapplication-service` and the
  background portal): a GTK process of 150 MiB held all day for a sound at
  seven, and still no wake.
- **A systemd user timer per alarm** (`OnCalendar=`, `WakeSystem=`):
  `WakeSystem=` needs `CAP_WAKE_ALARM` in the person's manager, which is
  what is to be avoided; and the timer could neither snooze nor say it rang.
- **The broker on the system bus**, through libdbus (decision 0041), with
  the bus's `ProcessFD`: a policy file, a bus name and a second protocol
  for one message of eight bytes. A socket gives the peer's pidfd at the
  connection, atomically, and nothing to parse but the eight bytes.
- **Varlink**: atomos's own Varlink is roadmap M21.4, not built; one written
  here for one method would be a second one beside it.
- **`/sys/class/rtc/rtc0/wakealarm`**, written by a root service: one alarm
  for the whole machine, which any other writer overwrites, set on the wall
  clock, and root for it; the kernel's `alarmtimer` keeps any number and
  programs the clock with the earliest at suspend.
- **`CLOCK_REALTIME_ALARM` in the broker**: the wall clock may be set by
  anybody who sets the time, and the broker's horizon would move with it;
  the boot clock does not move, and the service, which watches the wall
  clock anyway, asks again when it is set.
- **The alarms in GSettings**, as the port first had them: a second writer
  (`gsettings set`) the service would have to watch, and a stopwatch's ten
  thousand laps are no setting.

## What it costs

- Two programs more in an image with a desktop session, each a unit, and
  the service's GStreamer plugins (base: `ogg`, `vorbis`, `gio`,
  `audioconvert`, `audioresample`; `autoaudiosink`); and a library shared
  by Clocks and the service.
- The service's notifications are untranslated until the C library's
  locale can be set in a program without GTK (Q-540 (d)).
- The service's caller check is the session bus's, the person. The
  broker's cgroup check is a hurdle within one person, not a boundary:
  the person's service manager is delegated its subtree (`Delegate=yes`
  on `user@.service`), so any process of the person's may write itself
  into the service's group while the service runs, and connect as it --
  no unit of the person's own is needed. The boundary is the person: one
  wake per person, which no other person's connection touches. What a
  process of the person's gains is a wake at a time of the person's
  choosing, at most eight days ahead, one at a time, or the person's own
  wake dropped -- what the person may ask of the service itself (Q-540
  (c)). DQ-3 (trusted session services as system units, or user units read
  only from the image, R22.51) closes it.

## What checks it

- The model's schedule: unit and property tests over days that cross both
  changes of daylight saving time in several zones, a zone changed and the
  clock set while alarms wait, ring and snooze; the records' and the wake
  message's readers fuzzed.
- The service: its D-Bus interface over a private bus, its file, its
  clocks, a notification server played by the test, Stop and Snooze from
  the notification, and the app closed.
- The broker: its caller check against fixed cgroup texts and real
  processes -- a process of another unit, of another person, one that
  exited before the check (pid reuse) -- each breaker with a control that
  shows the attack succeed without the check (R22.52); its bounds; its
  message reader.
- QEMU, on the build VM: a desktop session's machine with the broker and
  the service, an alarm set through the service, the machine suspended to
  memory and woken by its real-time clock at the alarm's time, as QEMU's
  own events say (R22.55), and the service ringing; a transient unit under
  the service's name refused shows only that `systemd-run` takes no
  fragment's name, not that the person cannot pass the check (above).
