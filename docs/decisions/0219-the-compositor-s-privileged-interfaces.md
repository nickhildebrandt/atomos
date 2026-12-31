# 0219 — The compositor's privileged interfaces: judged by pidfd, pictures as sealed memory

**Date:** 2026-12-21 · **Status:** accepted 2026-12-25 (the coordinator, on the
review of M0.129: built, a detail of the implementation); before: proposed (the coordinator, 2026-12-21:
"a sealed memfd instead of a file is a clear improvement on Mutter") ·
**Paragraphs:** §3, §5, §12 · rulebook R22.35, R22.37, R21.5 · roadmap
M22.10, M22.81, M22.82, M22.83, M22.42 · decisions
[0150](0150-atomos-dbus.md), [0216](0216-a-peer-s-identity-by-its-pidfd.md)

> **Superseded in part 2026-12-23** (Nick, 07:20, 08:02 and 08:22;
> D-20261223-0720-3, D-20261223-0802, D-20261223-0822): the service manager
> each person had (`user@.service`), and every unit it ran, go completely;
> a person's session, apps, sound and helpers live in the person's user
> slice, and the system's own service manager starts them. What this
> record builds or plans as a unit under `/usr/lib/systemd/user`, or as a
> unit of a person's own manager, is interim until the blocks systemd263
> and appunits move it.

## Context

The portals ask the compositor for what only the compositor has: a picture
of the screen, a stream of it, the windows' list, the displays'
configuration, global shortcuts. GNOME serves these as private D-Bus
interfaces of Mutter and gnome-shell (`org.gnome.Shell.Screenshot`,
`org.gnome.Mutter.ScreenCast`, `org.gnome.Shell.Introspect`,
`org.gnome.Mutter.DisplayConfig`, ...), and xdg-desktop-portal-gnome calls
them. The owner decided on 2026-12-20 that atomos's portal front end is its
own, in Rust (roadmap M22.42, P4), with identity from the broker: no GNOME
back end calls these interfaces in atomos.

gnome-shell's screenshot service (main, `js/ui/screenshot.js`), the part
this first slice ports, has three weaknesses:

1. **Callers are allowed by name.** `DBusSenderChecker` lets the holders of
   `org.gnome.SettingsDaemon.MediaKeys` and
   `org.freedesktop.impl.portal.desktop.gnome` call; any program of the
   person may take either name while its owner does not run. Rulebook
   R22.35 forbids judging by a bus name.
2. **The compositor writes the person's files.** `Screenshot` takes a path,
   and gnome-shell writes a PNG there as the compositor's user, encoding on
   its own thread -- the compositor a deputy for any path a caller names.
3. **The flash is the caller's choice** (`flash`), so a caller allowed
   takes a picture the person is not shown. R22.37 asks that every capture
   show its indicator.

## Decision

1. **atomos's own interfaces, under its names.** The compositor holds
   `de.ts13.atomos.Compositor` on the session's bus, its object at
   `/de/ts13/atomos/Compositor`, served through `atomos-dbus` (decision
   0150) in the compositor's own event loop. Its interfaces are atomos's:
   no GNOME interface is imitated under GNOME's name with other semantics.
   The first is `de.ts13.atomos.Compositor.Screenshot`: `Screen(b cursor)`
   and `Area(i x, i y, u width, u height, b cursor)`, each answering
   `(u width, u height, h pixels)`.
2. **Every privileged call is judged by the caller's pidfd.** The bus is
   asked who the sender is (`GetConnectionCredentials`); its `ProcessFD`,
   which `dbus-daemon` 1.16 and atomos's broker give, is judged by
   `atomos-peer`'s `judged_pidfd` against the units allowed -- for this
   slice the portal's, `session.slice/atomos-portal.service` -- the person
   logged in, the user the compositor's own, and the process still there.
   A bus that names no pidfd refuses the call; a number alone is never
   trusted.
3. **The unit is installed, not made** (R22.35, whole). The unit the
   caller was judged in is asked of the person's own service manager on the
   session's bus: the bus names the owner of `org.freedesktop.systemd1`
   now (`GetNameOwner`), and that connection, by its unique name, is asked
   for the unit's properties (`org.freedesktop.DBus.Properties.GetAll` of
   `org.freedesktop.systemd1.Unit` at the unit's escaped path). The call is
   refused where the unit is `Transient`, or its `FragmentPath` or any of
   its `DropInPaths` lies outside `/usr` -- the image's tree, which nothing
   of the person writes. So `systemd-run --user
   --unit=atomos-portal.service ./grab`, a unit file of the portal's name
   in the home that shadows the image's, and a drop-in of the person's that
   changes the portal's `ExecStart` are each refused. Only the manager's
   answer, or the bus's error for it, is read; another connection's with
   the question's serial is passed over. The manager is named by its
   unique name alone, never a well-known one. *(Amended 2026-12-30,
   attack-r19-1, below: the owner of `org.freedesktop.systemd1` is asked
   only once anchored -- its bus-handed pidfd the main process PID 1 runs
   as `user@<uid>.service` -- and a holder PID 1 does not name is refused
   as an `impostor`, never asked.)* Once it answers, the
   caller's process is judged again by the same pidfd -- still there, and
   in the unit asked about -- so that a process that left a transient unit
   of the name while the image's was started in its place is refused.
4. **Asynchronous and bounded.** Each of the three questions is sent and the
   loop goes on; the call runs when the last answer comes. At most 16 calls
   wait, one per sender, and a judgment not done within 1 s is refused at
   the next turn of the loop -- before anything that turn reads, so that an
   answer come late judges nothing -- and a manager that does not answer
   holds no place for good. *(Its bound amended 2026-12-22, below: half
   the caller's patience, 12 s.)*
5. **A picture is handed over as a sealed memory file.** The pixels, four
   bytes each (red, green, blue, alpha: DRM's `ABGR8888`), rows from the
   top, unpadded, in a `memfd` sealed against writing, shrinking, growing
   and further seals before it is sent. The compositor writes no file and
   encodes no image; the portal encodes and stores the picture where the
   person chose, with the person's rights.
6. **Every capture flashes, and captures are spaced by the flash.** The
   area taken is covered in white that fades out over the desktop's one
   duration, 200 ms, on its fade's curve (amended by decision 0257,
   2026-12-22; first gnome-shell's `Flashspot`, 500 ms, `EASE_OUT_QUAD`),
   drawn by the compositor as a pure function of the frame's presentation
   time, counted from the first frame that draws it; no argument skips
   it. A capture is refused (`LimitsExceeded`) until the last one's flash
   has ended, so each is shown on its own and a caller in a loop cannot hold the
   compositor's thread from its frames.
7. **The picture is drawn anew**, into a framebuffer of its own, not read
   from the scanout buffer: the pointer only where asked, and what a capture
   must leave out (trusted surfaces, M22.83) left out of its paint alone.
8. **Said.** Every picture taken and every refusal is a journal line naming
   the sender.

## Alternatives

- **GNOME's interfaces under GNOME's names**, so that
  xdg-desktop-portal-gnome works unchanged: atomos ships neither it nor
  xdg-desktop-portal (M22.42), and keeping GNOME's shapes would keep its
  file path and its optional flash.
- **A PNG written by the compositor to a path the portal names**: the
  confused deputy of point 2 above, and an encoder in the most privileged
  process of the session.
- **A PNG in the memory file**: an encoder in the compositor for nothing;
  the portal encodes as the person's process.
- **The caller judged by its process number** (`ProcessID`): another
  process may hold the number by the time it is judged.
- **The judgment waited for synchronously**: three round trips on the
  compositor's thread per call; the asynchronous questions cost one map
  entry.
- **The unit's properties left out, as decision 0216 leaves them out for a
  system service** (the first slice did, to M22.83): a system service
  cannot ask a person's manager, but the compositor runs as the person and
  can. Without them, while the portal is not running -- and before M22.42
  ships it, always -- any process of the person may start a transient unit
  of its name and take the screen as often as the flash allows.
- **The manager named once, when the interfaces open**: a manager that
  starts again on the bus would answer from a name never asked of, and
  every call wait out its second; asking the bus each time costs one round
  trip on the local socket.
- **`GetUnitByPIDFD`**, the manager naming the unit of the pidfd itself:
  the unit is already judged by its group (`atomos-peer`), and the manager
  reads the same group; a fourth question proves nothing more.

## Consequences

- Within one user the unit is a hurdle, not a boundary (decision 0216):
  an unconfined process of the person may join the portal's unit's group
  while it runs *(measured 2026-12-30, attack-r19-4: from any unit of
  hers; decision 0216, "the hurdle as measured")*. Apps are confined and their bus filter lets them call no
  method of the compositor; that is the boundary.
- R22.35 is held whole for the compositor: the unit, not transient, its
  fragment and drop-ins under `/usr`, the pidfd alive after the check.
  The manager is the person's own process; within one user, its answer is
  as good as the hurdle above, and no better. What an unconfined process
  of the person could still do, each within the user and each closed by an
  app's confinement, not here: take `org.freedesktop.systemd1` before the
  person's manager connects *(closed here since 2026-12-30: the holder is
  asked only where PID 1 names its process the person's manager, decision
  0216 as amended that day)*; put a bus of its own at the person's bus
  socket and kill the compositor, which its unit starts again; or set
  the person's manager's environment (`LD_PRELOAD`) and start the
  installed portal again.
- Until M22.42 ships the portal's unit under `/usr`, no caller is allowed:
  every privileged call is refused, as it should be with no portal.
- **Only the asked's own answer judges.** An answer to the compositor's
  question that another connection sends with the question's serial --
  which a session bus's default policy lets pass -- is passed over.
- The read back waits for the GPU on the compositor's thread, as
  gnome-shell's does; a capture is a person's act, at most two a second.
  The screen cast's streams read back asynchronously (M22.81). *(Amended
  2026-12-24, below: no capture waits for the GPU.)*
- The compositor speaks D-Bus one way: its logind client moved onto
  `atomos-dbus` with the laptop's desktop image (decision 0150).
- The session's unit runs the compositor under the baseline, whose
  `ProtectHome` hides the person's runtime directory and the bus's socket
  in it. Of that directory the session is given the socket alone, bound in
  read-only at a path of its own by the account's id, and the compositor
  told it there (`DBUS_SESSION_BUS_ADDRESS`): the person's other sockets
  stay hidden. The unit is written by a step that reads the account
  database, after the account is made (the desktop module).
  **Amended 2026-12-23** (block sessionpaths, makeshift inventory F22):
  the compositor is told the bus by its command line, `--bus
  unix:path=/run/atomos-desktop/bus`, which the desktop module writes from
  the path it binds the socket at, no longer by a variable set through
  `/usr/bin/env` in front of it; PAM's `DBUS_SESSION_BUS_ADDRESS` is taken
  out of the session's environment (`UnsetEnvironment=`), and the
  compositor hands its shell's components the bus it was told.
- The connection is opened on a thread of its own and handed to the
  loop through the event loop's bounded channel; a turn that leaves
  messages read and waiting wakes the next by the event loop's ping. Both
  are general sources of `atomos-event-loop` (decision 0149's amendment of
  2026-12-21), not a wakeup of the compositor's own, and each leaves the
  loop once its last handle is gone, so that nothing of the interfaces
  stays in it after they end. *(The opening's bound amended 2026-12-23,
  below: the bus's whole reply timeout, not 1 s.)*
- With the login daemon's template, `atomos-desktop@<account>` (M22.16's
  wiring), the bind moves into each instance's drop-in: a system unit's
  `%U` is the manager's own id, not `User=`'s, so the template cannot name
  the person's bus. The bind is made as the unit's namespace is set up; a
  socket not there yet then is not bound, and the compositor says it
  serves no privileged interfaces rather than failing.
- The portal's unit name is fixed here before the portal exists; M22.42
  builds it under this name or changes this constant.
- Deferred: the screen cast through PipeWire (M22.81); display
  configuration, global shortcuts with stored consent, the service channel
  and the windows' introspection, and the file chooser's hand-off of its
  parent window by `xdg-foreign` v2 -- a Wayland protocol, not a D-Bus
  interface, which no row named before (M22.82); trusted surfaces excluded,
  no capture while locked (M22.83). The brief's inhibit is the session's (M22.16, M22.44)
  and the idle-inhibit protocol's (M22.5): no D-Bus interface of the
  compositor.

## Amended 2026-12-22: the judgment's bound is the caller's patience (point 4)

**The record.** The desktop machine's portal scene was refused twice on a
loaded gate VM (atomos-build13 at a load of 111 on 64 cores, 2026-12-22,
lanes calccaret and wlproto): the call of the portal's name from a unit
file in the home, which the manager's answer refuses, was refused instead
as "the judgment ... took longer than 1000000 microseconds". The judgment
had waited past its second for answers on a machine whose every process
was starved -- the compositor's own input was 249 ms behind in the same
run. The questions go to the person's bus and to her own service
manager, processes of her session that reload, swap and starve like any
other; nothing bounds how soon they answer but the machine. A security
judgment refused
for its time refuses rightly; but a call of the portal's own unit refused
for its time is a screenshot, a camera or a file dialog refused to a
person whose app is allowed, on a slow or busy machine.

**What the bound is for.** Not security: a call is judged by its answers,
never by how soon they come, and the late answer still judges nothing.
The flood is bounded by `JUDGING`, 16 calls, one per sender; a sender
outside the units allowed is refused on the bus's own answer and never
reaches the manager, so only a process of the portal's unit -- the
person's, past decision 0216's hurdle -- can hold a place while the
manager is asked. The bound is liveness alone: a manager that never
answers holds no place for good. What the longer bound widens is within
the person: a process of hers that stops her manager (`SIGSTOP`) holds
up to 16 places for 12 s rather than 1 s -- a denial of service by one
who can stop the portal itself -- and the time between the pidfd's
judgment and the manager's answer grows, which gains nothing past
decision 0216's hurdle, since the process is judged again by its pidfd
once the manager answers and the answer is the manager's of the unit at
that moment.

**The bound.** `JUDGED_WITHIN` is half of what the caller waits for the
call's answer: `atomos_dbus::connection::REPLY_TIMEOUT`, 25 s, the
default reply timeout of libdbus, GDBus and sd-bus. Today's one caller
is `busctl`, which waits its own 25 s; the portal makes no call to the
compositor yet. Its `PATIENCE`, the wait for its own questions to the
bus, is `REPLY_TIMEOUT` by name, and the call to the compositor it will
make (roadmap M22.42) is to wait `PATIENCE` too: the coupling that
matters is that future call's, recorded in M22.42, not yet a fact of
the code. The other half is left to the capture and
its answer: a judgment never spends the time a caller leaves for them.
It is no promise that no picture is taken for a caller that gave up --
the bound runs from the moment the compositor reads the call, and a
starved session's capture takes seconds of its own (measurement 0209
saw two) -- and it was never a security property: such a picture goes to
nobody. A refusal for time names the answer not read -- the bus's of who
the sender is, the bus's of who the manager is, or the manager's of what
the unit is -- how long after it was asked, and how far into the judgment
it was asked; every picture's line and every refusal's says how long its
judgment took, in milliseconds to the microsecond. A red of this kind is
then read, not guessed.

**Measured** ([measurement 0209](../measurements/0209-the-portal-s-judgment-on-a-starved-session.md)):
a machine with the processor to spare judges in 2.5 to 12 ms, and a busy
person's own programs change nothing -- the session's slices share the
processor by weight. What stretches a judgment is a starved session, every
process of the person's slowed at once as on the gate VM of the record,
and the call right after the manager reloaded its units: with `user.slice`
held to 20 % of a processor, 3 of 10 such calls waited 5.48 s for the
bus's answer of the manager's name and were refused under the old bound;
under the new one, 106 of 106 calls in every condition up to 10 % were
served or refused by their unit, none by time. At 5 % even the caller's
own 25 s did not suffice, and no bound of the compositor's can help that.

- **Alternatives:** the manager's answer kept for the unit (a cache):
  `Transient`, `FragmentPath` and `DropInPaths` are
  `EmitsChangedSignal=const` (org.freedesktop.systemd1(5), systemd 257),
  so no `PropertiesChanged` reports a shadowing file and a reload, and a
  kept answer would let the very shadow of point 3 pass; the judgment from
  the kernel and local files alone (the unit's file read under
  `XDG_RUNTIME_DIR` and the home): the manager alone knows which file it
  loaded, and the files the person writes are the ones in question; the
  bound checked after a turn's reads, so that an answer read late still
  judges: a judgment seconds long gains nothing from the milliseconds of
  one turn, and the bound would hold only where nothing comes; the bus's
  two questions sent at once (the manager's name does not depend on the
  sender): one round trip less, where the measurement shows a starved bus
  answering both late.
- **Unchanged:** the order of point 4 -- the bound is checked before a
  turn reads -- and the bound of 16 calls, one per sender.

**The measured image.** The other red of the same scene -- the portal's
installed unit refused on every machine of the measured coverage tier
(four lanes, 2026-12-22) -- was point 3 holding: a measured image laid
its drop-in for every atomos unit, `atomos-.service.d/atomos-measurement.conf`,
under `/etc/systemd/user`, and the portal's unit was read from there too
(shown in QEMU with a drop-in of the same place: "read from
/etc/systemd/user/atomos-.service.d/lab.conf, not from under /usr"). A
measured image is the image built to count; its units now lie under
`/usr/lib/systemd`, the image's own, and point 3 is unchanged.

**The image's own units of a person.** The same holds of every image,
not the measured one alone: `atomos-modules` laid every unit and drop-in
of a person's service manager -- the session's, the apps', the alarm and
secret services', the sound stack's drop-ins -- under `/etc/systemd/user`,
and the portal's unit, laid the same way (roadmap M22.107), would have
been refused on every machine, every screenshot, camera and file dialog
with it. Two ways out were weighed: the image's own units under
`/usr/lib/systemd/user`, point 3 unchanged; or point 3 widened to "a
file no process of the person can write", `/etc` and `/run/systemd/user`
being root's. The first is taken (the coordinator, 2026-12-22): what an
image ships is the vendor's, and `/etc` is for what a machine says of
itself -- an administrator's override there is exactly what point 3
should not mistake for the image's unit. One place says where,
`atomos_config::expectations::PERSON_UNITS`, which
`atomos_modules::systemd::person::DIRECTORY` and the measured image's
drop-in are; a package's own enable links (PipeWire's, laid by its
script) stay in `/etc`, as the package lays them. Decision 0239, point 5,
placed the apps' units there for the same reason; this amendment extends
the same place to every unit and drop-in an image lays for a person.
The compositor's rule is as strict as it was.

## Amended 2026-12-23: the opening waits as long as any caller of the bus

**The record.** The opening -- the connection, its authentication and
greeting, and the name taken -- was given one second (`OPENING`). It runs
on a thread of its own and holds no frame, so the second bought nothing
for the person; what it cost was the class of the 2026-12-22 amendment
above: at a loaded login, when every process of the session starts at
once, a bus that took longer left the whole session without its
privileged interfaces -- no screenshot, camera or file dialog of the
portal until the next login -- said only as a warning. Every test of the
interfaces opened them under the same second, a bound load can reach
first (CONTRIBUTING §5d rule 45).

**The bound.** `OPENING` is `atomos_dbus::connection::REPLY_TIMEOUT`,
25 s, what any caller of the bus waits for a reply by default (libdbus,
GDBus, sd-bus). It is a bound of liveness alone: a bus slow at a loaded
login still gives the session its interfaces, and only a bus silent all
that while -- wedged, not slow -- leaves the session without them, said
as the warning "the privileged interfaces are not served: the session's
bus failed" with the bus's own `TimedOut`. There is one constant and one
way to open: `Interfaces::open` and `start` take no bound of their
caller's. A unit test holds that the bound ends the wait by its cause --
a stand-in bus that accepts the connection and never answers, given a
bound of its own through the one private opener, ends in `TimedOut` of
that bound and not before it -- and that `OPENING` is `REPLY_TIMEOUT`.

- **Alternatives:** no bound (the thread waits for ever): a wedged bus
  would then leave the session without its interfaces and nothing said;
  the opening retried: a bus that answers nothing in 25 s is no bus a
  second try helps, and the person's next login opens it again.
- **Unchanged:** the order of the opening, the warning, and the
  compositor serving without its interfaces where they cannot be opened.

## Amended 2026-12-24: no capture waits for the GPU (M22.81, block screencast)

**The record.** A picture was drawn into an offscreen framebuffer and read
with `glReadPixels` into the compositor's memory, which returns only once
the GPU has drawn it and copied it over: the compositor's thread, and
every client's next frame with it, waited for as long as that took.
By what is known of their sources, gnome-shell's `shell_screenshot` does
the same, and so does Mutter's screen cast for every frame it hands over
in shared memory (`meta-screen-cast-stream-src.c`), which this point
called the screen cast's to change; that is not yet checked against
Mutter's main branch and its open issues, which the screen cast's next
block (06-screencast2) reads before it builds the stream. The owner's standard since 2026-12-24 05:40
(D-20261224-0540: the compositor faster and more efficient than GNOME's in
use, screenshots and screen sharing fully stable) leaves no reason to keep
one way that waits beside one that does not.

**The read back.** One way for every capture, the screenshot's now and
the screen cast's streams when they come: `atomos_graphics::Readbacks`.
It takes the framebuffer the picture was drawn into, puts a fence behind
the drawing (`EGL_KHR_fence_sync`, core in the EGL 1.5 the crate
requires), then copies into a pixel pack buffer -- GL's memory -- with a
second fence behind the copy, and the compositor goes on. A thread of the read
backs' own waits for each fence in turn, which EGL lets any thread do
without a context, and makes an eventfd readable; that descriptor is a
source of the compositor's loop, whose turn then maps the buffer -- which
then waits for nothing -- and answers the call. The copy is sent only once
the drawing's fence signalled: a driver that packs on the processor --
Mesa's software rasteriser -- otherwise waits for the drawing on the
calling thread. Measured at 1920x1080 on llvmpipe (measurement 0338): the
capture held the compositor's thread 3.0 ms in all instead of
`glReadPixels`' 22.3 ms; a GPU's figures are stage 3's. The time from the
start to the turn that took the pixels is in the journal's line of each
picture ("read back in"). Not a sync file of the fence: Mesa's software rasteriser,
which the build machines and the desktop's QEMU machine draw with, has no
`EGL_ANDROID_native_fence_sync` (measured on Mesa 25.0.7, 2026-12-24),
and a second way for GPUs that have it is no gain over a thread that
costs nothing while idle. A fence silent for 10 s -- past which a GPU's
scheduler resets the job and its fence signals -- fails that capture.
Reading back needs OpenGL ES 3.0 or newer, whose core the pack buffer and
its mapping are. Mesa gives it for the 2.0 the renderer asks on every
integrated GPU beside an x86-64-v3 processor, which atomos requires
([building](../building.md)); only an old discrete card whose driver stops
at 2.0 (nv30, nv40, r300) lacks it, and there every capture is refused as
it starts, its error naming the context's version, while it draws as
before.

- **Bounds.** A read back waits for two fences, each at most 10 s, so a
  GPU that hangs answers its caller after the caller's patience
  (`REPLY_TIMEOUT`, 25 s) at worst; the bus drops an answer nobody waits
  for any more. The session's end joins the read backs' thread, which
  waits out the fence it is in: on a hung GPU up to 10 s for each read
  back still on its way. A picture whose caller is gone -- the interfaces
  ended while it was read back -- is dropped as it is delivered, and the
  wake the session holds for it keeps the interfaces' last source in the
  loop only until then.
- **Alternatives:** the synchronous read kept for the screenshot as
  "rare": two ways of one act, and the rare one still freezes every
  client's frame while it runs; a native fence's descriptor where the
  driver has it: a second way, and none on the machines the tests run on.

## Amended 2026-12-30: the manager anchored, never named (attack-r19-1)

Point 3 asked the owner of `org.freedesktop.systemd1` on the session bus,
by its unique name -- and any program of the person's could be that owner:
the session bus lets it take the name, and the program answered that a
transient unit of the portal's name was installed (finding attack-r19-1).
The judgment now anchors the manager first, as decision 0216 says as
amended this day: the bus's answer of who holds the name, the bus's
credentials of that holder (its pidfd), and on the system bus the
system's manager's `user@<uid>.service` and its `MainPID`, twice; the
holder is asked only where its pidfd and the main process are one process
by pidfs identity. Four questions on the session bus and three on the
system bus, each sent and the loop going on, within the same bound
(point 4); the compositor holds a second connection, to the system bus,
beside the session's. A holder PID 1 does not name is refused before
anything is asked of it, the refusal's field `ATOMOS_COMPOSITOR_REFUSAL`
saying the anchoring's word (`impostor`, `manager-unheld`, ...). The
session's start and its end ask the anchored manager alike: a start not
asked because a holder PID 1 does not name holds the name is said with
the word, never swallowed; while nobody holds it, the start waits for the
manager to come onto the bus as before, and says that none came.

- **Alternatives:** the manager anchored once as the interfaces open (a
  manager re-executed comes back under another unique name, and the
  anchoring costs three round trips on local sockets); the private socket
  (decision 0216 as amended: in her runtime directory, the same anchor
  needed).
- **What checks the session's start** (the coordinator's ruling of
  2026-12-30 17:10 on review finding 5): the compositor's integration
  test `tests/starting.rs` carries the claim that a start is not
  swallowed while a holder PID 1 does not name holds systemd's name -- it
  is refused and said with the anchoring's word, and asked of the manager
  once the anchoring admits it. The QEMU claim of the desktop session
  (`acceptance/portal.rs`) proves the anchoring on the image for the
  privileged interfaces, not for the start: the session has started
  before a step can place an impostor, and a step that restarts the
  compositor's unit would spend the claim's bound and the later steps'
  footing. What a defect of the image alone would still hide there: the
  start's own connection to the system bus on the image -- at its fixed
  place, `/run/dbus/system_bus_socket`, whatever the session's
  environment says -- and the system bus's policy for `GetUnit` and `MainPID` asked as the person
  at that moment of the boot. The interfaces' step asks the same two
  questions over the same kind of connection on the same image later in
  the session, which bounds that risk; it does not remove it.

## Amended 2026-12-27: the screen cast (M22.81, block screencast2)

**The interface.** `de.ts13.atomos.Compositor.ScreenCast`, judged as the
screenshot is (points 2 to 4): `RecordWindow(u window, b cursor)`,
`RecordOutput(s output, b cursor)` and `RecordArea(i x, i y, u width, u
height, b cursor)`, each answering `(u node)` -- the id of a video node of
the person's PipeWire the compositor produces, once it is in the graph --
and `Stop(u node)`, which ends a stream of the caller's own and needs no
judgment. A window is named by the number the shell knows it by; an area
lies wholly on the screen, as the screenshot's. Mutter's
`org.gnome.Mutter.ScreenCast` makes a session, a stream in it and starts
the session, and says the node by a signal of the stream's object: four
calls and two objects a stream. Here one call makes the stream and its
answer is the node; the portal's session is the portal's (M22.42). Once its
node was answered, a stream's end is told to its caller alone by the
signal `Stopped(u node, s reason)`, the reason a named value: `gone` (what
it showed is gone: its window closed, its output unplugged), `locked` (the
session locked), `stopped` (the caller stopped it, the person through the
portal) or `failed` (the daemon ended it, or went); a stream that ends
before its node was answered is refused its call instead, and a caller
that left the bus is told nothing (the coordinator's ruling (a) of
2026-12-28 on the block's second review). Mutter says a session's end by
`Session.Closed` with no reason; the portal needs the reason to word the
end of the share (`org.freedesktop.portal.Session::Closed`, 47-capturepicker).

**The stream.** A node of `atomos-pipewire`'s producer (decision 0332,
amended 2026-12-27) on a connection of its own, on the compositor's thread
of the streams: making a node waits for the daemon, and the graph wakes a
node at its own pace, neither of which the compositor's thread waits for
(R22.45). The person's PipeWire socket is bound into the session's unit
beside the bus's, read-only, `-/run/user/<uid>/pipewire-0` at
`/run/atomos-desktop/pipewire-0`, and judged the person's before it is
connected to, as the bus's is. Each picture is drawn anew for the cast --
a window cast its window and its popups alone, wherever it is; an output's
or an area's what the screen shows there -- compared with the last by a
scene of its own, and drawn only where it changed, at most one a refresh
of the primary output, and only while a consumer streams the node --
linked to it, the graph running it, not paused -- as Mutter records only
while its stream is `STREAMING` (`on_stream_state_changed`): the streams'
thread tells the compositor as a stream starts or stops streaming, and a
cast starting to stream draws its next picture whole, so that the first
consumer linked gets one; read back as every capture is (amended
2026-12-24) and put in the stream's mailbox, the newest alone. What the screen hides
from the person's seat it hides from a stream: a cast is a capture, refused
as one while the session is away from its seat, locked or shows a question
of the protected dialog (`AccessDenied` for the last two, M22.83), never
put off; a running cast ends as the session locks, its mailbox emptied and
a picture read back after the lock dropped (the security list's L13); and
every surface of a trusted role is left out of its pictures, its area drawn
as the background beneath, as in every capture (M22.83). A cast wider or
higher than 16,384 pixels (`atomos_pipewire::stream::MOST_SIDE`) is
refused (`LimitsExceeded`): a client can make its window that large with a
subsurface far off it. So is a cast of more pixels than the largest output
shows, and never fewer than a 4K UHD screen's 3840 x 2160
(`capture::LEAST_PIXEL_BUDGET`; the coordinator's ruling of 2026-12-27 on
the block's review): each picture is drawn and read back at each change, so
what one client's window may make the compositor draw and copy is held to
what a screen of the seat shows. A consumer slower than the pictures drops
them; none holds the compositor. A stream ends once its
caller stops it or leaves the bus (`NameOwnerChanged`, a match rule added
at its first stream, then the bus asked whether it is still there, as
GLib's `g_bus_watch_name` does: one that left before the rule was added
is said by no signal; the rule taken off again, `RemoveMatch`, once the
caller's last stream ended), its window or output goes, the daemon ends it, or
its node is not in the graph within half the caller's patience
(`JUDGED_WITHIN`); each start and end is a journal line naming the caller.

**What a cast shows is seen** (rulebook R22.29): Mutter keeps a window it
streams from its obscured state (`meta_window_actor_is_streaming`, read by
`meta_surface_actor_wayland_is_view_primary`). Here every surface a cast
shows -- a window cast's whole window, an output's or an area's surfaces
seen there, reckoned as the occlusion reckons an output -- has its frame
callbacks answered and its window not suspended, also with every monitor
dark, when the casts' own clock answers the callbacks at the primary
output's refresh (`Desktop::is_cast`). Once the last cast showing it ends
it is seen only as the screen sees it, and suspended after Mutter's delay.
Mutter issue #3663 ("Compositor-side frame throttling on window being
obscured breaks browser Screen Capture API usage", closed 2025-01-29, read
through GitLab's API on 2026-12-27) is a browser capturing its own tab
inside itself, which a compositor's stream does not see; it notes that a
compositor's window cast works, as it does here.

**The indicator** (R22.37): while any cast runs, every output shows a mark
of libadwaita's red above every window, which no program can draw over.
Its time and its click-to-stop (M22.81) belong in the top bar, which is
GTK; they come with the bar's move onto atomos's own UI library, which no
new GTK view precedes (the coordinator, 2026-12-26 16:05).

**Not yet:** DMA-BUF buffers and their modifiers -- every stream is in
shared memory, read back as the screenshot is --; the pointer as metadata
-- it is drawn where asked --; a window's resize or a monitor's change of
scale renegotiated (a stream keeps the size it started with); a window
cast of a window on another workspace or minimised, which the screen
uploads nothing of and so streams as it last showed; HDR; frames handed to
a consumer in a booted guest (47-capturepicker, with the portal's picker);
and who may consume a cast. A cast's node is an ordinary `Video/Source` on
the person's `pipewire-0`, which any client of that socket may link to
today, as any node of the person's graph: the restriction -- no cast node
seen by, nor linked to, a client of the restricted socket, a QEMU claim
with it -- is block 08-pipewireaccess's, roadmap M22.44's (the
coordinator's ruling (a) of 2026-12-27 on the block's review). Each cast
node carries what that block knows it by: `media.class` `Video/Source`,
`media.role` `Screen`, and its name `atomos-cast-<n>`. Three limits of the
streams themselves: one thread serves every stream, so a node being made
-- up to twice `ANSWERED_WITHIN`, 6 s each -- holds every other stream's
cycle that long; a second consumer linked to a node hands it buffers anew
(`PortUseBuffers`), which take the place of the first consumer's and of
what each of them holds, so a buffer one consumer still holds may be
written for the other (decision 0332, block 03-pipewirestream); and a
window mapped while every monitor is dark is not counted as cast until a
frame of the screen runs, so it is suspended while an output's or an
area's cast streams it. Each stays in M22.81's row.
