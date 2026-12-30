# 0150 -- D-Bus as atomos speaks it: the `atomos-dbus` crate, its codec and its synchronous client

**Date:** 2026-12-20 · **Status:** amended; accepted (the D-Bus broker
design's rows B1 and B7, assigned as M22.35 and M22.41) · **Paragraphs:**
§3, §4, §5, §7, §14, §15 · **Amends:** [decision 0041](0041-libdbus.md) and
[0039](0039-linked-against-debian.md) (the keyring links libdbus no more) ·
[measurement 0138](../measurements/0138-the-keyring-on-atomos-dbus.md) ·
Q-552 · **Amended by:** [0228](0228-the-d-bus-broker-s-core.md),
[0342](0342-one-reader-of-desktop-entries.md);
[0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md),
2026-12-26: `atomos-dbus` in every atomos program; 2026-12-30 (block
uidbusasync): non-blocking on atomos's event loop, objects served from
their descriptions, every call answered

> **Amended 2026-12-26** by
> [0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)
> (the owner's order of 2026-12-26 12:11, D-20261226-1736): no atomos application links GLib
> once it is ported to atomos's own user interface library -- GLib stays
> only in the confined media helper, with GStreamer (the owner's
> confirmation F8 (c) open) -- so
> `atomos-dbus` serves every atomos program, with a non-blocking dispatch on
> `atomos-event-loop` (block uidbusasync); GDBus remains only inside the
> foreign GLib programs of an image. Until a program is ported, the rule
> below holds for it.

## Context

Decision 0041 put the keyring's D-Bus on Debian's libdbus, through the
`dbus` crate, synchronous: NetworkManager's secret agent, and since the
expiry watch, systemd asked to restart a unit. The desktop's design of a
bus broker of atomos's own (the research `dbus-broker.md`, sections 3, 4.2,
4.6, 6 to 8) needs the wire itself -- every type, both byte orders, the
validation `dbus-daemon` holds every message to, names, match rules,
authentication -- in a crate the broker and every client share, fuzzed once.
It also settled who speaks D-Bus with what: **GDBus in every process that
links GLib, `atomos-dbus` in every other atomos process, zbus nowhere.**
That amends 0041, whose libdbus leaves atomos's own code.

## Decision

**A crate of its own, `atomos-dbus`, no `unsafe` (`#![forbid(unsafe_code)]`),
on `atomos-syscall`'s sockets and nothing else of atomos's.** Its modules:

- **`signature`**: the type grammar of the D-Bus Specification 0.43 --
  every single complete type, at most 255 bytes, arrays and structures each
  nested at most 32 deep, a dictionary entry only as an array's element,
  its key basic. A signature is written back as its very text.
- **`value`**: a value of every type, `h` among them as an index into the
  message's descriptors; an array holds elements of its type alone, which
  its constructor checks, so that a value written is one that reads.
- **`marshalling`**: both byte orders, every alignment, and the reading
  `dbus-daemon` 1.16 does: padding zero, a boolean 0 or 1, text UTF-8
  without NUL, an array at most 64 MiB, a message at most 128 MiB, at most
  64 containers deep counting variants, a descriptor's index below the
  number the message carries, nothing left over. The wire has one writing
  of each value, so a value read is written as the very bytes it came from
  -- what the property tests and the fuzz target `read_dbus_values` hold
  the codec to.
- **`message`**: the header, its fields by kind (a call's path and member,
  a signal's interface, an error's name and reply serial), the local
  interface and path refused, a field twice refused, a field or flag no
  version names passed over, the descriptors the header declares attached
  only when every one came. The header is read whole and checked at once;
  a received body is kept as its bytes and read, against the header's
  signature and descriptors, when it is first asked for -- a refusal then
  is that message's, and the connection goes on. A program decodes only
  what it has decided to look at: a stranger's signal costs its bytes, not
  values of up to fifty times their size.
- **`names`**: bus names (unique and well-known), interfaces, members,
  errors and object paths, each by its grammar.
- **`matching`**: match rules read, written in one canonical form and held
  to a message as the spec says -- every argument named once, by whichever
  of `argN`, `argNpath` and `arg0namespace`, as `dbus-daemon` refuses
  `arg1='a',arg1path='/a'`. Whether a bus lets a connection eavesdrop is
  the bus's to decide; the rule only says that it asks.
- **`authentication`**: SASL `EXTERNAL` both ways -- the client's greeting
  sent whole in one write with `NEGOTIATE_UNIX_FD`, `BEGIN` and `Hello`
  after it, as sd-bus pipelines it (one round trip), and `OK` taken only
  after the empty `DATA` challenge it asked for; the server's state
  machine as the spec draws it, answering `AUTH` with no mechanism by the
  list, `DATA` asked for an empty response, a line at most 16 KiB, at most
  16 refusals before it ends the conversation.
- **`address`**: a bus's address, `unix:path=` and `unix:abstract=`, a
  list tried in order -- a transport other than `unix` passed over, empty
  entries ignored as `dbus-daemon` ignores them -- values unescaped from
  `%XX`. The system bus is
  `/run/dbus/system_bus_socket`; no environment variable is read --
  whoever wants another bus names it.
- **`connection`**: the synchronous client. Every wait bounded -- opening,
  sending, a call's answer and a receive each take how long they may wait
  (`Duration::MAX` meaning a century, not an overflow), and the socket
  is waited on with `poll(2)` for what is left, made again with what is
  left where a signal interrupts it; no socket timeout is set but on
  connect(2) alone, bounded by `SO_SNDTIMEO` while a listener's queue is
  full and taken off before any read or write (decision 0136 point 2 as
  amended 2026-12-30: atomos-syscall's one bounded connect).
  What arrives while a call waits is kept in order for `receive`, up to
  16 MiB and 256 descriptors beyond the first message. Past that a message
  is let go, its descriptors closed, and counted (`let_go`); the call and
  the connection go on. A bus does not bound this queue --
  `dbus-daemon`'s `max_incoming_bytes` limits a sender, and a receiver
  that reads as fast as it can empties its own queue in the bus -- so a
  stranger's unicast flood during the keyring's registration would cost
  the vault's process its memory. Ending the connection instead was the
  first answer, and the review found it a lever: a stranger flooding each
  new connection keeps the keyring from ever staying registered. Letting
  go keeps the connection, at the price of a signal's news: a program
  that follows state by signals asks again where `let_go` says some were
  lost, as the keyring asks who holds NetworkManager's name -- once what
  it kept is handled, so that a trickle after a burst cannot keep it
  asking instead of answering.
  Descriptors pass with `SCM_RIGHTS` (`atomos-syscall`'s `sendmsg` and
  `recvmsg`, close-on-exec), each message taking the number its header
  declares, and a message is sent only with the descriptors its header
  declares. A message from the bus that breaks the framing ends the
  connection: a bus that sends one is not trusted with the next, and every
  later use says `Broken`, as does a write cut off by its deadline partway
  through a message.

**The keyring uses it** -- NetworkManager's secret agent and the watch's
`TryRestartUnit` -- and links libdbus no more. `Peer.Ping` is answered
for anybody, as every D-Bus peer answers it; any other method outside the
agent's path and interface is answered
`org.freedesktop.DBus.Error.UnknownMethod`, for anybody; the agent's own
methods are answered only to NetworkManager, and a `GetSecrets` whose
signature is not `a{sa{sv}}osasu` is answered `Failed` before its body is
read.

**What the crate does not do yet, by design**:

- A body to be sent is held as values and written when it is sent. The
  broker (row B2) forwards bodies it has validated without decoding them
  into values. **Amended 2026-12-21** ([decision
  0228](0228-the-d-bus-broker-s-core.md)): that validator,
  `Message::check_body`, came with the broker, on the same `Reader`. It
  allocates once per body, for where the first 64 arguments are, which
  match rules read in place. It passes over arrays of plain numbers whole
  ([measurement
  0162](../measurements/0162-the-broker-s-in-place-body-check.md)).
- `org.freedesktop.DBus.Peer.GetMachineId` is answered `UnknownMethod`:
  the keyring has no reason to tell a peer the machine's identity.
  **Amended 2026-12-30** (the coordinator's word on review finding 4 of
  block uidbusasync): the keyring alone keeps it; every other connection
  answers it from `/etc/machine-id`, as below.

- **The licence**: atomos's own code, Apache-2.0. It reads `hex`, already
  in the workspace, for the GUID and an address's escapes.
- **What does not change**: whom the keyring tells a secret --
  NetworkManager alone, by the bus's word on the sender. What changes:
  `Ping` and `UnknownMethod` go to anybody, where libdbus's agent refused
  a stranger before it looked at the method; neither says anything a
  stranger could not learn from the bus.

## The alternatives

- **libdbus, kept** (0041): C, a second implementation beside the broker's,
  its FFI and its buffers in the process that holds the vault; and it reads
  `DBUS_SYSTEM_BUS_ADDRESS` from the environment.
- **zbus**: async inside, an executor in the keyring, 115 crates (0041's
  measurement); the reason 0041 left it stands.
- **`rustbus` or another pure-Rust codec**: none validates as `dbus-daemon`
  does, so the broker would need its own anyway -- two codecs, one fuzzed.
- **A codec without I/O, and the client in each program**: one client is
  the one way to speak it, and its waits are bounded once.

## What it costs

Measured in [measurement 0138](../measurements/0138-the-keyring-on-atomos-dbus.md):
the keyring's release binary goes from 1 170 784 bytes to 955 600, and
stops mapping `libdbus-1.so.3` (350 360 bytes); its build has one crate
fewer (`dbus`, `libdbus-sys` and `pkg-config` out, `atomos-dbus` and `hex`
in). A call through `dbus-daemon` takes 21 to 23 µs where libdbus took 25
to 29 µs, `dbus-daemon` being most of either.

**Amended 2026-12-21** (the desktop machine's block, M12.1): the
compositor's logind client moved to `atomos-dbus` too, with its test
logind, and the `dbus` crate and libdbus left atomos's own code; libdbus
stays on images for Debian's programs. The move was forced by the unit
baseline: libdbus hands out its socket only by number, and the compositor
took an owned copy of it with `pidfd_getfd(2)`, which systemd 257 puts in
`@debug`, not `@system-service` -- the compositor died at start under
the baseline's `SystemCallFilter` (the live demonstration of 2026-12-21,
defect 1). The connection owns its socket here, and the event loop's copy
is `F_DUPFD_CLOEXEC` of it; `pidfd_getfd` and `getpid` left
`atomos-syscall` with their last caller. The client reads
`DBUS_SYSTEM_BUS_ADDRESS` itself, as the specification's word for the
system bus elsewhere, where `atomos-dbus` reads no environment; and where a
stranger's flood made the connection let go of what came during a call,
it asks logind again whether the session is in front.

**Amended 2026-12-23** (the coordinator's ruling on the systemdclient
block; D-20261223-0653, one function once): a service atomos asks has
one client, written once on `atomos-dbus` -- systemd's manager first,
`atomos-systemd-client` -- and a GLib process asks that service through
it as well. GDBus carries the message: the process sends the client's
call over its own GDBus connection, as the message's bytes
(`g_dbus_message_new_from_blob`), and reads the answer back from its
bytes into the client's types, so that the process keeps one connection
and one dispatcher, as this decision has it, and the service's names,
arguments and answers are still read in one place. The one client of a
service writing and reading its message's body is the only use of
`atomos-dbus` in a GLib process; GDBus does all else, and a GLib process
speaks no other D-Bus of `atomos-dbus`'s. The Console is the first: its
caller's unit, asked of the person's service manager by the process's
pidfd.
**Amended 2026-12-23** (roadmap M22.287; archreview-r17 R17-21): **one
follower of a name's owner, `atomos_dbus::owner::Followed`**, in place of
the copy each program wrote -- the compositor, the settings daemon,
notifications, the portal, the keyring and the network manager's
Wi-Fi client, each of which followed one service's name by hand and
reacted to the same change differently. It keeps two rules of trust, both
the D-Bus Specification's: who owns the name is taken from the bus's
`NameOwnerChanged` alone (the bus sets every sender, so nobody else sends
as `org.freedesktop.DBus`), and a message counts as the service's only
where its sender owns the name at the moment it comes. It asks for the
name's changes before it asks who owns it, so that no change falls
between, and the answer is the owner from then on, the one a program calls.
The changes that came while the answer was waited for are already in the
connection's queue: they are past, no change to the program, and the
messages around them are judged by the owner they came under -- from the
old owner the first of them names, each in its turn, the answer once the
last is heard. Where the connection let a message go, what came before it
is believed of nobody: the message let go may have been the change it came
under, and the changes kept cannot show it -- the owner may have left and
come back -- so the connection counts what it queued before its last loss,
and the follower judges only what came after. Each message is believed
exactly when its sender owned the name as it came, and none ever where its
sender did not, which a property test over the interleavings of changes,
signals and forgeries, and of what a connection lets go before the answer,
holds it to (the specification's `REQ-BUS-1` to `REQ-BUS-3`), and the
fuzz target `drive_name_follower` through a connection to a bus of its
own. The compositor asked `GetNameOwner` before it asked for the changes,
a gap now closed, and the settings daemon did not ask again where messages
were let go; both do now, and a change the daemon learns by asking again
is met as one the bus signalled.
What a program does on a change stays its own and is said in its own
documentation. The Secret Service follows every unique name's departure, a
peer's lifetime rather than one name's owner, by a plain match rule of the
bus's own signal. GLib's programs keep GDBus's follower
(`g_bus_watch_name`): the shell's dock follows each sender of a launcher
entry by it, in place of its own match of every name's change.

**Amended 2026-12-24** ([decision
0342](0342-one-reader-of-desktop-entries.md), block desktopentry): the
split this decision made for D-Bus -- GLib's own in every process that
links GLib, atomos's crate in every other -- is the split for the desktop
entry too. A GLib process reads entries, `mimeapps.list` and the launch of
an entry through GIO alone (`GDesktopAppInfo`, `GAppInfo`'s defaults and
associations); every other atomos program, and atomos's own code that reads
an entry's text in a GLib process (a template, a check of an app's entry),
reads them through `atomos-desktop-entry`. The two are held to each other
by that crate's oracle test against GLib.

**Amended 2026-12-29** (block oneserving, taking in dbuswaiting by the
coordinator's ruling): **nothing read is slept over.** A connection reads
its socket in chunks, and a chunk may hold more than the read was for --
the answer a call waited for with a signal behind it, a peer's first call
with the end of its authentication --, which the socket never says again;
three programs slept over such a message (the session manager, the Secret
Service's peers, the compositor's logind at its start), each having to
know to ask `pending()` before its wait. So a program on atomos's event
loop (decision 0149) waits on a connection as the loop's source,
`atomos_dbus::waiting::Source`: a connection, or a client made of one, is
`Watched`, and its `Watch` carries the socket together with whether
something is held -- a client's own queued work said with it
(`Watch::or_held`) --; the loop asks the source before each wait
(calloop's `before_sleep`, adopted for it, decision 0149's amendment of
the same day) and dispatches it without a wait while anything is held.
The socket leaves the crate only into that source, which waits on a
duplicate of it: so the source lives in `atomos-dbus`, behind its
`event-loop` feature, by which alone it depends on `atomos-event-loop` --
a crate whose program runs no loop and waits by a connection's own
`receive` (the QEMU harness, the hardware harness, the login daemon,
systemd's client's command-line users) does not turn it on, and builds
without the loop by itself; a build that holds a looping program beside
it links it for both, as Cargo unifies a build's features; a place in
`atomos-serving` would need
the socket handed out of the crate, which is the hole this closes. A
second wait of its own over many descriptors, as dbuswaiting built it
(`Wait`), is not taken: it would be a second event loop. A header whose
start breaks the protocol (an order no byte names, fields or a message
past their bounds) counts as held, so that the next receive reports it at
once and a server lets that peer go instead of keeping its slot
(REQ-BUS-155, REQ-BUS-156). The bus's launcher is the first program moved:
onto `atomos-serving`'s service loop, its controller and its connection to
the system's manager each such a source (REQ-BUS-157); what one wait
found handled in one turn, the broker's end first (REQ-BUS-158); a loop
that fails, or cannot let go of a manager given up, ends it with its
broker (REQ-BUS-159). The broker's own
loop stays its own (decision 0228): it serves every connection's bytes in
rounds of its own order and admission, and asks its supervisor before each
wait. The other programs that wait on a connection's descriptor by a loop
of their own move onto the source one by one; once the last has, the
connection hands its descriptor out no more (`AsFd`), and the wrong wait
cannot be written.

**Amended 2026-12-30** (block uidbusasync, roadmap M22.493, for decision
0393's programs; the norms-r13 review): **nothing waits, and every call is
answered.**

- **A connection driven by the loop**: `atomos_dbus::dispatch`, behind the
  `event-loop` feature, drives a connection to a bus or to a peer as the
  loop's one source (`waiting::Source`, whose watch now says too whether
  something waits to be sent, the socket then waited for until it has
  room). A call returns a handle (`Pending`) at once; its answer comes to
  a callback on the loop once -- the answer, the refusal, the end of its
  time, or the end of the connection --, and never after the handle is
  dropped, which takes the call back (R12.3). A call's time is a timer of
  the loop, never a wait. Signals come by subscriptions of match rules
  (`AddMatch`; `RemoveMatch` as the handle is dropped); objects are served
  from their descriptions; a name's owner is followed by `owner::Followed`
  (its first answer always told); a remote object's properties are kept
  (`Cache`: `GetAll`, each `PropertiesChanged` of `GetAll`'s answerer
  applied in order, a property invalidated read again by `Get`). What is
  sent is queued and written as far as the socket takes it, the rest when
  it has room; a turn hands on 64 messages at most. **One way, two
  drivers**: the framing, the reading, the answer to `Peer`, the judging
  of whose an answer is, a served object's answers and the owner's
  follower are the synchronous client's own; only who drives differs.
  Opening a connection stays synchronous and bounded.
- **Objects served from their descriptions** (`description`, `served`):
  an object's interfaces, methods, signals and properties are written once
  as constants; its `Introspect` document is made once from them, and
  `served::answer` answers `Introspectable`, `Properties` (`Get`, `GetAll`,
  `Set`, held to the access and type described; `PropertiesChanged` made
  by `served::changed`) and every refusal by the specification's names --
  `UnknownObject`, `UnknownInterface`, `UnknownMethod`, `UnknownProperty`,
  `PropertyReadOnly`, `InvalidArgs` --, handing the program only a call of
  a method described, of the arguments described. A refusal's text is made
  of the description alone, never of what the caller wrote
  (`served::Refusal` takes nothing else). A description that names
  `Introspectable`, `Peer` or `Properties` is refused: the crate answers
  them. A call of a described method refused for its arguments is told
  to the program (`Implementation::refused`), which does not change its
  answer: a program that judges, counts or journals every call of its
  methods -- the realtime grant, whose every refusal is said and held to
  the rate -- does so for these too. The realtime grant is the first
  program moved; the other served objects follow by their blocks.
- **`Peer` is every connection's**: each connection answers
  `org.freedesktop.DBus.Peer` itself as it reads -- `Ping` returned,
  `GetMachineId` answered from `/etc/machine-id`, which every process may
  read (`Failed` where there is none), every other method `UnknownMethod`
  --, and no program is handed such a call, served or not. A connection
  whose program keeps the machine's identity
  (`Connection::keep_machine_identity`) answers `GetMachineId`
  `UnknownMethod`: the keyring, and any service an app reaches while its
  sandbox hides that file from the app, where the answer would be a way
  round the sandbox. Today the app sandbox (roadmap M22.3) is not built
  and hides nothing, so the keyring alone keeps it; the services an app
  calls directly by the plans -- the session manager
  (`org.gnome.SessionManager`), the notifications
  (`org.freedesktop.Notifications`), the console host
  (`de.ts13.atomos.ConsoleHost`, for the Console app) and the portal
  (`org.freedesktop.portal.Desktop`) -- keep it from the day M22.3's
  profile hides the file; secrets, location, the camera and the person's
  service manager an app reaches through a portal or not at all. Driven
  by the loop, which waits for nobody, the answer is queued behind what
  waits to be sent; a synchronous connection lets it go, counted, where
  something waits already, as it lets go a refusal (below). A connection
  that became a monitor of its bus (`BecomeMonitor` answered) answers no
  call of `Peer`: a monitor sends nothing, and the calls it reads are
  others' (as libdbus's `dbus-monitor` routes no peer call).
- **A call let go is answered**: a call that comes while a call waits,
  past what the connection keeps meanwhile or of a sender
  `keep_only_from` does not keep, and that waits for a reply is answered
  at once `org.freedesktop.DBus.Error.LimitsExceeded`, by its serial, and
  counted apart (`let_go_calls`); where the socket has no room for the
  refusal it is let go and counted as unanswered -- the waiting call's
  deadline is never lengthened for it. A probe of the session manager
  found callers waiting out their timeouts for calls let go this way.
- **A message of a type no version names** (above 4) is passed over and
  the stream kept, its declared descriptors closed, as the specification
  asks of a client ("Message Protocol"); a type 0 is invalid and breaks
  the stream. The broker refuses both, as before (`message::read`; the
  client reads by `message::read_any`).
- **The bus's address is read once** (`address::of`): the system's or the
  session's, by its variable, else the specification's system socket or
  `$XDG_RUNTIME_DIR/bus`; the programs that read the variables by hand
  read them through it -- what the `address` paragraph above says of no
  variable read holds no more. A byte outside `[-0-9A-Za-z_/.\*]` left
  unescaped in a value is refused, by where it stands, as libdbus refuses
  it.
- **A server judges its peer by atomos-peer**: `PeerConnection::accept`
  takes the user the kernel names through `atomos_peer::User::of`, the one
  reading every server of atomos's judges by (decision 0216).

Varlink takes the same shape (decision 0136): `atomos-varlink`'s
`dispatch` is its non-blocking client on the loop, and its `server` the
one form of a Varlink service on `atomos-serving`, `org.varlink.service`
answered from the service's description; the power service is the first
moved.

## What checks it

- **Unit and property tests** in every module: the spec's own example
  message, every type in both byte orders, every limit at and past its
  edge, every refusal with its reason; round trips of signatures, values,
  names, rules, addresses and authentication lines.
- **On a bus of the test's own**, atomos's broker (`atomos-bus`, through
  `atomos_testkit::bus::Bus`; Debian's `dbus-daemon` until 2026-12-22,
  CONTRIBUTING §7), ordinary tests (`tests/bus.rs`): names,
  every type both ways, descriptors both ways, signals by a match rule,
  errors, properties, what comes during a call, a 4 MiB message, a call's
  deadline, the bus going away.
- **Against a bus of the test's own** (`tests/refusals.rs`), made with the
  crate's own server side: every way a bus can fail the client --
  authentication rejected, silent or closed, a greeting of the wrong shape,
  broken frames, descriptors declared and not sent, answers of the wrong
  shape, a flood of messages or descriptors while a call waits, a socket
  that fills, a reset, a full queue of connections, addresses that name
  nothing.
- **Oracles** (`tests/peers.rs`, §5d rule 33): systemd's sd-bus (`busctl`),
  GLib's GDBus (`gdbus`) and libdbus (`dbus-send`), each calling an object
  this crate serves -- answered in the byte order the machine does not use
  -- each signalling it, and each authenticating against this crate's
  server side directly; GDBus and sd-bus reading a described object's
  document and properties, and libdbus given the addresses this crate's
  reader refuses for a byte left unescaped.
- **The loop's driver** (`dispatch`'s own tests, beside the module, as a test target gated on the feature would be run by no stage), on a bus of the test's own:
  each answer once and none after its handle is dropped, over any choice
  of calls taken back (a property test), a deadline, a call that returns
  before any answer exists, served objects and subscriptions, a name and
  a remote object's properties followed, the bus's end and a connection
  closed by its program. A flood of 40 calls of 1 MB while a call waits,
  through the broker (`tests/bus.rs`) and with none between
  (`tests/refusals.rs`), each answered once.
- **Fuzz targets**, one per parser: `read_dbus_message`,
  `read_dbus_values`, `read_dbus_names`, `read_dbus_match_rule`,
  `read_dbus_address`, `read_dbus_authentication`. The first campaign on
  the match rule found two rules of one meaning unequal by the order of
  their arguments; the rule's arguments are one ordered map since.
- **The keyring's own tests**, on a bus of the test's own with a NetworkManager and a
  systemd played through `atomos-dbus`, and `tests/linked.rs`, which holds
  the keyring to libc, OpenSSL and libgcc alone.
