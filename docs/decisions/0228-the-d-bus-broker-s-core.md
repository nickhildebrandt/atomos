# 0228 -- The D-Bus broker's core: `atomos-bus`

**Date:** 2026-12-21 · **Status:** amended; accepted. The broker design's
row B2, assigned as M22.36, is built here. The process, its launcher and its
policy come with B3 (amended 2026-12-23: the program, its launcher, the
controller, identity at connect and the broker's confinement built,
"The program and its launcher" below; amended 2026-12-26: a person's
bus starts its names, the session half of B5, "A person's bus starts its
names" below; amended 2026-12-26: the policy compiled from the machine's
files and judged at every message, "The policy" below; amended
2026-12-29: the broker's descriptors, "The descriptors a broker may hold"
below; amended 2026-12-31: the broker's wait on the event loop, "One wait
on the event loop" under "The thread"; amended 2027-01-01: the
accessibility bus's name asked by nobody, "A person's bus starts its
names" below). · **Paragraphs:** §3, §5, §14 · **Amends:** [decision
0150](0150-atomos-dbus.md) · [measurement
0162](../measurements/0162-the-broker-s-in-place-body-check.md) · Q-590 ·
**Amended by:**
[0240](0240-the-broker-s-name-ownership-and-each-connection-s-budget.md)

## Context

On 2026-12-20 the owner decided that a D-Bus broker of atomos's own
replaces `dbus-daemon` on every bus (Q-590). The per-app policy that SE-8's
filter proxy would have held moves into the broker. The coordinator's
research, `research/dbus-broker.md`, cuts the work into rows B1 to B7.
B1, the codec, and B7, the synchronous client, are decision 0150.

This decision is B2, the core. It covers:

- one bus's connections and how they authenticate;
- names and their queues;
- routing: unicast, broadcast and match rules;
- replies;
- the bus's own interface, `org.freedesktop.DBus`;
- file descriptors, monitoring and credentials.

The launcher, the policy and the broker's own confinement are B3. Quotas
are B4. Activation and the images are B5.

The two implementations to learn from are:

- `dbus-daemon` 1.16, whose semantics every client was written against;
- `dbus-broker` 37, which keeps those semantics with a cleaner design: the
  broker is pure, its launcher reads the configuration, and it has one
  event loop.

The research also lists four records that a third implementation must not
repeat:

- forged replies: `dbus-daemon` 1.16.6 and CVE-2026-94422;
- parser differentials between a filter and the bus: CVE-2018-6560 and
  CVE-2026-93676;
- a broadcast filter that leaked;
- `dbus-broker` ending itself on `EMFILE` from `SO_PEERPIDFD`
  (CVE-2026-16730).

## Decision

**A crate of its own, `atomos-bus`, with no `unsafe`, on `atomos-dbus`
(decision 0150) and `atomos-syscall`. It is split into a sans-IO core and
one thread that moves bytes.** The broker reads no file and starts no
process, as in `dbus-broker`'s design. Its launcher hands it what it needs:

- the listening socket;
- the GUID;
- the machine ID;
- who may monitor it;
- its own user and process.

Until the launcher exists (M22.37), the crate is the library that the
tests, the transcript replays and the fuzz target link.

### The core without a socket

`broker::Broker` takes a connection's bytes and descriptors in
(`receive`). It puts what each connection is to be written into that
connection's `Outbox`, as bytes and descriptors, in order.

- The event loop, the tests, the transcript replays and the fuzz target
  all drive the same code. The fuzz target, `drive_dbus_broker`, drives
  it without a socket and without a thread: messages, descriptors,
  hang-ups and new connections that authenticate as the input says.
- A frame sent to many connections is encoded once (`Rc<[u8]>`) and queued
  for each of them.

### A message's way through the bus

1. **Read whole and checked in full before anything of it goes on.** The
   header is read by `atomos-dbus`. The body is held to its signature and
   its descriptors by `Message::check_body`, in place and without decoding
   it into values. Anything that breaks the protocol ends the sender's
   connection, as both reference implementations do:
   - authentication;
   - framing;
   - header grammar;
   - body;
   - descriptors other than those a message declares. They are judged
     when the message is whole, not when they come: a client may send
     `BEGIN`, its `Hello` and a message with descriptors in one write. The
     kernel ends a read with the bytes a batch of descriptors came with,
     so the batches that came by a message's last byte are that message's;
     they must be as many as it declares, at most 253 (the kernel's
     `SCM_MAX_FD`, so that the bus never queues a frame the kernel would
     refuse to send), and only on a connection that agreed to pass them;
   - more descriptors waiting than two messages carry -- one not yet whole
     and the next -- so that a connection cannot hold the bus's
     descriptors;
   - a first message that is not `Hello`;
   - a monitor that sends.
2. **Written anew.** The bus writes a new header carrying the sender's
   unique name as `SENDER`, whatever the sender wrote there. Fields the
   spec does not name are left out. A message that the sender's name makes
   longer than 128 MiB is not forwarded: a call is refused with
   `LimitsExceeded` before any reply is made to wait for it, and a signal
   goes to nobody. This is the `HeaderFiltering` feature,
   which the bus announces in its `Features` property. The body goes on as
   the bytes it came in. Measurement 0162 found the check at a third of
   decoding's time on a dictionary of variants, and allocating once where
   decoding allocated 505 times. On an array of numbers it is constant
   time, where decoding took 51 to 76 ms per MiB.
3. **Routed** to one of three places:
   - the bus itself;
   - the one connection the destination names;
   - for a signal without a destination, every connection whose match rule
     matches it, each once.

   A rule for a well-known sender is held to every name the sender is the
   primary owner of, as `dbus-daemon` holds it -- for a broadcast and for
   a monitor alike. Rules are indexed by sender:
   rules for any sender in one index, and one index per named sender.

### The improvements, with their reasons

- **A reply is bound to the triple of caller, serial and callee.** A reply
  goes on only where that call waits, and only once. A call or a signal
  that carries `REPLY_SERIAL` is a forgery, and it ends its sender. The
  spec gives that field no meaning there, and it is the forged-reply
  class's way in. Both references pass such a message on with the field
  in it. They only make sure it never counts as a reply on the bus
  (`dbus-daemon`'s `bus.c`, `dbus-broker`'s `driver_dispatch_interface`).
  That leaves a client library that reads the field to decide for
  itself.
  A call whose serial still waits is refused with `AccessDenied`, as
  `dbus-broker` refuses it. A callee that leaves leaves its callers a
  `NoReply` each.
- **Replacement follows `dbus-broker`, where `dbus-daemon` differs.**
  When a request replaces a name's owner, the asker goes to the front of
  the queue, from wherever it waited, and the old owner waits second,
  unless it asked `DO_NOT_QUEUE`, in which case it is dropped. For an asker
  not yet in the queue the two references agree: `dbus-daemon` inserts it
  after the owner and swaps the two (`bus_service_swap_owner`), and
  `dbus-broker` gets there in one update (`name_ownership_update`). For an
  asker that already waits, they differ. `dbus-daemon` keeps its place and
  still swaps the first two, so an asker waiting third sees the second in
  line take the name it asked for (only a debug build's assertion notices).
  `dbus-broker` moves the asker to the front, which is what the spec's
  `REPLACE_EXISTING` says the asker gets; atomos follows it. The signals go
  out in `dbus-broker`'s order: `NameLost`, then `NameOwnerChanged`, then
  `NameAcquired`, all before the reply to the request.
- **Exhaustion ends nothing.** On `EMFILE` or `ENFILE`, two things happen:
  - a connection whose process descriptor cannot be had is refused alone;
  - the loop stops waiting on its listening socket and tries again every
    100 ms, by when a connection may have left or descriptors in flight
    been written.

  So does every other failure of `accept(2)` that is not the listening
  socket's own (`EBADF`, `EINVAL`, `ENOTSOCK`, `EOPNOTSUPP`): out of memory,
  a security module's refusal, a connection gone before it was accepted.
  Not even a refused connection is retried at once, since one refused
  before it left the queue would be refused again in a spin. This avoids
  the failure of CVE-2026-16730. `tests/exhaustion.rs` sets the
  descriptor limit and holds the loop to both.

  **What exhaustion still costs, until the accounting.** At the limit the
  kernel drops the descriptors a sender passes (`MSG_CTRUNC`), and the bus
  ends that sender, whose message can no longer be delivered whole. Until
  M22.38 the bus holds no descriptors in reserve and counts none per
  principal, so a local user who opens connections -- two of the bus's
  descriptors each -- can bring the bus to its limit and so get every
  client that passes descriptors disconnected, the portals' file handles
  among them. M22.38 keeps a reserve of descriptors for the bus itself
  and gives each principal its share (research §4.4). (Amended
  2026-12-26, decision 0240's amendment: built. The bus keeps 258
  descriptors for itself -- 261 since 2026-12-31, its loop's own three
  among them --, and its users share the rest; a connection is
  accepted only where its user's share admits what it takes, and read
  only where what it holds itself and what all users hold admit a read,
  so the bus never comes to the limit where the kernel drops a sender's
  descriptors -- held by a socket test under the kernel's own limit.)
- **The match index is tested by a model.** A property test holds the
  index to holding every rule against every message by brute force.
- **Errors are the ones clients test for.** Each case gets the error a
  reference gives:
  - an unknown unique name gets `NameHasNoOwner`, as in `dbus-broker`;
  - an unknown well-known name gets `ServiceUnknown`, the name not being
    activatable, as in `dbus-broker`;
  - descriptors to a connection that did not negotiate them get
    `NotSupported`, as in `dbus-daemon`'s `dispatch.c`;
  - an unknown interface of the bus gets `UnknownInterface`, as in
    `dbus-broker`. `xdg-desktop-portal` falls back on this error alone.

  A refusal is answered only to a call that waits for a reply.
- **Eavesdropping is refused.** `AddMatch` with `eavesdrop='true'` gets
  `AccessDenied`. Watching other connections' traffic is monitoring, and
  monitoring is one decision (below).

### The bus's interface

These methods of `org.freedesktop.DBus` are answered as the spec and the
references answer them:

- `Hello`;
- `RequestName` and `ReleaseName`;
- `ListNames`, `ListActivatableNames`, `NameHasOwner`, `GetNameOwner`
  and `ListQueuedOwners`;
- `AddMatch` and `RemoveMatch`;
- `GetConnectionUnixUser`, `GetConnectionUnixProcessID` and
  `GetConnectionCredentials`;
- `GetAdtAuditSessionData` and `GetConnectionSELinuxSecurityContext`,
  both refused, as on a kernel without them;
- `GetId`;
- the `Features` and `Interfaces` properties;
- `Introspectable`;
- `Peer.Ping` and `Peer.GetMachineId`;
- `Monitoring.BecomeMonitor`.

A call to the bus that names no interface -- the spec makes a call's
interface optional -- is answered by the one of the bus's interfaces that
has its member, as both references look for it in each.

Two methods waited for B5's activation (amended 2026-12-26: a person's
bus starts its names, "A person's bus starts its names" below; the system
bus's half stays M22.39's, 07-busimages1):

- `StartServiceByName` answers `ServiceUnknown` for a name the bus may not
  start -- an owned one and one that is no name among them, as
  `dbus-daemon` looks for a name's activation before its owner and reads
  no name's syntax (amended 2026-12-22: the code answered an owned name
  `ALREADY_RUNNING`, and one that is no name `InvalidArgs`, until
  `atomos-bus`'s differential tests held it to `dbus-daemon`); an
  activatable one it answers `ALREADY_RUNNING` where it is owned, and
  otherwise once its start ends (amended 2026-12-26);
- `UpdateActivationEnvironment` was refused with `NotSupported`, and is
  refused `AccessDenied` on every bus (amended 2026-12-26, below).

`ReloadConfig` succeeds, because there is nothing to reload until the
launcher's policy exists (amended 2026-12-23: it is answered once the
launcher has compiled the policy again and handed it in, "The program and
its launcher" below).

### Credentials

When a connection is accepted, the bus reads `SO_PEERCRED`,
`SO_PEERGROUPS` and `SO_PEERPIDFD` from its socket. `atomos-syscall` gains
`socket_peergroups` for the groups. `GetConnectionCredentials` gives:

- `UnixUserID`;
- `UnixGroupIDs`;
- `ProcessID`;
- `ProcessFD`, a duplicate of the process descriptor, sent only to a
  caller whose connection takes descriptors.

A process descriptor names the process itself, not a number that another
process may take after it. The portals and the launcher identify callers
by it (M22.2 and M22.42).

### Monitoring

Monitoring follows the coordinator's P2 of 2026-12-20, as an option the
launcher sets:

| Option | Who may monitor | Where |
|---|---|---|
| `Monitoring::Refused`, the default | nobody | session buses |
| `Superuser` | uid 0 alone | a release image's system bus |
| `Permitted` | any connection | a test image's buses |

`BecomeMonitor` follows `dbus-daemon`'s order:

1. the reply;
2. the connection's own rules removed;
3. its pending calls answered `NoReply`;
4. its names released;
5. `NameLost` of its unique name;
6. `NameOwnerChanged` saying it is gone.

From then on, a monitor is sent a copy of every message its rules match,
the bus's own refusals included. A monitor that sends anything is ended.
Watching a bus sees every secret sent over it, which is why the default
is nobody.

### The thread

`event_loop::Bus` (`event_loop::EventLoop` until the amendment "One wait
on the event loop" below) is one thread. It waits on the listening socket
and every connection, reads at most 64 KiB from each per round so that one
sender cannot starve the rest, and writes each outbox as far as the
socket takes it.

- **Why one thread.** The order guarantee then needs no lock. GDBus drops
  a new owner's signal that arrives before its `NameOwnerChanged`, so the
  order matters. One core is ample: a desktop's session bus spent 134 s of
  processor time in 10.6 days (research §2).
- **A connection's end before what others sent after it, in one round**
  (amended 2026-12-22, polkitenv2). Each round reads the connections that
  hung up first, each to its end, and closes them before it reads anybody
  else's. Where the close and a message another connection sent after it
  are both ready in the same round, the message then finds the names the
  close released, as their order in time says, and not the order the loop
  keeps its connections in. The desktop's tests found it once they
  ran on the broker: a service ended, and a request for its name, sent
  after the end, was told the name was taken. The fairness bound does not
  hold back a connection that hung up, since it can send nothing more.
  The order is now the other way for what another connection sent
  *before* the close, in the same round: a call to the closing
  connection's name is answered `ServiceUnknown`, not `NoReply`. D-Bus
  orders no messages across connections, and a client is told the name
  has gone either way. What this does not order is a close the round has
  not seen: a process another thread of the closing one forked holds its
  socket until its exec (the differential suite met it, and runs its
  conversations in one test for it), and `poll(2)` can read the closing
  socket before the close and the other's after its send. The message
  then comes a round before the close, and a request for the name is told
  it is taken (3) -- as by any bus that has not yet seen the close.
  `tests/bus.rs` pauses the loop between the close and the request, so
  that both fall in one round, and fails without this order.
- **A connection's last bytes are read before it is let go** (amended
  2026-12-22, polkitenv2's second rebase). A connection whose socket
  refuses a write (`EPIPE`) is read to its end before it is closed, as
  one that hung up is. `dbus-send` sends a signal and exits at once,
  while the bus still has its welcome (`NameAcquired`) to write. Where
  the round's `poll(2)` came before the close, the write failed and the
  loop closed the connection with the signal still unread. `atomos-dbus`'s
  oracle of `dbus-send` lost it about once in 60 runs, a loop of 300 sends
  four to seven times; none since. `dbus-daemon` reads a connection's
  input before it handles its disconnection too. The reading is shut down
  first (`SHUT_RD`): a client that shut only its own reading, so that the
  write to it fails, could otherwise keep the bus's one thread reading
  what it sends on, past the round's fairness bound. Its further writes
  fail, and what was queued, a socket's buffer at most, is read. The
  loop's own tests drive it by hand: a write to a client that has sent
  its last message and closed fails, and the message still reaches its
  listener; and a client let go after a failed write has its next write
  refused.
- **One wait on the event loop** (amended 2026-12-31, servingusers5;
  until then "`poll(2)` for now": it waited with `poll(2)`, the one wait
  `atomos-syscall` had, and handed the kernel every connection at every
  wait). The broker's thread is one `atomos-event-loop` (decision 0149)
  on `epoll(7)`, the broker's state on it `event_loop::Bus` (no longer a
  second `EventLoop` beside the loop's own): the listening socket is atomos-serving's `Accepting`, its
  failures paused and said through `accepting::Failures`, a shut socket
  the bus's end; each connection a `Generic` source, watched for reading
  only while the bus would read it (its `Hello` not held for the
  supervisor's verdict, its budget admitting a read) and for writing only
  while its outbox holds something, the watch changed only where that
  changed; the supervisor's controller a source too. A connection that
  sends nothing costs a wake nothing: measurement
  [0572](../measurements/0572-a-wake-of-the-bus-on-poll-and-on-the-event-loop.md)
  counts the descriptors handed the kernel for a call beside 10, 100 and
  1,000 idle connections -- 13, 103 and 1,002 a wake on `poll(2)`, none
  on the loop; and a wake writes only to the connections something was
  queued for (`Broker::queued`) or that the wait told writable, where
  every wake walked every connection twice before. A pause after a
  failure to accept ends once a connection of the bus closes
  (`accepting::Closing`, REQ-SERVING-2), as the other holders of an
  `Accepting` end theirs, not at its timer. The order above is the
  loop's dispatch, kept: a wake's
  hang-ups (the loop tells `EPOLLHUP` and `EPOLLERR` apart,
  `Readiness::hung_up`) drained and closed before anybody else is read,
  each open connection read to the fairness bound once a round. A wait
  takes in 32 ready descriptors at most; one that took in as many
  (`EventLoop::filled`) is looked at again without a wait, until a look
  tells no connection more, so that a hang-up the kernel had at that
  moment is never left behind what others sent after it. Room for
  the connections awaiting their verdict is the `Accepting`'s
  (`accepting::Room`): it accepts no more than is left of `AWAITING`, and
  is not watched while none is; what a wake accepted is counted in its
  user's share, or closed, before the controller is read, as the bus's
  reserve of descriptors (decision 0240) counts on -- three larger now,
  261, for the loop's epoll instance and timer and the controller's
  copy the loop watches. A socket that does not listen is refused
  as the loop is made (`SO_ACCEPTCONN`), no longer found at the first
  accept. A connection the kernel will not let the bus watch
  (`ENOSPC`, `max_user_watches`) is refused alone and said, as one whose
  process cannot be held is. The admission stays `Broker::connect`'s, the
  one count of a user's connections; who is at the other end is read
  through `atomos_peer::Credentials` (its user, its groups by
  `SO_PEERGROUPS`, its process by `SO_PEERPIDFD`, `EMFILE` there its
  user's refusal).

### What waits, and where

| What | Row |
|---|---|
| The policy compiler, visibility, the app's profile and names bound to units (the program, its launcher and controller, identity at connect and the broker's confinement are built, amended 2026-12-23) | M22.37, B3 |
| Quotas per principal: an outbox that grows without bound for a reader that never reads, match rules and names per connection | M22.38, B4 |
| Activation through systemd, `StartServiceByName` and `UpdateActivationEnvironment`, the units, the images' switch (a person's bus's activation is built, amended 2026-12-26; the system bus's, `ActivationRequest` and `ActivationFailure`, the units and the images' switch wait) | M22.39, B5 |
| More transcripts, the driver cases of `dbus-daemon`'s and `dbus-broker`'s suites, breakers, a performance gate, QEMU claims | M22.40, B6 |
| A monitor's rule `destination=':1.N'` held to the connection a well-known destination resolves to, as `dbus-daemon` holds it; the bus compares the name the message carries | M22.40, B6 |
| The wait on `epoll(7)` (built 2026-12-31, "One wait on the event loop" above) | M22.108 |

## The program and its launcher (amended 2026-12-23, M22.37 part 1)

Block buslauncher1 built the broker's program, its launcher, the
controller between them, each connection's identity at connect and the
broker's confinement, as research `dbus-broker.md` §3 and §4.1 cut them.
The policy's compiler of the image's files (part 2) and visibility, the
app's profile and the names bound to units (part 3) are still M22.37's.

- **Two programs, as `dbus-broker` has.** `atomos-bus` is the broker's
  program (`src/main.rs`); `atomos-bus-launch`, a crate of its own, is the
  launcher's, one line that runs `atomos_bus::launcher`. Both are
  installed in `/usr/libexec/atomos/`; the launcher starts the broker
  from there. The launcher's work is in the broker's library, beside the
  constructor of a bus's options and the judgment of a connection, so
  that the broker's own tests drive it with the broker they built.
- **The launcher.** It takes the bus's listening socket by systemd's
  protocol, read by atomos's own code (`atomos_syscall::io::take_inherited`
  since 2026-12-31, `launcher::listening` before it, as
  `sd_listen_fds(3)` reads `LISTEN_PID`, `LISTEN_FDS` and
  `LISTEN_FDNAMES`; exactly one socket), draws the GUID, reads the
  machine's ID (`/etc/machine-id`), and compiles the bus's options for its
  scope (`atomos-bus-launch system|session [--monitored]`; amended
  2026-12-26: `system [--monitored]` or `session <user ID> [--monitored]`,
  the person whose names the bus starts) with the one
  constructor, `Options::of(Scope, Instance)`: P2's monitoring, decision
  0240's `Unlisted` by scope and `Limits::system()`/`session()`;
  `--monitored` is a test image's bus. A bus a test runs in its own
  process (`atomos_testkit::bus`) is compiled by the same constructor.
- **The broker started confined.** The launcher starts the broker with
  `pidfd_spawn(3)` through `atomos_confinement::launch`, its end of a
  socket pair at descriptor 3 and the journal's stream as standard error,
  no argument, no variable but where coverage counts (amended 2026-12-26,
  folds2: and `ATOMOS_BUS_CONTROLLER=3`, which names the controller, as
  `atomos_syscall::io::take_inherited` takes only a descriptor the
  environment names, SC-20; until then it read "no variable but where
  coverage counts" alone, when `take_inherited` took a count from 3 on;
  not an argument, as dbus-broker's `--controller 3` is: a number is taken
  only where the record of the program's start holds it, which the
  program's first initialiser writes before any library's constructor runs
  from the environment alone (SC-21, `raw::start`) -- reading the
  arguments there too would be new `unsafe` code, which this fold does not
  make; a follow-up may). Before it reads a
  byte, the broker confines itself by decision 0139's layers: its limits
  (an address space of 16 GiB, files grown as its unit lets them --
  its journal is the one file it can write, and a journal its unit makes
  a file never ends the bus --, the descriptors its unit gives it up to
  2^20 (amended 2026-12-29; until then 65 536), no bound of processor
  time a bus reaches, no
  dump, and `SIGKILL` when the launcher's starting thread ends), every
  capability dropped -- its three sets and, where it may, its bounding
  set (0139's layer 2, amended in by this block's review, finding 1) --,
  no new privileges and undumpable, Landlock handling every right of ABI 6 with
  no path granted, and its own seccomp list, `data/system-calls`, the
  trace of its reference work (`tests/program.rs`, `ATOMOS_BLESS=1`):
  nineteen calls, two of them margins -- `exit_group`, and
  `clock_gettime` for a clock source with no vDSO reading -- and
  `shutdown` traced from a client that reads no more (found missing by
  the block's review: the first trace had no failed write, and such a
  client would have ended the broker). It holds no capability,
  whatever it was started with: a test reads `CapEff: 0`,
  `NoNewPrivs: 1` and `Seccomp: 2` from the kernel for the broker its
  launcher starts, and every one of the five capability sets nought for
  a broker started as the root of a user namespace, every capability
  held -- as a launcher run as root would start it.
- **The controller: D-Bus messages, peer to peer, one closed set.** The
  pair is a D-Bus connection without a bus (`atomos-dbus`'s
  `PeerConnection`, its client side `PeerConnection::client` added for a
  socket a program is handed): the launcher authenticates the broker, and
  each says what it says as a signal of `de.ts13.atomos.Bus.Controller1`
  (`Controller2` since 2026-12-26: its policy's budgets widened by
  decision 0240's amendment, the names the bus may start added and the
  activation's three messages, one change of the set for both, since
  neither had landed; `Controller3` since the policy's rules, decision
  0228's amendment "The policy")
  on `/de/ts13/atomos/Bus/Controller`. The launcher sends `Start` (the
  listening socket, the GUID, the machine's ID and the policy; once,
  first), `Configure` (the policy compiled again), `Identified` and
  `Unidentified`; the broker sends `Connected` (a connection's number, its
  user and its process's pidfd) and `ReloadAsked`. Anything else ends the
  end that reads it. The version is in the interface's name: a change is a
  new interface, never a message read two ways.
- **Identity at connect, before `Hello` is answered.** Each connection
  authenticates while its identity is judged; its first message waits,
  and its socket is not read further, until the verdict comes. The broker
  hands the launcher the pidfd it took (`SO_PEERPIDFD`); the launcher
  judges it with `atomos_bus::identity::placed` (the in-process bus with
  `judged`, over it) -- `atomos-peer`'s
  `unit::system`, the one reader of a process's control group (decision
  0216): the unit of the system's manager whose own group holds the
  process, fail closed -- and hands the `Identity` back. A connection
  whose process the kernel cannot name, one `atomos-peer` cannot place
  (the process ended while it was judged), and one whose verdict does not
  come within 10 s (below the 25 s a client waits for its `Hello`) is
  ended alone, `Ending::Unidentified`, and the bus goes on: CVE-2026-16730's
  rule again. **The machine's processes stay visible to the launcher**
  (the coordinator's ruling of 2026-12-23 on the block's review, finding
  2): it reads `/proc/<pid>/cgroup` of every connection's process, any
  user's, which a unit's `ProtectProc=invisible` (`hidepid=`) hides --
  every connection of another user would be refused, and the bus would
  serve nobody else. Its unit keeps them visible as the keyring's does
  (no `ProtectProc=`, `ProcSubset=pid` kept, no PID namespace of its own)
  and says why as `X-AtomosMachinePIDs=`, the words
  `atomos_bus::launcher::MACHINE_PROCESSES`, where the image's audit
  reads it -- 07-busimages1 writes the unit. A launcher from whom they are
  hidden refuses to start (`EX_CONFIG`, 78), saying so, rather than serve
  a bus of its own user alone; a test runs it under a `/proc` mounted
  `hidepid=invisible`, in a user and PID namespace of two users. Reading
  a process's group by its pidfd alone (`PIDFD_GET_INFO`, Linux 6.13)
  ends the exception for the launcher and the keyring both: roadmap
  M22.309. `GetConnectionCredentials` keeps the specification's keys,
  `ProcessFD` among them, and adds none: services judge a caller by the
  pidfd with `atomos-peer`, one identity path (the research's foreign
  keys stay unverified, §9.6).
- **The supervisor.** The event loop is run by a `Supervisor`: the
  program's is its launcher over the controller; a test's bus has
  `event_loop::Local`, which judges each connection in its own process by
  the same function. The loop tells the supervisor each connection
  accepted, ended and hung up -- each call refused for access before the
  connection's end, so that the refusal is said with its unit even where
  the client leaves in the same round -- and asks it after each round, so
  that a verdict's deadline bounds the wait.
- **Neither end of the controller waits on the other.** At most 64
  connections wait for their verdict at once (`event_loop::AWAITING`);
  while they do, the listening socket rests and the next connections wait
  in its queue. With one report and one verdict a connection, and one
  `ReloadAsked` with the launcher until its `Configure` comes, what is in
  flight either way stays below a socket's buffer: neither program ever
  blocks writing while the other does, and a burst of connections cannot
  stall the bus or end it (found by the block's review: an unbounded burst
  filled both buffers, and both ends timed out).
- **Reload.** `ReloadConfig` and the launcher's `SIGHUP` make the launcher
  compile the policy again and hand it over; the call is answered once
  the broker has it (`Broker::configure`), as `dbus-broker` answers it, so
  that a call made after the answer meets the new policy. A name owned, a
  monitor and a rule are kept. A connection holds at most as many waiting
  as it may wait for replies. Calls made while the launcher compiles
  are answered together by the one `Configure`.
- **One life.** The broker ends when its launcher's end of the controller
  closes, and the launcher's starting thread ends it by `SIGKILL` besides;
  the launcher ends with `EX_SOFTWARE` (70) once the broker has, for its
  unit to start the bus again, and with nought on `SIGTERM` or `SIGINT`,
  ending the broker first. A message of no part of the set, or a second
  `Start`, ends the broker with `EX_PROTOCOL` (76).
- **The journal.** The broker says each connection it ends, with why, and
  each call it refuses `AccessDenied`, naming the connection, its unit and
  its user; the launcher says the bus served, each reload and the broker's
  end.

What this does not do yet, and where it is: the compiler of the image's
policy files (06-buslauncher2), names bound to their units and the app's
profile and visibility (06-buslauncher), quotas per principal (M22.38),
activation -- the launcher's `StartUnit` on the system manager for a
person's app (the roadmap's item 3a), which waits for the one typed client
of systemd (block systemdclient) and the one name of an app's unit (block
appunitname) -- and the images' units (M22.39). The broker reads the
launcher's verdict and keeps it; nothing judges a message by it before
part 2.

## A person's bus starts its names (amended 2026-12-26, M22.39's session half)

Block sessionactivation built the session half of B5, ahead of the
images' switch (archreview-r31 R31-2): the owner's design of 2026-12-23
(D-20261223-0802, D-20261223-0822: no manager of the person's own; the
system's manager starts a person's programs) needs the person's bus to
start a name as a unit of the system's manager. `dbus-daemon` cannot: its
`SystemdService=` names a unit of the per-person manager, asked by an
`ActivationRequest` on the same bus (dbus-daemon(1), "INTEGRATING SESSION
SERVICES"). 01-sessionunits makes the person's bus the own broker with
this, in the same landing as the person's system units; 07-busimages1
builds the system bus's half on the same reader and queue.

- **One reader of a service file** (`atomos_dbus::service`): the D-Bus
  Specification's file, as `dbus-daemon` reads it, its `[D-BUS Service]`
  group's `Name` and `SystemdService` alone; a key given twice, a file not
  named `<Name>.service`, one longer than 64 KiB, and one that names no
  unit -- but systemd's own, which the bus waits for -- are refused. The
  image's check of decision 0325 reads every service file of both buses
  by it, as UTF-8 text as the launcher reads it, and refuses a person's
  bus's file whose unit no person's instance can be made of and a
  directory of more names than a person's bus starts: one check, extended
  to `dbus-1/services/`, so that the launcher leaves nothing of a release
  image's out. (**Amended 2026-12-27**, servicekeyfile, [decision
  0342](0342-one-reader-of-desktop-entries.md) as amended that day: the
  reader reads the file through `atomos-desktop-entry`'s key file in
  `dbus-daemon`'s dialect and keeps no line reader of its own; it reads
  `Exec` and `User` beside `Name` and `SystemdService`, for the image's
  checks and 07-busimages1; and a group named twice and every text the
  daemon and GLib do not read alike are refused too.)
- **One mapping of a name to the person's unit**
  (`atomos_peer::unit::person_instance`): `SystemdService=<name>.service`
  of a session's file starts `<name>@<uid>.service` of the system's
  manager, the instance of the template 01-sessionunits' writer names by
  the same function -- `ca.desrt.dconf` starts `dconf@<uid>.service`, an
  app's own unit (decision 0239) the person's instance of it
  (`app_unit_for`, which names by the same writer). Never a transient
  unit and never a unit of a person's own manager. Nothing starts the
  accessibility bus (the owner, 2026-12-26, relayed by the coordinator:
  atomos's own interface library comes without accessibility services,
  and GTK leaves): no image carries `org.a11y.Bus`'s service file, so an
  ask for it is answered `ServiceUnknown` at once, as for every name no
  file names -- while nobody owns the name. (Amended 2027-01-01,
  accessbusclosed, attack-r62-1: any connection of the person's may own
  it, and a GTK program with AT-SPI asks whoever does for the
  accessibility bus's address at each start, connects to what it is
  told and hands its element tree and its actions there; proven on the
  desktop image, where a program of hers read the shell's search. Where
  GTK asks and nobody answers, it says "Unable to acquire the address of
  the accessibility bus" in the journal at every start. Chromium asks the
  same owner whether accessibility is on and, told so, for the bus. So no
  program of a session asks: every unit of a person's session is started
  with `GTK_A11Y=none`, GTK's own switch, and `ACCESSIBILITY_ENABLED=0`,
  a variable Chromium's binary reads, measured on Chromium 156 to keep it
  from asking, not read in its code, the login screen with the first
  (`atomos_program_manifest::NO_ACCESSIBILITY`,
  `NO_PLATFORM_ACCESSIBILITY`), held on the running desktop by the desktop
  session's QEMU claim; the name kept from every connection on a person's
  bus is 06-buslauncher's.)
- **Compiled by the launcher** with the policy, on its start, `SIGHUP`
  and `ReloadConfig`: the files of `/usr/share/dbus-1/services` alone,
  the image's -- not, as `dbus-daemon` reads them, the person's own
  directories and `$XDG_DATA_DIRS`: what a person's own file names, the
  person could start directly, and the bus would start it as a unit of
  the system's manager. What a file's refusal leaves out is said in the
  journal with its path and why, once each time it changes. At most 32
  names (`atomos_dbus::service::MOST`), twice the sixteen a desktop image
  has. The broker is told the names (the configuration's `as`), the
  launcher keeps their units.
- **The broker's queue per name** (`broker::activation`): a message to an
  activatable name nobody owns, and a `StartServiceByName` of it, wait;
  the name is asked of the launcher once a queue (`ActivationAsked`), and
  never while an earlier start of it is unanswered: the launcher answers
  every start, `ActivationStarted` or `ActivationFailed`. Its owner is
  handed what waited in order, before its `RequestName` is answered, and
  each request answered `DBUS_START_REPLY_SUCCESS`, as `dbus-broker` 37
  hands it -- whoever takes the name first, on a person's bus where a
  name nobody listed is anyone's, as both references hand it, until names
  are bound to their units (M22.37 part 3); a start that failed answers
  every call and request with its one error, a signal with nothing, and a
  monitor sees each as it sees one refused at once; a sender that leaves
  drops what it had waiting. A start that does not end within 120 s, `dbus-daemon` 1.16's
  `service_start_timeout` of its session bus, is refused `TimedOut`, so
  that a unit that ran and never took its name holds no queue for as long
  as the bus runs (`dbus-broker` has no bound). A message flagged
  `NO_AUTO_START` to a name nobody owns is refused `NameHasNoOwner`, as
  both references refuse it.
- **Bounded per name and per principal**: what waits for a start counts
  to the principal that sent it -- its user, its unit (or, of no unit,
  the connection alone), its connection (decision 0240, amended
  2026-12-26) --, and so does the start it asked: a service started on
  demand is its asker's doing, as a frame in an outbox is its sender's.
  A name's queue of 1 024 messages and requests, as many as one
  connection may wait for replies to, is shared among the principals
  waiting in it by the one rule a receiver's outbox is shared by
  (`outbox::Shares`, decision 0240's `(n + 1) * (h + c) - h` at the
  users' and the places' levels, evenly among one place's connections):
  a lone sender holds a quarter, 256, and one user's many connections
  together no more than their user's half, so that no user and no app
  takes a name's whole queue and keeps another's call from its start
  (the coordinator's ruling of 2026-12-26 on the review's finding 2, and
  of 2026-12-27). What one principal has waiting, over every name, is
  held to its share of an outbox's budget of bytes and descriptors, a
  lone one a quarter, as it would be held in its callee's outbox the
  moment the callee came; and a waiting message's descriptors are its
  sender's in the bus's count -- its own, which bound how far it is read,
  its user's and the bus's -- until the frame it becomes is written, or
  its sender leaves. Past either bound, `LimitsExceeded`, as
  `dbus-broker` refuses a sender over its quota.
- **Started by the launcher's `StartUnit`** on the system's manager over
  the system bus, mode `replace`, through `atomos-systemd-client`, the one
  client of systemd (D-20261223-0653), under the authority entry
  01-sessionunits writes. The launcher subscribes to the manager's signals
  and reads each job's end in its one loop: `done` or `skipped` leave the
  name to be taken, as `dbus-broker` counts both; `timeout` fails it
  `TimedOut`, every other end `Spawn.Failed`, the end named; a refusal of
  `StartUnit` is passed on as systemd said it (`NoSuchUnit`,
  `UnitMasked`, `AccessDenied`), and so is a refusal by the system bus
  itself, as `dbus-daemon` passes on systemd's `ActivationFailure`; two
  names of one unit wait for its one job. A manager executed anew
  (`daemon-reexec`) leaves the bus before it comes back under a new name,
  its jobs and subscribers kept -- the bus says its name's owner gone, and
  then the new one, never a move from one to the other: the starts under
  way wait for it for 10 s, the launcher's loop woken at that end, and it
  is followed to its new name (the review's finding 1, 2026-12-26). A
  manager gone for longer, and a system bus that cannot be reached or
  closes, fail every start under way. Reaching the system bus holds the launcher's loop at most
  2 s, and after a failure every start fails at once for 10 s, so that a
  hung system bus keeps no connection from its verdict. At most one ask
  and one answer a name are in flight, of at most 1 376 bytes each, which
  the kernel charges some 2.3 KiB of a socket's buffer: 32 names take at
  most half of the default 208 KiB either way, and the broker's reports
  in flight, with every connection awaiting its verdict, stay below the
  whole, so that neither end of the controller waits on the other (the
  controller's test computes the charge).
- **`UpdateActivationEnvironment` is refused `AccessDenied` on every
  bus**, the system bus's half decided with it ahead of 07-busimages1: the
  broker has one driver for both buses, and the system bus's services are
  started with what their units say too -- where `dbus-broker` lets a
  privileged caller set it. A departure from the research's invariant 2
  (§4.3, SE-14: a
  session bus's update limited to the session target's units, which
  07-busimages1's item 2 carried): what a service is started with is its
  unit's, and a person's session's environment is the typed list its
  units are written from (01-sessionunits item 4), which no caller of the
  bus changes -- there is no session target whose units the update could
  reach, the person's manager being gone. Of the programs on an image,
  `dbus-update-activation-environment` (Debian's `dbus-bin`) calls it, and
  nothing on an image runs that program: atomos starts no X session
  (`/etc/X11/Xsession.d`), and no program of atomos's calls the method.
- **What waits:** the system bus's half (`ActivationRequest` to systemd's
  owner, `ActivationFailure` accepted from it alone, the system bus's
  unit), 07-busimages1; the person's bus as the own broker in the image,
  its unit, the templates and their authority entries, 01-sessionunits,
  whose claims prove activation end to end; a unit's failure after its job
  ended `done` is told by the 120 s bound, not by watching the unit's
  state as `dbus-broker` does (a later block's, should a measurement ask
  for it).

## The policy (amended 2026-12-26, M22.37 part 2)

Part 2 (block buslauncher2) builds the compiler of the policy files and
the broker's judgment by them. [Decision
0240](0240-the-broker-s-name-ownership-and-each-connection-s-budget.md)'s
amendment of the same day says what replaces its `Ownership`.

- **One compiler, the crate `atomos-bus-policy`.** A library the bus and
  the image's build and the modules share -- the policy's language, its
  compiler and its compiled form, nothing of the bus's running -- so that
  neither links the bus's program (§5d rule 4). It reads `dbus-daemon`'s
  XML, the subset that packages write, with `atomos-xml` (its `document`),
  and compiles it into one typed `Policy` per bus: the default context's
  rules, each group's and each user's, every rule with its file and line.
  Its semantics are `dbus-daemon`'s 1.16. The contexts apply in this
  order: the default context, then the groups, then the user. The last
  rule that matches decides, and where no rule matches the message is
  denied. `own_prefix` and `send_destination_prefix` match a name and
  the names below it, element by element.
- **What it refuses, with the file, the line and why.** Every refusal
  names the file, the line and column, and the reason; the reasons are
  written whole in the golden files `crates/atomos-bus/tests/golden/policy/`.
  The brief's four:
  - `at_console`: who sits at a seat is no principal the bus can verify; a
    seat's rights are its session's and polkit's.
  - `context="mandatory"`: there is no layer above the image's policy.
  - `eavesdrop`: watching messages to others is `BecomeMonitor`'s, which
    the bus grants by its own rule (P2).
  - the reply rules, `send_requested_reply` and `receive_requested_reply`:
    the bus lets through each reply a call waits for and drops every other
    itself.

  And beyond the brief, each a departure from it (the review of
  buslauncher2, finding 5):
  - a rule's `user` and `group` (`dbus-daemon`'s rules of who may connect):
    who may connect is the socket's and the launcher's judgement of each
    connection.
  - `send_broadcast`, `min_fds` and `max_fds`: no policy of atomos's
    images needs them, and the compiler takes only what they need; no file
    of the host's packages uses them.
  - an `<include>`'s `if_selinux_enabled` and `selinux_root_relative`:
    atomos's images run no SELinux.
  - every element of the bus's own configuration -- `<type>`, `<user>`,
    `<fork>`, `<keep_umask>`, `<listen>`, `<pidfile>`, `<servicedir>`,
    `<servicehelper>`, `<auth>`, `<standard_session_servicedirs>`,
    `<standard_system_servicedirs>`, `<syslog>`, `<allow_anonymous>`,
    `<apparmor>`, `<selinux>`, `<associate>`: the bus's own configuration
    is atomos's, never a package's.
  - a prefix of one element (`own_prefix="org"`,
    `send_destination_prefix="org"`), which `dbus-daemon` 1.16.6 takes
    (measured): no bus name has one element, and such a prefix would grant
    a whole tree of names unawares.
  - a unique name in a rule (`send_destination=":1.1"`), which
    `dbus-daemon` takes (measured): a connection's unique name is the
    bus's to give at connection time, and no file can know it.
  - and, as `dbus-daemon` refuses them too: a member with neither an
    interface nor a path (not every message has an interface), an error's
    name with an interface or a member, a rule of no attribute, attributes
    of two kinds of rule in one (`own` with `send_*`, `send_*` with
    `receive_*`) or two that exclude each other (`own` with `own_prefix`,
    `send_destination` with `send_destination_prefix`), a `<policy>` of no
    or of more than one holder, a context other than `default`, a user or
    group of no name, a name, an interface, a member, an error, a path or a
    kind of message its grammar refuses, an `ignore_missing` other than
    `yes` or `no`, an `<include>` or `<includedir>` that names nothing, an
    element or attribute of another namespace or not the format's, text
    where none belongs, and a file that is no XML document `atomos-xml`
    reads (a document type with an internal subset among them).

  `<include>` and `<includedir>` are followed within `/usr/share/dbus-1/`
  and `/etc/dbus-1/` only, to a depth of 16, never in a circle. It sets
  aside what `dbus-daemon` ignores, and says so in the launcher's journal:
  a `<limit>` (NetworkManager's file has two) and a user or group the
  machine does not have.
- **The defaults before any file.** They are system.conf's, kept in code
  (`Policy::of`). On the system bus, `own` and method calls are denied,
  signals are allowed, every call to `org.freedesktop.DBus` is allowed (the
  bus judges its own privileged methods, as it does monitoring) but
  systemd's `org.freedesktop.systemd1.Activator`, sent to the bus, which
  the superuser alone may send, as system.conf's last rule of the default
  context and its `<policy user="root">` say (the review of buslauncher2,
  finding 1), and receiving is allowed. On a session bus, everything is
  allowed.
- **Where it runs.** The launcher compiles the machine's files at its start
  and on every `ReloadConfig` and `SIGHUP`. It reads
  `/usr/share/dbus-1/<bus>.d/*.conf` and `/etc/dbus-1/<bus>.d/*.conf`,
  each directory in name order, then `/etc/dbus-1/<bus>-local.conf`, with
  users and groups from `/etc/passwd` and `/etc/group`. A launcher whose
  policy does not compile does not start (status 78, `EX_CONFIG`), and
  its journal names the file and the line. On a reload that does not
  compile, the bus keeps the policy it has: the waiting `ReloadConfig`
  calls are answered `org.freedesktop.DBus.Error.Failed`, and the journal
  says why. The image's audit compiles every policy file an image ships,
  and `atomos validate` compiles the policies the modules write. Both use
  the same compiler.
- **The judgment.** A method call and a signal are judged once their
  recipient is known. Sending is judged by the sender's principal against
  every name the recipient owns or waits for: one that holds none meets
  only the rules that name no party, as no rule may name a unique name.
  Receiving is judged by the recipient's principal against the sender's
  names, and the bus's own signals too. A connection's `Hello` is judged
  by no rule, as `dbus-daemon` judges nothing before a connection has its
  name; a connection's groups are its supplementary groups and its
  effective group. A broadcast signal reaches only the
  recipients whose policy lets them receive it, so a match rule never
  widens what a policy allows. A call to the bus, or a call without a
  destination, is judged as one sent to `org.freedesktop.DBus`. Replies
  the bus expects (a return or an error to a call it routed) pass without
  a rule, as `dbus-daemon` lets requested replies through. A denied call, and
  a denied signal to one connection (as `dbus-daemon` answers it, measured),
  is answered `AccessDenied`, naming the connection, its principal (user and
  groups), what it sent, and the rule that decided with its file and
  line, or "no rule allows it". The journal says it too. A denied
  broadcast is not said, so a signal cannot flood the journal.
- **The controller: `de.ts13.atomos.Bus.Controller3`.** The policy is part
  of the controller's set, so the set is a new interface: version 3, after
  version 2 (decision 0240's budgets and the activation) had landed. `Start`
  and `Configure` carry a `Configuration` (monitoring, the compiled policy
  `a(yubya{ys}st)`, the limits `(tttttttt)`, and the names the bus may
  start). The new `Unconfigured` carries why a reload did not compile.
- **A start is judged before it is asked.** A call or a signal to an
  activatable name nobody owns is judged by its sender's rules of sending
  before the name is asked to be started, the name standing for its owner
  to be -- which will hold that name and no other --, and one they deny is
  refused `AccessDenied` with nothing started; the rules of receiving
  wait for the owner, and the message is judged whole once it is handed to
  it. So `dbus-daemon` judges it: `bus_activation_activate_service`
  (bus/activation.c) calls `bus_context_check_security_policy` (bus/bus.c)
  with no recipient before it activates, and
  `bus_client_policy_check_can_send` (bus/policy.c) meets a
  `send_destination` with the message's destination there.
  `dbus-broker` does not: `driver_forward_unicast` (src/bus/driver.c)
  queues the message by `activation_queue_message`
  (src/bus/activation.c), which asks the start at once, and judges it by
  the sender's policy only once the name is owned, so a denied sender
  starts the service (the coordinator, 2026-12-27: a sender the policy
  denies must not start a unit).

## The descriptors a broker may hold (amended 2026-12-29, block busunitshare)

A broker takes the descriptors its unit gives it up to **2^20,
1 048 576**, the kernel's own default bound of a process's
(`fs.nr_open`), where it took up to 65 536 (`program::DESCRIPTORS`; the
coordinator's ruling 1, 2026-12-29). Each place that holds a connection --
a unit, or a connection of no unit -- keeps a reserve of 506 for its
reads, and a user's places are admitted within its share (decision 0240,
amended 2026-12-29, "No unit stops another's reads"). A desktop's session
bus held 90 places and its system bus 82 (measurement 0171, addendum
2026-12-29): at 65 536 a lone person's share would have held 64 places of
one connection each, at 2^20 it holds 1 031. The buses' units give the
broker `LimitNOFILE=1048576` (block 07-busimages1, which writes them);
systemd's own hard default, 524 288, would hold 515.

**What it costs:** a descriptor costs the broker its table's slot, 8 bytes,
as it is used -- at most 8 MiB --, and a descriptor passed is a reference
to its sender's file, not a copy; the broker waits on its sockets alone,
which the connection caps bound. What its users may make it hold is
bounded by decision 0240's ledger as before, not by this number.

## The alternatives

- **`dbus-broker` itself, packaged.** It is C, it has its own launcher, and
  it would mean a second codec beside the one every atomos process speaks.
  The owner's decision (Q-590) was a broker of atomos's own.
- **Async Rust (tokio) around the core.** One thread with `poll` or
  `epoll` is all a bus needs, and an executor brings dozens of crates and
  hidden concurrency into the process that sees every message.
- **Forwarding the original header.** That is cheaper, but it forwards
  whatever fields a sender invented. Both references rewrite the header.
- **Decoding each body into values before forwarding.** That is simpler,
  but it costs up to 24 times a body's size in memory (measurement 0162:
  24 MiB for 1 MiB of bytes) and an allocation per value.

## What it costs

| What | Size |
|---|---|
| `atomos-bus` | about 5 400 lines, tests included |
| `atomos-dbus` additions | the in-place check, the argument reader and `Message::error_to` |
| `atomos-syscall` additions | `socket_peergroups`, and `EMFILE` and `ENFILE` named |
| New dependencies | none; it uses `bitflags`, `thiserror` and the workspace's own crates |

## What checks it

- **Unit tests per module and on the broker.** They cover:
  - the spec's conformance cases for `Hello`, names and their signals,
    routing, errors by kind, descriptors, credentials, every method of the
    bus's interface, monitoring, and forgery;
  - what breaks the protocol, for each `Violation`.
- **Property tests:**
  - names: every queue stays whole under any requests and releases;
  - replies: every call is answered once or owed once;
  - match rules: the index finds exactly whom a brute-force hold finds;
  - `atomos-dbus`: the check agrees with the grammar read, and every
    marshalling test holds the check to decoding's result.
- **Integration tests on real sockets** (`tests/bus.rs`):
  - a call and its reply through a name, and signals by rule;
  - a descriptor passed from one client to another;
  - a callee hanging up;
  - a slow reader of 2 MiB;
  - a protocol breaker closed;
  - a client gone before its answer;
  - a listener failing.

  `tests/exhaustion.rs` covers `EMFILE`.
- **The policy (2026-12-26).** These checks cover it:
  - `policy/tests.rs`: decision tables of the defaults, `own`, `send` and
    `receive`, every refusal with its line, the order of the files and
    includes;
  - a property test against a model of "the last match decides";
  - a property test that nothing is allowed on a system bus that no
    allowing rule matches;
  - metamorphic tests: a file split in two, and its principals'
    blocks moved, decide the same;
  - `tests/policy.rs`: breakers through the bus;
  - `tests/differential.rs`: one conversation under six policies, held to
    `dbus-daemon`;
  - the launcher's trials in `tests/program.rs`: the machine's files
    judged, a reload compiled again, and a refused file ending the start
    with its line;
  - the fuzz target `read_bus_policy`.
- **Oracles** (`tests/clients.rs`). systemd's sd-bus (`busctl`), GLib's
  GDBus (`gdbus`) and libdbus (`dbus-send`) each talk to the broker
  through a relay that records both directions.
- **Transcripts** (`tests/transcripts.rs`). Five recordings of those
  clients are kept in `tests/golden/transcripts/`, and each is replayed
  into a fresh broker, which must answer byte for byte. This is the
  standing oracle that B6 extends.
- **The fuzz target `drive_dbus_broker`.** It feeds four greeted
  connections arbitrary bytes and descriptors, hangs them up and puts new,
  unauthenticated connections in their place, and reads everything the
  broker writes back as authentication lines and then whole messages that
  hold to the protocol.
