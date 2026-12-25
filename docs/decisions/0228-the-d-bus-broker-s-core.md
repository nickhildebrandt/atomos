# 0228 -- The D-Bus broker's core: `atomos-bus`

**Date:** 2026-12-21 · **Status:** amended; accepted. The broker design's
row B2, assigned as M22.36, is built here. The process, its launcher and its
policy come with B3. · **Paragraphs:** §3, §5, §14 · **Amends:** [decision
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
  and gives each principal its share (research §4.4).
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

Two methods wait for B5's activation:

- `StartServiceByName` answers `ServiceUnknown`, because nothing is
  activatable yet -- for every name, an owned one and one that is no name
  among them, as `dbus-daemon` looks for a name's activation before its
  owner and reads no name's syntax (amended 2026-12-22: the code answered
  an owned name `ALREADY_RUNNING`, and one that is no name `InvalidArgs`,
  until `atomos-bus`'s differential tests held it to `dbus-daemon`);
- `UpdateActivationEnvironment` is refused with `NotSupported`.

`ReloadConfig` succeeds, because there is nothing to reload until the
launcher's policy exists.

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

`event_loop::EventLoop` is one thread. It waits on the listening socket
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
- **`poll(2)` for now.** It waits with `poll(2)`, the one wait
  `atomos-syscall` has on this tree. `epoll(7)` comes with the event-loop
  lane's system calls (decision 0149), and the loop moves to it then. That
  is named in row M22.36's amendment.

### What waits, and where

| What | Row |
|---|---|
| The broker's program, its launcher and controller, the policy compiler, visibility, and the broker confining itself (Landlock with no path, its own seccomp list) | M22.37, B3 |
| Quotas per principal: an outbox that grows without bound for a reader that never reads, match rules and names per connection | M22.38, B4 |
| Activation through systemd, `StartServiceByName` and `UpdateActivationEnvironment`, the units, the images' switch | M22.39, B5 |
| More transcripts, the driver cases of `dbus-daemon`'s and `dbus-broker`'s suites, breakers, a performance gate, QEMU claims | M22.40, B6 |
| A monitor's rule `destination=':1.N'` held to the connection a well-known destination resolves to, as `dbus-daemon` holds it; the bus compares the name the message carries | M22.40, B6 |
| The wait on `epoll(7)` | M22.36's amendment, after decision 0149 lands |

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
