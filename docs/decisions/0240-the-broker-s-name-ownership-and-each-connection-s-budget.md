# 0240 -- The broker's name ownership and each connection's budget

**Date:** 2026-12-21, amended 2026-12-26 (name ownership by the compiled
policy, below), amended 2026-12-31 (the bus's own reserve of
descriptors, below) · **Status:** amended; accepted 2026-12-25 (the coordinator, on the
review of M0.129: built, a detail of the implementation); before: proposed · **Paragraphs:** §3, §5, §12
("Everything has a rate limit") · **Amends:** [decision
0228](0228-the-d-bus-broker-s-core.md) · [measurement
0171](../measurements/0171-the-broker-s-budgets-measured.md) · roadmap
M22.37 (B3), M22.38 (B4) · Q-590 · **Amended by:** block
busquotas (2026-12-26, M22.38's remainder: "Accounting per principal"
below) · block busreadshare (2026-12-28: "No user stops another's reads"
below) · block busunitshare (2026-12-29: "No unit stops another's reads"
below)

## Context

QA's two security reviews of the broker's core (decision 0228, M22.36)
found three faults that a bus in an image must not have:

1. **Name ownership.** `RequestName` in `broker/driver.rs` let any
   connection own any well-known name. On the system bus that is a
   squatter's way to impersonate a service: whoever asks first for
   `org.freedesktop.NetworkManager` receives the calls meant for it.
2. **Bounded outboxes.** `push` in `broker/peer.rs` had no bound. A
   connection that subscribes to signals and never reads made the bus keep
   every message for it, without end: one local process could exhaust the
   bus's memory.
3. **Match rules.** `add` in `matches.rs` had no cap per connection, and
   `add` and `remove` scanned a connection's rules one by one, so a
   connection's cost to the bus grew with its rules.

The two references answer these as follows:

- **`dbus-daemon`** 1.16 holds `RequestName` to its configuration's `own`
  rules. Its system bus refuses every name nobody is allowed
  (`<deny own="*"/>`). Its limits are per connection: 127 MiB queued, 64
  descriptors, 512 rules, 512 names and 128 waiting replies on the system
  bus. A full queue makes it refuse the *sender* with `LimitsExceeded`,
  and a broadcast to a full queue is dropped for that receiver alone.
- **`dbus-broker`** 37 has the same policy model. Its launcher starts from
  8 MiB, 64 descriptors and 256 rules per connection, multiplies each by
  64 connections per user, and charges the products to each user with a
  fair-share allocator. Over quota, calls and unexpected signals are
  refused or dropped. A *reply* or a *subscribed signal* that a receiver
  cannot take ends that receiver ("does not have the resources to
  receive"): delivery is never broken in silence. A broadcast is charged
  to no sender (`connection_queue(..., NULL, ...)` in `driver.c`), so no
  sender's share protects a receiver from another's signals.

## Decision

### Name ownership: each name with its users, from the launcher

The broker reads no file (decision 0228), so the policy is handed to it in
its `Options`, as who may monitor it is. `Ownership` maps each listed name
to the users that may own it. A name not listed follows `Unlisted`:

| `Unlisted` | Where | A name not listed |
|---|---|---|
| `Refused`, the default | the system bus | nobody may own it |
| `Permitted` | a person's session bus | anybody connected may own it |

- **A listed name is its users' alone, on every bus.** That is the
  research's invariant (`research/dbus-broker.md` §4.3): a name an image's
  unit declares may be owned only by that unit. On a session bus too, a
  listed name cannot be squatted.
- **The superuser is no exception.** Debian grants `root` its names one
  by one, as it grants any other user.
- **A request to wait in the queue is held to the policy too.** A refusal
  leaves the asker nothing. `ReleaseName` is never refused.
- **`AccessDenied`** names the connection, its user and the name, as
  `dbus-daemon`'s refusal does.
- **The model is uids alone.** Measurement 0171 found that the policies in
  use need no more: on a Debian 13 host, the system bus's 30 files that
  allow a name allow 36, every one an exact name to a `user=`. None allows
  a name to a group, none by prefix, none to everyone. Groups, prefixes
  and a unit's identity come with the launcher's compiler (M22.37) when a
  policy needs them. The model is built to take them: a grant's set of
  users becomes a set of principals.

### Amended 2026-12-26: ownership by the compiled policy (M22.37 part 2)

The launcher's compiler is built (block buslauncher2, [decision
0228](0228-the-d-bus-broker-s-core.md)'s amendment "The policy"), and
`Ownership` and `Unlisted` are gone. A name is owned by the compiled
policy's `own` and `own_prefix` rules, with `dbus-daemon`'s semantics:
the default context, then the connection's groups, then its user, and the
last rule that matches decides. The system bus's defaults deny `own="*"`,
and a session bus's allow it. This changes three points of the decision
above:

- **Groups and prefixes come now.** The host's files that the compiler
  must read hold them beside the users. The grant's set of users became
  principals, as the decision foresaw.
- **A name a file lists is, for now, its users' alone only on the bus
  whose files list it.** The policy of one bus is that bus's files: a
  session bus allows every name unless a session file denies it. That is
  the price of `dbus-daemon`'s semantics, which the differential tests hold
  the broker to (the coordinator's ruling on the review of buslauncher2,
  finding 2, option a: the per-bus semantics hold). The decision's
  invariant is not dropped: that a name the policy grants is its users'
  alone on every bus, a person's session bus included, is owed, as
  REQ-PERM-275 ("not met until M22.37"), and comes with part 3
  (06-buslauncher), which binds a name to the units that declare it with
  their identity. REQ-PERM-110 says what holds until then.
- **`AccessDenied`** names the connection, its user and groups, the name,
  and the rule that decided it with its file and line, or "no rule allows
  it".

The superuser is still no exception, a queue request is still held to the
policy, and `ReleaseName` is still never refused. `tests/ownership.rs`
became `tests/policy.rs`.

### Each connection's budget

`Limits`, in the bus's `Options`, gives each connection a budget. Each
number sits high on purpose (§12): nothing in ordinary use meets it. The
launcher chooses `Limits::system()`, the default, for a system bus and
`Limits::session()` for a person's session bus, whose clients hold more
rules.

| Budget | System bus | Session bus | Reason |
|---|---:|---:|---|
| Outbox bytes, each frame counted with its place in the queue | 8 MiB | 8 MiB | The figure per connection `dbus-broker`'s launcher starts from. 15 times the largest backlog on a desktop's session bus in ten days: 530 141 bytes, the shell's. |
| Outbox descriptors | 64 | 64 | Both references' figure. 21 times the largest measured: 3. |
| Match rules, each addition counted | 512 | 4 096 | The system bus's is `dbus-daemon`'s; `dbus-broker`'s 256 would leave the shell's measured 209 1.2 times. The session bus's is 19.6 times those 209, the room the other budgets have; `dbus-daemon`'s `session.conf` allows 50 000. At 4 096 rules of at most 1 024 bytes, kept twice by the match index, a connection's rules hold at most 8 MiB, as its outbox may. |
| Calls waiting for replies | 1 024 | 1 024 | Eight times `dbus-daemon`'s system bus (128), for session clients that call many services at once. About 100 KiB of the bus's memory at the cap. `dbus-daemon` keeps no peak of them; a quarter hour of the session bus watched saw no caller wait for more than two (measurement 0171), a floor, so the session bus keeps the system bus's number rather than one sized from it. |
| Names owned or waited for | 512 | 512 | `dbus-daemon`'s system bus. 27 times the most measured: 19, the shell. |
| A match rule's text | 1 024 bytes | 1 024 bytes | `dbus-daemon`'s `DBUS_MAXIMUM_MATCH_RULE_LENGTH`, which refuses longer ones with `LimitsExceeded` (measured). Four times the longest measured: 269 bytes. |
| Patience with a reader that takes nothing | 25 s | 25 s | How long libdbus and GDBus wait for a reply by default: a client that reads nothing for as long has given up on every call it made. |

### An outbox shared out: who each frame is charged to

The first form built gave each receiver one budget that every sender
shared, and ended the receiver when anything it was sent went over. The
review found what that allows: **one connection could end any other.** It
sends the victim a call of 9 MiB, which an outbox within its budget takes;
then one small signal the victim's rule matches, one leaving said to it,
or any reply to the victim's own calls finds the outbox over its budget,
and the victim is ended however fast it reads -- the event loop writes
only one socket's buffer, about 200 KiB, a round. So each frame in an
outbox is now charged to one of three, each with its own bound:

| Charged to | What | Bound | Beyond it |
|---|---|---|---|
| **Its sender** | a call, a signal, a monitor's copy of a connection's message: what the receiver did not ask for by a call of its own | the sender's fair share of the budget, as `dbus-broker`'s `user_charge` reckons it | a call: the caller gets `LimitsExceeded` ("the sender's share of the destination's outbox is full", after `dbus-broker`'s "Sending user's quota exceeded"), and no reply waits for it. A signal or a copy: not sent to that receiver, there being nobody to tell |
| **The receiver** | a reply to its own call | the budget | the reply is dropped, and the bus answers the call with `LimitsExceeded` in its place: the call is answered, and nobody is ended |
| **The bus** | its own answers and signals -- `NameOwnerChanged` among them --, copies of them for a monitor, and authentication's lines | the budget: a hard ceiling | the receiver is ended (`Ending::Unread`) |

**The fair share** is `dbus-broker`'s (`user_charge_check` in
`src/bus/user.c`): with `n` senders holding frames in an outbox, the one
adding counted in, a sender holding `h` may add `c` where
`(n + 1) × (h + c) − h` is at most what the senders together left of the
budget, with overflow refused. A lone sender gets half the budget, each
further sender a share of what is left, and no number of senders takes
it all. Descriptors are shared out the same way.

**Where nothing of a charge waits, a frame of it is taken whatever its
length,** so that a message as long as a message may be -- the spec's
128 MiB -- or with as many descriptors as the kernel passes, still reaches
a reader that drains. Each of the three therefore holds at most the
budget or one frame, whichever is more, and an outbox at most three times
that.

**A reader is ended where it takes nothing, or leaves a budget of the
bus's own unread.** An outbox over its
budget whose connection writes nothing of it for the bus's patience, 25 s,
ends that connection (`Ending::Stalled`); any byte it takes starts the wait
again. `Broker::expire` looks after every round of the event loop, and
says how long until the next may stall, which the loop waits no longer
than. The one other ending for what a connection is sent is the bus's own
ceiling: a connection that leaves a whole budget of the bus's own
messages unread -- about 30 000 `NameOwnerChanged` -- is ended as
`dbus-broker` ends a receiver that cannot take what it subscribed to,
rather than left with a wrong picture of the bus. That is the hard
ceiling of what a reader asked for: past it, the bus can only drop what
the reader subscribed to, hold more without bound, or slow whoever makes
the bus speak -- and so let a stalled subscriber delay every service's
names. A reader that reads each round as fast as the bus writes is never
near it; one that pauses can be, where others take and give back names
in a loop (below, "What it leaves").

### Over budget: refuse the asker, end the reader that takes nothing

| What would go over | Answer |
|---|---|
| A call beyond its sender's share of the callee's outbox | the caller gets `LimitsExceeded`; no reply waits for it |
| A signal, or a monitor's copy, beyond its sender's share | not sent to that receiver: there is nobody to tell |
| A reply beyond the budget of the caller's replies | the bus's `LimitsExceeded` goes to the caller in its place |
| A rule, a name or a waiting call too many | the asker gets `LimitsExceeded` |
| A rule longer than 1 024 bytes, or a monitor's rules more than the budget | the asker gets `LimitsExceeded` |
| The bus's own message beyond the budget of the bus's own | the **receiver** is ended (`Ending::Unread`) |
| An outbox over its budget, nothing of it taken for 25 s | the **receiver** is ended (`Ending::Stalled`) |

This follows `dbus-broker` for unicasts and for the bus's own signals:
dropping a `NameOwnerChanged` for one receiver would leave that client
with a wrong picture of the bus, and a client whose connection ends knows
it, and reconnects. It departs from `dbus-broker` for broadcasts, which
`dbus-broker` charges to no sender (`connection_queue(..., NULL, ...)` in
`driver.c`), so that a burst of other connections' signals ends a
receiver that does not read them in time. Here a connection's broadcast
is its own to pay for: beyond its share, that receiver is not sent it.
The receiver misses a signal of a connection that sends more than its
share faster than the receiver reads -- a flood, which no client can
follow anyway -- and nobody's signal ends it.

**Ending is deferred and in turn.** A connection found over budget is
noted, is sent nothing more, and is read no further. Once the message the
bus is handling is handled, it is ended like a hang-up: its names are
handed on, its callers are told `NoReply`, and its leaving is said. If
saying that leaving ends another reader, that one is ended next, in a loop
and not by recursion. `Broker::ended` names every connection the bus
ended, with why: those that broke the protocol, left the bus's own unread
or stalled. The event loop closes each socket as soon as the broker has
ended it, and hands the ending to its runner, which says it in the
journal (the program, M22.37).

### The match index: a list, found by a hash map

A connection's rules are kept in two forms:

- a list, which a broadcast runs through in the order the rules were
  added;
- a hash map from each rule, in its one canonical form, to its place in
  the list.

`AddMatch` and `RemoveMatch` find a rule by the map, at once. A rule
removed for the last time leaves its place to the list's last rule. The
connections stay ordered by number (`BTreeMap`), so a broadcast's
recipients come out in order.

Measurement 0171 chose this form over two others:

| Form | 512 rules: add, remove, remove and add again | A broadcast on a bus like the session bus measured |
|---|---|---|
| The list scanned, before | 1.0 µs, 0.54 µs, 3.7 µs | 2.35 µs |
| A hash map alone | 0.28 µs, 0.24 µs, 0.31 µs | 3.6 µs (+53 %) |
| List and hash map, chosen | 0.58 µs, 0.39 µs, 0.44 µs | 2.44 µs (+4 %) |

A hash map alone lost the broadcast's early exit at the first rule that
matches, and that loss was larger than every saving on `AddMatch`. The
chosen form costs each rule a second copy of itself in the map. At the
budget, that is 512 copies of at most 1 024 bytes of text each, per
connection.

`atomos-dbus`'s `MatchRule` derives `Hash` for this.

## The alternatives

- **One budget every sender shares, the receiver ended over it,** the
  first form built. One connection could end any other (above).
- **Drop a broadcast for a full receiver, as `dbus-daemon` does,** whoever
  sent it. That drops the bus's own `NameOwnerChanged` too, silent loss,
  which the research's §4.4 rules out. Here only a sender beyond its share
  is not delivered, and the bus's own signals never are dropped.
- **Refuse the sender of a broadcast.** That would let one stalled
  subscriber silence a service for everybody (§12: "a single client must
  never be able to trigger a limit for everybody else").
- **End a reader for a reply it has no room for, as `dbus-broker` does.**
  A callee could end its caller with one reply longer than the caller's
  budget after another. The bus's error in its place answers the call.
- **End a reader the moment it is over its budget.** A reader at work,
  behind for a moment, would be ended for others' sending: the fault the
  review found. The patience of 25 s ends only a reader that takes
  nothing.
- **A bus-wide longest message well below the budget,** so that one frame
  never takes an outbox over it. That breaks the large messages the spec
  allows, and leaves the burst of many senders.
- **A per-user fair-share allocator now** (`dbus-broker`'s, research
  §4.4). Every app of a person shares one uid, so per-uid accounting cannot
  keep a flooding app from the shell. The hierarchy uid → unit →
  connection needs each connection's unit, which the launcher's identity
  through `atomos-peer` (M22.37) brings. Until then, the per-connection
  budget and each sending connection's share of it bound what any one
  connection can make the bus hold.

## What it leaves

- **Per-principal accounting** (uid, then unit) and **the bus's own
  reserve of descriptors** stay in row M22.38. Until they come
  (amended 2026-12-26: they came, with a cap of connections per user and
  each bus's longest message -- "Accounting per principal" below; the
  three points that follow held until then):
  - shares are per sending connection, so one user's many connections
    each get a share of a receiver's outbox: together they fill the
    senders' budget, never more, and end nobody;
  - many connections of one user can still bring the bus to its
    descriptor limit, as decision 0228's "What exhaustion still costs"
    says;
  - the budgets bound each connection, not a user's sum: connections per
    user are not capped yet (`dbus-daemon` allows 256 on the system bus,
    `dbus-broker` 64).
- **A read is admitted by its connection's own count and the bus's
  total, never by its user's share** (block 07-busquotas): one user can
  fill the shared room through a few connections, and the bus then reads
  nobody -- no worse than before 07-busquotas, and a plain gate on the
  user's share would let a receiver block a sender; the fair read is its
  own block, 01-busreadshare, and `dbus-daemon` leaves the images only
  after it. (Amended 2026-12-28: it came -- "No user stops another's
  reads" below.)
- **What a connection that reads may still lose:** a signal of a sender
  beyond its share, while the receiver has not read what that sender sent
  before; and every sender's unasked frames while one frame longer than
  the whole budget waits for it, which leaves the senders nothing of the
  budget until it is read.
- **What can still end a connection that reads:** the bus's own ceiling.
  A connection whose rule takes every `NameOwnerChanged`, or that owns a
  name another may take from it, receives the bus's signals of what
  others do. One connection can take and give back names in a loop, about
  650 changes for each 64 KiB the bus reads from it, so that a receiver
  that pauses for about a tenth of a second under such a loop can find
  30 000 of them waiting and be ended before its 25 s are up, as
  `dbus-broker` would end it at its quota. On the system bus, names are
  owned by policy (M22.37), so the loop is one of connections made and
  closed, which a cap of connections per user (left in this row) bounds.
- **What one connection may make the bus hold** besides its budget: one
  frame of any length in each of an outbox's three charges, and the
  message it is sending, which the bus gathers until it is whole. Each may
  be as long as a message may be, 128 MiB. A bus's longest message, below
  the spec's, is `dbus-daemon`'s `max_message_size` (32 MiB on its system
  bus): a limit the coordinator may set with M22.38's accounting, as it
  changes what clients may send.
- **The compiler** that makes an `Ownership` from Debian's XML and from the
  image's units and apps, and the program that hands it in and chooses
  `Limits::session()` for a session bus, are M22.37's. Until then the
  policy is whatever the bus's runner hands in, and no image runs the
  broker before M22.39.

## Accounting per principal (amended 2026-12-26, block busquotas)

Row M22.38's remainder, built on the identity M22.37's first part gives
each connection (decision 0228, "The program and its launcher"), as the
research's §4.4 lays it out: accounting by principal, user then unit then
connection; connections per user capped; the bus's own reserve of
descriptors; and each bus's longest message.

### Shares by user, then unit, then connection

A connection's **principal** is a path: its user (`SO_PEERCRED`), the unit
of the system's service manager whose own group holds its process (its
identity, settled before its `Hello` is answered), and the connection
itself (`broker/principal.rs`). A receiver's senders' budget is shared out
along it (`broker/outbox.rs`):

| Level | Members | Rule | A lone member's part |
|---|---|---|---|
| users | every user whose connections hold frames in the outbox | the fair share above, `(room - others) / (n + 1)` | half of the budget |
| units within a user | the user's units holding frames, and each of its connections of no unit, a member of its own | the same | half of its user's part |
| connections within a unit | the unit's connections holding frames | divided evenly, `(room - others) / n` | its unit's whole part |

- **One user's many connections hold one user's share,** whatever their
  number: the 200 connections of one user that, shared by connection,
  took all but a sliver of a reader's budget now hold half of it at most,
  and a second user's calls to the reader are taken
  (`tests/budgets.rs`).
- **A person's flooding app leaves the person's shell a share:** every
  app of a person runs as the person's user, so a share by user alone,
  `dbus-broker`'s, cannot keep one from the other; the unit's level does.
- **Every level is asked.** A user or unit that holds more than its share
  already -- others came after it took it, or it took one frame of any
  length where nothing of the senders' waited -- is refused before
  anything below it is asked.
- **No room for one to come among a unit's connections.** A unit's
  connections are one program's; what one keeps from another is the
  program's own business, as is the order it sends in. Room kept at that
  level too would halve every sender's part once more: a lone sender would
  hold an eighth of a reader's budget, 1 MiB of 8, below twice the most a
  desktop's session bus queued for any connection in ten days (530 141
  bytes, measurement 0171). It holds a quarter, 2 MiB -- half of the
  4 MiB a lone sender held before this amendment, under the one-level
  share: a client's four calls of 512 KiB to itself, which the bus's
  socket test sent, are refused at the fourth now, and the test sends
  four of 384 KiB. The first form built kept room at all three levels;
  the broker's own tests met it, those four calls refused at the second.
- **Why not `dbus-broker`'s allocator.** The research (§4.4) names
  `dbus-broker`'s fair-distribution allocator, which reserves more for
  those to come, `(n + 1) log(n + 1) + n + 1` for `n` members. This
  amendment keeps the linear rule above, which is in force for the
  connections already: the allocator's exact form is in `dbus-broker`'s
  GPL source, read for ideas only (research §1); for a lone member it
  keeps more in reserve still, which would halve again what a lone
  sender holds, the point just made; and the linear rule already leaves
  the k-th to come about `1 / k^2` of the room. A comparison measured
  with many principals per receiver would settle it.
- **What a reply and the bus's own messages cost** is charged as before:
  to the receiver and to the bus.
- **Where the identity names no unit.** On a session bus today a person's
  apps run under the person's own service manager, in a group below the
  `user@.service` unit, which `atomos-peer` names as no unit of the
  system's manager (fail closed, decision 0216). Each such connection is a
  member of its own at the unit's level (`Place::Alone`), as a unit is,
  and the user's level bounds them all together: a person's flooding app
  holds its own share of the person's part, and the person's shell its
  own, where one place for all of them had let the app's connections take
  what the shell's calls needed (the review of block busquotas, finding
  1, the coordinator's ruling (a), 2026-12-26). The level groups a
  program's connections once its identity names the unit its app runs in
  on the person's manager -- the coordinator's P1 runs grant-holding
  services as system units with `User=` (M22.39), and the app's identity
  is M22.37's third part.

### Connections per user

`Limits::connections`: **256** on a system bus and **2 048** on a session
bus. A connection beyond its user's cap is refused as it is accepted,
before its `Hello`, alone (`Unadmitted::Connections`), and the journal
says "the bus refused a connection: its user N holds 256 connections, as
many as one user may".

| Bus | Cap | Reason |
|---|---:|---|
| system | 256 | `dbus-daemon`'s system bus (`max_connections_per_user`), and 4.2 times the most one user held on a desktop's system bus, 61, the person at its seat (measurement 0171's addendum of 2026-12-26). `dbus-broker`'s 64 would leave that person 1.05 times. |
| session | 2 048 | 21.8 times the 94 connections a desktop's person held on its session bus (97 in measurement 0171's ten days), the room the other budgets have (15 to 27 times), and `dbus-daemon`'s bound of all of a system bus's connections (`max_completed_connections` in its `system.conf`). |

**What the cap does not bound,** whatever the row said of it: a loop of
connections made and closed. The cap counts connections held at once; a
user that connects and closes in a loop stays below it, and each round
makes the bus say two `NameOwnerChanged` -- the unique name's coming and
going -- to every connection whose rule takes them. What bounds the loop
is its speed: each connection waits for its identity's verdict, at most
64 at once (decision 0228), and its authentication. A reader that pauses
under such a loop can still meet the bus's own ceiling before its
patience is up, as "What it leaves" says for names taken and given back.
A bound of the rate itself -- a share of the bus's own messages by the
principal whose doing they are, or a rate of `Hello`s per user -- stays
in row M22.38.

### The bus's own reserve of descriptors

The bus keeps `RESERVED_DESCRIPTORS`, **261** (258 until 2026-12-31),
for itself, out of every user's share:

- its own eight: three standard streams, its end of the controller and its
  listening socket, and since its wait moved onto the event loop
  (amended 2026-12-31, decision 0228's amendment "One wait on the event
  loop") the loop's epoll instance and timer and the copy of the
  controller the loop watches;
- what one read of the controller may bring, as many as a message carries
  (253), which the launcher, no user, sends.

The two a connection takes as it is accepted -- its socket and its
process's pidfd, taken before its user is known, and so before a share
can be asked -- fit in the room of that read: the bus never reads its
controller while it holds a connection accepted and not counted, and a
connection accepted is counted in its user's share or closed before the
next one's pidfd is taken. (Amended 2026-12-31: on the event loop a wake
accepts up to the 64 connections that may await their verdict, a socket
each, before any is counted -- 65 descriptors with the pidfd of the one
being counted, within the read's 253 -- and counts or closes them all
before it reads the controller.) (The first form built
kept the two besides, 260; a reserve two larger than the bus can use
would have left the socket test below unable to tell a sixth descriptor of
the bus's own from none.)

The users share the rest of the descriptors the broker's process may hold
-- its unit's `LimitNOFILE=`, at most 65 536 (decision 0228; amended
2026-12-29: 2^20). The broker
is made with that limit (`Broker::new` takes it, so that no bus counts
against a limit other than its process's); a bus served inside another
process, a test's or the testkit's, is told that process's own soft limit
(`program::descriptor_limit`). The count is kept as descriptors come and
go (`broker/ledger.rs`), never by walking what the bus holds, and so is
each user's number of connections:

(Amended 2026-12-28: the three points that follow held until block
busreadshare; "No user stops another's reads" below says what a
connection holds and where each count is asked since.)

- **What a connection holds:** its socket and pidfd, the descriptors that
  came from it that no message took yet, and the descriptors of its
  frames while any outbox holds them -- one count shared by every frame a
  broadcast makes, so that each descriptor is counted once, and let go of
  when the last outbox has written it, after its sender left too. A
  reply's and the bus's own frames carry descriptors the bus holds
  already, a connection's pidfd, and are counted with it. What its
  connections hold is what a user holds.
- **A connection is accepted** only where its user's fair share of what
  the users share -- one level, by user, the rule of the outboxes' --
  admits its socket and pidfd and one read of it besides
  (`Unadmitted::Descriptors`, said in the journal): no connection is
  accepted that could not be read. The share by user is asked there
  alone.
- **A connection is read** only where what it holds itself admits one
  read more within `CONNECTION_DESCRIPTORS`, 506, two messages' worth --
  so that a message whose descriptors came in one read is always read
  whole, and a sender whose frames wait in outboxes waits with them --
  and where what all users hold admits one read more within what they
  share. A connection held so is not waited on for its bytes, which stay
  in the kernel's buffer; one that hung up then is let go with what it
  sent last unread. No receiver that leaves another user's frames
  unwritten thereby stops that user's other connections (the review of
  block busquotas, finding 5, the coordinator's ruling (a), 2026-12-26:
  reads gated per connection, the user's share asked at accept only).

So the bus never reads past what its users share, and never comes to the
limit where the kernel drops a sender's descriptors (`MSG_CTRUNC`) and the
bus must end that sender (decision 0228, "What exhaustion still costs",
amended so). A failure of `accept(2)` for `EMFILE` -- the process's limit
lowered beneath what the broker was made with -- is handled as before.

**What the ruling leaves:** a user's connections, each accepted while its
share admitted it and each read within its own 506, can together hold
what all users share, where no connection of any user is read until
descriptors are let go; a second user is still accepted, within its own
share, and its connections are read again as the first user's are
written or hang up. Holding a user's connections to its share as they are
read, too, is the per-user quota left in row M22.38 ("What it still
leaves"). (Amended 2026-12-28: it came, with a reserve for each user's
reads -- below.)

### No user stops another's reads (amended 2026-12-28, block busreadshare)

**The property.** Whatever a user does, as sender or as receiver, every
other user can always have one more message with its descriptors read:
any of its connections where none of them holds descriptors waiting, and
its holder (below), so that a message whose descriptors came in one read
is always read whole. The form above did not hold it: one user's
connections, each read within its own 506, could hold what all users
share, and the bus then read nobody (found by train F's port of
busquotas, `a44567bc5c`, whose test stated it as the rule).

**What is charged to a user** (`broker/ledger.rs`, one ledger, each count
kept as descriptors come and go):

- **its connections' sockets and pidfds;**
- **a reserve of `CONNECTION_DESCRIPTORS`, 506,** for as long as it holds
  a connection: room for the descriptors waiting in one of its
  connections, its *holder* -- the first of them to take descriptors while
  the user has none, until nothing waits in it or it leaves; then the next
  to take descriptors, which brings what waited in it from the pool into
  the reserve. Nothing but the holder's own reads fills it, so no other
  user can take it;
- **its part of the pool,** what the users share less every socket and
  pidfd and every reserve: the descriptors waiting in its other
  connections; those of frames queued for any of its connections --
  charged to it as their receiver once queued, a broadcast's once for
  each connection it is queued for, by whose doing they are, their
  sender's user; a
  pidfd the bus lends it in an answer, by its own doing; and those of its
  messages that wait for a name's start, by its own doing. The pool is
  shared by the one rule (`dbus-broker`'s, "Shares by user" above):
  among the users holding of it, then, within a user's part, among those
  whose doing it holds, the user itself among them -- as `dbus-broker`
  charges a receiver's user's quota by the sending user, its actor.

Each descriptor is still counted once in what the bus holds
(`Broker::descriptors_held`), however many receivers it is charged to.

**Where each is asked:**

- **a connection is accepted** only where what is charged to the users
  leaves room for its socket and pidfd and, where it is its user's first,
  its user's reserve (`Unadmitted::Descriptors`, said in the journal with
  its user, what it needed, what was charged and what the users share);
- **a connection is read** only where what waits in it admits one read
  more within 506, and where it is its user's holder or none of its
  user's connections is, else where its user's part of the pool admits one
  read more by its own doing;
- **a frame with descriptors is queued** only where its receiver's user's
  part of the pool admits them by its sender's user's doing; beyond it, a
  call is refused `LimitsExceeded` ("the sender's share of the descriptors
  the destination's user may hold is full"), a signal or a monitor's copy
  goes to nobody there, a reply is answered in its place by the bus's
  `LimitsExceeded`, a pidfd to be lent refuses its call, and a message to
  wait for a start is refused, each as its outbox's share is.

**Why it holds.** What is charged never exceeds what the users share: the
share's rule keeps the pool's parts within the pool, and a reserve or a
socket is added only where the room holds it. What the bus holds never
exceeds what is charged. A holder's read, within its user's reserve, adds
nothing to what is charged, so it is admitted whatever the others hold;
and nothing another user does fills a reserve -- a sender's frames are
its receivers', a receiver's unread frames are its own. The model test in
`broker/ledger.rs` asks the three over random users, connections, reads,
messages, frames and departures.

**How many users it holds.** Each user costs at least its reserve and a
connection's two. A system bus whose broker may hold 65 536 descriptors
shares 65 278 among its users: 128 users of one connection each
(65 278 / 508), 64 at the cap of 256 connections each. A connection of a
user new to the bus beyond that is refused as it is accepted, with its
journal line; the users that hold connections keep theirs. A desktop's
system bus held six users (measurement 0171's addendum): 21 times, the
room the other budgets have. A session bus is one user's. (Amended
2026-12-29: a reserve each place's, a place within its user's share, on a
broker of 2^20 descriptors -- "No unit stops another's reads" below.)

**Why not the others:**

- **The frames' descriptors their sender's, a read gated by the sender's
  user's share** (busquotas' first form): a receiver that never takes
  holds a sender's frames, and every connection of the sender's user
  stops (the review of block busquotas, finding 5).
- **A read gated by its connection's own count and the bus's total**
  (the ruling (a) of 2026-12-26, above): one user's connections, each
  within its bound, fill the room, and the bus reads nobody.
- **The descriptors charged to their receiver, a read gated by its
  user's fair share, no reserve:** a share shrinks with the users holding
  of it, and what each holds already is not given back. Fifteen users that
  took their shares in turn leave a sixteenth less than a read
  (65 278 / (16 × 17) = 239 < 253), and a message whose descriptors came
  in its first read would wait for ever.
- **A fixed quota per user** (`dbus-broker`'s maxima): holds the property,
  but bounds the bus to users times quota and leaves most of the room
  idle where few users hold much, as on every bus measured.
- **A deadline on frames with descriptors** (finding 5's option c): ends
  readers that read, and bounds no room.
- **A receiver over its part ended as `Stalled`:** a receiver over its
  part is refused more of it and holds only its share; the outbox's own
  patience still ends one that takes nothing of an outbox over its
  budget. Ending it for its part would end readers that read.

**What it costs.** A broadcast's descriptors are charged once for each
connection it is queued for -- signals that carry descriptors are rare;
a frame costs its outbox nothing more, its counts kept in one record
(`FRAME_COST` unchanged). The pool is asked -- a walk of the users holding
of it, and of those whose doing the asker's user holds -- for each
receiver of a frame that carries descriptors, and for a read only where
another connection of its user is the holder.

### No unit stops another's reads (amended 2026-12-29, block busunitshare)

**The property, one level down.** Whatever a unit does, as sender or as
receiver, every other unit -- of its own user or another's -- can always
have one more message with its descriptors read: any of its connections
where none of them holds descriptors waiting, and its holder. A
connection of no unit is a place of its own, as `broker/principal.rs`
makes it, and so is a connection whose unit is not yet settled. The form
before held it between users alone: one app became its user's holder by
sending a message's descriptors and never the rest, its other
connections filled its user's own part of the pool with messages they
never finished, and every other app of that person -- every app on a
person's bus, and every app's connection on the system bus -- then waited
unread until it left (the review of block busreadshare, finding 2; the
coordinator's ruling 2 (b), 2026-12-28).

**The reserve per place,** in the one ledger (`broker/ledger.rs`): each
place that holds a connection keeps a reserve of `CONNECTION_DESCRIPTORS`,
506, for its own holder -- the first of its connections to take
descriptors while it has none, until nothing waits in it or it leaves.
So what a holder that never finishes holds stalls its own place alone,
and a holder needs no patience of its own. **Why not a patience for a
holder** (`Limits::stall`'s kind): it ends the holder, but the unit's
other connections, which filled its user's part of the pool with
messages they never finish, stay, and the pool stays filled; ending
those too would take a patience for every batch waiting, and the other
units would still be read only once it ran out -- a delay, not
"always". Every share of a pool shrinks below one read as its members
grow ("Why not the others" above), so nothing but a reserve of each
place's own holds the property.

**The pool shared over the levels,** by the one walk the outboxes use
(`outbox::Level::share`, `principal::share` and `divided`): among the
users holding of it, then within a user among its places, then evenly
among a place's connections, and within a connection's part by whose
doing it is, its sender's user, its own user among them -- each level
asked. What is charged is charged to a connection's principal: a frame's
descriptors to its receiving connection, what waits in a connection not
its place's holder, a pidfd lent and a message waiting for a start to the
connection that asked.

**A connection is accepted as a place of its own:** its unit is settled
only after its authentication, and a read before then may bring
descriptors. It takes its socket, its pidfd and its reserve, and is
admitted only where its user's sockets, pidfds and reserves with them stay
within its user's share of what the users share -- `dbus-broker`'s rule,
among the users holding connections and one to come -- and where what is
charged leaves room for them (the coordinator's ruling 2, 2026-12-29: so
that no user takes every reserve, as first come would let one user's 128
connections of no unit take a bus of 65 536 descriptors). Beyond its
user's share it is refused with its journal line naming the user, what
its places take, its share and what the connection would add
(`Unadmitted::Share`); beyond the room, as before (`Unadmitted::
Descriptors`). The journal says a user's refusals for one bound -- its
share, the room, or its cap of connections: every refusal at accept --
once a window of 30 s, the journal's own window of a line: its first
whole, and the count of the rest, with the bound, once the window is over
(`program::REFUSALS_WINDOW`). Settled as of a unit
that holds a reserve already, a connection lets its own go; what waited
in it is its unit's holder's, or the pool's where another holds it.

**How many places it holds.** The broker may hold 2^20 descriptors
(decision 0228, amended 2026-12-29), its users share 1 048 315 (1 048 318
until the loop's three, 2026-12-31): a lone user's places of one
connection each, 1 031 (1 048 315 / 2 / 508); as
many users of one place each. A desktop's session bus held 90 places, its
lone person's share 11.5 times that; its system bus 82, the person's 59
of them, whose share beside the six other users is 255 places, 4.3 times
-- where the person's cap of 256 connections binds as soon (measurement
0171, addendum 2026-12-29). At 2^16 the session bus's person would have
held 64 places and the system bus's 13: a desktop's programs refused.

### Each bus's longest message

`Limits::longest_message`: **32 MiB** on a system bus, **128 MiB**, the
spec's, on a session bus.

- **The system bus's** is `dbus-daemon`'s (`max_message_size`), which
  every client of a system bus has been built against for as long as it
  has existed, and 63 times the longest message seen on a desktop's
  session bus in ten days: none was longer than the 530 141 bytes the most
  queued for or from one connection (measurement 0171), as a message is
  whole in its sender's and its receiver's queue once. It is a quarter of
  what one connection makes the bus gather and keep beyond its budgets
  ("What it leaves").
- **The session bus's** is the spec's, as `dbus-daemon`'s `session.conf`
  and `dbus-broker` take on a session bus: a person's programs may send
  each other what the spec allows, and nothing measured says which of them
  relies on it.
- **A longer message ends its sender** as soon as its first sixteen bytes
  say its length, before the bus gathers more of it
  (`Violation::Longer`), as `dbus-daemon` ends one; a message its sender's
  name, written in, makes longer than the bus takes is refused
  `LimitsExceeded` to its sender, as one made longer than the spec's is.
  The bus's own messages are its own to keep short.

### The controller's policy, version 2

The launcher hands the two new budgets to the broker with the rest:
`POLICY`'s budget is `(tttttttt)`, the connections per user and the
longest message after the six it had, and the controller's interface is
`de.ts13.atomos.Bus.Controller2` -- a change of the set is a new
interface (decision 0228). The activation's change of the set (the names
the bus may start, `POLICY` `(sb a{sau} (tttttttt) as)`, and its three
messages) came in the same version: neither change had landed, and the
number rises once for both (the coordinator, 2026-12-27).

### What waits for a start counts to its principal

A message to an activatable name nobody owns, and a
`StartServiceByName`, wait in the name's queue (decision 0228, amended
2026-12-26): what waits, and the start it asked, count to the principal
whose connection sent it, by the rule above (`broker/activation/`,
`outbox::Shares`, the one walk of the three levels an outbox's senders'
budget uses too):

- **a name's queue** of 1 024, in things waiting: a lone sender holds a
  quarter, 256; one user's ten connections of no unit together 462, below
  their user's half; a second user's one connection then 93;
- **what a principal has waiting over every name,** in bytes and
  descriptors, of an outbox's budget: a lone one a quarter, as in the
  outbox it would wait in once its callee came;
- **a waiting message's descriptors** are its sender's in the bus's
  count -- its own, its user's and the bus's -- until the frame it
  becomes is written in its owner's outbox, or its sender leaves; so its
  sender is read no further than what it holds allows, waiting
  descriptors among them. (Amended 2026-12-28: held once, and charged to
  its sender's user by its own doing while it waits, to its owner's user
  once queued; a connection is read as "No user stops another's reads"
  says.)

### What it still leaves

- **What one user may make the bus hold, in all.** The budgets bound each
  connection, the cap a user's connections: one connection may make the
  bus hold its three charges of at most the budget or one message each,
  and a message it gathers -- on a system bus 32 MiB gathered, a sender's
  and a reply's message of 32 MiB and the bus's own 8 MiB, 104 MiB --, so
  that a user at its 256 connections could make it hold about 26 GiB,
  more than the broker's 16 GiB of address space (decision 0228); with no
  message beyond the budgets', 256 × 3 × 8 MiB, 6 GiB. On a session bus,
  of 128 MiB messages and 2 048 connections, 392 MiB a connection and
  about 784 GiB a user: the address space ends the broker long before.
  `dbus-broker` bounds a user's
  bytes by a quota of its own across its connections (64 times 8 MiB);
  that slot of the research's §4.4 -- a user's bytes, descriptors, rules,
  names and pending replies, summed across its connections -- stays in
  row M22.38.
- **What one user's connections hold of the descriptors, together, as
  they are read** ("What the ruling leaves", above): the same per-user
  quota. (Amended 2026-12-28: built for descriptors, "No user stops
  another's reads"; a user's bytes, rules, names and pending replies
  summed across its connections stay.)
- **The property between units, not users alone** (amended 2026-12-29:
  built, "No unit stops another's reads" above). One unit of a user could
  stop the user's other units from being read: it became the holder by
  sending a message's descriptors and never the rest, and its other
  connections filled the user's own part with messages they never
  finished. Each place now keeps its own reserve, and the pool is shared
  by user, place, connection and whose doing. What stays: a place's
  connections other than its holder are read within their part of the
  pool alone, so a unit's own holder that never finishes stalls the
  unit's other connections -- the unit's own business, as the order it
  sends in is; and a person's apps on the person's own manager are each
  connection a place of its own until their identity names their unit
  (M22.37's third part), so each such connection costs a reserve.
- **One person as many users.** A user is a uid. A person whose account
  maps a subordinate range -- decision 0298's environments,
  `systemd-nsresourced` on request -- connects as many uids, each a user
  of its own: 128 such uids take every reserve on a system bus, and their
  further connections' sockets the pool. From then on every later user's
  first connection is refused (a service started later under an account
  of its own, a second person), and every frame with descriptors to
  anyone is refused `LimitsExceeded`, as a frame is charged to its
  receiver's part of the pool and never to its reserve: logind's
  `TakeDevice` reply among them. Connections already held stay read.
  Before this section a user's fair share at accept refused new users in
  the same way, at about 255 uids. Carried by row M22.38's named part
  "a connection charged to the owner of its user namespace": its pidfd's
  user namespace (`PIDFD_GET_USER_NAMESPACE`), that namespace's owner
  (`NS_GET_OWNER_UID`) as its user, so that one person's IDs are one
  user (the coordinator, 2026-12-28, ruling 1 (a) and (b), on the review
  of block busreadshare, finding 1).
- **The rate of connections made and closed** (above).
- **A socket test of two users** needs processes of two users, which a
  test may make only in a user namespace; the shares between users are
  tested on the broker without a socket, and the reserve on sockets of
  one user under the kernel's limit. (Amended 2026-12-28: the test of
  two users on a real bus is 07-busimages1's -- the first block whose
  images run the broker with a person and the system's services -- and
  its brief carries it: two real users on a real bus, one of them with
  subordinate IDs, holding descriptors back, and the other user's first
  connection still served (the coordinator, 2026-12-28, ruling 3 (a)).)

## What checks it

- **`tests/ownership.rs`** (since 2026-12-26 `tests/policy.rs`, by the
  compiled policy):
  - the system bus refuses every name its policy does not give, the
    superuser included;
  - a listed name is refused to other users, queue requests included;
  - a session bus permits unlisted names.
- **`tests/budgets.rs`, a breaker for each budget:**
  - the review's three ways to end a connection -- a 9 MiB call, then a
    signal its rule matches, a leaving said to it and a reply to its own
    call -- leave it connected, every message but the sender's signal
    beyond its share delivered;
  - 64 senders at once, each sending twice the reader's budget a round,
    and taking and giving back a name, end no reader that takes a little
    each look, its outbox over the budget the whole time with a reply of
    9 MiB to its own call, the clock moved by twice the patience a look;
  - a sender beyond its share of a stalled reader is not delivered, and a
    second sender gets a share of what is left;
  - a call beyond its sender's share is refused and owes nothing, a lone
    sender holding half the budget;
  - a reply with no room is answered by the bus's `LimitsExceeded`, the
    caller stays, and a monitor is shown the error, not the reply;
  - a connection that leaves the bus's own messages unread is ended;
  - a reader over its budget is ended only once it takes nothing for its
    patience, and waited for anew when it takes a byte;
  - where nothing of a sender's waits, its one frame of any length is
    taken;
  - descriptors are shared out as bytes are;
  - waiting replies, names and rules each have a cap, and a rule has a
    length limit;
  - a monitor's rules are capped, a connection's flood is held to its
    share of a monitor, and the bus's own unread end it;
  - a chain of endings is settled in turn;
  - a connection ended mid-read is read no further;
  - a connection whose authentication's answers go unread is ended, by a
    budget its answers reach before SASL's own end after 16 failures.
- **`broker/outbox.rs`'s unit tests:** the fair share is `dbus-broker`'s,
  to the byte, overflow refused; no number of senders takes the whole
  budget; a frame written lets go of its charge; a reader is stalled only
  when it takes nothing for its patience.
- **`budget.rs`'s unit tests:** the system and session budgets are the
  numbers derived, and differ in rules, connections and the longest
  message (amended 2026-12-26).
- **Accounting per principal (amended 2026-12-26):**
  - `broker/principal.rs`: each level's share, to the byte;
  - `broker/outbox.rs`: a lone sender holds a quarter; one user's 1 and
    200 connections hold one user's share and leave a second user its
    own; within a user each unit has a share and its connections of no
    unit are each a member of their own, a second one taking its share
    after the first floods; and a
    property against a brute-force model of the three levels' rule over
    every waiting frame, that the outbox takes a frame exactly when the
    rule admits it and a user never holds more than half of what the
    others leave;
  - `tests/budgets.rs`: 200 connections of one user flooding a reader of
    another end no reader and starve no third user's call;
  - `broker/activation/tests.rs`: what waits for a start shared by principal
    -- one user's ten connections, each filled to its last and one past
    it, then a second user's; a principal's budget over every name at its
    last byte -- and a property against a model that works the three
    levels from the list of what waits;
  - the same file's tests of the broker driven: ten connections of one
    user and a second user's one against a name's queue, and a waiting
    call's descriptors counted to its sender while it waits, while its
    frame waits in the owner's outbox, and let go when written or when
    its sender leaves;
  - `broker/ledger.rs`: a count kept in each count it is in until the
    last holder lets go; a user admitted where the room holds its
    reserve, at its last descriptor, a further connection of a user for
    its socket alone, the reserve let go of with the last connection, a
    user's part kept while the pool holds of it; the holder read within
    its reserve whatever the pool holds, a sibling within the pool, the
    holder let go of when nothing waits in it or it leaves; the pool
    shared by user and then by whose doing, at each share's last
    descriptor; and a model over random users, connections, reads,
    messages, frames queued from one user to another and departures, that
    what is charged never exceeds what the users share, what the bus holds
    never exceeds what is charged, and every user's holder -- or any
    connection of a user where nothing waits in its connections -- is
    read (amended 2026-12-28);
  - `broker/ledger.rs` (amended 2026-12-29): a place admitted within its
    user's share and the room, each at its last descriptor, a connection
    settled as of a unit that holds a reserve letting its own go; the room
    bounding what a user's share admits; a holder that never finishes
    stalling its own place alone while the user's other unit and its
    connection of no unit are read; the pool shared by user, place,
    connection and whose doing, each at its last descriptor; a connection
    moving to its unit, what waited in it its unit's holder's or the
    pool's; 1 031 places of a lone user and as many users on a bus of
    2^20; and the model extended to units -- random users, connections
    settled as of one of three units or none, reads, frames and departures
    -- that a connection is admitted exactly where its user's share and
    the room hold it, and every place's holder, or any connection of a
    place where nothing waits, is read;
  - the broker's unit tests (amended 2026-12-29): an app that never
    finishes stalls its own unit, and its user's other app and its
    program of no unit are read, a message of theirs whose descriptors
    came in one read read whole; a unit flooding another unit of its own
    user held to the receiving connection's part and its sibling's, each
    at its last descriptor, the flooded unit read within its reserve; a
    connection refused for its user's share and for the room, each at its
    last descriptor, naming its user; descriptors taken before a
    connection is judged charged, once it is judged as of a unit whose
    holder holds its reserve, to its part of the pool; `program.rs`'s
    window of refusals,
    each user's and each bound's, its first said whole and the rest's
    count once it is over;
    `tests/program.rs`: the share the lowered `RLIMIT_NOFILE` gives
    filled to its last descriptor, the refusal said once in its window,
    the user's other unit answered while the holder holds; the fuzz target asserting that every
    connection of a place where nothing waits is read;
  - the broker's unit tests: a user's cap at n - 1, n and n + 1
    connections while another user connects; the two attacks by name
    (amended 2026-12-28) -- a flooding sender, whose connections hold a
    message's descriptors not yet whole and send calls with descriptors
    to readers that take nothing, held to its share while every other
    user's connections are read, read a message whose descriptors came in
    its first read whole, pass descriptors among themselves and a user new
    to the bus is admitted; and a receiver that never takes, whose user is
    charged what it was sent and held to its share, its sender told so,
    read on and still served by a third user; a user refused where the
    room holds no reserve for it, naming it, a further connection of a
    user admitted, and none where the users share nothing; a connection
    read within its bound, its user's holder within the reserve and a
    sibling within the pool, another user read whatever the first holds
    (the 2026-12-26 test's last part turned round); each descriptor held
    once and charged to its receivers' users -- a broadcast's, a pidfd
    lent, a frame of a sender gone; a message of the longest taken, a
    byte longer ending its sender at its first sixteen bytes, one its
    sender's name makes too long refused;
  - the event loop's: a connection read only while what waits in it
    admits a read, not read with two reads' descriptors waiting, and let go
    unread when it hangs up; a connection beyond its user's cap closed as
    it is accepted;
  - `tests/program.rs`: the broker's program refuses a connection beyond
    a cap of one and says so in the journal, naming the user, and serves
    the first; and, its `RLIMIT_NOFILE` lowered to 1 774 so that its
    users share 1 516, one user's 505 connections and its holder's two
    reads of 253 descriptors fill the share to the descriptor (amended
    2026-12-28: the reserve): a connection more is accepted and refused
    by the bus's count, said with the 1 516 charged (no `EMFILE`), every
    connection stays open (none ended for descriptors cut), the holder
    and another hung up are let go, a sibling read again, and two more
    admitted and filled again, and with the share held whole the
    launcher's message of 253 descriptors is read whole -- one descriptor
    of the bus's own more than its five would have the kernel cut it
    (amended 2026-12-29: a lone user's share is half of what the users
    share, so the test fills its share and no longer comes to the
    kernel's limit; what the bus holds never passing what it may is held
    by the ledger's model test and the fuzz target, below);
  - the fuzz target `drive_dbus_broker`: its four connections act for
    users and units of their own, a hang-up chooses the next one's, a user
    may hold two connections and a third is refused for exactly that, a
    connection is read only while the broker admits a read, what the bus
    holds never passes what is charged nor what the connections can hold,
    what is charged never what the users share (amended 2026-12-28), and
    the seed `many-principals`.
- **A property test:** no run of requests, rules, calls, replies of up to
  2 100 bytes and floods, read or left unread, grows any connection past
  three times its budget or one frame, no connection is ended but for the
  bus's own messages unread, and what each connection reads is what its
  outbox counted, frame by frame. Every cap is reached in its runs.
- **`tests/bus.rs`, on sockets:** a reader that takes nothing of a 1 MiB
  signal is closed once 2 s of patience are up, and reported as
  `Ending::Stalled`, while 4 MiB of signals more, which a reader reads as
  they come, end nobody.
- **The fuzz target `drive_dbus_broker`:**
  - it runs with lowered budgets, a fourth connection that reads only
    when it sends, and a clock a second a record, so that a stalled reader
    is ended;
  - after every record it asserts that every connection holds at most
    three times its budget or the longest frame the input can make;
  - every drain checks the bytes and descriptors read against what the
    outbox counted;
  - it asserts that each connection the bus ended is one of its four, and
    replaces it;
  - four seeds: `names-over-budget`, `rules-over-budget`,
    `flood-a-stalled-reader` and `replies-over-budget`.
