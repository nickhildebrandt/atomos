# 0240 -- The broker's name ownership and each connection's budget

**Date:** 2026-12-21, amended 2026-12-26 (name ownership by the compiled
policy, below) · **Status:** proposed · **Paragraphs:** §3, §5, §12
("Everything has a rate limit") · **Amends:** [decision
0228](0228-the-d-bus-broker-s-core.md) · [measurement
0171](../measurements/0171-the-broker-s-budgets-measured.md) · roadmap
M22.37 (B3), M22.38 (B4) · Q-590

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
  reserve of descriptors** stay in row M22.38. Until they come:
  - shares are per sending connection, so one user's many connections
    each get a share of a receiver's outbox: together they fill the
    senders' budget, never more, and end nobody;
  - many connections of one user can still bring the bus to its
    descriptor limit, as decision 0228's "What exhaustion still costs"
    says;
  - the budgets bound each connection, not a user's sum: connections per
    user are not capped yet (`dbus-daemon` allows 256 on the system bus,
    `dbus-broker` 64).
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
  numbers derived, and differ only in rules.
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
