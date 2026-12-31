# 0136 -- Varlink, synchronous, for the Network Manager's model, and its transactions

**Date:** 2026-12-20 · **Status:** amended; accepted 2026-12-25 (the coordinator, on the
review of M0.129: built, a detail of the implementation); before: proposed (roadmap M21.4 and M21.5,
within the owner's decisions A-2 and A-10 of 2026-12-18; numbered 0136 for
QA) · **Paragraphs:** §3, §5, §7, §14 · atomos-coordination
`research/atomos-network-manager.md` sections 4.6, 4.7, 4.9, 4.12, 4.13,
6.5, 7.1 and 11.1 · **Amended by:**
[0319](0319-every-name-atomos-coins-is-built-from-one-namespace.md);
2026-12-30 (block uidbusasync): the one server form and a client on the
event loop; 2026-12-30 (block pollsgone): a connect within the caller's
time

**Amended 2026-12-30** (block pollsgone): point 2's connect(2) alone is
bounded by the socket's send timeout, written once in atomos-syscall (the
amendment at the end).

**Amended 2026-12-30** (block networkfacts): `ExplainPacket` reads the
files a pattern the ruleset includes after its tables matches -- a
member's pods -- and says where its answer may differ from the kernel's
set (the amendment at the end).

**Amended 2026-12-28** (lane netreconciler1): the model's kind `radio`,
of the desktop, read by netvarlink2 (the amendment at the end).

**Amended 2026-12-23** by [decision
0319](0319-every-name-atomos-coins-is-built-from-one-namespace.md)
(Q-417): the interface, now `de.ts13.atomos.NetworkManager`, its errors and its socket's name -- built from atomos's one namespace, `de.ts13.atomos`, and
the former name read nowhere (decision 0082).

## Context

The reconciler of [decision
0121](0121-the-network-manager-speaks-route-netlink-itself.md) holds the
kernel to the network plan and to the leases it learnt, and tells systemd
alone. Everything else on a machine that needs the network's state -- the
firewall's writer, Kea's lease reader, the IDS's responder, the clients'
teller, dyndns, the time adapter, the node agent, later the engines and
the D-Bus front -- either asks the kernel itself or is not told at all
(research section 4.7: nine mechanisms for one fact). And every change the
reconciler makes is one pass towards one intended state: there is no
place where an enforcement request, a fact and the kernel's announcement
meet in one order.

The owner's decision A-10 (2026-12-18) gives atomos's own services a
native interface beside the D-Bus one GNOME uses: Varlink, systemd's own
standard, **read-and-request only** -- nothing on it changes
configuration. A-2 puts every system call in `atomos-syscall` ([decision
0125](0125-atomos-syscall.md)).

## Decision

### The protocol: `atomos-varlink`

1. **A crate of its own**, `atomos-varlink`, depending on `atomos-syscall`
   alone: the reconciler serves over it, and its engines (M21.6), the
   firewall's writer (M21.19), Kea's lease reader (M21.21) and the agents
   call over it. It knows Varlink and its service interface
   (`org.varlink.service`: `GetInfo`, `GetInterfaceDescription`, and the
   six errors), nothing of any interface built on it.
2. **Synchronous.** One thread, one `poll` over every descriptor, a
   non-blocking socket per connection: a call is a JSON object ended by a
   NUL byte, read whole into a bounded buffer (a message longer than the
   service's bound ends the connection), its fields held strictly -- an
   unknown field, a field of the wrong type or a method that is not
   `interface.Member` is refused. A client waits by its own deadline with
   `poll`; no socket timeout, and an interrupted wait is waited again
   (amended 2026-12-30: connect(2) alone is bounded by `SO_SNDTIMEO`).
3. **Descriptors beside messages** (`SCM_RIGHTS`, received with
   `MSG_CMSG_CLOEXEC`): the descriptors a read brought belong to the last
   message that began in that read, as systemd's `sd-varlink` assigns them,
   and a message that carries descriptors is sent alone in its own write. A
   control message the kernel cut (`MSG_CTRUNC`), descriptors that arrive
   where a connection takes none, or more than 253, end the connection. The
   Network Manager's own socket takes none; the engines' handed-in sockets
   (M21.6) are why the crate passes them.
4. **The interface description is a file** (`data/*.varlink`), compiled in
   and answered by `GetInterfaceDescription`, and held to `varlinkctl
   validate-idl` (systemd 257) by an oracle test.

### The interface: `de.ts13.atomos.NetworkManager`

5. **A socket the service binds itself**, `/run/atomos-network-manager/
   de.ts13.atomos.NetworkManager`, mode 0660, as the keyring binds its own: it
   exists exactly while the model it answers from does. *(Amended
   2026-12-29, block socketsandmodes, D-20261226-1701: systemd binds it, by
   the socket unit `atomos-network-manager.socket`, and hands it to the
   service; the service binds none -- see the amendment of that day below.)*
6. **Who the caller is, by the kernel's word.** The peer's uid from
   `SO_PEERCRED` (fixed at `connect`, so not subject to the reuse of a
   process id), looked up in a table compiled into the program, each row an
   account the image may have, resolved through `/etc/passwd` at the start:

   | Account | Reads | Tells, asks |
   | --- | --- | --- |
   | `atomos-network-manager-front` | everything | -- |
   | `atomos-firewall` | enforcement, leases, learnt routes | acknowledges barriers |
   | `atomos-kea-leases` | -- | served leases of the networks the machine is the authority of |
   | `atomos-respond` | -- | elements of `respond.destinations` and `respond.quarantined` |
   | `atomos-ingress-clients`, `atomos-lease-names` | served leases | -- |
   | `atomos-dyndns` | networks, leases | -- |
   | `atomos-time-adapter` | networks | -- |
   | `atomos-node` | everything | -- |
   | root | everything, and `Snapshot` | -- |
   | anyone else | whether a network is configured | -- |

   A row whose account the image lacks grants nothing; root's uid is never
   a row's. The engines are not in it: their identity is the connection the
   reconciler opens to them (M21.6).
7. **List and watch.** `Subscribe(kinds)` with `more` answers a snapshot --
   every object of those kinds, at generation *g* -- and then one reply per
   later generation that changed any of them: **whole objects, and a
   tombstone for one taken away**, so that within one stream a subscriber
   that keeps the last object it saw for each key is right whatever
   coalescing skipped. **Every answer names the model's lineage**, 128
   random bits drawn at a start that took no model up and kept across a
   restart that took one up, and drawn again where a change could not be
   kept, or where the model taken up was handed in beside one refused,
   which may have been newer (where no randomness can be had, the number
   after the old one is taken: another all the same); generations are
   counted within a lineage.
   A stream can end -- `ResyncRequired`, a restart -- and the tombstones
   sent while it was down are gone, so a subscriber that subscribes again
   tells by the lineage what the new snapshot is: one of the lineage it
   follows, at a generation not below the last it saw, is the whole truth
   of its kinds, and it **replaces** its state by it, taking away what the
   snapshot lacks; one of another lineage, or of an earlier generation,
   follows a start that lost what it saw (no model kept, a model that did
   not read, a model that could not be kept), and only then does it keep what it
   holds that the snapshot lacks -- the firewall's writer keeps an element
   until a tombstone or its own timeout, and the agents ask again for what
   they want held. The kinds are
   networks, links, leases, served leases, enforcement elements and learnt
   routes; a link says how the kernel holds it (`held`, `settling`,
   `absent`, `missing`, `conflict`, or `foreign` for one not the plan's).
   A lease carries the routes it names (option 121, RFC 3442), what the
   machine learnt; a learnt route is a route the kernel holds in a learnt
   network's own table (the way out's place, or `LEARNT_TABLES` and the
   network's index), keyed by network, destination and metric and **read
   back from the kernel at every look, never echoed from the intended
   state** -- like every other fact of the model, so a subscriber (the
   firewall, monitoring, the desktop) sees what the machine holds, and a
   route the kernel lost leaves a tombstone though the lease still names
   it. A restart reads them again, never takes them up.
8. **Never back-pressure on the centre, and no caller without bound.** A
   stream is sent at most 1 MiB ahead of what its peer read (beyond its
   snapshot); a subscriber further behind is told
   `ResyncRequired(generation)` and its stream ends, and it subscribes
   again. A connection whose peer has not read 1 MiB of answers is not read
   until it does, and one that sends more than four messages' worth ahead
   of its answers is ended. One call at a time per connection, at most 16
   a round; 16 KiB a message; one to 64 facts, elements, kinds or networks
   a call -- a call that asks for nothing is refused, never waited on; a
   one-way call that asks for more replies is refused. At most four
   streams -- subscriptions and readiness -- per uid (`TooMany`).
   **Connections apart:** root and each account of the table hold at most
   8 each, every other uid 64 together, so that nobody in the socket's
   group keeps the firewall's writer or an agent out.
9. **`Ingest(facts)`** -- a lease, a served lease, and their loss -- and
   **`Enforce(elements)`** -- an element of a set, with its timeout and its
   cause, or its removal -- are requests: each is a transaction, answered
   with the generation that carried it, or `Refused(reason)`.
   **`Acknowledge(generation)`** is the firewall's writer's barrier, on a
   connection beside its stream's, and only of a generation sent to its
   uid since the start -- one of before a restart holds nothing. Where the
   image has no `atomos-firewall`, `Enforce` is refused: nothing would hold
   what it asks.
   **`Explain(kind, key)`** answers an object and the transactions that
   changed it (the last 8 of each object's, out of the last 1,000);
   **`Snapshot()`** the whole model as one document, root's alone.
   **`Configured(networks)`**, with `more`, answers readiness and streams
   its changes: what any peer of the socket may ask. Nothing changes
   configuration (A-10).
10. **The closed schema of the research's section 4.7 item 6**, read by one
    reader (`control::read`, fuzzed as `read_control_messages`): addresses
    IPv4 and no unspecified, broadcast or multicast host; prefix lengths
    within 32; a lease's lifetime above zero and its router not its own
    address; host names RFC 1123's; set names of letters, digits, `_` and
    `.`, at most 64; an element the prefix it names; a timeout above zero;
    a cause printable ASCII of at most 256 bytes.

### The transactions

11. **One order for every change** (research section 4.9): **tighten first;
    protect before up; withdraw before down; loosen last.** T0 holds each
    call to the layers it changes and refuses it whole, with why, before
    anything is written: no lease's address on another link, no router
    that is the lease's own address, no served lease outside its network's
    prefix, at most 4,096 served leases a network and 4,096 elements a set.
    T1 publishes the enforcement it adds over the old and waits for
    `Acknowledge` of that generation from the firewall's writer, 5 s at
    first, twice as long after each miss, a minute at most; a miss stops the
    transaction before T2 -- nothing loosened, nothing new up -- and is said
    each time. T2 to T6 are the reconciler's pass. T7 takes enforcement
    away and publishes the rest; its barrier is waited for by nobody (a
    miss leaves the firewall tighter than intended), but a call that took
    enforcement away is answered once the firewall's writer holds it.
12. **A loss is admitted at once; what may bring something up waits for
    the barrier.** A lease lost withdraws an address and its routes, which
    only tightens: failover never waits on the firewall's writer, not even
    behind a barrier that is missed, and a lease of the same network that
    waited for that barrier is dropped with it -- the latest value wins. A
    new or changed lease is admitted after T1's barrier.
13. **Compensation from what was read back.** Every write is idempotent,
    and every round of a pass reads the kernel whole before it compares: a
    write refused, or applied in part, is followed by what the kernel holds,
    never by what was assumed. Facts are true once learnt and the plan is
    the image's, so neither is taken back; a refused write blocks its link
    for the pass, and the transaction is made again, ever later. This is the
    level-triggered reading of the research's saga: the previous
    generation's intended state is not a target of its own, since every
    pass already moves towards the newest from what is there.
14. **Coalescing and hold-downs.** What arrives while a transaction is made
    waits, one value per object, the latest: a storm of one lease's changes
    is one transaction. A way out's lease that comes back within 10 s of
    its loss waits out the 10 s; the loss itself is applied at once.
15. **Invariant S** -- at every state in between, no flow permitted that
    both the old and the new intended states forbid -- is held by a property
    test over the tests' own kernel and a model of the firewall, with the
    service stopped at every step and continued from the model it kept.

### Kept across a restart

16. **The model in a sealed memfd in systemd's file-descriptor store.**
    After every transaction that changed a lease, a served lease or the
    enforcement, the model is written to a memfd, sealed against writing,
    growing, shrinking and further seals, and handed over with
    `FDSTORE=1` under `model-a` or `model-b` in turn -- after a start, under
    a name systemd did not hand in, or, where it handed in both, under the
    one not taken up, whose descriptor is removed first (`FDSTOREREMOVE=1`)
    --; only then is the other name removed, so that the store never holds
    more than two descriptors and is never empty in between; where the
    descriptors handed in could not be taken, both names are taken to be
    held. The model's lineage is kept with it, and goes on after a restart
    that takes it up. What an advance committed before the kernel stopped
    it -- a T1 tightening, calls answered -- is kept, published and answered
    all the same: a tightening the firewall's writer is never told would
    hold the barrier for ever, and one told but never kept would be lost
    behind what the writer saw. At a start the descriptors of `LISTEN_FDS` and
    `LISTEN_FDNAMES` (for this process, by `LISTEN_PID`) are taken up; the
    one with the higher generation is read by one reader (`snapshot::read`,
    at most 64 MiB, fuzzed as `read_model_snapshot`), and one that does not
    read is refused. **Amended 2026-12-23** ([Q-535](../QUESTIONS.md), no
    version or format number written before 1.0): the kept model names no
    version of the program; the store outlives a restart of the service
    alone, never the image whose program wrote it.
    The generations go on from the one kept.
17. **What was taken up is a barrier of its own.** The kept enforcement may
    be tighter than what the firewall's writer acknowledged -- a T1 kept
    before its barrier was held. The first advance after a start that took
    a model up waits for `Acknowledge` of the generation taken up before
    anything new comes up; the facts taken up were admitted under
    enforcement the writer held, and are kept to at once. The invariant S
    property found this: without it, a restart between T1 and its
    acknowledgement let a lease up past an element the writer never held.

## Alternatives

- **D-Bus for atomos's own services too** (zbus, or libdbus as the front
  will use): a broker between the reconciler and every agent, at a boot
  stage before which the network must already be held; NetworkManager's
  API has no place for ways out, enforcement, generations or barriers, and
  inventing private interfaces under its name would be a second,
  unversioned API (research section 4.7; A-10 decided it).
- **An asynchronous runtime** (`zlink` 0.10, tokio): against §14, for a
  service whose loop is one `poll` over the netlink socket, its own socket
  and its connections; every deadline it has is a protocol's.
- **The `varlink` crate 13**: blocking, but it passes no descriptors, which
  the engines' handed-in sockets need (M21.6); its generator writes code
  from an interface file at build time, a second definition beside ours.
- **Socket activation** (`de.ts13.atomos.NetworkManager.socket`): the listening
  socket would survive a restart, but connections queued while the model
  is not taken up would be answered from nothing, and every subscriber
  must subscribe again after a restart anyway; one unit fewer, as the
  keyring.
- **Field patches in the stream** (JSON Patch, a subscriber's own diff):
  edge-triggered, wrong after one missed reply; whole objects are a few
  hundred bytes.
- **Keeping the model in a file** in the state directory: written to disk
  at every lease, and read back after a crash that may have cut it; the
  file-descriptor store lives exactly as long as the service's unit, which
  is what a restart needs.

## Consequences

- `atomos-varlink` is a sixty-second crate (§5): `atomos-varlink:
  atomos-syscall`, and the Network Manager gains it.
- `atomos-syscall` gains `sendmsg`, `sendmsg_to` and `recvmsg` with their
  descriptors, `PollFlags::OUT`, `io::take_inherited` (the descriptors
  systemd hands in, none taken where one cannot be) and `random::fill`
  (`getrandom(2)`, the kernel's randomness for what is not secret, as
  `ci/cryptography-crates.tsv` admits the `getrandom` crate for a name or
  a seed: the lineage is an identifier, and the one writer of links links
  no libcrypto for it), each held to the kernel by that crate's tests; and
  `SO_PEERCRED`'s process is `None` for a peer outside the reader's PID
  namespace, which the kernel says as process nought -- the uid alone
  scopes a caller, so a client in a container, or every client once the
  unit runs with `PrivatePIDs=`, is served.
- The fuzz targets `read_control_messages`, `read_model_snapshot` and
  `read_varlink_message` hold the three readers of what crosses a trust
  boundary.
- The service unit needs `FileDescriptorStoreMax=2` -- the two names; where
  a stop fell between a store and the removal of the older, so that systemd
  handed in both, the stale one is removed before the next is stored -- and
  `FileDescriptorStorePreserve=restart` for the model to survive, and
  `RuntimeDirectory=atomos-network-manager` with the clients' group for
  the socket *(amended 2026-12-29: no runtime directory; the socket unit
  makes the socket's)*: the units come with the row that ships the service (M21.3's
  remainder).

## Caveats, stated openly

- **Generations after the last kept one are given again after a restart.**
  The model is kept where the leases, the served leases or the enforcement
  changed, not at every generation: a generation that changed only a
  link's state and was not kept is lost with the process, and its number
  is given again to what follows the restart. A subscriber's connection
  ends with the process, and its new subscription starts from a snapshot
  of the same lineage: at an earlier generation, which item 7 reads as a
  break, keeping what it holds until the stream says otherwise; or, where
  the restarted service committed past the generation the subscriber last
  saw before it came back, at a later one, taken as the whole truth --
  rightly, since every generation that changed a lease, a served lease or
  an element was kept before it was told, so that only a link's state goes
  unkept. An `Acknowledge` of a generation the model does not have is
  refused.

- **A restart without the stored model publishes empty enforcement.** A
  start that takes no model up -- the first, one after a version change, or
  one whose memfd was lost -- begins a new lineage at generation 0 with no
  elements. `atomos-firewall` (M21.19) therefore replaces its elements from
  a snapshot only where the snapshot is of the lineage it follows and not
  behind it (item 7); across a lineage break it keeps an element until a
  tombstone or its own timeout -- the set's own timeouts are the kernel's,
  and the reconciler is not the only memory of them -- and an element with
  no timeout stays until the agent that asked for it asks again and takes
  it away. A change is kept before subscribers are told of it; one that
  could not be kept (a failed `FDSTORE`) ends the lineage there -- the
  model draws a new one, which that change's answer already names -- so a
  restart that takes up the model kept before is of a lineage nobody
  follows any more: a break, never the whole truth.
- **Descriptors sent to a socket that takes none are installed first.**
  Kernel 6.12 has no `SO_PASSRIGHTS` (Linux 6.16): a peer's descriptors
  are received into the service with `MSG_CMSG_CLOEXEC` and closed at
  once, and the connection is ended. What a refused peer can make the
  privileged process hold is bounded -- 253 descriptors a message, a cut
  control message (`MSG_CTRUNC`) refused -- and held only until the read
  returns; `SO_PASSRIGHTS` takes the step away once Debian's kernel has
  it.
- **Checkpoints are not built.** NetworkManager's checkpoints (a rollback
  of user profiles a caller asked to be held) have nothing to hold until
  layer U exists; they come with the front (M21.15) and the profiles
  (M21.31). *(Amended 2026-12-24, lane netvarlink1: built with layer U,
  held by the transactions -- [decision 0245](0245-a-person-s-network-profiles.md)'s
  amendment; the desktop's interface that asks for them is netvarlink2's,
  the front stays on hold by A-10.)*
- **The responder's set names are provisional** (`respond.destinations`,
  `respond.quarantined`): the ruleset of M5.58 names them, and the table
  follows it. *(Amended 2026-12-27, block stopgapwords, D-20261226-1701:
  "provisional" labels no interim form: these are the names the table has,
  and the ruleset's own are not built until M5.58.)*
- **`Snapshot` is root's full form only**; the pseudonymised support
  document of research section 4.17 is M21.23.
- **Protection, for now, is membership.** T3's XDP attachment comes with
  M21.20, and a bridge port's flags with M5.42; until then "protected"
  means a card is in its master before it goes up. *(Amended 2026-12-27,
  block stopgapwords, D-20261226-1701: "for now" labels the present
  structure, no interim: protection is membership, and T3's XDP attachment
  is not built until M21.20, a bridge port's flags not until M5.42.)*
- **Facts of other kinds** -- VRRP state (M21.11), carrier for static ways
  out (M21.10), PPP sessions, 802.1X sessions -- come with their engines,
  each a kind added to the closed schema.

## Amendment (2026-12-24, block departuresaid): a change by hand is said, never written back

The owner decided on 2026-12-23 at 04:23 that atomos always detects and
warns where the machine departs from its plan and never repairs a
departure by itself (D-20261223-0423-2), and at 06:59 that a change to
the network by hand needs an administrator's rights, is therefore
allowed, and lasts until a restart brings the plan back; nothing is
watched in order to be put back (D-20261223-0659-5). The reconciler put
back whatever its pass found different; it now does so no more:

- **Written until held, then only said.** Each object of the plan -- a
  link, an address, a route, a rule -- is written until the kernel holds
  it as planned, and the reconciler records the kernel object it is held
  on (the link's index, its parent's, its master's). From then on, in
  this run of the service and on that kernel object, a difference is a
  departure: said once at `warning` as it begins and once at `notice` as
  it ends, with the object, how it is to be and how it is, and never
  written. A difference is judged as the pass first finds the kernel:
  what the pass's own writes take with them -- the routes the kernel
  drops with a link's last IPv4 address, where a lease renewed at
  another address replaces it -- is written again in that pass. An
  object is written again only as another object -- a new intent (a
  lease at another router is another route), a new kernel object (a card
  plugged in again, a link the kernel or a person made anew, a member's
  master made anew) -- or at the service's start, which cannot tell a
  person's change from a transaction half-written before it and writes
  the whole plan, each write said at `info` as every write is. That a
  start of the service, by hand or after a crash, is such a restart the
  coordinator ruled on 2026-12-24 at 14:02 (the owner's question b18),
  awaiting the owner's confirmation.
- **What a link's down takes is the kernel's doing** (the coordinator's
  ruling of 2026-12-24 on the block's review). A link set down takes its
  routes and its IPv6 addresses with it. Once the kernel announced the
  down (an `RTM_NEWLINK` without `IFF_UP`, as the service hears it) and
  a pass finds the link up again, those are written again, as on a link
  made anew -- however soon the up came, a down and an up before the
  same pass alike, so that the result never depends on when the pass
  looked. Another changed the link's state, which is as planned again,
  never what went with it. What had departed before the down, of a
  departure that is not the link's own, stays a departure. A down an
  overrun of the announcements lost is not known, and what it took stays
  a departure until a start.
- **One departure per root cause** (Q-338): a link set down takes its
  routes with it, a bond taken away its VLAN device and its members'
  membership; that is one departure, of the object the change began at,
  naming what departs and waits with it, and it stays one while anything
  of it still differs.
- **Item 7's states.** A link says `departed` beside `held`, `settling`,
  `absent`, `missing`, `conflict` and `foreign` where the kernel held it
  as declared and something of it or on it -- its state, an address, a
  route -- was changed by another since, and carries each such change in
  `departures`. A link whose own state is held stays usable: a network
  on it is configured while its addresses are there, though a route by
  it departed, and nothing waits on such a departure. A rule's departure
  is the journal's alone until 02-statusmodel's `Deviation` carries
  every one.
- **Item 13's compensation covers the reconciler's own writes alone**: a
  write the kernel refused, or applied in part, is followed by what the
  kernel holds and made again, ever later, until the object is held; a
  departure is never retried, keeps nothing from being ready and makes
  no pass of its own.

## Amendment (2026-12-28, lane netreconciler1): the kind `radio`

The coordinator's ruling of 2026-12-28 on the lane's review. Item 7's
kinds gain **`radio`**: one object per kind of radio the kernel's
switches say (rfkill: `wlan`, `bluetooth`, `wwan`, ...), keyed by the
kernel's word for the kind, saying whether software blocks every radio
of it (none where some are and some not), whether the hardware blocks
one, what the layers ask of it -- a kind's own word over the word of
every kind, which leaves apart the kinds a word of their own is said
for -- and each departure of that block another made since the
reconciler held it (roadmap M21.3, its item 4). A machine without
switches has no radio object. Like every fact of the model it is read
back from the kernel at every look, never echoed from the intended
state.

- **Scope: the desktop.** Its reader is the desktop's control of the
  radios -- airplane mode, Wi-Fi and Bluetooth on and off --, through
  the accounts of item 6 that read everything (the front end, the node
  agent, root); no other account of the table reads it.
- **Its consumer is netvarlink2** (roadmap M21.31), which builds the
  desktop's call that asks for a block: a request of layer U
  (`Change::Block`), whose writer of the switches is the reconciler
  alone.
- Each departure of the model, of every kind, is made the machine's one
  type of deviation, `atomos_status::Deviation`, by one function,
  `Departed::deviation` (CONTRIBUTING §11e; the glossary's `departure`):
  what 02-statusmodel's `Deviation` carries for a rule's departure, and
  every other, without a second mapping.

## Amendment (2026-12-29, block netexplain): why, a packet's fate, and the support snapshot

Roadmap M21.23 (research section 4.17, items 4 and 6) builds what item 9
left at "the last 8 transactions of an object" and at `Snapshot`, root's
full form:

- **Every transaction names every cause it carried** (REQ-OBSERVE-287).
  A transaction's `cause` is now `causes`, one at least, each once, in the
  order of their kinds and who made them: a transaction that coalesced a
  served lease Kea's reader told and an element the responder asked for
  names both, where it named the first alone. A fact waits with the cause
  that told it, so that a lease held down past the transaction that
  answered its call is made for its hold-down's end *of its teller*, and a
  loss admitted beside a transaction begun before, or behind a tightening's
  barrier, is named by the pass that makes it. A transaction is begun
  where a cause waits, and of nothing else; a kept model whose transaction
  names none does not read.
- **`Explain` answers an object's provenance** (REQ-NET-703): the layer it
  comes from -- the plan, the kernel, a fact, a request -- and the chain of
  objects it is made from, nearest first, each once, each with its layer
  and its transactions: a route of a learnt network's table from its lease
  and the link it leaves by, a lease or a served lease from its network, a
  network from its link and, learnt, its lease, a link from its bond or
  bridge and the link it is on, a neighbour from its link. A caller sees
  the kinds it reads alone.
- **`ExplainPacket(packet)`** answers every way the image's ruleset may
  take an IPv4 packet, by the evaluation the version is proved with
  (M21.24, decision 0309): the version's ruleset read from the file the
  kernel loads, `atomos_ruleset::FILE`, with the declarations its tables
  include, and the enforcement the model holds -- a set the model fills
  (a set of the scope table's rows) decides which way is the packet's, an
  element covering its address or none. What neither the packet nor the
  model says -- the interface a crossing packet leaves by, the route back
  to its source, a threat feed's set, a limit -- is followed every way,
  and each fate says what it holds for. No `nftrace`, no capability: the
  administrator and whoever reads the enforcement may ask. The model's
  enforcement is what it holds: across a lineage break the firewall's
  writer may hold an element the model has not (item 7), which the answer
  does not know.
- **`Snapshot(full)`** is the support document of research section 4.17
  item 6: pseudonymised unless `full` asks otherwise -- a client's address,
  a hardware address, the name a client gave, an element's cause and all
  an LLDP neighbour says of itself (identifiers of every subtype, names,
  descriptions, management addresses) are
  `<what>-<16 hexadecimal digits>`, HMAC-SHA-256 under a key drawn for the
  document alone through `atomos-cryptography` and kept nowhere, one value
  one pseudonym throughout the document; what is the machine's own stays.
  It names the program's version and the plan the service read by the
  SHA-256 of its file.
  It holds 8 MiB at most -- half of what systemd's Varlink reads of a
  message -- each object taken, in the order of the keys it is said by
  (the pseudonymised ones in the pseudonymised form, so that no object's
  rank tells a client's address), where it fits, and says how many of each
  kind it left out. It is made of the model's types and the connections
  alone, none of which holds a secret (REQ-OBSERVE-286). Still root's
  alone.
- **Narrower than item 6, deliberately.** Research section 4.17 item 6
  has the snapshot hold the four input layers, the observed state and the
  per-object difference. It holds the observed state (the model) whole,
  and of the layers less:
  - **Layer U stays out.** A person's profiles hold passphrases and keys,
    and "no secret in it by construction" holds only while no type of the
    document is one that holds them; a profile by reference alone (its
    name, owner and SSID pseudonymised, never its secret) is left, below.
  - **Layer P is named by its digest**, the SHA-256 of the plan's file:
    the image carries the plan, so whoever supports the machine reads it
    there, and the digest says which one the service read.
  - **Layers F and E** are in the model already: the facts as their
    objects (leases, served leases, neighbours), the enforcement as its
    elements.
  - **The per-object difference** of intended and observed waits for what
    holds it: today the links' `departures` alone say it; the rest comes
    with M21.6's engines reporting their state.
- **`ExplainPacket` reads a packet of IPv4 alone.** The image's tables are
  `inet`, but the machine's IPv6 comes with M21.28 (REQ-NET-703 is not met
  for a packet of IPv6 until then); a packet of IPv6 is refused as no
  packet.
- **Left:** the engines with their generations, the nf_tables generation
  and table flags, and the XDP programs' tags and link ids, which research
  section 4.17 lists, come with what holds them: the engines' state with
  M21.6's host reporting it to the model, `atomos-firewall` (M21.19), the
  XDP attachment (M21.20); and layer U in the snapshot by reference alone
  -- a profile's name, owner and SSID pseudonymised, never its passphrase
  or key.

## Amendment (2026-12-30, block uidbusasync): one server form, and a client on the loop

Decision 0393 puts every atomos program on atomos's own event loop
(decision 0149), and a program on the loop never waits on a socket
(R12.3). Point 2 stays for the protocol -- one message whole, its fields
held strictly, no socket timeout --; who drives it is now one of two:

- **The one server form** (`atomos_varlink::server`, behind the
  `serving` feature): a service's connections are held on
  `atomos-serving`'s loop (decision 0136's point 2 as the serving loop has
  it since oneserving), each judged by its caller as `atomos-peer` names
  it (decision 0216), and answered in rounds of a bounded number of calls,
  a round ended early where the service says a change ends it. A call is
  handed to the service's handler only for an interface it serves:
  `org.varlink.service` is answered by the form from the service's
  description (`GetInfo`, `GetInterfaceDescription`), and an interface not
  served `InterfaceNotFound`, in Varlink's own error form. A reply may
  open a stream (`more`) or be given later; the queue to a peer is held
  to a high-water mark, past which a subscriber is ended, never waited
  for; descriptors go both ways. The power service is the first moved;
  the other Varlink servers follow by their block.
- **A client on the loop** (`atomos_varlink::dispatch`, behind the
  `event-loop` feature): a call returns a handle at once, its replies come
  to a callback on the loop, each once, by its deadline (a timer of the
  loop), and none after the handle is dropped; a connection's failure ends
  every call awaited, once. The synchronous client reads replies by the
  same code (`client::replied`): one way, two drivers. A program without
  the loop links neither feature.
- **A connect within the caller's time** (coretech-r86 D-F1):
  `Client::connect` takes the caller's bound and connects by
  atomos-syscall's one bounded connect of a Unix stream,
  `atomos_syscall::net::sockopt::connect_unix_stream_within`
  (REQ-SYSCALL-117), whose stream carries no timeout once connected;
  `Client::call` gives its send and its answer one deadline together,
  where each had its own.

## Amendment (2026-12-30, block networkfacts): the files a ruleset includes by a pattern

Roadmap M21.23 (amended 2026-12-30), the review of block networkfacts:

- **`ExplainPacket` reads a fourth input.** Beside the ruleset file, the
  declarations its tables include and the model's enforcement, it reads
  every file a *pattern* the ruleset includes after its tables matches,
  under the machine's root, as it stands when asked: on a member of a
  cluster, `/run/atomos-k3s-pods/*.nft`, the pods' own addresses k3s's
  unit writes and loads. It reads them in nftables' order (the pattern's
  files sorted by their bytes, none beginning with a dot, no directory)
  by `atomos-ruleset`'s one reader of `flush set` and `add element`, and
  decides the sets they fill by their elements, as it decides a set the
  model fills. Only the form atomos writes, `<directory>/*<ending>`, is
  expanded; another is refused with its reason. A file included by its
  name -- the countries' floor, which the feeds' loader replaces -- stays
  run time's, followed every way.
- **Where the answer may differ from the kernel's set**, stated as item 7's
  lineage break is: the answer follows the files, not the kernel. A file
  whose `nft -f` failed -- written, never loaded -- is explained as if the
  kernel held its elements; a file changed after its load, as it stands
  now. Reading the set over netlink would be the kernel's own answer; it
  comes with the firewall's reader of the running ruleset (M21.19).
- **What the service may read:** its unit names the pods' directory
  read-only (`ReadOnlyPaths=-/run/atomos-k3s-pods`, and its `AppArmor`
  profile's read grant from the same entry); the file is root's to write
  and every account's to read (mode 0644, its directory 0755), the
  member's subnet being what `ip address` shows every account.

## Amendment (2026-12-30, block pollsgone): a connect within the caller's time

Point 2's "no socket timeout" holds for every read and write; connect(2)
alone is bounded by the socket's send timeout (`SO_SNDTIMEO`) -- the
coordinator's ruling of 2026-12-30 11:4x and 11:5x on coretech-r86 D-F1.
A listener whose queue of connections is full gives no event to wait for:
no `poll(2)` says when it has room, so a client that would not block
could only ask again after a pause. A blocking connect is woken as the
queue has room -- the kernel's `unix_wait_for_peer` sleeps on the
listener's `peer_wait`, which an `accept(2)` wakes -- or ends at the bound
with `EAGAIN` (socket(7)'s `SO_SNDTIMEO`, and for a Unix socket
`unix_stream_connect` in `net/unix/af_unix.c`).

- **Written once**, `atomos_syscall::net::sockopt::connect_unix_stream_within`
  (laid by subidranges, cut 4; pollsgone's own copy dropped for it): the
  timeout set before the connect; the connect made again with what is
  left where a signal interrupts it, since a call with a send timeout is
  never restarted (signal(7)) and a Unix stream socket stays unconnected
  until the queue has room; `EAGAIN` once the bound passed said as
  `ETIMEDOUT`; and the timeout taken off before the socket is handed out,
  so that no caller reads or writes through a socket with a timeout
  (CONTRIBUTING §5d rule 38). The owner table's grant of
  `set_socket_timeout` to `atomos-syscall`'s `sockopt.rs` covers it; no
  other file is granted for it.
- **Its callers:** the D-Bus connect (`atomos-dbus`, every address it
  tries) and PipeWire's (`atomos-pipewire`), each of which waited in
  pauses while the queue was full before -- the D-Bus connect's a debt of
  `ci/polls.tsv` (roadmap M0.186); and Varlink's `Client::connect`, which
  block uidbusasync moved onto it (its amendment above): one function,
  one text.

## Amendment (2026-12-29, block socketsandmodes): systemd owns the socket

The owner decided on 2026-12-26 at 17:01 that everything is solved by the
system's own fitting facilities, with no interim form (D-20261226-1701);
the study of stopgaps found, of item 5, a program that removed what an
earlier start left at its socket's path and set the socket's mode itself
(A-10). systemd's socket units are the facility that owns a listening
socket's place, mode and life, and the product uses them elsewhere. So:

- **systemd binds the socket.** `atomos-network-manager.socket`, written
  beside the reconciler's service by the modules' one unit writer
  (`atomos_modules::subsystem::unit`, the service's `listening`), listens
  at the same path, mode 0660, the service account's and its group's, its
  directory its own -- the service names no runtime directory, which
  systemd takes away at each stop of the service.
- **The service takes it, by its name.** systemd hands it with the
  models of its file-descriptor store, under its socket unit's name,
  `atomos-network-manager.socket`, read through the workspace's one reader of
  `LISTEN_FDS` (`atomos_syscall::io::take_inherited`). A start without
  exactly one socket of that name ends at once, said, before the kernel is
  reached; the service removes nothing and sets no mode.
- **What item 5 said of the socket's life changes.** The socket now
  outlives a restart of the service: a client that connects meanwhile
  waits in its queue, rather than finding no socket; whether a model
  stands behind an answer is the model's lineage and generation (item 7),
  never the socket's existence.
