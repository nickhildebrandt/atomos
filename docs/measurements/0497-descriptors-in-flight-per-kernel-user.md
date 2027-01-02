# 0497 — Descriptors in flight per kernel user

**Date:** 2026-12-28
**Question:** The kernel counts the descriptors a user's processes sent
over Unix sockets and nobody received yet, and refuses a sender whose own
soft limit of open files that count has passed (`ETOOMANYREFS`, unix(7)).
Every program of a person's session runs as the person. How far can one
process of the person's bring that count, held by which limit; do several
such processes add up; does a user namespace that maps the same ID share
it; whose count does a write into another user's socket raise; and what
limits do the apps that need many descriptors -- Chromium first -- ask?
**Answer:** **One process brings the count to at most its hard limit plus
one message's descriptors (253), and no further: a second hoarder, or a
thousand threads racing, add nothing** (16,445 at a hard limit of 16,384;
4,301 at 4,096, by 1 to 1,024 threads). A sender whose soft limit is above
that bound goes on; one at the hoarder's own limit is refused. **A user
namespace that maps the same ID shares the count**, root of a namespace
is not exempt, another ID's count is apart, and **the count is the
sender's**: what one user writes into a socket only another reads stays
on the writer's count until read. **Chromium raises its own soft limit to
8,192, one child to 16,384, never past its hard limit, and runs whole
under 1,024:4,096**; its processes held 534 descriptors at the most.
These set the limits of rulebook R22.64: an app 1,024:16,384, the
session's programs 65,536.

---

## Input

`inflight.py`, a scratch program, beside this record in the three forms
its three runs had
([inflight-1.py](0497-descriptors-in-flight-per-kernel-user/inflight-1.py),
[inflight-2.py](0497-descriptors-in-flight-per-kernel-user/inflight-2.py),
[inflight-3.py](0497-descriptors-in-flight-per-kernel-user/inflight-3.py)),
the lab's as they ran, the login they fell back to made the running
account's -- what the repository holds of it as a test, cases B, C and E,
is the test `crates/atomos-modules/tests/descriptors_in_flight.rs`, which
asks the kernel the same of the units' limits in every build -- run as
the VM's admin user. It maps a user namespace whose root is the last of
the user's subordinate IDs (kernel user 165535) and namespace user 1 to
the one before (165534), so that nothing it holds counts against any
other run of the machine; then, in child processes:

- **A** the count before anything: the smallest soft limit at which a
  sender of one descriptor is let through, by bisection (the kernel
  refuses where count > soft);
- **B** one hoarder at hard limits 64, 1,024 and 16,384, its soft limit
  raised to its hard one, sending 253 copies of `/dev/null` a message into
  socket pairs nobody reads, a new pair whenever one is full, until the
  kernel refuses;
- **C** a second hoarder at the same limit and a third at half of it,
  while the first holds; then a sender at the bound (hard + 253) and at
  the hoarder's own hard limit;
- **D** a hoarder at 4,096 of 1, 8, 64, 256 and 1,024 threads, started
  together by a barrier, each on its own pair;
- **E** a hoarder in a nested user namespace that maps its root to the
  same ID, and senders outside it at 1,024 and 1,277;
- **F** a hoarder as namespace user 1, another kernel user;
- **G** namespace root writing descriptors into a socket whose reading end
  only namespace user 1 holds, and never reads; a sender of user 1 at
  soft limit 0;
- **H** namespace root, every capability of its namespace effective, at
  soft limit 0 while a hoarder holds.

Added 2026-12-30 (block inflightdescriptors2), what a broker can wait on
for a peer's reading: **I** a Unix stream socket pair, one message of 200
bytes and 200 copies of `/dev/null` written and unread; `poll(2)` asked
for `POLLOUT` on the writer for 0.1 s in a loop; then `poll(2)` asked for
nothing but a hang-up, with a timeout of 1 s, while a thread reads the
message after 0.2 s; then epoll with `EPOLLOUT | EPOLLET` on the writer,
a second message unread, waited on as it is added, again without a read,
and across a read after 0.2 s. A scratch Python program (`proof.py`, run
with `python3 -I -c` on the build VM), its text and output kept as
[inflightdescriptors2-poll-proof.log](0497-descriptors-in-flight-per-kernel-user/inflightdescriptors2-poll-proof.log).

[chromium.py](0497-descriptors-in-flight-per-kernel-user/chromium.py), a
scratch program as well, beside this record as it ran: Chromium started
headless under soft 1,024 and hard 524,288 (systemd's defaults), then
under 1,024:4,096, on a page of 24 frames each drawing with WebGL, for 20
seconds; each of its processes' limits read from `/proc/<pid>/limits` and
its open descriptors from `/proc/<pid>/fd` every second.

## Hardware and software

- **Machines:** atomos-build10, -build11 and -build12, Azure VMs of 64
  vCPUs; kernel `6.12.122+deb13-cloud-amd64`, Debian 13's; load 1.2 to
  2.0 a processor from other lanes (not a factor: every number here is a
  count).
- **Chromium:** 156.0.8078.159, Debian 13's.
- **Tree:** block inflightdescriptors on develop `0e1ce673f80`.

## Command lines

On the build VM, from the root of a checkout of the tree (under
`nice -n 19`), `$lab` standing for `docs/measurements/0497-descriptors-in-flight-per-kernel-user`:

    python3 -I -c "$(cat $lab/inflight-1.py)"        # A-D, E (first form), F, H
    python3 -I -c "$(cat $lab/inflight-2.py)" E      # E, the namespace mapped by
                                                     # its own root
    python3 -I -c "$(cat $lab/inflight-3.py)" G
    python3 -I -c "$(cat $lab/chromium.py)" 524288 4096
    ( ulimit -Sn 1024; timeout 4 dbus-daemon --session --nofork \
        --nopidfile --print-pid=1 --address="unix:path=$d/bus" > "$d/pid" ) &
    sleep 2; grep 'open files' "/proc/$(head -1 "$d/pid")/limits"

## Raw numbers

| Case | What held | Count after | Refused at |
| --- | --- | --- | --- |
| A | nothing | 0 | -- |
| B | one hoarder, 64:64 | 253 | 109 at its second message |
| C | second at 64, third at 32 | 253 | 109 at their first |
| C | sender at soft 317 / 64 | -- | passed / 109 |
| B | one hoarder, 1,024:1,024 | 1,265 | 109 |
| C | second at 1,024, third at 512 | 1,265 | 109 at their first |
| C | sender at soft 1,277 / 1,024 | -- | passed / 109 |
| B | one hoarder, 16,384:16,384 | 16,445 | 109 |
| C | second at 16,384, third at 8,192 | 16,445 | 109 at their first |
| C | sender at soft 16,637 / 16,384 | -- | passed / 109 |
| D | 4,096:4,096, 1 / 8 / 64 / 256 / 1,024 threads | 4,301 each | 109 |
| E | nested namespace, its root the same ID, 1,024:1,024 | 1,265 outside | outside at 1,024: 109; at 1,277: passed |
| F | namespace user 1, 1,024:1,024 | 0 for namespace root | -- |
| G | root wrote 2,024 into user 1's unread socket | 2,024 for root | user 1 at soft 0: passed |
| H | namespace root, CapEff `000001ffffffffff`, soft 0 | 4,301 held | 109 |

After each case the hoarders ended and the count read 0 again.

| Case | Asked | Told |
| --- | --- | --- |
| I | `SIOCOUTQ` and `SO_SNDBUF` of the writer, 200 descriptors unread | 1,280 and 212,992 |
| I | `poll(2)` for `POLLOUT`, nothing read, for 0.1 s | at once, 96,697 times, `POLLOUT` each time |
| I | `poll(2)` for nothing, across the peer's read at 0.233 s | nothing in 1.005 s, the whole timeout; `SIOCOUTQ` 0 after |
| I | epoll `EPOLLOUT \| EPOLLET`, as added / again, nothing read | told once / nothing in 0.1 s |
| I | epoll edge, across the peer's read at 0.204 s | told after 0.203 s; again nothing |

Case I on atomos-build5 (kernel 6.12.122+deb13-cloud-amd64), 2026-12-30.

Chromium, peak open descriptors and limits by process:

| Started under | Browser | One child | Other children | Peak summed | Exit |
| --- | --- | --- | --- | --- | --- |
| 1,024:524,288 | soft 8,192, 151 open | soft 16,384, 80 open | soft 1,024 or 8,192, 12 to 90 open | 534 | 0 |
| 1,024:4,096 | soft 4,096, 147 open | soft 4,096, 80 open | soft 1,024 or 4,096, 12 to 83 open | 467 | 0 |

## What it means

- **Only an edge tells a peer's reading** (I): a Unix stream socket is
  writable while at most a quarter of its send buffer is unread
  (`unix_writable`), which 200 descriptors' message, 1,280 bytes of the
  kernel's bookkeeping, is far from; so `poll(2)`, which reports a state,
  answers a wait for room at once and on and on, and a wait for anything
  else is not woken by the read. The read wakes the socket's waiters
  (`sock_wfree`, `unix_write_space`), which epoll's edge-triggered entry
  reports, once a read. A broker that holds a message back until its
  receiver read waits on that edge (rulebook R22.64).

- **One process's hard limit holds the whole count of its user**, to
  within one message: the kernel lets a sender through while the count is
  at or below its soft limit, and the sender can raise that soft limit to
  its hard one. Every other hoarder of the same limit finds the count
  already past it. So the sum of hoarders is held by the same count, and a
  program whose soft limit lies above the largest hard limit any of them
  has, plus 253, goes on passing descriptors whatever they hold.
- **No limit protects one app from another**: an app that raises its soft
  limit to the same hard limit as its neighbour hoards to the same bound,
  past that neighbour's soft limit. Only a kernel user of its own per app
  separates them.
- **A user namespace is no separation**: a namespace that maps the same
  ID counts against the same user (E), and its root is not exempt (H) --
  the exemption is `CAP_SYS_RESOURCE` or `CAP_SYS_ADMIN` in the initial
  namespace.
- **The writer pays**: descriptors written into a socket nobody reads stay
  on the writer's count (G). A broker that passes descriptors to a reader
  that never reads carries them on its own.
- **Chromium asks 16,384 at the most** and takes `min(ask, hard)`: it runs
  under a hard limit of 4,096 and of 16,384 alike. The video editor and
  Files' thumbnails were not run: neither is on an image yet, and Files'
  thumbnails come from a helper lowered to 8 descriptors; what they need
  is held by the same hard limit when they come (rulebook R22.64).
- **Which namespace this is.** No sandbox of atomos's gives an app a
  user namespace today: apps run as the person in no namespace of their
  own until the confinement's row (M22.3) puts them in one, and the build
  sandbox's namespaces (`atomos_engine::sandbox`) map other IDs. The one
  namespace a program of the session ran in that mapped the person's own
  ID was systemd's `PrivateUsers=yes` of the sound server's daemons,
  which mapped the unit's user and root alone; since they are units of
  the system's manager (2026-12-30) they run in none. Case E, and the test that holds it
  (`atomos-modules`' `tests/descriptors_in_flight.rs`,
  `a_user_namespace_that_maps_the_same_id_shares_the_count`), make such a
  namespace with `unshare --user --map-current-user`, the same mapping
  of one ID; once M22.3 confines apps, its namespace is to be measured
  again by the same test.
- **Who holds a count cannot be read.** The kernel keeps one count a
  user (`user_struct`'s `unix_inflight`) and no share a process or a
  socket: `/proc/<pid>/fdinfo` says nothing of a socket's queue, and
  `sock_diag` (`UNIX_DIAG_RQLEN`) tells a socket's queued bytes, not the
  descriptors among them. A program refused `ETOOMANYREFS` can therefore
  not be told which program holds the descriptors. Only a broker can name
  one, of its own connections: the compositor counts what each client
  holds unread of what it passed it (rulebook R22.64), and the client a
  bound is put down to is said in the journal with how many it held; the
  bus is to count so too (roadmap M22.108).
- **The session bus today.** The person's session bus is Debian's
  `dbus-daemon` (`dbus-user-session`, until the atomos bus serves the
  session, row M22.39), a unit of the person's service manager started at
  its default limit, 1,024:524,288. Started so, D-Bus 1.16.6 (Debian 13's)
  raises its own soft limit to its hard one: `/proc/<pid>/limits` read
  524,288:524,288 two seconds after its start. An app's hoard of its own,
  16,637 at the most, therefore does not stop it passing descriptors. But
  it bounds nothing of ours on what it passes a connection that never
  reads, and its own limits do not either -- Debian's `session.conf`
  sets `max_outgoing_unix_fds` at 250,000,000 a connection and
  `max_connections_per_user` at 100,000: an app with such a second
  connection, or many, has it carry what it passes there on the person's
  count -- as root carried case G's 2,024 -- up to its own 524,288, past
  the 65,536 of the session's programs. How many one connection's socket
  takes was not measured here. The bounds of R22.64 are not its: that is
  what is left.
