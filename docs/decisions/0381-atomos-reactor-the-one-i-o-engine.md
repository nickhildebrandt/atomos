# 0381 -- atomos-reactor, the one I/O engine, on atomos-event-loop

**Date:** 2026-12-25 · **Status:** amended; accepted: the engine and its shape by
the brief 02-reactor (roadmap M4.204), the loop by its measurement
([measurement 0395](../measurements/0395-the-reactor-s-loop-against-bare-epoll.md)),
the details the lane's (reactor) · **Amends:** roadmap M5.139 (its reactor
is this crate), [decision 0149](0149-the-event-loop-adopted-from-calloop.md)
(the loop is the reactor's too) · **Amended by:** the amendment of
2026-12-29 below (block oneserving, D-20261226-2153: the reactor is the
many-thread drive of the one serving core); block reactorbar, 2026-12-31
(point 2's open finding measured again,
[measurement 0568](../measurements/0568-the-reactor-s-cost-a-request-against-bare-epoll.md);
the coordinator's ruling of 2026-12-31 08:18: the bar a claim before
1.0, roadmap M4.328); [0458](0458-the-serving-layers-each-stands-once.md)
(2026-12-31: one listening form, the sockets systemd hands, points 3 and
5; no datagram group of the reactor's own, point 7; the amendment of
2026-12-31 below, "one listening form"); the amendment of 2026-12-31
below, "the sending made whole" (block reactorsending, findings
speed-r18-1 to -4 and -8,
[measurement 0591](../measurements/0591-the-reactor-s-sending-unsent-bytes-records-and-silent-connections.md))
· **Paragraphs:** §3, §5, §5d ·
[decision 0149](0149-the-event-loop-adopted-from-calloop.md) ·
[decision 0261](0261-atomos-openssl-the-one-openssl-boundary.md)

## Context

atomos's servers and proxies -- the HTTP server, the edge, the pooler --
each needed a loop that moves bytes: accepts, reads, writes, TLS,
deadlines, bounds. The httpcore study's race (case A: HTTP/1.1 over TLS
1.3, connections kept alive, a small answer, four threads) measured a bare
epoll loop of a thread per core as the bar; `io_uring` and kTLS were
refused there. One engine is written once and held to atomos's standard,
rather than a loop in each program.

## Decision

1. **One crate, `atomos-reactor`**, the engine every server and proxy
   serves on; none keeps a loop of its own. A protocol is a `Service`,
   which gives each connection a `Handler`; the handler is handed the
   connection's `Io` -- what came, where its answer goes, its phase -- and
   says whether the connection goes on.
2. **The loop is atomos-event-loop**, the compositor's (decision 0149):
   the brief's bar was under 3 % of requests a second at equal processor
   time against the prototype's bare epoll loop, and the measurement found
   the library within it -- against a bare loop of the same interest
   (level-triggered, read) +2.5 % over TLS and -1.0 % plain, the noise of
   the machine; the prototype's edge-triggered loop was slower than both
   (an extra read to `EAGAIN` an event), so the reactor is level-triggered.
   The repository's own reproduction (fix round 1) found the reactor
   still reading to `EAGAIN` a request, 11 to 16 % behind a bare
   level-triggered loop; it now reads on only where a read filled its
   room or the TLS session holds the rest of a record, and measures 4.0
   and 6.6 % behind on a loaded build VM -- outside the bar there, an open
   finding (measurement 0395). **Amended 2026-12-31** (block reactorbar,
   [measurement 0568](../measurements/0568-the-reactor-s-cost-a-request-against-bare-epoll.md);
   the coordinator's ruling of 2026-12-31 08:18): the bar is no condition
   of the reactor's landing. A change of the reactor is judged against
   its base reactor, both in one program: its processor time a request
   within the harness's own spread, and never slower. The bar becomes a
   dated claim of its own, due before 1.0 (roadmap M4.328): measured on a
   quiet host against a bare loop that keeps a deadline and a bound for
   each connection too, for a loop without them is no server. Against the
   bare loop that keeps neither it stays outside on the build VMs. The
   distance is the reactor's own code, about 1,500 instructions
   a request the bare loop does not run -- its deadline moved at each
   request, its answer queued in a pooled block and sent from it, its
   drive of a connection, the loop's dispatch -- where OpenSSL and the C
   library run the same in both. The block took about 480 of them away,
   and a thread hands its next deadline to its loop as a moment (decision
   0149 as amended 2026-12-31). In one program the block's reactor
   spent 1.558 processor seconds a hundred thousand requests at the
   median of 16 rounds, the base's 1.584 (-1.6 %, by block of four
   interleaved rounds -3.81 to +3.52 %), on a build VM at 1.5 to 0.9 a
   core: never slower than its base. Against the bare loop the harness
   measured it -5.52 % at the median of eight runs (-6.76 to -3.95 %) at
   0.4 to 1.9 a core, the base -4.50 %.
   The loop gains what a server needs and keeps everything else: a
   `Duplex` source -- a socket read and written by its holder, whose
   interest in room to write the holder changes at once -- and a vacant
   place found from a list rather than by a search, so that an accept
   costs the same with ten connections or a hundred thousand.
3. **A thread per processor given**, pinned to it -- by default those the
   unit's `CPUAffinity=` leaves the starting thread -- each with its own
   listener of one `SO_REUSEPORT` group, its own loop, its own pool of
   blocks and its own hierarchical timing wheel (six levels of 64 slots,
   a millisecond a tick; set and cancel in constant time). A connection
   lives on the thread that accepted it. `EPOLLEXCLUSIVE` on one shared
   listener is rejected: its threads share one accept queue.
4. **Every resource bounded**: the connections a thread holds; those of
   one source across all threads (API-1118; an IPv6 source is its /64),
   counted without a lock in a keyed count-min table that refuses early
   rather than late; one block of input a connection, given back when
   empty; the bytes a connection queues to send, while it reads nothing
   more; the blocks a thread lends; a turn's bytes a connection, the rest
   served at the next turn after the others; and the time of each phase
   (head, body, idle) and of a connection's whole life, one wheel entry a
   connection. A connection its handler closes **lingers**: its write side
   shut, what the peer still sends read and dropped, for at most
   `Bounds::linger` (5 s) and `Bounds::linger_bytes` (1 MiB), so that the
   kernel does not answer the peer's late bytes with a reset that destroys
   the answer still unread (RFC 9112 section 9.6, as nginx's
   `lingering_close`). A listener whose thread is out of descriptors
   rests, and is tried again once a connection of its thread closes or
   after 500 ms, whichever comes first (nginx's `accept_mutex_delay`).
   **Amended 2026-12-27** (the coordinator's ruling of 23:05; the accept
   step exists once, D-20261226-2153): the step lives in atomos-serving's
   `Accepting` -- `accept4`, which failure means what, the rest after a
   failure and its end on a close -- which each thread's listener is,
   with this decision's values as its parameters: 64 a turn, a rest of
   500 ms ended early by a close of the thread's. The thread's loop, its
   admission by source and its timing wheel stay the reactor's.
5. **Answers in one send**: a head and its body handed to the kernel in
   one vectored `sendmsg` (`MSG_NOSIGNAL`), bodies shared among
   connections held once; over TLS gathered into one record a write.
   `TCP_NODELAY` on every connection; `TCP_CONGESTION` where the caller
   asks, set on the listeners, whose connections take it.
6. **TLS without blocking in atomos-cryptography**: a session made a step
   at a time over a socket that does not wait (it wants to read, or to
   write), ALPN chosen in the server's order, its group, suite and version
   readable; decision 0261's policy unchanged, a client offering the
   protocols it is given. No session tickets: an acceptor issues none and
   resumes no session (decision 0261, as amended on 2026-12-26: the
   tickets of 2026-12-25 taken out again). No kTLS, no `io_uring`.
7. **Datagrams in atomos-syscall**: `recvmmsg` and `sendmmsg` with
   `UDP_SEGMENT`, `UDP_GRO` and the ECN codepoint each way; the reactor
   binds a group of datagram sockets, and **QUIC's datagrams are steered**
   to the thread that holds their connection by a classic BPF program on
   the group (`SO_ATTACH_REUSEPORT_CBPF`, no privilege): one byte of the
   destination connection ID, at an offset chosen for the server, names
   the thread by its remainder; the server stamps its IDs, the other
   values of the byte chosen at random.
8. **Counts per thread**, written by the thread alone and read by anyone:
   connections held and accepted, refusals by source, by bound and for
   want of a buffer, requests, loop turns, the turns whose wait did not
   wait, and the events a turn, deadlines passed, budgets spent.

## Consequences

The pooler (M5.139), the HTTP server and the edge serve on the reactor.
Left for later rows: the datagram endpoints driven inside the threads'
loops (the QUIC adoption's), outbound connections for the proxies and a
graceful drain (04-httpserver item 7 (b) and (c)). Unix listeners and
listeners taken from systemd came with the amendment of 2026-12-29.

## Amendment of 2026-12-29: the many-thread drive of the one serving core

The owner's priority 0, "what atomos has once is used everywhere"
(D-20261226-2153), found the reactor and atomos-serving writing one core
twice. Block oneserving makes atomos-serving the lower layer and the
reactor its many-thread drive:

- **One census.** The keyed count-min table of point 4 moves to
  atomos-serving as its `Census`, generic over the kind of source it
  counts -- a TCP peer's address `Prefix` (an IPv6 source its /64, as
  before), a Unix socket's `User` as the kernel names it (decision 0216)
  -- which the serving loop's one thread holds its caps by too. Each kind
  sizes its rows: 65,536 counters for addresses, 1,024 for users. An
  admission is one atomic addition to each of two counters; the reactor's
  caps count no total (`Caps::per_source`), each thread bounding what it
  holds, so that no count is shared by every accept of every thread.
  `Bounds::per_source` is a `NonZeroU32`.
- **One handler form over TCP and Unix.** `Config` takes `Listening`:
  `Bound(address)`, the `SO_REUSEPORT` group of point 3, or `Given(socket)`,
  one listening stream socket of TCP or Unix the program holds -- one
  systemd handed it, taken through atomos-syscall's one activation reader
  (`take_inherited`), or a Unix socket it bound itself -- which the reactor
  checks (`SO_ACCEPTCONN`, `SO_TYPE`, `SO_DOMAIN`), makes not wait and
  shares among its threads. Point 3's refusal of `EPOLLEXCLUSIVE` stands
  for the sockets the reactor binds; a socket given is waited on by
  each thread exclusively (`Generic::exclusive`), one woken for each
  connection, for two reasons. A TCP socket given cannot be made a group:
  each member of a `SO_REUSEPORT` group binds the address itself, and a
  server given a privileged port by systemd holds no right to bind it
  (`CAP_NET_BIND_SERVICE`). And a Unix socket knows no `SO_REUSEPORT`
  group at all: the kernel balances no Unix listeners. The coordinator
  confirmed this amendment of point 3 (2026-12-29, the review of block
  oneserving, finding 2), on the condition that a busy thread keeps no
  more than half of the connections waiting: measured by measurement
  0525, with one thread of four kept from its loop for 3 s, none of 256
  connections of a burst waited for it in three runs -- the kernel wakes
  only a thread that waits (`ep_poll_callback` passes over an instance
  no thread waits on) -- though the others took them unevenly, one of
  the three idle threads 61 to 91 % of them. A `Handler` is
  told its `Peer`: `Address(SocketAddr)` over TCP, `User(User)` over a
  Unix socket; `TCP_NODELAY` is set over TCP alone.
- **One kind of source.** The `Duplex` source of point 2 is gone: a
  connection is a `Generic` of the loop, and its holder's end,
  `Watching`, changes the interest at once (decision 0149, as amended
  2026-12-29).
- **A failed step keeps its cause.** A connection whose step fails -- its
  peer not named, its TLS session not begun, its handshake, a read, a send, its watch, the
  shut of its sending, a hang-up while it waits for a block -- is severed
  with that step and the error that failed it (`Severed`), counted per
  thread by `Cause` (`Snapshot::severed`) and said through the journal's
  catalogue (`connection-severed`) at the first, second, fourth
  connection of a cause and on; its handler is told `Ending::Failed` as
  before. Before, every such failure became `Ending::Failed` with its
  errno lost (CONTRIBUTING §6).
- **One membership.** What a connection waits for besides its socket is
  one state, `Awaiting` -- its socket, the next turn, a block of the pool
  -- and its place in at most one of the thread's two lists, whose entries
  are served only where the state confirms them; two booleans kept in
  step by hand with the lists were before.

- **One kind of store of deadlines, on one clock.** Point 3's hierarchical timing
  wheel is gone: a thread keeps its connections' deadlines in a store of
  the loop's one kind, `atomos_event_loop::Deadlines`, beside the one its
  loop keeps its timers in, an indexed heap of four
  children a node exact to the nanosecond, chosen over the wheel by
  measurement 0524 -- the wheel was faster but handed a deadline out up
  to a millisecond late and woke a thread where nothing was due. A thread
  reads now through `atomos_monotonic::Now`, the clock its loop's timers
  are reckoned on too (`Config::clock`), which a test moves.

## Amendment of 2026-12-31: one listening form, the sockets systemd hands

[Decision 0458](0458-the-serving-layers-each-stands-once.md) (point 2;
drafted by the study servinglayers, accepted by the coordinator
2026-12-31) gives every listening socket to systemd, which binds and
holds it (layer C); the reactor accepts and serves on what it is handed
(layers D and E). It amends this record in three places; block
05-reactorlistening builds it, and until it lands the code keeps the two
forms the amendment of 2026-12-29 describes.

- **Point 3 and the amendment of 2026-12-29: one form of `Listening`, the
  sockets handed.** A program that serves on several threads is handed a
  `SO_REUSEPORT` group of N members: its socket unit says the address N
  times with `ReusePort=yes`. The premise of 2026-12-29 that "a TCP socket
  given cannot be made a group" does not hold: systemd binds the group and
  hands it in `LISTEN_FDS` order, its members distinct and each
  `SO_REUSEPORT` (measurement
  [0589](../measurements/0589-listening-sockets-held-by-systemd.md), L1),
  and a server so handed a privileged port holds no right to bind.
  `Listening::Bound` and the reactor's own binding of a group leave
  production; a test builds its group through a test helper. Every member
  handed is watched by one of the threads, and a classic BPF program on
  the group says which members take connections (point 7's steering, for
  TCP as for QUIC; since a SYN carries no payload, TCP's key is read from
  the headers, and 05-reactorlistening measures it before it lands), so
  that N is fixed in the unit and the number of threads is the machine's.
  Point 3's refusal of `EPOLLEXCLUSIVE` holds for every group handed. A
  Unix listener stays one socket shared by the threads and waited on
  exclusively, for the reason of 2026-12-29: the kernel balances no Unix
  listeners.
- **Point 5: the options on every socket handed, and one more.**
  `TCP_CONGESTION` is set on every listening socket the reactor is handed,
  whose connections take it; it binds none to set it on. Point 5 gains
  `TCP_NOTSENT_LOWAT`, which it did not decide and no crate sets today
  (decision 0458 point 2): block 05-reactorsending adds it (its item 4,
  through a socket option of atomos-syscall's for every user), and it is
  set on the reactor's sockets as `TCP_CONGESTION` is.
- **Point 7: the reactor binds no datagram group of its own.** Its
  datagram sockets are a group systemd hands (`ListenDatagram=` N times
  with `ReusePort=yes`), and the steering program is attached through one
  member as before, without privilege (measurement 0589, L5: each
  datagram reached the member its first byte named).

Point 4's bounds stand, with their defaults of 16,384 connections a thread
and 256 a source (`Bounds::default`), until block 06-edge3's bound of a
process, derived from the unit's `LimitNOFILE=`, is proven (decision 0458
point 5: no bound that stands today goes before its successor is proven).

## Amendment of 2026-12-31: the sending made whole

speed-r18 loaded the reactor with HTTP/1.1 over `TLS_SERVING` and found
five gaps in what point 4 bounds and points 5 and 6 send and read
(findings speed-r18-1 to -4 and -8). Block reactorsending closes them in
the reactor and the crates under it, for every server on it
([measurement 0591](../measurements/0591-the-reactor-s-sending-unsent-bytes-records-and-silent-connections.md);
REQ-SERVING-16):

- **A request left for room is served once the answer is sent,
  whichever event sent it.** `Handler::serve` promised it; a connection
  whose handler answered one request and left the next for want of room
  waited for bytes its peer would never send where the answer drained
  over more than one write -- the turn that emptied the queue was a
  write's readiness, which saw no answer queued. The answer queued as the
  connection is driven now counts as well as the one queued in the drive:
  sixteen of twenty pipelined connections stalled until the idle bound in
  speed-r18's run; none does.
- **Point 4 gains the send progress deadline.** While an answer is
  queued, its connection is held to it, whatever its phase:
  `Bounds::send` (60 s by default, nginx's `send_timeout`) from the
  moment the answer begins to wait, moved on by each byte the kernel
  takes by its share of a second at the least rate `Bounds::send_rate`
  (1 KiB a second by default), and never further than `Bounds::send` from
  now -- so that a peer that keeps taking keeps its answer, one that takes
  nothing is ended a bound after its last byte, and one that takes a byte
  a while, or less than the rate, falls behind and is ended: a byte every
  59 seconds held a connection for the hour's lifetime before. A phase's
  deadline counts from the moment the answer is all sent, or the phase is
  set, whichever is later: the idle bound no longer cuts a reader that is
  taking an answer (speed-r18's was cut at 60 s and 120 KiB of 200). It
  is the connection's one entry in the thread's one store, moved by
  `Deadlines::reschedule` once a drive that the kernel took bytes in --
  neither the lazy postponement nor a second store, which the amendment of
  2026-12-29 refused --, and its timer descriptor armed at most once a
  turn, as decision 0149 arms it. The values the edge and the HTTP server
  serve with are theirs to set (06-edge3, 04-httpserver).
- **Point 5 gains a bound on what the kernel holds unsent.** The
  listeners the reactor binds, and a TCP socket it is given, hold at most
  `Bounds::unsent` bytes of a connection's answer unsent past the segment
  being built (`TCP_NOTSENT_LOWAT`, through atomos-syscall's sockopt;
  16 KiB by default, which at a 10 ms round trip costs a large answer
  under half a send a MiB more than no bound, and no throughput,
  measurement 0591), and each connection takes the bound from its
  listener at its accept: the rest waits in the connection's queue,
  bounded by `Bounds::output` and counted, where a peer that read fast and
  stopped left megabytes in its socket's send buffer, autotuned to 4 MiB,
  that no bound of the reactor's counted.
- **Point 6: one read a record, and no session before the first byte.**
  A server's session reads ahead (`SSL_CTX_set_read_ahead`): one
  `read(2)` takes all its socket has, where it read a record's header and
  then its body -- two of a kept request's five system calls --; the
  reactor reads on while the session holds what it read ahead
  (`SSL_has_pending`), so that whole records it holds are served without
  the peer sending more, and a part of one waits for the socket. A TLS
  connection's session is begun at its first bytes, not at its accept: a
  connection that has said nothing holds the reactor's own entry, its
  source and its deadline, not OpenSSL's objects and the 21.8 KB
  handshake buffer its first step took -- 47.5 KB a silent connection by
  DHAT before.

