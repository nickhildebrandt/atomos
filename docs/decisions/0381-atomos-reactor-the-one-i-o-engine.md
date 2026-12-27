# 0381 -- atomos-reactor, the one I/O engine, on atomos-event-loop

**Date:** 2026-12-25 · **Status:** accepted: the engine and its shape by
the brief 02-reactor (roadmap M4.204), the loop by its measurement
([measurement 0395](../measurements/0395-the-reactor-s-loop-against-bare-epoll.md)),
the details the lane's (reactor) · **Amends:** roadmap M5.139 (its reactor
is this crate), [decision 0149](0149-the-event-loop-adopted-from-calloop.md)
(the loop is the reactor's too) · **Paragraphs:** §3, §5, §5d ·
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
   finding (measurement 0395).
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
loops (the QUIC adoption's), outbound connections for the proxies, a graceful drain, Unix listeners.
