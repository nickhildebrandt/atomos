# 0395 -- The reactor's loop against bare epoll, race case A

**Date:** 2026-12-25
**Question:** Does atomos-event-loop cost a server under 3 % of its
requests a second at equal processor time against the httpcore
prototype's bare epoll loop (the brief 02-reactor, item 1)? And does the
whole reactor, with its bounds, wheel, pool and accounting?
**Answer:** **It does not cost it.**
Requests a processor second, medians of interleaved rounds, the library
against a bare loop of the same interest: over TLS +2.46 %, plain
-0.95 %. The prototype's own loop, edge-triggered on in, out and
read-hang-up, was slower than both (-4.4 % over TLS, -9.5 % plain), and
edge-triggered on in alone slower still over TLS (-9.1 %): an edge loop
reads until `EAGAIN`, a read more an event. What the whole reactor adds
-- its bounds, wheel, pool and accounting -- against the prototype on
the library: -3.20 % over TLS, -0.29 % plain, measured after its answers
were gathered into one record a write (a head and its body had made two
records and two sends); against the prototype's own loop of run 2 it
spends the same processor time a request over TLS (1.3569 against 1.3573
seconds a hundred thousand, across two runs). **Reproduced in the
repository (runs 4 to 7, fix round 1):** the reactor as built read each
connection on to `EAGAIN` -- a read more a request, over TLS a failed
`SSL_read` -- and was 11 to 16 % behind a bare level-triggered loop in
requests a processor second; reading once a readiness, as the bare loop
does, it is 4.0 and 6.6 % behind on a build VM at 0.6 to 0.9 load a
core: **outside the 3 % bar there, an open finding**, not the table
below, whose load generator and harness were the prototype's.
*(Amended 2026-12-31, block reactorbar: measured again with this
harness, [measurement 0568](0568-the-reactor-s-cost-a-request-against-bare-epoll.md): still outside, -5.52 % at the median of
eight runs at 0.4 to 1.9 load a core, the distance the reactor's own
code. Since the coordinator's ruling of 2026-12-31 08:18 the bar is no
condition of the reactor's landing but a dated claim before 1.0, against
a bare loop that keeps a deadline and a bound for each connection, on a
quiet host: roadmap M4.328.)*
**Decision:** [0381](../decisions/0381-atomos-reactor-the-one-i-o-engine.md).

## Setup

A build VM of 16 processors or more (atomos-build20 for run 2, load 0.79
a core at its end; atomos-build11 for run 3, 0.73), release builds with
fat LTO. The server pinned to processors 0-3, four threads; the load
generator, a Rust program of its own, on processors 4-15, twelve threads
holding 256 connections kept alive, each sending `GET /small` and
reading the 128-byte answer; 3 seconds warm, then 20 (run 2) or 15
(run 3) seconds counted; the server's processor time read from
`/proc/<pid>/stat`. Rounds interleave the variants. TLS 1.3 with a P-384
certificate. Variants: the prototype's racer on its bare epoll loop
(edge-triggered in, out, read-hang-up), the same with level-triggered in
alone and with edge-triggered in alone, the racer on atomos-event-loop
(a `Generic` source a connection, level-triggered in), and the reactor
serving the same page.

## Results

Run 2, five rounds, medians:

| mode | variant | requests/s | CPU s / 100k | requests / CPU s | against the library |
| --- | --- | --- | --- | --- | --- |
| TLS | atomos-event-loop | 305,084 | 1.2978 | 77,056 | |
| TLS | epoll, level-triggered in | 299,662 | 1.3305 | 75,161 | -2.46 % |
| TLS | epoll, edge-triggered in | 266,312 | 1.4280 | 70,028 | -9.12 % |
| TLS | epoll, prototype | 291,079 | 1.3573 | 73,674 | -4.39 % |
| plain | atomos-event-loop | 453,805 | 0.8806 | 113,557 | |
| plain | epoll, level-triggered in | 457,448 | 0.8723 | 114,636 | +0.95 % |
| plain | epoll, edge-triggered in | 421,443 | 0.9442 | 105,905 | -6.74 % |
| plain | epoll, prototype | 409,569 | 0.9734 | 102,728 | -9.54 % |

Run 3, three rounds, medians:

| mode | variant | requests/s | CPU s / 100k | requests / CPU s | against the library |
| --- | --- | --- | --- | --- | --- |
| TLS | atomos-event-loop | 297,742 | 1.3136 | 76,128 | |
| TLS | atomos-reactor | 289,466 | 1.3569 | 73,696 | -3.20 % |
| plain | atomos-event-loop | 450,534 | 0.8875 | 112,673 | |
| plain | atomos-reactor | 449,211 | 0.8901 | 112,342 | -0.29 % |

Run 1 (three rounds, atomos-build11 at 2.4 a core) had the library 5.4 %
ahead of the prototype over TLS and 6.0 % plain.

## Runs in the repository (fix round 1)

`tests/measure.rs` holds case A's two servers in one process: the
reactor, and a bare loop of the same interest -- four threads on
processors 0-3, each with its own listener of one `SO_REUSEPORT` group and
its own epoll instance, level-triggered input alone, a TLS session a
connection through `tls::nonblocking`, the same 79-byte answer, and no
bound, deadline, pool, wheel or count. The load is 64 blocking TLS
clients in the same process on the processors past 3, one request in
flight each, for 10 seconds a round; the variants' rounds interleave,
and the median of each is kept. atomos-build15, 64 processors, a release
build.

| run | the reactor | rounds | load a core | bare loop, requests / CPU s | reactor, requests / CPU s | against the bare loop |
| --- | --- | --- | --- | --- | --- | --- |
| 4 | as built, read to `EAGAIN` | 3 | 0.30-0.70 | 70,516 | 62,502 | -11.36 % |
| 5 | as built | 3 | 0.25-0.95 | 71,048 | 60,564 | -14.76 % |
| 5 | the fix round's other changes taken out | 3 | | 73,263 | 61,391 | -16.20 % |
| 5 | one read a readiness, a trial | 3 | | 69,983 | 67,365 | -3.74 % |
| 6 | one read a readiness (`SSL_has_pending`) | 5 | 0.63-0.91 | 69,909 | 67,114 | -4.00 % |
| 7 | and no shared count written an event | 5 | 0.63-0.73 | 70,229 | 65,595 | -6.60 % |

The read to `EAGAIN` was the reactor's, not the fix round's (run 5's
third row), and was most of the gap: the reactor now reads on only where
the read filled its room or the TLS session holds the rest of a record.
What is left is about 5 % more processor time a request (1.49 to 1.52
seconds a hundred thousand, against 1.42 to 1.43), outside the bar on
this machine, whose load moved the bare loop's figure by 4 % from run to
run. The test asserts the bar, and fails here: an open finding for the
coordinator, recorded rather than loosened.

## Repeating it

In the repository: `cargo test --release -p atomos-reactor --test
measure -- --ignored --nocapture`, on a quiet machine of 16 processors or
more; it prints the table's row of each variant and asserts the bar.

The prototype's variants of the table above (its racer, edge- and
level-triggered and on atomos-event-loop, its load generator and a server
of the reactor) are a scratch crate, no package of the workspace, on the
`openssl` crate, `httparse` and `libc`, which the workspace does not take.
Its sources lie beside this record as text, the lab's as they ran, each
file's name with `.txt` added:
[scratch-loopmeasure-src/](0395-the-reactor-s-loop-against-bare-epoll/scratch-loopmeasure-src/);
its runs' logs are not in the repository, each named by its size and
SHA-256 digest in
[logs.tsv](0395-the-reactor-s-loop-against-bare-epoll/logs.tsv). Built
beside a checkout as `scratch-loopmeasure` (its paths name `../crates`),
its files' names without `.txt`, with `cargo build --release`, and run as
`loader --racer <racer> --server-cpus 0-3 --client-cpus 4-15 --rounds 3
--measure 15 --modes tls,plain --variants calloop,reactor` (run 3; run 2
named the prototype's variants).
