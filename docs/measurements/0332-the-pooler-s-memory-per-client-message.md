# 0332 -- The pooler's memory per client message, and its default bound

**Date:** 2026-12-24
**Question:** The pooler's engine took a client's message up to
PostgreSQL's own bound, a gibibyte (`atomos_pgwire::frame::LONGEST`), by
default (archreview-r4, strand a F-A4; roadmap M3.240). What does a long
message cost the engine in memory while it arrives and after it, what does
a header that only claims a long message cost, and what default bound
follows?
**Answer:** **As built, the engine holds a message twice (COPY data) or
three times (a query) at its peak, and keeps nothing after it; a header
alone costs a step of 64 KiB, whatever it claims. The default is 64 MiB**,
the bound decision 0158 already sets on what a session holds while it
waits (`HELD`). Before, it held a message three or four times and kept a
buffer of twice its size for the rest of the session. A first form of the
change made room for the whole message once its header said its size,
which tied memory to the claim: 64 headers claiming 64 MiB each reserved
4 GiB of address space before a byte of a body came. Room now follows the
bytes that came:

| Engine | COPY data, peak | Query, peak | Kept after it | 64 headers claiming 64 MiB each |
| --- | --- | --- | --- | --- |
| Before (base `a934574743`) | 3.0 × the message | 4.0 × | 2 × (its buffer, doubled as it grew) | nothing reserved |
| First change: room for the claimed size | 2.0 × | 3.0 × | 0 | 4,194,560 KiB of address space |
| As built: room grows with what came | 2.0 × | 3.0 × | 0 | 0 KiB of address space more, 264 KiB resident |

At 64 MiB a session's query costs the pooler about 192 MiB at its peak, at
PostgreSQL's gibibyte about 3 GiB: a pool's 20 sessions sending one each
at once would want 60 GiB of a node. A message a byte past the bound ends
its session with `08P01` as soon as its header is read, before any of its
body is held; the other sessions are served on (the engine's tests
`a_message_a_byte_past_the_bound_ends_its_session_alone`,
`by_default_a_client_s_message_is_held_to_64_mib`,
`a_header_alone_is_given_a_step_not_its_claim`).

**Not reproducible:** the measurement's test and its `run.sh`, which laid
the three trees' files in place, were written for the measurement and not
kept.

## What clients send

What the bound refuses is a single message longer than 64 MiB. Read in the
drivers' sources (the workspace's registry, 2026-12-24):

- **tokio-postgres 0.7.19** (`src/copy_in.rs`, `start_send`): COPY data the
  application writes is gathered to 4,096 bytes before it is sent; a
  piece longer than that goes as one `CopyData` message of its own length.
- **sqlx-postgres 0.9.1** (`src/copy.rs`, `send`): a piece is cut into
  messages of at most `PG_COPY_MAX_DATA_LEN`, a gibibyte less six bytes.
- A `Bind` carries its parameters' values whole: a `bytea` or `text` value
  of more than 64 MiB is one message longer than the bound in every driver.

So a client that streams COPY data in pieces of its own choosing, as these
drivers let it, is never refused; a statement that binds a single value of
more than 64 MiB is. PostgreSQL itself would take it.

## Input

Three trees, each measured by a test written for the measurement and not
kept, in a process of its own for each kind and size (`VmHWM` and `VmSize`
of `/proc/self/status`):

- **before:** `atomos_pgwire::frame`, the engine and the tests' world as
  on the base `a934574743`;
- **first change:** this block's first form -- `frame::announced`, and
  `reserve_exact` of the whole claimed size once the header is in;
- **as built:** `frame::next` saying `Next::Arriving { size }`, and the
  engine's `make_room`: `reserve_exact((size - arrived).min(arrived.max(STEP)))`,
  `STEP` 64 KiB; the message taken off in the buffer it arrived in
  (`cut`).

The engine with `Limits { connections: 1, message: frame::LONGEST,
statements: 1024, pending: frame::LONGEST }`, between the tests' fake
server (`tests/common/fake.rs`) and the sessions logged in. A message is
built in one buffer of its exact size and handed to `Engine::client_bytes`
in pieces of 64 KiB, as a reactor reads them; the peak is the rise of
`VmHWM` while it is handed in, over its size:

```rust
let (tag, head): (u8, &[u8]) = if kind == "copy" { (b'd', b"") } else { (b'Q', b"SELECT '") };
let mut message = Vec::with_capacity(size + 5);
message.push(tag);
message.extend_from_slice(&u32::try_from(size + 4).unwrap().to_be_bytes());
message.extend_from_slice(head);
message.resize(size + 5 - if kind == "copy" { 0 } else { 2 }, b'x');
if kind != "copy" { message.extend_from_slice(b"'\0"); }
let before = status("VmHWM:");
for chunk in message.chunks(64 << 10) {
    world.engine.client_bytes(SessionId(1), chunk);
}
// (status("VmHWM:") - before) / size
```

The headers: 64 sessions logged in, each then handed only the five bytes
of a `Q` header claiming a body of 64 MiB; the rise of `VmSize` and of
`VmHWM` over the 64.

**Hardware:** atomos-build10, AMD EPYC 9V45, 64 processors, 251 GiB,
Linux 6.12.122+deb13-cloud-amd64, rustc 1.100.1, the release profile.

**Command:** `bash run.sh`, run on the build machine from a checkout of
the tree, which laid each tree's files in place on the VM and ran
`MEASURE_KIND=<copy|query|headers> MEASURE_MIB=<16|64|256> cargo test
--locked --release -p atomos-pooler --test <the measurement> --
--nocapture` for each pair, one tree after another, then put the files
back.

## Raw numbers

The engine's peak while the message arrived, over its size, and the time
to hand it in (one run each):

| Kind | MiB | Before | ms | First change | ms | As built | ms |
| --- | --- | --- | --- | --- | --- | --- | --- |
| copy | 16 | 2.94 | 9 | 1.95 | 25 | 1.94 | 8 |
| copy | 64 | 2.99 | 26 | 1.98 | 51 | 1.99 | 38 |
| copy | 256 | 3.00 | 160 | 1.99 | 278 | 2.00 | 68 |
| query | 16 | 3.95 | 104 | 2.96 | 131 | 2.94 | 63 |
| query | 64 | 3.98 | 420 | 2.98 | 540 | 2.99 | 237 |
| query | 256 | 4.00 | 1,827 | 2.99 | 2,192 | 3.00 | 935 |

64 headers, each claiming 64 MiB: `VmSize` rose by 0 KiB before, by
4,194,560 KiB with the first change (64 × 64 MiB and a little), and by
0 KiB as built (64 × 64 KiB fit the heap already mapped); `VmHWM` by 0,
256 and 264 KiB. The reserved gibibytes of the first change are address
space, not resident memory -- untouched pages -- but count against a
service's `MemoryMax=` commit and overcommit as soon as a client fills
them, and a claim alone made them.

The times are one run each, on a shared VM, and show no more than that
the copies that went are gone; nothing is judged by them. An earlier run
of the before and first-change trees on atomos-build15 (the same
processor) gave the same ratios to two decimals.

Where the memory went, before: the session's inbound buffer grew by
doubling to twice the message, the message was copied out of it
(`drain(..).collect()`), and the copy forwarded (`to_vec`); the doubled
buffer stayed with the session. As built: the buffer grows by as much as
has arrived, at least a step and never past the message, so it ends at
the message's own size; the message leaves in that very buffer, and only
the shorter remainder is copied; the forwarded copy is left (the engine
reads the message it forwards), and a query's classification holds one
more.

## Conclusion

The client's bound is 64 MiB by default, `atomos_pooler::engine::HELD`,
the same as what a waiting session may hold: no message is taken that is
longer than all a session may have held while it waits. Room for a
message follows the bytes that came, so a header claims nothing but a
step. A server's messages keep PostgreSQL's bound, as they answer what a
client asked: a client can therefore still make a server send a row of up
to a gibibyte, which the engine holds while it arrives -- the bound on a
session's memory in both directions needs the messages streamed past a
size, which this record does not settle (roadmap M3.240, the question it
names).
