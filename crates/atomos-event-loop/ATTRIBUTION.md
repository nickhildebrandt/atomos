# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| calloop | crates.io | 0.14.5 | 0.14.5 | MIT |

This crate, atomos's event loop, is adopted code: the part of
**calloop** 0.14.5 (repository <https://github.com/Smithay/calloop>,
crates.io's `calloop-0.14.5.crate`, SHA-256
`43b32313e937c8721c9d17ee9bf60699a6402b4b7c2cb6ac1bee0ffcaa4b4e5e`) that the
programs waiting on it use -- the compositor, its Wayland frontend
atomos-wayland, atomos-notifications, atomos-reflect and atomos-reactor --
taken in, restructured and cut down, as decision 0149 records. calloop is named here as the origin only; the code is
atomos's own, held to atomos's whole standard, and compatible with nothing
upstream. Upstream is watched: the CI driver (`cargo xtask adopted`) fails
the `deps` stage where an advisory names the version followed, and a newer
calloop release that changes a file named below is a dated work item. The
crate's origin is declared in its manifest's
`[package.metadata.atomos.origin]`, the upstream files it follows are hashed
in `ci/adopted/calloop.sha256`, and stage 1's conformance rule C-ORIGIN-1
holds the three equal.

## Licence

calloop is licensed MIT. Its notice, which must travel with every copy and
substantial portion, is this, word for word from `LICENSE.txt` in that
release:

    Copyright (c) 2018 Victor Berger

    Permission is hereby granted, free of charge, to any person obtaining a copy
    of this software and associated documentation files (the "Software"), to deal
    in the Software without restriction, including without limitation the rights
    to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
    copies of the Software, and to permit persons to whom the Software is
    furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in
    all copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
    IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
    FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
    AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
    OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
    THE SOFTWARE.

Its author, as its manifest names them: Elinor Berger, with the calloop
contributors. atomos's changes are licensed Apache-2.0, atomos's own licence
(the text is in `LICENSES/Apache-2.0.txt`); MIT permits that, and the
notice above travels with the crate in this file. Every source file says in
its header which part of calloop it follows and what is atomos's own.

## What was taken

Where calloop reached the kernel through the `polling` and `nix` crates,
this crate calls `atomos-syscall`'s safe functions instead --
`epoll_pwait2(2)` for every wait, one `timerfd_create(2)` descriptor every
timed wait ends by, `signalfd(2)` and `pthread_sigmask(3)`, and
`eventfd(2)` for a ping -- and says no `unsafe` of its own.

Not taken within the modules followed, as nothing of atomos uses them --
the modules left out whole are under [Not taken](#not-taken): its unbounded
channel, its executor of futures, the pipe and
IOCP backends of its ping, and its stream and transient sources.

## Not taken

What of its upstream's `src/` the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/<upstream>.units`).

- `calloop:src/io.rs` -- its adapter of I/O to futures; nothing of atomos uses it
- `calloop:src/macros.rs` -- its macros; nothing of atomos uses them

## Files

- `calloop:src/error.rs` -> `src/error.rs` -- one error type, its kinds atomos's own, a source's own error its cause; no `InsertError`: a refused source is dropped
- `calloop:src/lib.rs` -> `src/lib.rs` -- the crate's description; its sources re-exported at the root
- `calloop:src/list.rs` -> `src/event_loop.rs` -- the places of the sources and their generations, a place retired once its generations are spent, so that no token names a later source; a vacant place taken from a list rather than searched for
- `calloop:src/loop_logic.rs` -> `src/event_loop.rs` -- `EventLoop` and `LoopHandle`; a failed dispatch ends the loop, and a loop dropped drops its sources; the sources that ask it asked before each wait, a held one's events handed first and once by its first part's token, though the wait brings that token too; no idle callbacks, no `LoopSignal`, no `run`, no futures, no logging; every failure returned rather than logged
- `calloop:src/loop_logic.rs` -> `src/token.rs` -- its token types
- `calloop:src/sources/channel.rs` -> `src/channel.rs` -- a standard channel whose sends ping the loop; always bounded, a send into a full channel refused and its value handed back rather than waited for; at most the bound handed over at one dispatch
- `calloop:src/sources/generic.rs` -> `src/generic.rs` -- an interest in reading, writing or both, level-triggered, and no mode to choose; paused by leaving the epoll set; watched exclusively where many loops wait on one file; its callback's error type a parameter; and its holder's end, `Watching`, by which the holder of a connected socket changes the interest at once (decision 0381; the former own `src/duplex.rs`)
- `calloop:src/sources/mod.rs` -> `src/source.rs` -- `EventSource` with its own error type, without metadata, and of the extra lifecycle events `before_sleep` alone, asked of a source whose `ASKED_BEFORE_SLEEP` says so and answering whether it holds events rather than a readiness and a token; `PostAction` without `Disable`
- `calloop:src/sources/ping.rs` -> `src/ping.rs` -- the eventfd counted up by a ping and by the last handle's end, told apart by its lowest bit; on the `Generic` source; no pipe or IOCP backend
- `calloop:src/sources/ping/eventfd.rs` -> `src/ping.rs` -- made over atomos-syscall's eventfd
- `calloop:src/sources/signals.rs` -> `src/signals.rs` -- the signals as atomos-syscall's `Signal`; on atomos-syscall's signalfd rather than nix's; made only in a process of one thread; the mask restored exactly where the signalfd cannot be made, and never lifted after, so that a signal pending as the source is dropped is not acted on
- `calloop:src/sources/timer.rs` -> `src/timer.rs` -- `Timer` from a duration, its deadline reckoned at its registration on the loop's clock, a test's or the machine's (`atomos-monotonic`); `TimeoutAction` without `ToInstant`; its deadline kept in atomos's one store of deadlines, `src/deadlines.rs`, rather than calloop's heap, whose cancellation was a pass over every timer
- `calloop:src/sys.rs` -> `src/poll.rs` -- the epoll instance and the timers' deadlines, now read on the loop's one clock; read interest alone, level-triggered; the timer descriptor stays in the epoll set and is armed only when the end of a wait changes, so a dispatch of a ready descriptor makes two calls where calloop's made five (measurement 0137)
- `calloop:src/sys.rs` -> `src/token.rs` -- its token types
- `calloop:src/token.rs` -> `src/token.rs` -- the token laid out on 64 bits on every target; the exhaustion of a registration's parts an error, not a panic
- own -> `src/deadlines.rs` -- the one store of deadlines, the loop's timers' and the reactor's connections': an indexed heap of four children a node, exact to the nanosecond, insertion, cancellation and the earliest taken out logarithmic (measurement 0524)

## Upstream's tests

The 25 of calloop's own tests that apply to what was taken are in
`tests/upstream.rs`, each naming the file and the test it follows:
`src/sources/ping.rs` (`ping`, `ping_closed`, `ping_removed`,
`ping_fired_and_removed`, `ping_multiple_senders`); `src/sources/timer.rs`
(`simple_timer`, `immediate_timer`, `high_precision_timer`, `cancel_timer`,
`repeating_timer`, `no_overflow`); `src/sources/generic.rs`
(`dispatch_unix`, `register_deregister_unix`, `duplicate_insert`);
`src/sources/channel.rs` (`basic_sync_channel`, `test_more_than_1024`);
`src/loop_logic.rs` (`insert_bad_source`, `invalid_token`,
`insert_source_no_interest`, `disarm_rearm`, `multiple_tokens`,
`change_interests`, `non_static_data`, `reuse`); and `src/token.rs`
(`overflow_subid`). Where the adopted API differs -- a source pausing itself
where upstream disables it, a bound on every channel, an error for a
panic -- each test says what it holds instead. Not taken: the tests of what was not
(`simple_timer_instant` of `ToInstant`, the executor's, the transient
sources', the unbounded channel's, the pipe and IOCP pings').
