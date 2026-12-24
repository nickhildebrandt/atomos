# Attribution

This crate, atomos's event loop, is adopted code: the part of **calloop**
0.14.5 (repository <https://github.com/Smithay/calloop>, crates.io's
`calloop-0.14.5.crate`, SHA-256
`43b32313e937c8721c9d17ee9bf60699a6402b4b7c2cb6ac1bee0ffcaa4b4e5e`) that the
programs waiting on it use -- the compositor, its Wayland frontend
atomos-wayland, atomos-notifications and atomos-reflect -- taken in,
restructured and cut down, as decision 0149 records. calloop is named here
as the origin only; the code is atomos's own, held to atomos's whole
standard, and compatible with nothing upstream. Upstream is watched: the CI
driver (`cargo xtask adopted`) fails the `deps` stage where an advisory
names the version followed (`ci/adopted.tsv`), and `ci/adopted.py watch`
makes a newer calloop release a dated work item, to be read for what
changed in the files named below.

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

## What was taken, file by file

One line per module of this crate and the upstream files it follows. Where
calloop reached the kernel through the `polling` and `nix` crates, this
crate calls `atomos-syscall`'s safe functions instead -- `epoll_pwait2(2)`
for every wait, one `timerfd_create(2)` descriptor every timed wait ends by,
`signalfd(2)` and `pthread_sigmask(3)`, and `eventfd(2)` for a ping -- and
says no `unsafe` of its own.

- the crate root -- `src/lib.rs` (the crate's description; its sources
  re-exported at the root).
- `error` -- `src/error.rs` (one error type, its kinds atomos's own, a
  source's own error its cause; no `InsertError`: a refused source is
  dropped).
- `event_loop` -- `src/loop_logic.rs`, `src/list.rs` (`EventLoop`,
  `LoopHandle` with insertion and removal alone, the places of the sources
  and their generations -- a place retired once its generations are spent,
  so that no token names a later source; a failed dispatch ends the loop,
  and a loop dropped drops its sources; no `disable` and `enable`, no idle
  callbacks, no `LoopSignal`, no `run`, no futures, no logging).
- `poll` -- `src/sys.rs` (the epoll instance and the timers' heap; read
  interest alone, level-triggered; the timer descriptor stays in the epoll
  set and is armed only when the end of a wait changes, so a dispatch of a
  ready descriptor makes two calls where calloop's made five, measurement
  0137).
- `source` -- `src/sources/mod.rs` (`EventSource` with its own error type,
  without metadata or the extra lifecycle events; `PostAction` without
  `Disable`).
- `generic` -- `src/sources/generic.rs` (no interest or mode to choose: a
  descriptor is read, and paused by leaving the epoll set; its callback's
  error type a parameter).
- `timer` -- `src/sources/timer.rs` (`Timer` from a duration;
  `TimeoutAction` without `ToInstant`; the heap's counter 64 bits wide).
- `signals` -- `src/sources/signals.rs` (the signals as atomos-syscall's
  `Signal`; made only in a process of one thread; the mask restored
  exactly where the signalfd cannot be made, and never lifted after, so
  that a signal pending as the source is dropped is not acted on).
- `token` -- `src/token.rs` (the token laid out on 64 bits on every target;
  the exhaustion of a registration's parts an error, not a panic).
- `ping` -- `src/sources/ping.rs`, `src/sources/ping/eventfd.rs` (the
  eventfd counted up by a ping and by the last handle's end, told apart by
  its lowest bit; made over atomos-syscall's eventfd, on the `Generic`
  source; no pipe or IOCP backend).
- `channel` -- `src/sources/channel.rs` (a standard channel whose sends
  ping the loop; always bounded, a send into a full channel refused and its
  value handed back rather than waited for; at most the bound handed over
  at one dispatch).

## Upstream's tests, taken with the code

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
(`overflow_subid`). Where the adopted API differs -- removal for `disable`
and `enable`, a bound on every channel, an error for a panic -- each test
says what it holds instead. Not taken: the tests of what was not
(`simple_timer_instant` of `ToInstant`, the executor's, the transient
sources', the unbounded channel's, the pipe and IOCP pings').

Not taken, as nothing of atomos uses them: its adapter of I/O to futures,
its macros, its unbounded channel, its executor of futures, the pipe and
IOCP backends of its ping, and its stream and transient sources.
