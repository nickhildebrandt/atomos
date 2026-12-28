# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| calloop | crates.io | 0.14.5 | 0.14.5 | MIT |

This crate, atomos's event loop, is adopted code: the part of
**calloop** 0.14.5 (repository <https://github.com/Smithay/calloop>,
crates.io's `calloop-0.14.5.crate`, SHA-256
`43b32313e937c8721c9d17ee9bf60699a6402b4b7c2cb6ac1bee0ffcaa4b4e5e`) that the
compositor, atomos-wayland and atomos-reactor use, taken in, restructured
and cut down, as decision 0149 records. calloop is named here as the origin
only; the code is atomos's own, held to atomos's whole standard, and
compatible with nothing upstream.

Upstream is watched: the CI driver (`cargo xtask adopted`) fails the `deps`
stage where an advisory names the version followed, and a newer calloop
release that changes a file named under `## Files` is a work item of the
watch. The crate's origin is declared in its manifest's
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
notice above travels with the crate in this file. Every source file names
in the first paragraph of its documentation the calloop files it follows
and what in it is atomos's own.

## What atomos changed

Where calloop reaches the kernel through the `polling` and `nix` crates,
this crate calls `atomos-syscall`'s safe functions instead --
`epoll_pwait2(2)` for every wait, one `timerfd_create(2)` descriptor every
timed wait ends by, `signalfd(2)` and `pthread_sigmask(3)`, and
`eventfd(2)` for a ping -- and says no `unsafe` of its own
(`#![forbid(unsafe_code)]`). A wait a signal interrupts goes on for what is
left of its timeout; every failure is the error `EventLoop::dispatch` or
the call returns, never logged.

Within the modules followed, the crate does not keep calloop's unbounded
channel (every channel here has a bound, and a send into a full one is
refused: `src/channel.rs`), its executor of futures (`calloop:src/sources/futures.rs`:
no future runs on this loop; a source's readiness goes to its callback),
its stream source (`calloop:src/sources/stream.rs`: values sent from other threads
come through the bounded channel), its transient source
(`calloop:src/sources/transient.rs`: a source leaves the loop by the
`PostAction::Remove` it returns and is dropped with it), the pipe and IOCP
backends of its ping (`calloop:src/sources/ping/pipe.rs`, `calloop:src/sources/ping/iocp.rs`:
atomos runs on Linux alone, where calloop takes the eventfd too), its idle
callbacks, `LoopSignal`, `run`, `block_on`, weak handle and the extra
lifecycle events of a source (`before_sleep`, `before_handle_events`): the
compositor, atomos-wayland and atomos-reactor drive the loop by
`EventLoop::dispatch` in loops of their own and wake it by a `Ping`. The
modules left out whole are under `## Not taken`.

No calloop release follows 0.14.5. calloop's main branch after it changes
two followed files: commit `c4f43a4` moves `calloop:src/sources/signals.rs` from
`nix` to `libc`, with no change of behaviour -- `src/signals.rs` reaches the
kernel through atomos-syscall -- and commit `333b727` drops an
`extern crate` from `calloop:src/sources/generic.rs`'s documentation example, which
is not kept. Neither is taken.

## Changes taken

None.

## Upstream tests

calloop 0.14.5 has 63 tests: 60 `#[test]` functions in its `src/` and three
in `tests/signals.rs`, a program of its own (`harness = false`). 26 of them
exercise the interface this crate keeps, and none of the 26 is ported: the
crate's own tests were written for it rather than translated. Ported to a
scratch crate outside the workspace and run against this crate, 25 of the
26 ran (`tests/signals.rs`'s `single_usr1` was run as a like scenario
instead) and 24 passed; the one failure, `test_more_than_1024`, is an
intended difference. Each line below says which test of the crate holds the
same case, where one does. The other 37 test what the crate does not keep.

- `calloop:src/sources/ping.rs` `ping` -- not ported: run against this crate from a scratch crate, it passes; `tests/wakeups.rs`'s `pings_between_two_dispatches_call_the_callback_once_from_any_thread` holds the case, a ping told once and then drained
- `calloop:src/sources/ping.rs` `ping_closed` -- not ported: run against this crate from a scratch crate, it passes; `tests/wakeups.rs`'s `the_last_ping_dropped_takes_its_source_out_of_the_loop_after_its_pings` holds the case, the last ping dropped unpinged
- `calloop:src/sources/ping.rs` `ping_removed` -- not ported: run against this crate from a scratch crate, without the `TransientSource` wrapper the crate does not keep, it passes; `tests/wakeups.rs`'s `the_last_ping_dropped_takes_its_source_out_of_the_loop_after_its_pings` holds the case
- `calloop:src/sources/ping.rs` `ping_fired_and_removed` -- not ported: run against this crate from a scratch crate, without the `TransientSource` wrapper, it passes; `tests/wakeups.rs`'s `the_last_ping_dropped_takes_its_source_out_of_the_loop_after_its_pings` holds the case, a ping told before the end
- `calloop:src/sources/ping.rs` `ping_multiple_senders` -- not ported: run against this crate from a scratch crate, without the `TransientSource` wrapper, it passes; `tests/wakeups.rs`'s `the_last_ping_dropped_takes_its_source_out_of_the_loop_after_its_pings` holds the case, a clone keeping the source
- `calloop:src/sources/timer.rs` `simple_timer` -- not ported: run against this crate from a scratch crate, it passes; `tests/dispatch.rs`'s `a_timer_fires_once_and_leaves_the_loop` holds the case
- `calloop:src/sources/timer.rs` `simple_timer_instant` -- not ported: tests `Timer::from_deadline`, which the crate does not keep; a timer is made from a duration (`Timer::from_duration`)
- `calloop:src/sources/timer.rs` `immediate_timer` -- not ported: run against this crate from a scratch crate, with `Timer::from_duration(Duration::ZERO)` for the `Timer::immediate` the crate does not keep, it passes; `tests/dispatch.rs`'s `a_timer_fires_once_and_leaves_the_loop` holds the case
- `calloop:src/sources/timer.rs` `high_precision_timer` -- not ported: run against this crate from a scratch crate, it passes; no test of the crate holds its step of a wait ended before the deadline; `src/poll.rs`'s `a_wait_ends_at_the_next_deadline_or_the_timeout_whichever_comes_first` holds the deadline's end of a wait
- `calloop:src/sources/timer.rs` `cancel_timer` -- not ported: run against this crate from a scratch crate, it passes; `tests/dispatch.rs`'s `a_removed_source_is_dropped_and_told_nothing_more` holds the case for a descriptor, and `src/timer.rs`'s `the_earliest_deadline_comes_out_first_and_a_cancelled_one_never` the timer's heap
- `calloop:src/sources/timer.rs` `repeating_timer` -- not ported: run against this crate from a scratch crate, it passes; `tests/dispatch.rs`'s `a_timer_asked_to_fire_again_does_until_it_is_dropped` holds the case, without its period's timing
- `calloop:src/sources/timer.rs` `timeout_future` -- not ported: tests `TimeoutFuture`, a timer as a future, which the crate does not keep: no future runs on this loop
- `calloop:src/sources/timer.rs` `no_overflow` -- not ported: run against this crate from a scratch crate, it passes; `src/timer.rs`'s `a_deadline_beyond_an_instant_never_fires` holds the case
- `calloop:src/sources/generic.rs` `dispatch_unix` -- not ported: run against this crate from a scratch crate, it passes; `tests/dispatch.rs`'s `a_readable_descriptor_is_dispatched_with_the_loop_s_data_until_it_is_read` holds the case
- `calloop:src/sources/generic.rs` `register_deregister_unix` -- not ported: run against this crate from a scratch crate, it passes; `tests/dispatch.rs`'s `a_removed_source_is_dropped_and_told_nothing_more` holds its removal, not the same source inserted again
- `calloop:src/sources/generic.rs` `duplicate_insert` -- not ported: run against this crate from a scratch crate, it passes; no test of the crate holds a second insertion of one descriptor
- `calloop:src/sources/channel.rs` `basic_channel` -- not ported: tests the unbounded channel, which the crate does not keep: every channel here has a bound
- `calloop:src/sources/channel.rs` `basic_sync_channel` -- not ported: run against this crate from a scratch crate, it passes; `tests/wakeups.rs`'s `a_channel_hands_over_its_values_in_order_and_refuses_one_past_its_bound` holds the case
- `calloop:src/sources/channel.rs` `test_more_than_1024` -- not ported: run against this crate from a scratch crate, it fails as intended, the crate handing over a whole bound of 1,025 values at one dispatch where calloop stops at 1,024 (`MAX_EVENTS_CHECK`); `tests/wakeups.rs`'s `a_dispatch_hands_over_at_most_the_bound_though_its_callback_sends_more` holds the crate's rule, at most the bound at one dispatch
- `calloop:src/sources/futures.rs` -- not ported: tests calloop's executor of futures, which the crate does not keep: no future runs on this loop
- `calloop:src/sources/stream.rs` -- not ported: tests the stream source, which the crate does not keep: values sent from other threads come through the bounded channel
- `calloop:src/sources/transient.rs` -- not ported: tests `TransientSource`, which the crate does not keep: a source leaves the loop by the `PostAction::Remove` it returns
- `calloop:src/sources/mod.rs` -- not ported: `test_boxed_source` and `test_mut_ref_source` test `EventSource` for `Box` and `&mut`, and `post_action_combine` and `post_action_combine_assign` the combination of `PostAction`s by `|`, none of which the crate keeps: a composed source decides its one `PostAction` itself
- `calloop:src/loop_logic.rs` `dispatch_idle` -- not ported: tests idle callbacks, which the crate does not keep: work after a dispatch is its caller's, or a `Ping`'s callback
- `calloop:src/loop_logic.rs` `cancel_idle` -- not ported: tests idle callbacks, which the crate does not keep
- `calloop:src/loop_logic.rs` `wakeup` -- not ported: tests `LoopSignal`'s wakeup, which the crate does not keep: a `Ping` wakes the loop
- `calloop:src/loop_logic.rs` `wakeup_stop` -- not ported: tests `LoopSignal` and `run`, which the crate does not keep: its callers drive `EventLoop::dispatch` in loops of their own
- `calloop:src/loop_logic.rs` `additional_events` -- not ported: tests a source's extra lifecycle events (`before_sleep`, `before_handle_events`), which the crate does not keep
- `calloop:src/loop_logic.rs` `default_additional_events` -- not ported: tests the extra lifecycle events, which the crate does not keep
- `calloop:src/loop_logic.rs` `additional_events_synthetic` -- not ported: tests the extra lifecycle events, which the crate does not keep
- `calloop:src/loop_logic.rs` `insert_bad_source` -- not ported: run against this crate from a scratch crate, it passes; `tests/dispatch.rs`'s `a_source_the_kernel_refuses_is_not_inserted` holds a like case, a regular file in place of a closed descriptor
- `calloop:src/loop_logic.rs` `invalid_token` -- not ported: run against this crate from a scratch crate, it passes; `tests/dispatch.rs`'s `a_callback_cannot_take_its_own_source_out_but_by_what_it_returns` holds the case, a removed source's token stale
- `calloop:src/loop_logic.rs` `insert_source_no_interest` -- not ported: run against this crate from a scratch crate, with `Generic::hang_up` for calloop's empty interest, it passes; `src/generic.rs`'s `a_descriptor_watched_for_its_hang_up_is_ready_only_once_it_hangs_up` holds the case
- `calloop:src/loop_logic.rs` `disarm_rearm` -- not ported: run against this crate from a scratch crate, it passes; `tests/dispatch.rs`'s `a_disabled_source_is_told_nothing_until_it_is_enabled_again` holds the case
- `calloop:src/loop_logic.rs` `multiple_tokens` -- not ported: run against this crate from a scratch crate, it passes; `tests/dispatch.rs`'s `a_source_registered_again_is_told_by_what_it_now_waits_for` holds a source of two parts told apart by their tokens
- `calloop:src/loop_logic.rs` `change_interests` -- not ported: run against this crate from a scratch crate, it passes; `tests/dispatch.rs`'s `a_source_registered_again_is_told_by_what_it_now_waits_for` holds a source registered again for what it now waits for
- `calloop:src/loop_logic.rs` `kill_source` -- not ported: tests a callback taking its own source out by `LoopHandle::remove`, which the crate refuses (`Error::Busy`): a source leaves by the `PostAction` its callback returns, as `tests/dispatch.rs`'s `a_callback_cannot_take_its_own_source_out_but_by_what_it_returns` holds
- `calloop:src/loop_logic.rs` `non_static_data` -- not ported: run against this crate from a scratch crate, it passes; no test of the crate holds it
- `calloop:src/loop_logic.rs` `block_on_test` -- not ported: tests `block_on`, calloop's executor of a future, which the crate does not keep
- `calloop:src/loop_logic.rs` `block_on_early_cancel` -- not ported: tests `block_on`, which the crate does not keep
- `calloop:src/loop_logic.rs` `reuse` -- not ported: run against this crate from a scratch crate, it passes; `tests/dispatch.rs`'s `a_source_inserted_by_a_callback_is_dispatched_from_the_next_wait_on` holds a source inserted from a callback
- `calloop:src/loop_logic.rs` `drop_of_subsource` -- not ported: tests a part dropped in `before_sleep`, an extra lifecycle event the crate does not keep
- `calloop:src/loop_logic.rs` `weak_loop_handle` -- not ported: tests `WeakLoopHandle`, which the crate does not keep: a callback holds a `LoopHandle`
- `calloop:src/token.rs` `overflow_subid` -- not ported: run against this crate from a scratch crate, it passes; `src/token.rs`'s `a_registration_numbers_its_parts_until_they_run_out` holds the case, the exhaustion an error (`Error::Exhausted`) where calloop panics
- `calloop:src/io.rs` -- not ported: tests `Async`, the adapter of a descriptor to futures, which the crate does not keep (`## Not taken`: `calloop:src/io.rs`)
- `calloop:src/macros.rs` -- not ported: tests the batch registration macros, which the crate does not keep (`## Not taken`: `calloop:src/macros.rs`)
- `calloop:tests/signals.rs` `single_usr1` -- not ported: run against this crate from a scratch crate as a like scenario, it passes; `tests/signals.rs`'s `a_signal_sent_to_the_process_is_handed_to_the_callback_and_never_acted_on` holds the case
- `calloop:tests/signals.rs` `usr2_added_afterwards` -- not ported: tests `Signals::add_signals`, which the crate does not keep: a source's signals are fixed when it is made
- `calloop:tests/signals.rs` `usr2_signal_removed` -- not ported: tests `Signals::remove_signals`, which the crate does not keep: a source's signals are fixed when it is made
- `calloop` documentation examples: 11 -- none ported: three run by rustdoc (the crate root's, which drives `LoopSignal` and `run`; `src/sources/generic.rs`'s, which chooses an `Interest` and a `Mode`; and `LoopHandle::downgrade`'s) and eight marked `none`, never compiled, of the batch registration macros (three, `src/macros.rs`) and the transient source (five, `src/sources/transient.rs`), none of which the crate keeps; the crate root holds an example of its own, a timer fired once by `EventLoop::dispatch`

calloop's `examples/` (two programs) and `benches/` (one, the timer's) are
no tests and are not carried: the timer's cost is measured by measurement
0137.

## Names

- `calloop:src/error.rs` `Error::InvalidToken` -> `src/error.rs` `Error::Stale`
- `calloop:src/error.rs` `Error::IoError` -> `src/error.rs` `Error::Kernel` -- the kernel's refusal, with the call it refused
- `calloop:src/error.rs` `Error::OtherError` -> `src/error.rs` `Error::Source` -- a source's failure, an `io::Error`
- `calloop:src/list.rs` `SourceEntry` -> `src/event_loop.rs` `Slot`
- `calloop:src/list.rs` `SourceList` -> `src/event_loop.rs` `Inner::slots` -- the list's places, a field of the loop's shared part beside its free places (`Inner::vacant`)
- `calloop:src/list.rs` `SourceList::vacant_entry` -> `src/event_loop.rs` `vacant`
- `calloop:src/list.rs` `SourceList::get` -> `src/event_loop.rs` `LoopHandle::source`
- `calloop:src/loop_logic.rs` `LoopInner` -> `src/event_loop.rs` `Inner`
- `calloop:src/loop_logic.rs` `LoopInner::sources` -> `src/event_loop.rs` `Inner::slots`
- `calloop:src/loop_logic.rs` `EventLoop::try_new` -> `src/event_loop.rs` `EventLoop::new`
- `calloop:src/sources/channel.rs` `sync_channel` -> `src/channel.rs` `channel` -- the bounded channel, the one kept; calloop's unbounded `channel` is not
- `calloop:src/sources/channel.rs` `SyncSender` -> `src/channel.rs` `Sender` -- calloop's unbounded `Sender` is not kept
- `calloop:src/sources/channel.rs` `SyncSender::try_send` -> `src/channel.rs` `Sender::send` -- the one way to send, refusing when full
- `calloop:src/sources/channel.rs` `Event` -> `src/channel.rs` `Received`
- `calloop:src/sources/channel.rs` `Event::Msg` -> `src/channel.rs` `Received::Value`
- `calloop:src/sources/channel.rs` `Channel::capacity` -> `src/channel.rs` `Channel::bound`
- `calloop:src/sources/mod.rs` `DispatcherInner` -> `src/source.rs` `Inserted`
- `calloop:src/sources/mod.rs` `EventDispatcher` -> `src/source.rs` `Dispatch`
- `calloop:src/sources/ping/eventfd.rs` `FlagOnDrop` -> `src/ping.rs` `End`
- `calloop:src/sources/ping/eventfd.rs` `INCREMENT_PING` -> `src/ping.rs` `PINGED`
- `calloop:src/sources/ping/eventfd.rs` `INCREMENT_CLOSE` -> `src/ping.rs` `ENDED`
- `calloop:src/sources/ping/eventfd.rs` `PingSource::event` -> `src/ping.rs` `PingSource::counter`
- `calloop:src/sources/timer.rs` `TimeoutData` -> `src/timer.rs` `Timeout`
- `calloop:src/sources/timer.rs` `TimerWheel::insert_reuse` -> `src/timer.rs` `TimerWheel::reinsert`
- `calloop:src/sys.rs` `Interest` -> `src/poll.rs` `Watch` -- a set of four choices in place of two flags
- `calloop:src/sys.rs` `Interest::READ` -> `src/poll.rs` `Watch::Read`
- `calloop:src/sys.rs` `Interest::WRITE` -> `src/poll.rs` `Watch::Write`
- `calloop:src/sys.rs` `Interest::BOTH` -> `src/poll.rs` `Watch::ReadWrite`
- `calloop:src/sys.rs` `Interest::EMPTY` -> `src/poll.rs` `Watch::HangUp` -- epoll asked nothing reports a hang-up and a failure alone
- `calloop:src/sys.rs` `Poll::poll` -> `src/poll.rs` `Poll::wait`
- `calloop:src/sys.rs` `Poll::register` -> `src/poll.rs` `Poll::add` -- after `epoll_ctl(2)`'s `EPOLL_CTL_ADD`, and safe
- `calloop:src/sys.rs` `Poll::reregister` -> `src/poll.rs` `Poll::modify`
- `calloop:src/sys.rs` `Poll::unregister` -> `src/poll.rs` `Poll::delete`
- `calloop:src/sys.rs` `Poll::poller` -> `src/poll.rs` `Poll::epoll`
- `calloop:src/sys.rs` `cvt_interest` -> `src/poll.rs` `Poll::watched`
- `calloop:src/sys.rs` `TokenFactory::next_token` -> `src/token.rs` `TokenFactory::next`
- `calloop:src/token.rs` `TokenInner` -> `src/token.rs` `Token` -- calloop's public `Token` and its inner number made one type
- `calloop:src/token.rs` `TokenInner::id` -> `src/token.rs` `Token::slot`
- `calloop:src/token.rs` `TokenInner::version` -> `src/token.rs` `Token::generation`
- `calloop:src/token.rs` `TokenInner::sub_id` -> `src/token.rs` `Token::part`
- `calloop:src/token.rs` `TokenInner::new` -> `src/token.rs` `Token::first`
- `calloop:src/token.rs` `TokenInner::forget_sub_id` -> `src/token.rs` `Token::registration` -- the registration the token is a part of, as its own type
- `calloop:src/token.rs` `TokenInner::get_id` -> `src/token.rs` `RegistrationToken::slot`

## Not taken

What of its upstream's `src/` the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/calloop.units`).

- `calloop:src/io.rs` -- its adapter of a descriptor to futures (`Async`, `Readable`, `Writable`, made by `LoopHandle::adapt_io`): no future runs on this loop, a descriptor's readiness goes to its source's callback, and the servers' connections are read and written by `atomos-reactor` through this crate's `Duplex` (decision 0381)
- `calloop:src/macros.rs` -- `batch_register!`, `batch_reregister!` and `batch_unregister!`, which register a composed source's parts in one statement: a composed source here (`PingSource`, `Channel`, `Signals`) calls its parts' methods in turn and returns the first failure, as `EventSource`'s methods are written

## Files

- `calloop:src/error.rs` -> `src/error.rs` -- one `Error` of five kinds, each naming what failed (the kernel's call, a source, the tokens, a stale or a busy source), and no `InsertError`, `Result` alias or conversion into `io::Error`, a refused source dropped rather than handed back: a failure is told by the call the kernel refused, and no caller takes a refused source back
- `calloop:src/lib.rs` -> `src/lib.rs` -- the crate's description rewritten for what is kept, its sources re-exported at the root, and no `Interest`, `Mode`, `Readiness`, `LoopSignal`, `InsertError` or `io` module: those parts are not kept (`## What atomos changed`, `## Not taken`)
- `calloop:src/list.rs` -> `src/event_loop.rs` -- the places of the sources and their generations kept in the loop's shared part, a vacant place taken from a list of free places rather than searched for, and a loop out of places an error (`Error::Exhausted`) rather than a panic: an insertion costs the same however many sources the loop holds, and running out fails the insertion rather than the process
- `calloop:src/loop_logic.rs` -> `src/event_loop.rs` -- `EventLoop` and `LoopHandle` without idle callbacks, `LoopSignal`, `run`, `block_on`, a weak handle, futures, the extra lifecycle events, a lifetime of borrowed callbacks or logging; every failure returned rather than logged, a callback's own source taken out by the handle refused (`Error::Busy`), and a wait a signal interrupts resumed for what is left of its timeout: the loop is cut to what the compositor, atomos-wayland and atomos-reactor use (decision 0149), and their callers see each failure
- `calloop:src/loop_logic.rs` -> `src/token.rs` -- `RegistrationToken` as a place and its generation, two numbers of its own rather than a wrapped inner token: one token type for the loop's numbers, laid out alike on every target
- `calloop:src/sources/channel.rs` -> `src/channel.rs` -- the bounded channel alone, a send into a full channel refused and its value handed back (`Refused`) rather than waited for, at most the bound handed over at one dispatch rather than at most 1,024, and no `recv` or `try_recv` outside the loop: no thread, the loop's own least of all, is held up by a callback that has not run yet (decision 0149)
- `calloop:src/sources/generic.rs` -> `src/generic.rs` -- no interest or mode to choose and no `Readiness` handed over, a descriptor watched for reading, level-triggered, or for its hang-up alone (`Generic::hang_up`), and paused by leaving the epoll set (`Generic::pause`, `Generic::resume`) rather than registered with no interest: what atomos's sources wait for, the loop cut to read interest (decision 0149), with a source of its own for a descriptor also written (`src/duplex.rs`)
- `calloop:src/sources/mod.rs` -> `src/source.rs` -- `EventSource` without metadata, an error type of its own, the extra lifecycle events or its forms for `Box` and `&mut`, a source's error an `io::Error`, and `PostAction` without `Disable` or its combination by `|`: what atomos's sources use, a source's failure the dispatch's `Error::Source`
- `calloop:src/sources/ping.rs` -> `src/ping.rs` -- the eventfd alone, with no pipe or IOCP backend and no `PingError`: atomos runs on Linux alone, where calloop takes the eventfd too, and a failure is the crate's one `Error`
- `calloop:src/sources/ping/eventfd.rs` -> `src/ping.rs` -- calloop's counter, counted up by a ping and by the last handle's end and the two told apart by its lowest bit, kept; the eventfd made by atomos-syscall's `eventfd` and read and written as a `File` rather than through rustix's calls on a raw descriptor, the counter read whole, on the `Generic` source: the crate says no `unsafe` and reaches the kernel through atomos-syscall alone
- `calloop:src/sources/signals.rs` -> `src/signals.rs` -- the signals as atomos-syscall's `Signal` on its `signalfd` and `pthread_sigmask` rather than nix's, a signal handed over as itself rather than in an `Event` of its `siginfo`, the set fixed when the source is made (no `add_signals`, `remove_signals` or `set_signals`), and the mask restored where the signalfd cannot be made: a service blocks one set of signals for its life, and a source that fails leaves the thread's mask as it was; not-forwarded: waits for the owner
- `calloop:src/sources/timer.rs` -> `src/timer.rs` -- `Timer` from a duration alone (no `immediate`, `from_deadline`, setters or `TimeoutFuture`), `TimeoutAction` without `ToInstant`, and the heap's counter 64 bits wide rather than 32: what atomos's sources use, and a counter that never wraps in a loop's life; not-forwarded: waits for the owner
- `calloop:src/sys.rs` -> `src/poll.rs` -- the epoll instance and the timers' heap over atomos-syscall's `epoll_pwait2` and `timerfd` rather than the `polling` crate, what a descriptor waits for a `Watch`, level-triggered alone, with no `Mode`, `Readiness`, notifier or emulated level triggering, and the timer descriptor kept in the epoll set and armed only when the end of a wait changes: a timer descriptor fires on time where epoll's own timeout is stretched by the timer slack, and a dispatch of a ready descriptor makes two calls where calloop's made five (measurement 0137)
- `calloop:src/sys.rs` -> `src/token.rs` -- `Token` and `TokenFactory`, the token's three numbers its own fields rather than a wrapped inner token, and a factory out of parts an error rather than a panic: one token type where calloop has two, and a registration that asks too much fails rather than the process
- `calloop:src/token.rs` -> `src/token.rs` -- the token laid out on 64 bits on every target (place 32 bits, generation 16, part 16) rather than by the pointer's width, and the exhaustion of a registration's parts an error (`Error::Exhausted`), not a panic: atomos builds for x86-64 alone, and a source asking too many parts fails its registration rather than the process
- own -> `src/duplex.rs` -- a connected socket read and written by its holder, after `calloop:src/sources/generic.rs`'s shape, whose end changes the interest in room to write at once (decision 0381)
