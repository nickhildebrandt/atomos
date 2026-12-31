# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| calloop | crates.io | 0.14.5 | 0.14.5 | MIT |

This crate, atomos's event loop, is adopted code: the part of
**calloop** 0.14.5 (repository <https://github.com/Smithay/calloop>,
crates.io's `calloop-0.14.5.crate`, SHA-256
`43b32313e937c8721c9d17ee9bf60699a6402b4b7c2cb6ac1bee0ffcaa4b4e5e`) that
atomos's programs use, taken in, restructured and cut down, as decision
0149 records. calloop is named here as the origin only; the code is
atomos's own, held to atomos's whole standard, and compatible with nothing
upstream.

Upstream is watched: the CI driver (`cargo xtask __adopted`) fails the `deps`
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
refused: `src/channel.rs`), its executor of futures
(`calloop:src/sources/futures.rs`: no future runs on this loop; a source's
readiness goes to its callback), its stream source
(`calloop:src/sources/stream.rs`: values sent from other threads come
through the bounded channel), its transient source
(`calloop:src/sources/transient.rs`: a source leaves the loop by the
`PostAction::Remove` it returns and is dropped with it), the pipe and IOCP
backends of its ping (`calloop:src/sources/ping/pipe.rs`,
`calloop:src/sources/ping/iocp.rs`: atomos runs on Linux alone, where
calloop takes the eventfd too), its idle callbacks, `block_on`, weak handle,
`LoopSignal`'s wakeup, or a source's extra lifecycle event
`before_handle_events`: no work runs on the loop but its sources' callbacks
and a run's turn, and another thread wakes the loop by a `Ping`. It keeps
`run` and `LoopSignal`'s stop as `EventLoop::run` and its `Stop`, on the
loop's own thread -- a stop asked by a callback, or by the run's turn, which
hands the program's work between two waits and says how long the next may
last --, and of the extra lifecycle events `before_sleep`, asked of the
sources whose `ASKED_BEFORE_SLEEP` says so and that are not disabled, which
answer whether they hold events. Where a run's turn, which answers a timeout
alone, does not serve, a program drives the loop by a form of
`EventLoop::dispatch` in a loop of its own: the compositor by
`dispatch_woken`, which hands it its waking before any callback runs -- to
tell systemd it is watched --, and atomos-reactor by `dispatch_until`, whose
wait ends at a moment rather than after a timeout (atomos's own, measurement
0568). Beyond calloop, the loop keeps whether a source is disabled, so that
a disabled source is handed no event -- not one the dispatch under way found
for it --, asked nothing and left out of the polling by `update`, and
`disable` and `enable` answer alike whatever the source's kind; and a
dispatch reads at most 32 signals, as many as a wait takes in ready
descriptors, so that a flood of signals holds no dispatch, and no timer, for
its length. The modules left out whole are under `## Not taken`.

No calloop release follows 0.14.5. calloop's main branch after it changes
two followed files, and neither change is taken. Commit `c4f43a4` moves
`calloop:src/sources/signals.rs` from `nix` to `libc` and rustix's
`read`, its calls written out under `unsafe` of its own. It asks the
kernel what `nix` asked, in the same order: the signals blocked by
`pthread_sigmask(3)`'s `SIG_BLOCK` before the signalfd is made and left
blocked where it cannot be, the signalfd made with `SFD_NONBLOCK` and
`SFD_CLOEXEC`, its set changed in place with no flags, one record read
a call, `EAGAIN` the end of the loop and a short read a panic, and
the signals unblocked when the source is dropped. One answer is read
anew: `pthread_sigmask(3)` returns its error number, which `nix` took
for success, reading only -1 as a failure, and upstream now returns
it as the error; atomos-syscall reads it so already. Otherwise its
behaviour is unchanged, and `src/signals.rs` departs from it where it
departed before, as its line under `## Files` says. The commit changes
`calloop:tests/signals.rs` only in how it sets the mask and sends a
signal, with no case added. Commit `333b727` drops an `extern crate`
from `calloop:src/sources/generic.rs`'s documentation example and from
`calloop:tests/signals.rs`, neither of them kept here.

## Changes taken

None.

## Upstream tests

calloop 0.14.5 has 63 tests: 60 `#[test]` functions in its `src/` and three
in `tests/signals.rs`, a program of its own (`harness = false`). 26 of them
exercise the interface this crate keeps, and 25 of the 26 are ported in
`tests/upstream.rs`, each naming the
file and the test it follows and held to what atomos adopted, since the
crate departs from calloop where it mends calloop's faults, and a test
ported holds the departure, never the fault: where the adopted interface
differs -- a source pausing itself where upstream disables it, a bound on
every channel, an error for a panic -- the test says what it holds
instead. The 26th, `tests/signals.rs`'s `single_usr1`, is held by a like
scenario of the crate's own. The other 37 test what the crate does not
keep.

- `calloop:src/sources/ping.rs` `ping` -> `tests/upstream.rs` `pings_between_two_dispatches_wake_the_source_once` -- ported
- `calloop:src/sources/ping.rs` `ping_closed` -> `tests/upstream.rs` `a_ping_source_whose_pings_are_dropped_unpinged_leaves_without_a_call` -- ported
- `calloop:src/sources/ping.rs` `ping_removed` -> `tests/upstream.rs` `a_ping_source_removed_is_told_no_ping_after` -- ported: there through a transient source; here by `remove`
- `calloop:src/sources/ping.rs` `ping_fired_and_removed` -> `tests/upstream.rs` `a_ping_source_pinged_then_dropped_is_called_then_leaves` -- ported
- `calloop:src/sources/ping.rs` `ping_multiple_senders` -> `tests/upstream.rs` `a_ping_source_stays_until_the_last_clone_of_its_ping_is_dropped` -- ported
- `calloop:src/sources/timer.rs` `simple_timer` -> `tests/upstream.rs` `a_timer_fires_once_its_deadline_is_reached_and_not_before` -- ported
- `calloop:src/sources/timer.rs` `simple_timer_instant` -- not ported: tests `Timer::from_deadline`, which the crate does not keep; a timer is made from a duration (`Timer::from_duration`)
- `calloop:src/sources/timer.rs` `immediate_timer` -> `tests/upstream.rs` `a_timer_of_no_duration_fires_at_the_next_dispatch` -- ported
- `calloop:src/sources/timer.rs` `high_precision_timer` -> `tests/upstream.rs` `a_timer_never_fires_before_its_deadline_however_short_the_waits` -- ported
- `calloop:src/sources/timer.rs` `cancel_timer` -> `tests/upstream.rs` `a_timer_removed_before_it_fired_never_fires` -- ported
- `calloop:src/sources/timer.rs` `repeating_timer` -> `tests/upstream.rs` `a_timer_asked_to_fire_again_fires_once_each_period` -- ported
- `calloop:src/sources/timer.rs` `timeout_future` -- not ported: tests `TimeoutFuture`, a timer as a future, which the crate does not keep: no future runs on this loop
- `calloop:src/sources/timer.rs` `no_overflow` -> `tests/upstream.rs` `a_timer_beyond_an_instant_never_fires_beside_one_that_does` -- ported
- `calloop:src/sources/generic.rs` `dispatch_unix` -> `tests/upstream.rs` `a_unix_socket_s_readiness_is_handed_to_its_callback` -- ported
- `calloop:src/sources/generic.rs` `register_deregister_unix` -> `tests/upstream.rs` `a_unix_socket_removed_is_closed_and_told_nothing_more` -- ported: there disabled and enabled; here removed, which closes the socket
- `calloop:src/sources/generic.rs` `duplicate_insert` -> `tests/upstream.rs` `one_descriptor_inserted_twice_is_refused_and_the_first_stays` -- ported
- `calloop:src/sources/channel.rs` `basic_channel` -- not ported: tests the unbounded channel, which the crate does not keep: every channel here has a bound
- `calloop:src/sources/channel.rs` `basic_sync_channel` -> `tests/upstream.rs` `a_bounded_channel_hands_over_its_values_and_then_its_end` -- ported
- `calloop:src/sources/channel.rs` `test_more_than_1024` -> `tests/upstream.rs` `a_channel_hands_over_at_most_its_bound_at_one_dispatch` -- ported: there an unbounded channel handing over 1,024 at a dispatch; here every channel has a bound, the most it hands over at one
- `calloop:src/sources/futures.rs` -- not ported: tests calloop's executor of futures, which the crate does not keep: no future runs on this loop
- `calloop:src/sources/stream.rs` -- not ported: tests the stream source, which the crate does not keep: values sent from other threads come through the bounded channel
- `calloop:src/sources/transient.rs` -- not ported: tests `TransientSource`, which the crate does not keep: a source leaves the loop by the `PostAction::Remove` it returns
- `calloop:src/sources/mod.rs` -- not ported: `test_boxed_source` and `test_mut_ref_source` test `EventSource` for `Box` and `&mut`, and `post_action_combine` and `post_action_combine_assign` the combination of `PostAction`s by `|`, none of which the crate keeps: a composed source decides its one `PostAction` itself
- `calloop:src/loop_logic.rs` `dispatch_idle` -- not ported: tests idle callbacks, which the crate does not keep: work after a dispatch is its caller's, or a `Ping`'s callback
- `calloop:src/loop_logic.rs` `cancel_idle` -- not ported: tests idle callbacks, which the crate does not keep
- `calloop:src/loop_logic.rs` `wakeup` -- not ported: tests `LoopSignal`'s wakeup, which the crate does not keep: a `Ping` wakes the loop
- `calloop:src/loop_logic.rs` `wakeup_stop` -- not ported: tests a stop and a wakeup of `LoopSignal` sent from another thread, which the crate does not keep: its `Stop` is asked on the loop's own thread, and `tests/dispatch.rs`'s `a_run_turns_until_a_stop_is_asked_and_its_turn_comes_before_each_dispatch` holds `run`
- `calloop:src/loop_logic.rs` `additional_events` -- not ported: tests `before_sleep` paired with `before_handle_events`, which the crate does not keep; its `before_sleep` is held by `tests/dispatch.rs`'s four tests of a source that holds events, and a disabled source not asked by `tests/disabled.rs`
- `calloop:src/loop_logic.rs` `default_additional_events` -- not ported: tests the default forms of both extra lifecycle events through `EventSource` for `Box` and `&mut`, which the crate does not keep; a source that does not ask is never asked, `tests/dispatch.rs`'s `a_source_that_does_not_ask_is_not_asked`
- `calloop:src/loop_logic.rs` `additional_events_synthetic` -- not ported: tests an event `before_sleep` makes up, paired with `before_handle_events`, which the crate does not keep; a held source told with its descriptor quiet is `tests/dispatch.rs`'s `a_source_that_holds_events_while_its_descriptor_is_quiet_is_told_them_readable`
- `calloop:src/loop_logic.rs` `insert_bad_source` -> `tests/upstream.rs` `a_descriptor_epoll_cannot_watch_is_refused_and_not_inserted` -- ported: there a number no descriptor has; here `Generic` holds an open descriptor by its type, so the bad source is one epoll cannot watch: a regular file
- `calloop:src/loop_logic.rs` `invalid_token` -> `tests/upstream.rs` `the_token_of_a_source_that_left_is_refused` -- ported
- `calloop:src/loop_logic.rs` `insert_source_no_interest` -> `tests/upstream.rs` `a_descriptor_watched_for_its_hang_up_alone_is_inserted` -- ported: there an empty interest; here a descriptor watched for its hang-up alone
- `calloop:src/loop_logic.rs` `disarm_rearm` -> `tests/upstream.rs` `a_readiness_that_came_while_a_source_was_paused_is_told_once_it_resumes` -- ported: there disabled and enabled; here paused and resumed by its source
- `calloop:src/loop_logic.rs` `multiple_tokens` -> `tests/upstream.rs` `a_source_of_two_parts_tells_each_part_s_events_by_its_token` -- ported
- `calloop:src/loop_logic.rs` `change_interests` -> `tests/upstream.rs` `a_paused_descriptor_is_told_nothing_though_it_has_something_to_read` -- ported: there the interest changed between reading and writing; here the source paused
- `calloop:src/loop_logic.rs` `kill_source` -- not ported: tests a callback taking its own source out by `LoopHandle::remove`, which the crate refuses (`Error::Busy`): a source leaves by the `PostAction` its callback returns, as `tests/dispatch.rs`'s `a_callback_cannot_take_its_own_source_out_but_by_what_it_returns` holds
- `calloop:src/loop_logic.rs` `non_static_data` -> `tests/upstream.rs` `a_loop_s_data_may_borrow` -- ported
- `calloop:src/loop_logic.rs` `block_on_test` -- not ported: tests `block_on`, calloop's executor of a future, which the crate does not keep
- `calloop:src/loop_logic.rs` `block_on_early_cancel` -- not ported: tests `block_on`, which the crate does not keep
- `calloop:src/loop_logic.rs` `reuse` -> `tests/upstream.rs` `a_timer_s_callback_inserts_a_timer_that_fires_in_its_place` -- ported: there the timer removes itself by its token; here by what it returns
- `calloop:src/loop_logic.rs` `drop_of_subsource` -- not ported: tests an event `before_sleep` names by a later part's token, which the crate's `before_sleep` does not: it answers whether the source holds events, handed by its first part's token; a held source that leaves by what it returns is `tests/dispatch.rs`'s `a_source_that_holds_events_is_told_them_once_with_what_the_wait_found`
- `calloop:src/loop_logic.rs` `weak_loop_handle` -- not ported: tests `WeakLoopHandle`, which the crate does not keep: a callback holds a `LoopHandle`
- `calloop:src/token.rs` `overflow_subid` -> `tests/upstream.rs` `a_source_that_asks_for_more_parts_than_a_token_numbers_is_refused` -- ported: there a panic; here an error
- `calloop:src/io.rs` -- not ported: tests `Async`, the adapter of a descriptor to futures, which the crate does not keep (`## Not taken`: `calloop:src/io.rs`)
- `calloop:src/macros.rs` -- not ported: tests the batch registration macros, which the crate does not keep (`## Not taken`: `calloop:src/macros.rs`)
- `calloop:tests/signals.rs` `single_usr1` -- not ported: run against this crate from a scratch crate as a like scenario, it passes; `tests/signals.rs`'s `a_signal_sent_to_the_process_is_handed_to_the_callback_and_never_acted_on` holds the case
- `calloop:tests/signals.rs` `usr2_added_afterwards` -- not ported: tests `Signals::add_signals`, which the crate does not keep: a source's signals are fixed when it is made
- `calloop:tests/signals.rs` `usr2_signal_removed` -- not ported: tests `Signals::remove_signals`, which the crate does not keep: a source's signals are fixed when it is made
- `calloop` documentation examples: 11 -- none ported: three run by rustdoc (the crate root's, a timer that stops `run` by a `LoopSignal` handed as the loop's data, where the crate's `Stop` is held by the callback; `src/sources/generic.rs`'s, which chooses an `Interest` and a `Mode`; and `LoopHandle::downgrade`'s) and eight marked `none`, never compiled, of the batch registration macros (three, `src/macros.rs`) and the transient source (five, `src/sources/transient.rs`), none of which the crate keeps; the crate root holds an example of its own, a timer fired once by `EventLoop::dispatch`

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
- `calloop:src/loop_logic.rs` `EventLoop::get_signal` -> `src/event_loop.rs` `EventLoop::stop`
- `calloop:src/loop_logic.rs` `LoopSignal` -> `src/event_loop.rs` `Stop` -- its stop alone, on the loop's own thread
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
- `calloop:src/sys.rs` `Interest::EMPTY` -> `src/poll.rs` `Interest::HANG_UP` -- epoll asked nothing reports a hang-up and a failure alone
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

- `calloop:src/io.rs` -- its adapter of a descriptor to futures (`Async`, `Readable`, `Writable`, made by `LoopHandle::adapt_io`): no future runs on this loop, a descriptor's readiness goes to its source's callback, and the servers' connections are read and written by `atomos-reactor` through this crate's `Generic` and its holder's end, `Watching` (decision 0381)
- `calloop:src/macros.rs` -- `batch_register!`, `batch_reregister!` and `batch_unregister!`, which register a composed source's parts in one statement: a composed source here (`PingSource`, `Channel`, `Signals`) calls its parts' methods in turn and returns the first failure, as `EventSource`'s methods are written

## Files

- `calloop:src/error.rs` -> `src/error.rs` -- one `Error` of five kinds, each naming what failed (the kernel's call, a source, the tokens, a stale or a busy source), a source's own error its cause, and no `InsertError`, `Result` alias or conversion into `io::Error`, a refused source dropped rather than handed back: a failure is told by the call the kernel refused, and no caller takes a refused source back
- `calloop:src/lib.rs` -> `src/lib.rs` -- the crate's description rewritten for what is kept, its sources, `Interest`, `Poll`, `Readiness`, `Stop` (calloop's `LoopSignal`) and `dispatches_to_hand` re-exported at the root, and no `Mode`, `InsertError` or `io` module: those parts are not kept (`## What atomos changed`, `## Not taken`)
- `calloop:src/list.rs` -> `src/event_loop.rs` -- the places of the sources and their generations kept in the loop's shared part, a place retired once its generations are spent, so that no token names a later source, a vacant place taken from a list of free places rather than searched for, and a loop out of places an error (`Error::Exhausted`) rather than a panic: an insertion costs the same however many sources the loop holds, and running out fails the insertion rather than the process
- `calloop:src/loop_logic.rs` -> `src/event_loop.rs` -- `EventLoop` and `LoopHandle` without idle callbacks, `block_on`, a weak handle, futures, the extra lifecycle events but `before_sleep`, a lifetime of borrowed callbacks or logging, and `run` with `LoopSignal`'s stop alone, as `Stop`, on the loop's own thread; a failed dispatch ends the loop, and a loop dropped drops its sources; the loop keeps whether a source is disabled, so that a disabled source is handed no event -- not one the dispatch under way found for it --, asked nothing before a wait, left out of the polling by `update` and unregistered once by `remove`, `disable` and `enable` of a source already so answer alike whatever its kind, and an enabling refused half-way is taken back whole, where calloop leaves that to each source and its `update` of a disabled one fails or registers it again by the source's kind; the most dispatches it takes to reach a ready descriptor's event said by `dispatches_to_hand`; the sources that ask it asked before each wait, a held one's events handed first and once by its first part's token, though the wait brings that token too; every failure returned rather than logged, a callback's own source taken out by the handle refused (`Error::Busy`), a wait a signal interrupts resumed for what is left of its timeout, and a dispatch whose wait ends at a moment of the loop's clock (`dispatch_until`) beside calloop's timeout: the loop is cut to what atomos's programs use (decision 0149), a deadline handed as it is arms the timer descriptor again only where it moves (measurement 0568), a disabled source is out of the polling by construction, whichever kind it is, and their callers see each failure; not-forwarded: waits for the owner
- `calloop:src/loop_logic.rs` -> `src/token.rs` -- `RegistrationToken` as a place and its generation, two numbers of its own rather than a wrapped inner token: one token type for the loop's numbers, laid out alike on every target
- `calloop:src/sources/channel.rs` -> `src/channel.rs` -- the bounded channel alone, a send into a full channel refused and its value handed back (`Refused`) rather than waited for, at most the bound handed over at one dispatch rather than at most 1,024, and no `recv` or `try_recv` outside the loop: no thread, the loop's own least of all, is held up by a callback that has not run yet (decision 0149)
- `calloop:src/sources/generic.rs` -> `src/generic.rs` -- no mode to choose, a descriptor watched for reading unless its `Interest` says otherwise (`Generic::with_interest`, `Generic::set_interest`) or for its hang-up alone (`Generic::hang_up`), level-triggered, its `Readiness` handed to the callback, paused by leaving the epoll set (`Generic::pause`, `Generic::resume`) rather than registered with no interest, watched exclusively where many loops wait on one file (`Generic::exclusive`), its callback's error type a parameter, and its holder's end, `Watching`, by which the holder of a connected socket changes the interest at once: what atomos's sources wait for, a connection with something to send waiting for room to write too, the loop level-triggered alone (decision 0149), and one source for every descriptor, the former own `src/duplex.rs` folded into it (decision 0381)
- `calloop:src/sources/mod.rs` -> `src/source.rs` -- `EventSource` with an error type of its own, and without metadata, the extra lifecycle events but `before_sleep` -- asked of a source whose `ASKED_BEFORE_SLEEP` says so, answering whether it holds events rather than a readiness and a token -- or its forms for `Box` and `&mut`, and `PostAction` without `Disable` or its combination by `|`: what atomos's sources use, a source's failure the dispatch's `Error::Source`
- `calloop:src/sources/ping.rs` -> `src/ping.rs` -- the eventfd alone, with no pipe or IOCP backend and no `PingError`: atomos runs on Linux alone, where calloop takes the eventfd too, and a failure is the crate's one `Error`
- `calloop:src/sources/ping/eventfd.rs` -> `src/ping.rs` -- calloop's counter, counted up by a ping and by the last handle's end and the two told apart by its lowest bit, kept; the eventfd made by atomos-syscall's `eventfd` and read and written as a `File` rather than through rustix's calls on a raw descriptor, the counter read whole, on the `Generic` source: the crate says no `unsafe` and reaches the kernel through atomos-syscall alone
- `calloop:src/sources/signals.rs` -> `src/signals.rs` -- the signals as atomos-syscall's `Signal` on its `signalfd` and `pthread_sigmask` rather than nix's, a number that names no signal refused by `sigaddset(3)` before anything is asked, a signal of any number handed over as itself rather than in an `Event` of its `siginfo` (upstream panics at a number it does not name), a read short of a whole record the error `EINVAL` rather than a panic, the set fixed when the source is made (no `add_signals`, `remove_signals` or `set_signals`, whose unblocking of the old set before blocking the new one leaves a signal in both briefly unblocked, its default action free to run), the source made only in a process of one thread, and the mask restored exactly where the signalfd cannot be made and never lifted after, so that a signal pending as the source is dropped is not acted on: a service blocks one set of signals for its life, a source that fails leaves the thread's mask as it was, and a read the kernel answers short or a signal no list names is an error or a value to judge, never the end of the process; the first signal waited for with no loop (`Signals::waited`), and at most 32 signals read at a dispatch, as many as a wait takes in ready descriptors, rather than every one pending; a flood of signals read until none was left held a dispatch, and every timer, for as long as it lasted (roadmap M4.342); not-forwarded: waits for the owner
- `calloop:src/sources/timer.rs` -> `src/timer.rs` -- `Timer` from a duration alone (no `immediate`, `from_deadline`, setters or `TimeoutFuture`), its deadline reckoned at its registration on the loop's clock, a test's or the machine's (`atomos-monotonic`), `TimeoutAction` without `ToInstant`, its deadline kept in atomos's one store of deadlines, `src/deadlines.rs`, rather than calloop's heap, whose cancellation was a pass over every timer, and the count of insertions there 64 bits wide rather than the heap's 32: what atomos's sources use, a timer a test fires by moving its clock, a cancellation that costs no pass (measurement 0524), and a counter that never wraps in a loop's life; not-forwarded: waits for the owner
- `calloop:src/sys.rs` -> `src/poll.rs` -- the epoll instance and the timers' deadlines, read on the loop's one clock, over atomos-syscall's `epoll_pwait2` and `timerfd` rather than the `polling` crate, what a descriptor waits for an `Interest`, level-triggered alone, with no `Mode`, notifier or emulated level triggering, its `Readiness` without an error of its own, a hang-up or a failure ready to be read and written as the polling crate reads them, and the timer descriptor kept in the epoll set and armed only when the end of a wait changes, a wait's end a timeout or a moment (`wait_until`): a timer descriptor fires on time where epoll's own timeout is stretched by the timer slack, and a dispatch of a ready descriptor makes two calls where calloop's made five, one where its wait ends at a moment that stays (measurements 0137 and 0568)
- `calloop:src/sys.rs` -> `src/token.rs` -- `Token` and `TokenFactory`, the token's three numbers its own fields rather than a wrapped inner token, and a factory out of parts an error rather than a panic: one token type where calloop has two, and a registration that asks too much fails rather than the process
- `calloop:src/token.rs` -> `src/token.rs` -- the token laid out on 64 bits on every target (place 32 bits, generation 16, part 16) rather than by the pointer's width, and the exhaustion of a registration's parts an error (`Error::Exhausted`), not a panic: atomos builds for x86-64 alone, and a source asking too many parts fails its registration rather than the process
- own -> `src/deadlines.rs` -- the one store of deadlines, the loop's timers' and the reactor's connections': an indexed heap of four children a node, exact to the nanosecond, insertion, cancellation, an entry moved to another deadline in one pass and the earliest taken out logarithmic (measurements 0524 and 0568)
- own -> `src/wall.rs` -- a moment of the wall clock on a `CLOCK_REALTIME` timerfd cancelled as the clock is set, its source on the crate's `Generic` as the ping's is, usable without a loop too (decision 0149 §4, as amended 2026-12-29)
- own -> `src/watch/files.rs` -- a directory, or a file through its directory, watched by inotify(7): no line of calloop's; calloop has no watch of the file system (decision 0149's amendment of 2026-12-27)
- own -> `src/watch/instance.rs` -- the one inotify instance of a thread, shared by its file watches
- own -> `src/watch/mod.rs` -- the watch's module
- own -> `src/watch/mounts.rs` -- the mount table watched, on the `Generic` source
