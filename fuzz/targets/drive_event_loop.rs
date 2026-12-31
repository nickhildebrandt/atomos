// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-SERVING-1, REQ-SERVING-8, REQ-SERVING-9. Technique:
//! property. Oracle: specification.
//!
//! atomos-event-loop's state machine (decision 0149) driven by the
//! operations the input's bytes make: sources inserted -- a ping, a timer, a
//! pipe, a bounded channel, a ping whose callback removes another source, a
//! socket waited for to read, to write, for both or for its hang-up alone
//! --, pinged, written to, hung up, sent to, closed, removed, registered
//! again from outside every callback -- a socket's interest changed first
//! --, dispatches of no wait, runs that a callback stops, and the loop's
//! clock -- a clock of the case's own -- moved on. None panics, and after
//! every dispatch what its callbacks were handed holds: every source told at
//! most once a dispatch, a channel once for each value; a source removed --
//! by the input or by another's callback -- never told again; a pipe never
//! told with nothing to read and no hang-up; a socket, until its peer hangs
//! up, told only what it is waited for and readable only with something to
//! read; a timer fired for exactly the deadline the case reckons for it, at
//! the first dispatch the clock has reached it -- never before and never
//! later --, the timers of a dispatch by their deadlines and, of equal ones,
//! by their insertion -- a re-arming and a registration again each an
//! insertion --; a channel's values each once and in the order sent, and its
//! end only once its sender is gone and every value handed over; a run ended
//! with the dispatch its stop was asked in -- a stop asked before it began
//! forgotten --, within as many turns as it takes to hand an event to each
//! descriptor in the loop then (a wait takes in 32, `dispatches_to_hand`);
//! and once the loop and its sources are dropped, no descriptor of the case
//! is left open.
//!
//! An operation is two bytes: the first's low four bits name it, the second
//! is its argument -- which source, by its index among those inserted, or
//! the timer's delay, how often and how far apart it fires again, the
//! channel's bound, how much to write, the socket's interest, whether a stop
//! was asked before a run, how far the clock moves -- a nanosecond, a
//! millisecond, a second or an hour. At most 96 operations are taken, and
//! three dispatches end every case. Its seeds are a ping, timers of a delay
//! and of an hour, a pipe written and hung up, a channel's values, a
//! remover, and runs behind 32 to 64 ready descriptors -- five inputs of the
//! class archreview-r133 found the check before this one false on, one turn
//! asserted for every run; its corpus is archreview-r70's campaign of 300
//! seconds on the loop's sound form, which found nothing, and in which codes
//! 12 and 13 did nothing (they were a source's disabling and enabling in
//! that campaign's loop) -- its inputs are kept as they are, and drive the
//! sockets, the registrations again and the runs now; code 15, a dispatch
//! then, moves the clock since the loop reads now on one (decision 0149 as
//! amended 2026-12-29).
//!
//! Checksums: none.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read as _, Write as _};
use std::num::NonZeroUsize;
use std::os::unix::net::UnixStream;
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_event_loop::{
    EventLoop, EventSource, Generic, Interest, LoopHandle, Moment, Ping, Poll, PostAction,
    Readiness, Received, RegistrationToken, Sender, TimeoutAction, Timer, Token, TokenFactory,
    channel, dispatches_to_hand, make_ping,
};
use atomos_monotonic::{Moved, Now as _};

/// The most operations a case takes.
const MOST: usize = 96;

/// A timer's longest delay, and the clock's longest move.
const HOUR: Duration = Duration::from_secs(3600);

/// A timer's delays, and the clock's moves, by an argument's two bits:
/// none, a millisecond, a second and an hour.
const SPANS: [Duration; 4] = [
    Duration::ZERO,
    Duration::from_millis(1),
    Duration::from_secs(1),
    HOUR,
];

/// One callback's call: its source, what it was, and a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Told {
    source: usize,
    what: What,
}

/// What a callback was told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum What {
    /// A ping.
    Pinged,
    /// A timer, for its deadline.
    Fired(Moment),
    /// A pipe, with what it read.
    Read(usize),
    /// A pipe with nothing to read and no hang-up.
    Nothing,
    /// A pipe hung up, with nothing left: it leaves.
    HungUp,
    /// A channel's value.
    Value(u64),
    /// A channel's end.
    Closed,
    /// A remover, with the source it removed -- `None` where it was gone.
    Removed(Option<usize>),
    /// A socket, with what it was ready for, what it was waited for, what
    /// waited to be read, and whether its peer had hung up.
    Ready {
        readiness: Readiness,
        waited: Interest,
        pending: usize,
        hung_up: bool,
    },
    /// A run's stopper, which asked the run to stop.
    Stopped,
}

/// One operation.
#[derive(Debug, Clone, Copy)]
enum Operation {
    AddPing,
    AddTimer {
        delay: Duration,
        again: u32,
        period: Duration,
    },
    AddPipe {
        reregistered: bool,
    },
    AddChannel {
        bound: usize,
    },
    AddRemover {
        victim: usize,
    },
    Ping(usize),
    DropPing(usize),
    Write(usize, usize),
    HangUp(usize),
    Send(usize),
    DropSender(usize),
    Remove(usize),
    AddSocket {
        interest: Interest,
    },
    Update {
        chosen: usize,
        interest: Interest,
    },
    Run {
        asked_before: bool,
    },
    Advance(Duration),
    Dispatch,
}

/// The interest `choice` names, of the four a socket may be waited for
/// with.
fn interest(choice: u8) -> Interest {
    match choice % 4 {
        0 => Interest::READ,
        1 => Interest::WRITE,
        2 => Interest::BOTH,
        _ => Interest::HANG_UP,
    }
}

/// The operations `data` makes.
fn decoded(data: &[u8]) -> Vec<Operation> {
    data.chunks(2)
        .take(MOST)
        .map(|pair| {
            let code = pair[0] % 16;
            let argument = pair.get(1).copied().unwrap_or(0);
            let index = usize::from(argument);
            match code {
                0 => Operation::AddPing,
                1 => Operation::AddTimer {
                    // The seeds' 5 an hour, as before.
                    delay: if argument % 8 == 5 {
                        HOUR
                    } else {
                        SPANS[usize::from(argument % 4)]
                    },
                    again: u32::from(argument >> 6) % 3,
                    period: SPANS[usize::from(argument >> 3) % 4],
                },
                2 => Operation::AddPipe {
                    reregistered: argument % 3 == 1,
                },
                3 => Operation::AddChannel {
                    bound: 1 + usize::from(argument % 4),
                },
                4 => Operation::AddRemover { victim: index },
                5 => Operation::Ping(index),
                6 => Operation::DropPing(index),
                7 => Operation::Write(index, 1 + usize::from(argument >> 6)),
                8 => Operation::HangUp(index),
                9 => Operation::Send(index),
                10 => Operation::DropSender(index),
                11 => Operation::Remove(index),
                12 => Operation::AddSocket {
                    interest: interest(argument),
                },
                13 if argument % 2 == 0 => Operation::Update {
                    chosen: usize::from(argument >> 3),
                    interest: interest(argument >> 1),
                },
                13 => Operation::Run {
                    asked_before: argument & 2 != 0,
                },
                // A nanosecond rather than none: the move to a deadline's
                // instant and the one past it.
                15 => Operation::Advance(
                    SPANS[usize::from(argument % 4)].max(Duration::from_nanos(1)),
                ),
                _ => Operation::Dispatch,
            }
        })
        .collect()
}

/// A socket waited for with the interest the case sets, from outside its
/// callbacks: taken up at its every registration, and handed to its
/// callback with what it was ready for.
struct Flipping {
    socket: Generic<UnixStream, std::io::Error>,
    asked: Rc<Cell<Interest>>,
    registered: Interest,
}

impl EventSource for Flipping {
    type Event = (Readiness, Interest);
    type Ret = Result<PostAction, std::io::Error>;
    type Error = std::io::Error;

    fn process_events<F>(
        &mut self,
        readiness: Readiness,
        token: Token,
        mut callback: F,
    ) -> Result<PostAction, std::io::Error>
    where
        F: FnMut((Readiness, Interest)) -> Result<PostAction, std::io::Error>,
    {
        let registered = self.registered;
        self.socket
            .process_events(readiness, token, |ready| callback((ready, registered)))
    }

    fn register(
        &mut self,
        poll: &mut Poll,
        tokens: &mut TokenFactory,
    ) -> Result<(), atomos_event_loop::Error> {
        self.registered = self.asked.get();
        self.socket.set_interest(self.registered);
        self.socket.register(poll, tokens)
    }

    fn reregister(
        &mut self,
        poll: &mut Poll,
        tokens: &mut TokenFactory,
    ) -> Result<(), atomos_event_loop::Error> {
        self.registered = self.asked.get();
        self.socket.set_interest(self.registered);
        self.socket.reregister(poll, tokens)
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), atomos_event_loop::Error> {
        self.socket.unregister(poll)
    }
}

/// A source of the case, and what the test holds of it.
#[derive(Default)]
struct Source {
    ping: Option<Ping>,
    writer: Option<std::io::PipeWriter>,
    /// A socket's other end, which the case writes to and hangs up.
    peer: Option<UnixStream>,
    /// What a socket is to be waited for at its next registration.
    asked: Option<Rc<Cell<Interest>>>,
    /// A reader of its pipe the case holds, as the review's harness did:
    /// a pipe whose source left keeps a reader, so that writing to it is
    /// no broken pipe -- what leaves is the source, not the pipe.
    reader: Option<std::io::PipeReader>,
    /// A socket's own end the case holds, for the same reason: a socket
    /// whose source left keeps its end, so that writing to its peer is no
    /// broken pipe.
    ours: Option<UnixStream>,
    /// Bytes written and not yet read.
    pending: Rc<Cell<usize>>,
    /// Whether its writer hung up.
    hung_up: Rc<Cell<bool>>,
    sender: Option<Sender<u64>>,
    sent: u64,
    pipe: bool,
    /// Whether its source holds a descriptor in the loop: every kind but a
    /// timer, which the loop's own timer descriptor serves.
    polled: bool,
}

/// What the invariants are judged against.
#[derive(Default)]
struct Judge {
    gone: BTreeSet<usize>,
    next: BTreeMap<usize, u64>,
    senders_gone: BTreeSet<usize>,
    /// Each timer in the loop, by its source.
    timers: BTreeMap<usize, Timed>,
    /// The next insertion's number among the timers.
    insertions: u64,
}

/// A timer as the case reckons it.
#[derive(Debug, Clone, Copy)]
struct Timed {
    /// The deadline it fires for.
    due: Instant,
    /// Its insertion's number, by which equal deadlines are ordered.
    insertion: u64,
    /// How often it fires again.
    again: u32,
    /// How long after the clock's now as it fires it fires again.
    period: Duration,
}

impl Judge {
    /// Timer `source` kept until `due`, inserted now, to fire `again`
    /// times more, `period` apart.
    fn keep(&mut self, source: usize, due: Instant, again: u32, period: Duration) {
        let insertion = self.insertions;
        self.insertions += 1;
        self.timers.insert(
            source,
            Timed {
                due,
                insertion,
                again,
                period,
            },
        );
    }
}

/// The tokens of the sources, by index; a remover takes its victim's.
type Tokens = Rc<RefCell<Vec<Option<RegistrationToken>>>>;

/// A remover's handle of the loop, which the case lets go of before the
/// loop.
type Held = Rc<RefCell<Option<LoopHandle<Vec<Told>>>>>;

/// A case: `operations` run on a new loop; the first invariant broken.
fn case(operations: &[Operation]) -> Result<(), String> {
    let clock = Rc::new(Moved::new());
    let mut event_loop =
        EventLoop::<Vec<Told>>::on(Rc::clone(&clock)).map_err(|error| error.to_string())?;
    let handle = event_loop.handle();
    let tokens = Tokens::default();
    let mut sources: Vec<Source> = Vec::new();
    let mut judge = Judge::default();
    // Each remover's handle of the loop, let go before the loop is: a
    // callback that holds one keeps its loop.
    let mut held: Vec<Held> = Vec::new();
    let ending = [Operation::Dispatch; 3];
    for (step, &operation) in operations.iter().chain(&ending).enumerate() {
        let count = sources.len();
        let index = |chosen: usize| (count > 0).then(|| chosen % count);
        let inserted = match operation {
            Operation::AddPing => {
                let (ping, source) = make_ping().map_err(|error| error.to_string())?;
                let token = handle
                    .insert_source(source, move |(), told: &mut Vec<Told>| {
                        told.push(Told {
                            source: count,
                            what: What::Pinged,
                        });
                    })
                    .map_err(|error| error.to_string())?;
                Some((
                    token,
                    Source {
                        ping: Some(ping),
                        polled: true,
                        ..Source::default()
                    },
                ))
            }
            Operation::AddTimer {
                delay,
                again,
                period,
            } => {
                let mut left = again;
                let token = handle
                    .insert_source(
                        Timer::from_duration(delay),
                        move |deadline, told: &mut Vec<Told>| {
                            told.push(Told {
                                source: count,
                                what: What::Fired(deadline),
                            });
                            if left == 0 {
                                return TimeoutAction::Drop;
                            }
                            left -= 1;
                            TimeoutAction::ToDuration(period)
                        },
                    )
                    .map_err(|error| error.to_string())?;
                judge.keep(count, clock.now() + delay, again, period);
                Some((token, Source::default()))
            }
            Operation::AddPipe { reregistered } => {
                let (reader, writer) = std::io::pipe().map_err(|error| error.to_string())?;
                let read = reader.try_clone().map_err(|error| error.to_string())?;
                let source = Source {
                    writer: Some(writer),
                    reader: Some(reader.try_clone().map_err(|error| error.to_string())?),
                    pipe: true,
                    polled: true,
                    ..Source::default()
                };
                let (pending, hung_up) = (Rc::clone(&source.pending), Rc::clone(&source.hung_up));
                let token = handle
                    .insert_source(Generic::new(reader), move |_, told: &mut Vec<Told>| {
                        let waiting = pending.get();
                        if waiting == 0 {
                            let what = if hung_up.get() {
                                What::HungUp
                            } else {
                                What::Nothing
                            };
                            told.push(Told {
                                source: count,
                                what,
                            });
                            return Ok(if hung_up.get() {
                                PostAction::Remove
                            } else {
                                PostAction::Continue
                            });
                        }
                        (&read).read_exact(&mut vec![0; waiting])?;
                        pending.set(0);
                        told.push(Told {
                            source: count,
                            what: What::Read(waiting),
                        });
                        Ok::<_, std::io::Error>(if reregistered {
                            PostAction::Reregister
                        } else {
                            PostAction::Continue
                        })
                    })
                    .map_err(|error| error.to_string())?;
                Some((token, source))
            }
            Operation::AddChannel { bound } => {
                let bound = NonZeroUsize::new(bound).ok_or("a bound of nought")?;
                let (sender, source) = channel::<u64>(bound).map_err(|error| error.to_string())?;
                let token = handle
                    .insert_source(source, move |received, told: &mut Vec<Told>| {
                        let what = match received {
                            Received::Value(value) => What::Value(value),
                            Received::Closed => What::Closed,
                        };
                        told.push(Told {
                            source: count,
                            what,
                        });
                    })
                    .map_err(|error| error.to_string())?;
                Some((
                    token,
                    Source {
                        sender: Some(sender),
                        polled: true,
                        ..Source::default()
                    },
                ))
            }
            Operation::AddRemover { victim } => match index(victim) {
                // Never itself: a callback that removes its own source is
                // refused, which the order tests hold.
                None => None,
                Some(victim) => {
                    let (ping, source) = make_ping().map_err(|error| error.to_string())?;
                    let holding = Rc::new(RefCell::new(Some(handle.clone())));
                    held.push(Rc::clone(&holding));
                    let taken = Rc::clone(&tokens);
                    let token = handle
                        .insert_source(source, move |(), told: &mut Vec<Told>| {
                            let token = taken.borrow_mut()[victim].take();
                            let removed = match (token, holding.borrow().as_ref()) {
                                (Some(token), Some(handle)) => handle.remove(token).is_ok(),
                                _ => false,
                            };
                            told.push(Told {
                                source: count,
                                what: What::Removed(removed.then_some(victim)),
                            });
                        })
                        .map_err(|error| error.to_string())?;
                    Some((
                        token,
                        Source {
                            ping: Some(ping),
                            polled: true,
                            ..Source::default()
                        },
                    ))
                }
            },
            Operation::Ping(chosen) => {
                if let Some(ping) = index(chosen).and_then(|chosen| sources[chosen].ping.as_ref()) {
                    ping.ping();
                }
                None
            }
            Operation::DropPing(chosen) => {
                if let Some(chosen) = index(chosen) {
                    sources[chosen].ping = None;
                }
                None
            }
            Operation::Write(chosen, length) => {
                if let Some(chosen) = index(chosen) {
                    let source = &mut sources[chosen];
                    // A pipe's writer is written to only while a reader of
                    // it is held -- for as long as the case runs.
                    if let (Some(writer), Some(_)) = (&mut source.writer, &source.reader) {
                        writer
                            .write_all(&vec![7; length])
                            .map_err(|error| error.to_string())?;
                        source.pending.set(source.pending.get() + length);
                    }
                    // A socket's peer, only while its own end is held.
                    if let (Some(peer), Some(_)) = (&mut source.peer, &source.ours) {
                        peer.write_all(&vec![7; length])
                            .map_err(|error| error.to_string())?;
                        source.pending.set(source.pending.get() + length);
                    }
                }
                None
            }
            Operation::HangUp(chosen) => {
                if let Some(chosen) = index(chosen)
                    && (sources[chosen].writer.take().is_some()
                        || sources[chosen].peer.take().is_some())
                {
                    sources[chosen].hung_up.set(true);
                }
                None
            }
            Operation::Send(chosen) => {
                if let Some(chosen) = index(chosen) {
                    let source = &mut sources[chosen];
                    if let Some(sender) = &source.sender
                        && sender.send(source.sent).is_ok()
                    {
                        source.sent += 1;
                    }
                }
                None
            }
            Operation::DropSender(chosen) => {
                if let Some(chosen) = index(chosen)
                    && sources[chosen].sender.take().is_some()
                {
                    judge.senders_gone.insert(chosen);
                }
                None
            }
            Operation::Remove(chosen) => {
                if let Some(chosen) = index(chosen) {
                    let token = tokens.borrow_mut()[chosen].take();
                    if let Some(token) = token
                        && handle.remove(token).is_ok()
                    {
                        judge.gone.insert(chosen);
                    }
                }
                None
            }
            Operation::AddSocket { interest } => {
                let (ours, peer) = UnixStream::pair().map_err(|error| error.to_string())?;
                let read = ours.try_clone().map_err(|error| error.to_string())?;
                let asked = Rc::new(Cell::new(interest));
                let source = Source {
                    peer: Some(peer),
                    ours: Some(ours.try_clone().map_err(|error| error.to_string())?),
                    asked: Some(Rc::clone(&asked)),
                    polled: true,
                    ..Source::default()
                };
                let (pending, hung_up) = (Rc::clone(&source.pending), Rc::clone(&source.hung_up));
                let flipping = Flipping {
                    socket: Generic::new(ours),
                    asked,
                    registered: interest,
                };
                let token = handle
                    .insert_source(
                        flipping,
                        move |(readiness, waited), told: &mut Vec<Told>| {
                            let waiting = pending.get();
                            if readiness.readable && waiting == 0 && hung_up.get() {
                                told.push(Told {
                                    source: count,
                                    what: What::HungUp,
                                });
                                return Ok(PostAction::Remove);
                            }
                            told.push(Told {
                                source: count,
                                what: What::Ready {
                                    readiness,
                                    waited,
                                    pending: waiting,
                                    hung_up: hung_up.get(),
                                },
                            });
                            if readiness.readable && waiting > 0 {
                                (&read).read_exact(&mut vec![0; waiting])?;
                                pending.set(0);
                            }
                            Ok(PostAction::Continue)
                        },
                    )
                    .map_err(|error| error.to_string())?;
                Some((token, source))
            }
            Operation::Update { chosen, interest } => {
                if let Some(chosen) = index(chosen) {
                    if let Some(asked) = &sources[chosen].asked {
                        asked.set(interest);
                    }
                    let token = tokens.borrow().get(chosen).copied().flatten();
                    if let Some(token) = token {
                        match handle.update(token) {
                            // A timer registered again keeps its deadline,
                            // inserted anew.
                            Ok(()) => {
                                if let Some(timed) = judge.timers.get(&chosen).copied() {
                                    judge.keep(chosen, timed.due, timed.again, timed.period);
                                }
                            }
                            // A source that left by itself -- a pipe hung
                            // up, a timer done -- is no longer there.
                            Err(atomos_event_loop::Error::Stale) => {}
                            Err(error) => {
                                return Err(format!(
                                    "step {step}: source {chosen} not registered again: {error}"
                                ));
                            }
                        }
                    }
                }
                None
            }
            Operation::Run { asked_before } => {
                // The sources' descriptors and the stopper's own.
                let bound = dispatches_to_hand(polled(&sources, &judge) + 1);
                let stop = event_loop.stop();
                let stopper = stop.clone();
                let (ping, source) = make_ping().map_err(|error| error.to_string())?;
                let token = handle
                    .insert_source(source, move |(), told: &mut Vec<Told>| {
                        stopper.stop();
                        told.push(Told {
                            source: count,
                            what: What::Stopped,
                        });
                    })
                    .map_err(|error| error.to_string())?;
                ping.ping();
                // Forgotten as the run begins.
                if asked_before {
                    stop.stop();
                }
                // Each dispatch judged alone, at the turn after it: a run
                // behind more ready descriptors than a wait takes in tells a
                // level-triggered one again at a later dispatch.
                // A run past its bound is ended by its turn, and said.
                let halting = stop.clone();
                let mut told = Vec::new();
                let mut turns = 0_usize;
                let mut broken = Ok(());
                event_loop
                    .run(&mut told, |told| {
                        if turns > 0 && broken.is_ok() {
                            broken = stopped(told, false)
                                .and_then(|()| judged(told, &mut judge, &sources, clock.now()))
                                .map_err(|broken| format!("{broken}; told {told:?}"));
                        }
                        told.clear();
                        turns += 1;
                        if turns > bound {
                            halting.stop();
                        }
                        Some(Duration::ZERO)
                    })
                    .map_err(|error| format!("step {step}: {error}"))?;
                handle
                    .remove(token)
                    .map_err(|error| format!("step {step}: {error}"))?;
                drop(ping);
                if turns > bound {
                    return Err(format!(
                        "step {step}: a run past {bound} turns, the most for its descriptors"
                    ));
                }
                broken
                    .and_then(|()| stopped(&told, true))
                    .and_then(|()| {
                        judged(&told, &mut judge, &sources, clock.now())
                            .map_err(|broken| format!("{broken}; told {told:?}"))
                    })
                    .map_err(|broken| format!("step {step}: {broken}"))?;
                None
            }
            Operation::Advance(by) => {
                clock.advance(by);
                None
            }
            Operation::Dispatch => {
                let mut told = Vec::new();
                event_loop
                    .dispatch(Some(Duration::ZERO), &mut told)
                    .map_err(|error| format!("step {step}: {error}"))?;
                judged(&told, &mut judge, &sources, clock.now())
                    .map_err(|broken| format!("step {step}: {broken}; told {told:?}"))?;
                None
            }
        };
        if let Some((token, source)) = inserted {
            tokens.borrow_mut().push(Some(token));
            sources.push(source);
        }
    }
    for holding in held {
        holding.borrow_mut().take();
    }
    Ok(())
}

/// The invariants of one dispatch's calls: the first broken.
fn judged(
    told: &[Told],
    judge: &mut Judge,
    sources: &[Source],
    now: Instant,
) -> Result<(), String> {
    let mut once = BTreeSet::new();
    let mut last: Option<(Instant, u64)> = None;
    for &Told { source, what } in told {
        if judge.gone.contains(&source) {
            return Err(format!("source {source} told after it left"));
        }
        match what {
            What::Value(value) => {
                let next = judge.next.entry(source).or_default();
                if value != *next {
                    return Err(format!(
                        "channel {source}: value {value} where {next} was next"
                    ));
                }
                *next += 1;
                continue;
            }
            What::Closed => {
                if !judge.senders_gone.contains(&source) {
                    return Err(format!("channel {source} closed with its sender there"));
                }
                if judge.next.get(&source).copied().unwrap_or_default() != sources[source].sent {
                    return Err(format!("channel {source} closed before every value"));
                }
                judge.gone.insert(source);
                continue;
            }
            _ => {}
        }
        if !once.insert(source) {
            return Err(format!("source {source} told twice in one dispatch"));
        }
        match what {
            What::Fired(moment) => {
                // Every timer here counts on the monotonic clock.
                let Moment::Monotonic(deadline) = moment else {
                    return Err(format!(
                        "timer {source} fired for {moment:?}, of another clock"
                    ));
                };
                let Some(timed) = judge.timers.get(&source).copied() else {
                    return Err(format!("timer {source} fired, not in the loop"));
                };
                if deadline != timed.due {
                    return Err(format!(
                        "timer {source} fired for {deadline:?}, its deadline {:?}",
                        timed.due
                    ));
                }
                if deadline > now {
                    return Err(format!("timer {source} fired before its deadline"));
                }
                let order = (deadline, timed.insertion);
                if last.is_some_and(|last| order < last) {
                    return Err(format!(
                        "timer {source} fired out of its deadline's and insertion's order"
                    ));
                }
                last = Some(order);
                // Asked to fire again a period after the clock's now; or
                // done, and out of the loop.
                if timed.again == 0 {
                    judge.timers.remove(&source);
                    judge.gone.insert(source);
                } else {
                    judge.keep(source, now + timed.period, timed.again - 1, timed.period);
                }
            }
            What::Nothing => {
                if sources[source].pipe {
                    return Err(format!("pipe {source} told with nothing to read"));
                }
            }
            What::HungUp => {
                judge.gone.insert(source);
            }
            What::Removed(Some(victim)) => {
                judge.gone.insert(victim);
            }
            What::Ready {
                readiness,
                waited,
                pending,
                hung_up,
            } => {
                if !hung_up {
                    socket(source, readiness, waited, pending)?;
                }
            }
            What::Pinged
            | What::Read(_)
            | What::Removed(None)
            | What::Value(_)
            | What::Closed
            | What::Stopped => {}
        }
    }
    // Every timer the clock has reached was told, never later.
    let late = judge.timers.iter().find(|&(source, timed)| {
        timed.due <= now && !once.contains(source) && !judge.gone.contains(source)
    });
    if let Some((source, timed)) = late {
        return Err(format!(
            "timer {source} due at {:?} by the clock at {now:?} and not fired",
            timed.due
        ));
    }
    Ok(())
}

/// Whether socket `source`, its peer there, was told only what it was
/// waited for, and readable only with something to read.
fn socket(
    source: usize,
    readiness: Readiness,
    waited: Interest,
    pending: usize,
) -> Result<(), String> {
    if readiness.readable && !waited.readable {
        return Err(format!(
            "socket {source} told readable, waited for {waited:?}"
        ));
    }
    if readiness.writable && !waited.writable {
        return Err(format!(
            "socket {source} told writable, waited for {waited:?}"
        ));
    }
    if readiness.readable && pending == 0 {
        return Err(format!(
            "socket {source} told readable with nothing to read"
        ));
    }
    if !readiness.readable && !readiness.writable {
        return Err(format!("socket {source} told with nothing ready"));
    }
    Ok(())
}

/// Whether a run's dispatch told its stop as it was to: once in its `last`
/// dispatch, never in one before.
fn stopped(told: &[Told], last: bool) -> Result<(), String> {
    let stopped = told
        .iter()
        .filter(|told| told.what == What::Stopped)
        .count();
    if stopped != usize::from(last) {
        return Err(format!(
            "a run's {} dispatch told its stop {stopped} time(s)",
            if last { "last" } else { "earlier" }
        ));
    }
    Ok(())
}

/// How many descriptors the case's sources hold in the loop: each source
/// of one that has not left as far as the case knows -- a ping source that
/// left as its last `Ping` was dropped is counted, a count too high but
/// never too low.
fn polled(sources: &[Source], judge: &Judge) -> usize {
    sources
        .iter()
        .enumerate()
        .filter(|&(index, source)| source.polled && !judge.gone.contains(&index))
        .count()
}

/// How many descriptors the process holds.
fn descriptors() -> usize {
    std::fs::read_dir("/proc/self/fd").map_or(0, Iterator::count)
}

fn exercise(data: &[u8]) {
    let before = descriptors();
    let operations = decoded(data);
    if let Err(broken) = case(&operations) {
        panic!("drive_event_loop: {broken}");
    }
    let after = descriptors();
    assert_eq!(before, after, "drive_event_loop: descriptors left open");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
