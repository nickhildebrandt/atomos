// SPDX-License-Identifier: Apache-2.0

//! A machine given time to settle: what failed in a pass over its claims,
//! asked again until it holds or the time is over -- the same for the
//! daemon's round and for the prober's ([`settle`]).
//!
//! The time counts from the end of the pass, not from its start. A pass is
//! as long as its slowest claims make it -- a filesystem walked, a scan of
//! every port, a resolver given its seconds to answer -- and on an emulated
//! processor it outlasts the whole window: counted from its start, a claim
//! that failed because the machine was still arriving was never asked again
//! (finding L, the long run of Q-266). Counted from its end, every claim
//! that failed is given at least [`SETTLING`] after it was first asked.

use std::time::Duration;

use atomos_monotonic::Clock;

use crate::answer::Answer;

/// How long a machine is given to settle: a claim about what it does that
/// fails in a pass over its claims is asked again until this long after the
/// pass ended. A machine that was just started is still arriving -- a lease
/// on its way, a socket getting its network's name, a service binding it --
/// and what is claimed is the machine it settles into, not the moment
/// before.
///
/// Measured ([measurement 0084]): the latest claim to hold took 36.6 s, a
/// router's clock synchronising, and a bond in LACP 15 s -- the bond carries
/// nothing for the eight seconds its aggregator selection takes, and by then
/// the DHCP client has backed off to its next try. Sixty seconds covers
/// both with room for a loaded host, and covers how long NetworkManager
/// waits for a lease before it gives up, its default `ipv4.dhcp-timeout` of
/// 45 s: a lease within that is one the machine was meant to wait for.
///
/// [measurement 0084]: ../../../docs/measurements/0084-how-long-a-machine-settles.md
pub(crate) const SETTLING: Duration = Duration::from_secs(60);

/// The daemon's pause between two passes over what still fails: once a
/// second. Its claims are asked of the machine itself, each a reading of
/// the machine's own state that costs little, so that a claim is told as
/// soon as it holds.
pub(crate) const DAEMON_PAUSE: Duration = Duration::from_secs(1);

/// The prober's pause between two passes over what still fails: every three
/// seconds. Its claims are asked across a wire of the machine, each probe
/// a client's exchange given up to the prober's patience, and the machine
/// under test is not to be asked faster than a client of it would ask.
pub(crate) const PROBER_PAUSE: Duration = Duration::from_secs(3);

/// What an answer of a pass asks of the settling that follows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Standing {
    /// Final: said at once, and never asked again.
    Settled,
    /// Not yet what the machine settles into: asked again until it settles
    /// or the window is over -- the machine is given its window for it.
    Awaited,
    /// Asked once more when the window that what is [`Awaited`](Self::Awaited)
    /// keeps open ends, and never waited for itself: an answer no verdict
    /// rests on, which can only move from neither a pass nor a failure to a
    /// pass -- a claim about what nothing builds yet.
    Provisional,
}

/// The answers of a pass that has just ended, settled: each that `standing`
/// says is [`Settled`](Standing::Settled) handed to `tell` at once; those
/// [`Awaited`](Standing::Awaited) asked again by `ask`, every `pause`, until
/// each is settled or [`SETTLING`] has passed since now -- which, the window
/// being longer than nothing, asks each at least once more; and those
/// [`Provisional`](Standing::Provisional) asked once more when that ends,
/// where anything was awaited, and not waited for where nothing was. Each
/// answer is handed to `tell` once, as soon as it is final: what is settled
/// at once, what settles when asked again, and at the end what still is not,
/// as it last answered. A claim `ask` has no answer for keeps the one it
/// had. Beside each answer `tell` is handed what came before it
/// ([`held_after`]): of one that held only when asked again, how often it
/// failed and what it said the first time; nothing of any other.
///
/// The window is looked at before each pass and not within one, so a pass
/// begun just before it ends is finished: settling takes at most
/// [`SETTLING`], one `pause`, one pass over what is still awaited and one
/// over what is provisional, each ask bounded by its own limit. A round
/// whose first pass took `P` ends within `P + SETTLING + pause + two
/// passes`, which is what anybody waiting for its summary sizes the wait
/// by. A round with nothing awaited ends with its first pass.
pub(crate) fn settle<C>(
    answers: &mut [(C, Answer)],
    pause: Duration,
    clock: &impl Clock,
    standing: impl Fn(&Answer) -> Standing,
    mut ask: impl FnMut(&C) -> Option<Answer>,
    mut tell: impl FnMut(&C, &Answer, &str),
) {
    let until = clock.now() + SETTLING;
    let is = |answer: &Answer, which: Standing| standing(answer) == which;
    for (claim, answer) in answers.iter() {
        if is(answer, Standing::Settled) {
            tell(claim, answer, "");
        }
    }
    let awaited = answers
        .iter()
        .any(|(_, answer)| is(answer, Standing::Awaited));
    // Of each claim, how often it failed so far and what its first pass
    // said, which an answer that holds after it is told beside.
    let mut before: Vec<(usize, String)> = answers
        .iter()
        .map(|(_, answer)| (usize::from(answer.fails()), answer.detail().to_owned()))
        .collect();
    let mut asked_again = |which: Standing, answers: &mut [(C, Answer)]| {
        for ((claim, answer), (failed, first)) in answers.iter_mut().zip(before.iter_mut()) {
            if is(answer, which)
                && let Some(again) = ask(claim)
            {
                *answer = again;
                *failed += usize::from(answer.fails());
                if is(answer, Standing::Settled) {
                    let words = if answer.holds() {
                        held_after(*failed, first)
                    } else {
                        String::new()
                    };
                    tell(claim, answer, &words);
                }
            }
        }
    };
    while clock.now() < until
        && answers
            .iter()
            .any(|(_, answer)| is(answer, Standing::Awaited))
    {
        clock.pause(pause, atomos_monotonic::Pausing::RemoteBackoff);
        asked_again(Standing::Awaited, answers);
    }
    if awaited {
        asked_again(Standing::Provisional, answers);
    }
    for (claim, answer) in answers.iter() {
        if !is(answer, Standing::Settled) {
            tell(claim, answer, "");
        }
    }
}

/// What is said beside an answer that held only when asked again, having
/// `failed` that often before, its first pass saying `first`: how often,
/// and what -- so that a claim that holds in the end still shows what it
/// first found (a SYN proxy's flood, whose first try failed in 6 to 8 of 19
/// rounds, held when asked again and said nothing of it). Nothing where it
/// never failed.
pub(crate) fn held_after(failed: usize, first: &str) -> String {
    if failed == 0 {
        return String::new();
    }
    let times = crate::answer::counted(failed, "time", "times");
    if first.is_empty() {
        format!("held after failing {times}")
    } else {
        format!("held after failing {times}; first: {first}")
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::time::Duration;

    use atomos_monotonic::{Moved, Now as _};

    use super::{DAEMON_PAUSE, PROBER_PAUSE, SETTLING, Standing, held_after, settle};
    use crate::answer::Answer;

    /// A claim's answer that held, with its raw answer: told as it came.
    fn held() -> Answer {
        Answer::Ok(crate::answer::value("held"))
    }

    /// What failed awaited, what is about unbuilt work provisional, and the
    /// rest settled: as the daemon's round stands each of its live claims.
    fn failed(answer: &Answer) -> Standing {
        match answer {
            _ if answer.fails() => Standing::Awaited,
            Answer::Unbuilt(_) => Standing::Provisional,
            _ => Standing::Settled,
        }
    }

    #[test]
    fn what_settles_when_asked_again_is_told_once_as_soon_as_it_holds() {
        let clock = Moved::new();
        let asked = RefCell::new(Vec::new());
        let mut told = Vec::new();
        let mut answers = vec![
            ("held", held()),
            ("late", Answer::Failed("not yet".to_owned())),
            ("third", Answer::Failed("not yet".to_owned())),
        ];
        settle(
            &mut answers,
            DAEMON_PAUSE,
            &clock,
            failed,
            |claim| {
                asked.borrow_mut().push(*claim);
                // `third` holds on its second try after the pass; `late` on
                // its first.
                let tries = asked.borrow().iter().filter(|id| *id == claim).count();
                Some(if *claim == "late" || tries == 2 {
                    held()
                } else {
                    Answer::Failed("still not".to_owned())
                })
            },
            |claim, answer, _: &str| told.push((*claim, answer.clone())),
        );
        assert_eq!(answers[1].1, held());
        assert_eq!(answers[2].1, held());
        // Only what failed is asked again, and only while it does.
        assert_eq!(*asked.borrow(), ["late", "third", "third"]);
        // Each told once, as soon as it was final: the one that held at once
        // first.
        assert_eq!(
            told,
            [("held", held()), ("late", held()), ("third", held())]
        );
    }

    #[test]
    fn what_holds_only_when_asked_again_says_how_often_it_failed_and_what_first() {
        let clock = Moved::new();
        let asked = Cell::new(0_usize);
        let mut told = Vec::new();
        let mut answers = vec![
            ("held", held()),
            ("flood", Answer::Failed("first lost".to_owned())),
            ("sealed", Answer::Unbuilt("not built".to_owned())),
        ];
        settle(
            &mut answers,
            PROBER_PAUSE,
            &clock,
            failed,
            |claim| {
                asked.set(asked.get() + 1);
                Some(match *claim {
                    "flood" if asked.get() < 3 => Answer::Failed("lost again".to_owned()),
                    _ => held(),
                })
            },
            |claim, _: &Answer, words: &str| told.push((*claim, words.to_owned())),
        );
        // Failed on its pass and on two asks after it; only the first is
        // said. What held at once, or was never a failure, says nothing.
        assert_eq!(
            told,
            [
                ("held", String::new()),
                (
                    "flood",
                    "held after failing 3 times; first: first lost".to_owned()
                ),
                ("sealed", String::new()),
            ]
        );
        assert_eq!(held_after(1, ""), "held after failing 1 time");
        assert_eq!(held_after(0, "never said"), "");
    }

    #[test]
    fn what_never_settles_is_asked_for_the_whole_window_after_the_pass_and_told_as_it_last_answered()
     {
        let clock = Moved::new();
        let ended = clock.now();
        let asked = Cell::new(0_u64);
        let mut told = Vec::new();
        let mut answers = vec![("never", Answer::Failed("no".to_owned()))];
        settle(
            &mut answers,
            DAEMON_PAUSE,
            &clock,
            failed,
            |_| {
                asked.set(asked.get() + 1);
                Some(Answer::Failed(format!("still no, {}", asked.get())))
            },
            |claim, answer, _: &str| told.push((*claim, answer.clone())),
        );
        // Once a pause for the whole window, counted from the pass's end.
        let passes = SETTLING.as_secs() / DAEMON_PAUSE.as_secs();
        assert_eq!(asked.get(), passes);
        assert_eq!(clock.now() - ended, SETTLING);
        let last = Answer::Failed(format!("still no, {passes}"));
        assert_eq!(answers[0].1, last);
        assert_eq!(told, [("never", last)]);
    }

    #[test]
    fn a_claim_with_no_answer_when_asked_again_keeps_the_one_it_had() {
        let clock = Moved::new();
        let mut told = Vec::new();
        let mut answers = vec![("unasked", Answer::Failed("first".to_owned()))];
        settle(
            &mut answers,
            PROBER_PAUSE,
            &clock,
            failed,
            |_| None,
            |claim, answer, _: &str| told.push((*claim, answer.clone())),
        );
        assert_eq!(told, [("unasked", Answer::Failed("first".to_owned()))]);
    }

    #[test]
    fn nothing_unsettled_is_neither_asked_again_nor_waited_for() {
        let clock = Moved::new();
        let started = clock.now();
        let mut told = Vec::new();
        let mut answers = vec![("held", held()), ("elsewhere", held())];
        settle(
            &mut answers,
            DAEMON_PAUSE,
            &clock,
            failed,
            |claim| panic!("{claim} asked again"),
            |claim, answer, _: &str| told.push((*claim, answer.clone())),
        );
        assert_eq!(told, [("held", held()), ("elsewhere", held())]);
        assert_eq!(clock.now(), started);
    }

    #[test]
    fn what_is_provisional_alone_is_told_at_once_and_neither_asked_again_nor_waited_for() {
        // PF-1: a claim about what nothing builds yet decides no verdict, and
        // a machine whose only claims that do not hold are such is answered
        // with its first pass -- not a whole window later.
        let clock = Moved::new();
        let started = clock.now();
        let mut told = Vec::new();
        let mut answers = vec![
            ("held", held()),
            ("sealed", Answer::Unbuilt("not built".to_owned())),
        ];
        settle(
            &mut answers,
            DAEMON_PAUSE,
            &clock,
            failed,
            |claim| panic!("{claim} asked again"),
            |claim, answer, _: &str| told.push((*claim, answer.clone())),
        );
        assert_eq!(
            told,
            [
                ("held", held()),
                ("sealed", Answer::Unbuilt("not built".to_owned()))
            ]
        );
        assert_eq!(clock.now(), started);
    }

    #[test]
    fn what_is_provisional_is_asked_once_more_when_the_window_for_what_is_awaited_ends() {
        // The window kept open for a claim that failed: the claim about
        // unbuilt work is asked once more as it ends -- not every pause --
        // and told as it then answers, after what settled within it.
        let clock = Moved::new();
        let ended = clock.now();
        let asked = RefCell::new(Vec::new());
        let mut told = Vec::new();
        let mut answers = vec![
            ("sealed", Answer::Unbuilt("not built".to_owned())),
            ("lease", Answer::Failed("no lease".to_owned())),
        ];
        settle(
            &mut answers,
            DAEMON_PAUSE,
            &clock,
            failed,
            |claim| {
                asked.borrow_mut().push(*claim);
                // The lease arrives on the third pass after the first.
                let tries = asked.borrow().iter().filter(|id| *id == claim).count();
                Some(match *claim {
                    "lease" if tries < 3 => Answer::Failed("no lease".to_owned()),
                    _ => held(),
                })
            },
            |claim, answer, _: &str| told.push((*claim, answer.clone())),
        );
        assert_eq!(*asked.borrow(), ["lease", "lease", "lease", "sealed"]);
        assert_eq!(told, [("lease", held()), ("sealed", held())]);
        // Three pauses: the window ended when the lease came.
        assert_eq!(clock.now() - ended, DAEMON_PAUSE * 3);
    }

    #[test]
    fn a_slow_claim_that_holds_late_in_the_window_is_given_the_time_it_needs() {
        // What settling exists for, beside a claim that is provisional: a
        // router's clock synchronising took 36.6 s (measurement 0084).
        let clock = Moved::new();
        let ended = clock.now();
        let late = Duration::from_secs(37);
        let mut told = Vec::new();
        let mut answers = vec![
            ("synchronised", Answer::Failed("no source".to_owned())),
            ("sealed", Answer::Unbuilt("not built".to_owned())),
        ];
        settle(
            &mut answers,
            DAEMON_PAUSE,
            &clock,
            failed,
            |claim| {
                Some(match *claim {
                    "synchronised" if clock.now() - ended < late => {
                        Answer::Failed("no source".to_owned())
                    }
                    "synchronised" => held(),
                    _ => Answer::Unbuilt("not built".to_owned()),
                })
            },
            |claim, answer, _: &str| told.push((*claim, answer.clone())),
        );
        assert_eq!(
            told,
            [
                ("synchronised", held()),
                ("sealed", Answer::Unbuilt("not built".to_owned()))
            ]
        );
        assert_eq!(clock.now() - ended, late);
    }
}
