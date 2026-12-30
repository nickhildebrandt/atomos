// SPDX-License-Identifier: Apache-2.0

//! What a flood that borrows a neighbour's address costs the neighbour once
//! it ends, measured by `xdp-verdicts` on the image's program (decision
//! 0086; docs/modules/ingress.md, "A borrowed address costs its owner").
//!
//! A sender that borrows an address spends the budget its owner is held
//! to: a newcomer's, where the owner holds no lease and the sender asks
//! under its address for other hardware addresses; and the owner's own,
//! where the sender borrows its hardware address too and so is the owner
//! to every reader at layer 2. A client with a lease whose address alone
//! is borrowed loses nothing: `xdp-verdicts`' scenario "a client's source
//! borrowed" holds it to its five at once right after such a flood.
//!
//! Each flood here sends its budget's burst and one more at once, which
//! leaves the budget as spent as a flood of any length leaves it at its
//! end. The owner then asks once every [`ASKED_EVERY`], counted from the
//! moment the flood's last frame is known to have run, for two of the
//! budget's intervals and [`BEYOND`] more. Every verdict is held to the
//! ones the budget's generic cell rate algorithm can give at a moment the
//! frame ran ([`judged`]), a moment known to lie between the instant it was
//! handed to the kernel and the instant the kernel asked for the next; and
//! the answer says when the owner was let through again and a second time
//! -- a whole exchange, RFC 2131's discovery and request (3.1) -- after the
//! flood.

use std::time::{Duration, Instant};

use atomos_ingress_definition::budgets::{self, Budget, Class, Scope};
use atomos_monotonic::Clock;

use super::frames::{discovery, sent_from};
use super::{CLIENT, DROP, Kernel, PASS, made_up_by, word};

/// How often the owner asks after a flood: ten times a second.
const ASKED_EVERY: Duration = Duration::from_millis(100);

/// How long past two of its budget's intervals the owner goes on asking.
const BEYOND: Duration = Duration::from_millis(500);

/// A newcomer of the instance's network, whose address a flood borrows.
const NEIGHBOUR: [u8; 6] = [0x02, 0, 0, 0, 0, 0x2c];

/// A flood that borrows an owner's address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Borrowing {
    /// [`NEIGHBOUR`]'s address, asking for made-up hardware addresses
    /// under it: the newcomer's budget per source.
    Address,
    /// [`CLIENT`]'s address and hardware address, the client's own
    /// discovery: its budget as a client with a lease, per source.
    Whole,
}

impl Borrowing {
    /// Both, in the order `xdp-verdicts` asks them.
    pub(super) const BOTH: [Self; 2] = [Self::Address, Self::Whole];

    /// What it is, for its answer to say.
    fn word(self) -> &'static str {
        match self {
            Self::Address => "a newcomer whose address a flood borrowed",
            Self::Whole => "a client with a lease whose address and hardware a flood borrowed",
        }
    }

    /// The owner.
    fn owner(self) -> [u8; 6] {
        match self {
            Self::Address => NEIGHBOUR,
            Self::Whole => CLIENT,
        }
    }

    /// The clients that hold a lease on the instance.
    fn known(self) -> Vec<[u8; 6]> {
        match self {
            Self::Address => Vec::new(),
            Self::Whole => vec![CLIENT],
        }
    }

    /// The budget the flood spends: the one its owner is held to.
    pub(super) fn budget(self) -> Budget {
        let class = match self {
            Self::Address => Class::Newcomer,
            Self::Whole => Class::Dhcp,
        };
        Budget {
            class,
            scope: Scope::Source,
        }
    }

    /// The `index`th frame of the flood.
    fn flooding(self, index: u32) -> Vec<u8> {
        match self {
            Self::Address => sent_from(&discovery(made_up_by(0x70, index), index), NEIGHBOUR),
            Self::Whole => discovery(CLIENT, index),
        }
    }

    /// How many frames are handed: the flood, its budget's burst and one
    /// more, then the owner's asking.
    fn frames(self) -> (u32, u32) {
        let (burst, interval) = limit(self.budget());
        let flood = u32::try_from(burst).unwrap_or(u32::MAX).saturating_add(1);
        let asking = (interval * 2 + BEYOND).as_millis() / ASKED_EVERY.as_millis();
        (flood, u32::try_from(asking).unwrap_or(u32::MAX))
    }

    /// The flood, then the owner asking, run on an instance of its own by
    /// `asked`, the owner's asking paced by `clock`: when the owner was let
    /// through again and a second time after it -- or why that is not
    /// known, or what was given that the budget does not give.
    fn measured(self, asked: &mut dyn Kernel, clock: &dyn Clock) -> Result<String, String> {
        let name = self.word();
        let (flood, asking) = self.frames();
        let flooded_at = usize::try_from(flood).unwrap_or(usize::MAX);
        // When the kernel asked for each frame -- the one before it has run
        // by then -- and when it was handed.
        let mut called: Vec<Instant> = Vec::new();
        let mut handed: Vec<Instant> = Vec::new();
        let mut frames = (0..flood + asking).map(|index| {
            let now = clock.now();
            called.push(now);
            let frame = match index.checked_sub(flood) {
                None => self.flooding(index),
                Some(step) => {
                    let flooded = called.get(flooded_at).copied().unwrap_or(now);
                    let due = flooded + ASKED_EVERY * (step + 1);
                    clock.pause(
                        due.saturating_duration_since(now),
                        atomos_monotonic::Pausing::TestSubject,
                    );
                    discovery(self.owner(), index)
                }
            };
            handed.push(clock.now());
            (frame, 1)
        });
        let ran = asked
            .verdicts(&self.known(), true, &mut frames)
            .map_err(|why| format!("{name}: not asked: {why}"))?;
        let ended = clock.now();
        let verdicts: Vec<u32> = ran.verdicts.iter().map(|(verdict, _)| *verdict).collect();
        if verdicts.len() != handed.len() {
            return Err(format!(
                "{name}: the kernel gave {} verdicts for {} frames",
                verdicts.len(),
                handed.len()
            ));
        }
        let moments: Vec<(Instant, Instant)> = handed
            .into_iter()
            .zip(called.iter().skip(1).copied().chain([ended]))
            .collect();
        let budget = limit(self.budget());
        let [again, second] = judged(&moments, &verdicts, flooded_at, budget)
            .map_err(|why| format!("{name}: {why}"))?;
        Ok(format!(
            "{name} was let through again {} ms after it and a second time {} ms after, the \
             budget's interval {} ms",
            again.as_millis(),
            second.as_millis(),
            budget.1.as_millis()
        ))
    }
}

/// What `budget` lets at once, and the interval it lets one more after.
pub(super) fn limit(budget: Budget) -> (u64, Duration) {
    budgets::rate(budget).map_or((0, Duration::ZERO), |rate| {
        (rate.burst, Duration::from_nanos(rate.limit()[0]))
    })
}

/// Every borrowing measured on `asked`, paced by `clock`, said one after
/// another -- or the first that failed, and why.
pub(super) fn measured(asked: &mut dyn Kernel, clock: &dyn Clock) -> Result<String, String> {
    let mut said = Vec::new();
    for borrowing in Borrowing::BOTH {
        said.push(borrowing.measured(asked, clock)?);
    }
    Ok(said.join("; "))
}

/// The verdicts a run of frames was given, `verdicts`, judged by the
/// generic cell rate algorithm of one source's budget of `burst` at once
/// and one more every `interval`, the budget fresh before the first frame:
/// the first two times at which a frame after the first `flood` was let
/// through, counted from the moment the flood's last frame had run -- or
/// the first frame given what the budget does not give, or how often one
/// was let through where it was not twice.
///
/// Each frame ran at a moment between the two of its `moments`: when it
/// was handed, and when the kernel asked for the next. The budget's
/// theoretical arrival time is held as the earliest and the latest it can
/// be. A frame is let through where that time runs ahead of the moment it
/// ran by no more than the burst less one interval, the tolerance, and the
/// time is then one interval past the later of the two; so a frame must be
/// let through where the latest time runs ahead of its earliest moment by
/// no more than the tolerance, must be refused where the earliest runs
/// ahead of its latest moment by more, and may be either between. Each
/// verdict narrows the time as well: a frame let through had it at most
/// the tolerance past its latest moment, one refused more than that past
/// its earliest.
fn judged(
    moments: &[(Instant, Instant)],
    verdicts: &[u32],
    flood: usize,
    (burst, interval): (u64, Duration),
) -> Result<[Duration; 2], String> {
    let (Some(&(first, _)), Some(&(_, flooded)), Some(&(_, ended))) = (
        moments.first(),
        moments.get(flood.saturating_sub(1)),
        moments.last(),
    ) else {
        return Err("no frame ran".to_owned());
    };
    let tolerance = interval * u32::try_from(burst.saturating_sub(1)).unwrap_or(u32::MAX);
    let mut arrival: Option<(Instant, Instant)> = None;
    let mut after = Vec::new();
    for (index, (verdict, &(from, by))) in verdicts.iter().zip(moments).enumerate() {
        let (must_pass, must_drop) = arrival.map_or((true, false), |(earliest, latest)| {
            (latest <= from + tolerance, earliest > by + tolerance)
        });
        let at = from.saturating_duration_since(first);
        match *verdict {
            PASS if must_drop => {
                let due = arrival.map_or(Duration::ZERO, |(earliest, _)| {
                    earliest
                        .saturating_duration_since(first)
                        .saturating_sub(tolerance)
                });
                return Err(format!(
                    "frame {} passed {} ms after the first, where the budget lets one more \
                     through no sooner than {} ms after it",
                    index + 1,
                    at.as_millis(),
                    due.as_millis()
                ));
            }
            PASS => {
                arrival = Some(arrival.map_or(
                    (from + interval, by + interval),
                    |(earliest, latest)| {
                        let latest = latest.min(by + tolerance);
                        (earliest.max(from) + interval, latest.max(by) + interval)
                    },
                ));
                if index >= flood {
                    after.push(from.saturating_duration_since(flooded));
                }
            }
            DROP if !must_pass => {
                arrival =
                    arrival.map(|(earliest, latest)| (earliest.max(from + tolerance), latest));
            }
            other => {
                return Err(format!(
                    "frame {} {} {} ms after the first, where the budget lets it through",
                    index + 1,
                    word(other),
                    at.as_millis()
                ));
            }
        }
    }
    match after[..] {
        [again, second, ..] => Ok([again, second]),
        _ => Err(format!(
            "let through {} times in the {} ms it asked after the flood, where the budget's \
             interval of {} ms lets it twice",
            after.len(),
            ended.saturating_duration_since(flooded).as_millis(),
            interval.as_millis()
        )),
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::cell::Cell;
    use std::collections::BTreeSet;
    use std::time::{Duration, Instant};

    use atomos_ingress_definition::budgets::{Budget, Class, Scope};
    use atomos_monotonic::{Clock, Moved, Now};
    use atomos_syscall_process::Errno;

    use super::{ASKED_EVERY, Borrowing, NEIGHBOUR, judged, limit, measured};
    use crate::ingress::frames::discovery;
    use crate::ingress::stopped::Stopped;
    use crate::ingress::{CLIENT, DROP, Kernel, PASS, Ran};

    /// The verdicts a budget of `burst` at once and one every `interval`
    /// gives frames run at `offsets` from the first, by the generic cell
    /// rate algorithm as the program counts it (ITU-T I.371): a frame let
    /// through where the theoretical arrival time runs ahead of it by no
    /// more than the burst less one interval, and the time then one
    /// interval past the later of the two.
    pub(in crate::ingress) fn counted(
        (burst, interval): (u64, Duration),
        offsets: &[Duration],
    ) -> Vec<u32> {
        let tolerance = interval * u32::try_from(burst.saturating_sub(1)).expect("a burst");
        let mut arrival: Option<Duration> = None;
        offsets
            .iter()
            .map(|now| {
                let start = arrival.map_or(*now, |arrival| arrival.max(*now));
                if start.saturating_sub(*now) > tolerance {
                    DROP
                } else {
                    arrival = Some(start + interval);
                    PASS
                }
            })
            .collect()
    }

    /// The offsets from the flood's first frame at which `borrowing`'s
    /// frames are handed on a clock that moves by its pauses alone: the
    /// flood at once, then the owner every [`ASKED_EVERY`].
    pub(in crate::ingress) fn offsets(borrowing: Borrowing) -> Vec<Duration> {
        let (flood, asking) = borrowing.frames();
        (0..flood)
            .map(|_| Duration::ZERO)
            .chain((1..=asking).map(|step| ASKED_EVERY * step))
            .collect()
    }

    /// The newcomer's budget per source.
    fn newcomers() -> (u64, Duration) {
        limit(Borrowing::Address.budget())
    }

    #[test]
    fn a_borrowed_newcomer_s_budget_and_a_borrowed_client_s_are_the_owner_s() {
        // The newcomer's: four at once and one every two seconds -- asked
        // for two intervals and half a second, 45 times after a flood of
        // five; the client's: five at once and one a second, 25 times after
        // a flood of six.
        let (burst, interval) = newcomers();
        assert_eq!((burst, interval.as_millis()), (4, 2_000));
        assert_eq!(Borrowing::Address.frames(), (5, 45));
        let (burst, interval) = limit(Borrowing::Whole.budget());
        assert_eq!((burst, interval.as_millis()), (5, 1_000));
        assert_eq!(Borrowing::Whole.frames(), (6, 25));
        assert_eq!(Borrowing::Address.known(), Vec::<[u8; 6]>::new());
        assert_eq!(Borrowing::Whole.known(), [CLIENT]);
        // The newcomer's flood is sent from its address, each frame asking
        // for a made-up hardware address of its own; the client's is its
        // own discovery.
        let flooding: BTreeSet<Vec<u8>> = (0..5)
            .map(|index| Borrowing::Address.flooding(index))
            .inspect(|frame| assert_eq!(frame[6..12], NEIGHBOUR))
            .map(|frame| frame[70..76].to_vec())
            .collect();
        assert_eq!(flooding.len(), 5);
        assert!(!flooding.contains(NEIGHBOUR.as_slice()));
        assert_eq!(Borrowing::Whole.flooding(3), discovery(CLIENT, 3));
        // A budget that counts nothing lets nothing at once.
        assert_eq!(
            limit(Budget {
                class: Class::Dhcp,
                scope: Scope::Record
            }),
            (0, Duration::ZERO)
        );
    }

    /// `offsets` as instants from `zero`, each frame run at the instant it
    /// was handed.
    fn at(zero: Instant, offsets: &[Duration]) -> Vec<(Instant, Instant)> {
        offsets
            .iter()
            .map(|offset| (zero + *offset, zero + *offset))
            .collect()
    }

    /// Where a flood of `borrowing`'s ends.
    fn flood(borrowing: Borrowing) -> usize {
        usize::try_from(borrowing.frames().0).expect("a count")
    }

    #[test]
    fn the_budget_s_verdicts_hold_and_say_when_the_owner_was_let_through_again() {
        for borrowing in Borrowing::BOTH {
            let budget = limit(borrowing.budget());
            let offsets = offsets(borrowing);
            let moments = at(Instant::now(), &offsets);
            let after = judged(
                &moments,
                &counted(budget, &offsets),
                flood(borrowing),
                budget,
            )
            .expect("the budget's verdicts");
            // One interval after the flood, and two.
            assert_eq!(after, [budget.1, budget.1 * 2], "{borrowing:?}");
        }
        assert_eq!(
            judged(&[], &[], 5, newcomers()),
            Err("no frame ran".to_owned())
        );
    }

    #[test]
    fn an_owner_let_through_once_while_it_asked_is_said() {
        // The owner asked for an interval and a half only: let through once.
        let budget = newcomers();
        let flood = flood(Borrowing::Address);
        let offsets: Vec<Duration> = offsets(Borrowing::Address)
            .into_iter()
            .take(flood + 30)
            .collect();
        assert_eq!(
            judged(
                &at(Instant::now(), &offsets),
                &counted(budget, &offsets),
                flood,
                budget
            ),
            Err(
                "let through 1 times in the 3000 ms it asked after the flood, where the \
                 budget's interval of 2000 ms lets it twice"
                    .to_owned()
            )
        );
    }

    #[test]
    fn a_frame_let_through_too_soon_or_dropped_when_due_is_said() {
        let budget = newcomers();
        let offsets = offsets(Borrowing::Address);
        let flood = flood(Borrowing::Address);
        let zero = Instant::now();
        let moments = at(zero, &offsets);
        let right = counted(budget, &offsets);
        // The fifth of the flood let through at once.
        let mut early = right.clone();
        early[4] = PASS;
        assert_eq!(
            judged(&moments, &early, flood, budget),
            Err(
                "frame 5 passed 0 ms after the first, where the budget lets one more through no \
                 sooner than 2000 ms after it"
                    .to_owned()
            )
        );
        // The owner dropped one interval after: frame 25 is its twentieth
        // asking.
        let mut late = right.clone();
        late[24] = DROP;
        assert_eq!(
            judged(&moments, &late, flood, budget),
            Err(
                "frame 25 dropped 2000 ms after the first, where the budget lets it through"
                    .to_owned()
            )
        );
        // A verdict that is neither.
        let mut other = right;
        other[1] = 7;
        assert_eq!(
            judged(&moments, &other, flood, budget),
            Err(
                "frame 2 given 7 0 ms after the first, where the budget lets it through".to_owned()
            )
        );
    }

    #[test]
    fn a_frame_that_ran_at_some_moment_between_two_is_held_to_what_either_gives() {
        // The flood's first frame ran at some moment up to a tenth of a
        // second before the rest were handed, and the owner asked from
        // then on: the budget gives the owner its turn a tenth of a second
        // sooner where the frame ran at once, and on time where it ran
        // last -- both hold, and the answer says which it was given.
        let budget = newcomers();
        let flood = flood(Borrowing::Address);
        let zero = Instant::now();
        let later: Vec<Duration> = offsets(Borrowing::Address)
            .iter()
            .map(|offset| *offset + ASKED_EVERY)
            .collect();
        let mut moments = at(zero, &later);
        moments[0] = (zero, zero + ASKED_EVERY);
        let mut at_once = later.clone();
        at_once[0] = Duration::ZERO;
        for (offsets, after) in [
            (at_once, [ASKED_EVERY * 19, ASKED_EVERY * 39]),
            (later, [budget.1, budget.1 * 2]),
        ] {
            assert_eq!(
                judged(&moments, &counted(budget, &offsets), flood, budget),
                Ok(after)
            );
        }
    }

    /// A clock that moves by its pauses, and once by `stall` at its
    /// `stalled`th reading -- a machine that stopped the daemon a while.
    #[derive(Debug)]
    struct Stalling {
        moved: Moved,
        read: Cell<u32>,
        stalled: u32,
        stall: Duration,
    }

    impl Now for Stalling {
        fn now(&self) -> Instant {
            self.read.set(self.read.get() + 1);
            if self.read.get() == self.stalled {
                self.moved.advance(self.stall);
            }
            self.moved.now()
        }

        fn monotonic(&self) -> Result<Duration, Errno> {
            self.moved.monotonic()
        }

        fn boot(&self) -> Result<Duration, Errno> {
            self.moved.boot()
        }
    }

    impl Clock for Stalling {
        fn pause(&self, pause: Duration, pausing: atomos_monotonic::Pausing) {
            self.moved.pause(pause, pausing);
        }
    }

    /// A clock at an instant of its own that never stalls.
    fn steady() -> Stalling {
        Stalling {
            moved: Moved::new(),
            read: Cell::new(0),
            stalled: 0,
            stall: Duration::ZERO,
        }
    }

    /// A kernel that runs each frame as the clock reads when it is handed
    /// one, and gives it the verdict of the budget the borrowing it is
    /// handed spends -- as many verdicts as `given`, and one `altered` at
    /// its index, where they are said -- or refuses to.
    struct Budgeted<'a> {
        clock: &'a Stalling,
        given: Option<usize>,
        altered: Option<(usize, u32)>,
        refused: bool,
    }

    impl Kernel for Budgeted<'_> {
        fn tag(&mut self) -> Result<u64, String> {
            Err("unasked".to_owned())
        }

        fn digest(&mut self) -> Result<String, String> {
            Err("unasked".to_owned())
        }

        fn port(&mut self, _: &str) -> Result<String, String> {
            Err("unasked".to_owned())
        }

        fn cards(&mut self, _: &str) -> Result<Vec<(String, u32)>, String> {
            Err("unasked".to_owned())
        }

        fn refused(&mut self, _: u32) -> Result<Option<String>, String> {
            Err("unasked".to_owned())
        }

        fn tried(&mut self, _: &[u8], _: u32) -> Result<Vec<BTreeSet<[u8; 12]>>, String> {
            Err("unasked".to_owned())
        }

        fn shown(&mut self, _: &str) -> Result<String, String> {
            Err("unasked".to_owned())
        }

        fn verdicts(
            &mut self,
            known: &[[u8; 6]],
            _: bool,
            frames: &mut dyn Iterator<Item = (Vec<u8>, u32)>,
        ) -> Result<Ran, String> {
            if self.refused {
                return Err("refused".to_owned());
            }
            let borrowing = if known.is_empty() {
                Borrowing::Address
            } else {
                Borrowing::Whole
            };
            let mut zero = None;
            let offsets: Vec<Duration> = frames
                .map(|_| {
                    let now = self.clock.now();
                    now.saturating_duration_since(*zero.get_or_insert(now))
                })
                .collect();
            let mut verdicts = counted(limit(borrowing.budget()), &offsets);
            verdicts.truncate(self.given.unwrap_or(verdicts.len()));
            if let Some((index, verdict)) = self.altered {
                verdicts[index] = verdict;
            }
            Ok(Ran {
                verdicts: verdicts
                    .into_iter()
                    .map(|verdict| (verdict, Duration::ZERO))
                    .collect(),
                ..Ran::default()
            })
        }

        fn stopped(&mut self, _: &[u8]) -> Result<Stopped, String> {
            Err("unasked".to_owned())
        }
    }

    #[test]
    fn each_owner_is_let_through_one_interval_after_the_flood_and_again_one_more_after() {
        let clock = steady();
        let mut kernel = Budgeted {
            clock: &clock,
            given: None,
            altered: None,
            refused: false,
        };
        assert_eq!(
            measured(&mut kernel, &clock),
            Ok(
                "a newcomer whose address a flood borrowed was let through again 2000 ms after \
                 it and a second time 4000 ms after, the budget's interval 2000 ms; a client \
                 with a lease whose address and hardware a flood borrowed was let through again \
                 1000 ms after it and a second time 2000 ms after, the budget's interval 1000 ms"
                    .to_owned()
            )
        );
        // The owner asked ten times a second, the clock paused to each:
        // 45 times, then 25.
        let started = clock.moved.now();
        assert!(measured(&mut kernel, &clock).is_ok());
        assert_eq!(
            clock.moved.now().saturating_duration_since(started),
            ASKED_EVERY * (45 + 25)
        );
        // The kernel's stand-ins answer nothing else.
        assert!(kernel.tag().is_err() && kernel.digest().is_err());
        assert!(kernel.port("lan").is_err() && kernel.cards("lan").is_err());
        assert!(kernel.tried(&[], 1).is_err() && kernel.shown("lan").is_err());
        assert!(kernel.stopped(&[]).is_err());
    }

    #[test]
    fn a_stalled_kernel_s_verdicts_or_verdicts_missing_or_refused_say_so() {
        // The kernel stopped an interval as it asked for the flood's
        // second frame -- the clock's fourth reading: the first may have
        // run at once or as late as the rest. The fifth was let through,
        // which it is only where the first ran at once; the owner's asking
        // counted from the flood's end, its two turns come one interval and
        // two after it, and a turn refused is said.
        let stalled = || Stalling {
            stalled: 4,
            stall: newcomers().1,
            ..steady()
        };
        for (altered, said) in [
            (
                None,
                Ok(
                    "a newcomer whose address a flood borrowed was let through again 2000 ms \
                    after it and a second time 4000 ms after, the budget's interval 2000 ms; a \
                    client with a lease whose address and hardware a flood borrowed was let \
                    through again 1000 ms after it and a second time 2000 ms after, the \
                    budget's interval 1000 ms",
                ),
            ),
            (
                Some((4 + 40, DROP)),
                Err(
                    "a newcomer whose address a flood borrowed: frame 45 dropped 6000 ms after \
                     the first, where the budget lets it through",
                ),
            ),
        ] {
            let clock = stalled();
            let mut kernel = Budgeted {
                clock: &clock,
                given: None,
                altered,
                refused: false,
            };
            assert_eq!(
                measured(&mut kernel, &clock),
                said.map(str::to_owned).map_err(str::to_owned)
            );
        }
        let clock = steady();
        let mut kernel = Budgeted {
            clock: &clock,
            given: Some(3),
            altered: None,
            refused: false,
        };
        assert_eq!(
            measured(&mut kernel, &clock),
            Err(
                "a newcomer whose address a flood borrowed: the kernel gave 3 verdicts for 50 \
                 frames"
                    .to_owned()
            )
        );
        kernel.given = None;
        kernel.refused = true;
        assert_eq!(
            measured(&mut kernel, &clock),
            Err("a newcomer whose address a flood borrowed: not asked: refused".to_owned())
        );
        // A verdict the budget does not give is said with whose it is.
        kernel.refused = false;
        kernel.altered = Some((4, PASS));
        assert_eq!(
            measured(&mut kernel, &clock),
            Err(
                "a newcomer whose address a flood borrowed: frame 5 passed 0 ms after the first, \
                 where the budget lets one more through no sooner than 2000 ms after it"
                    .to_owned()
            )
        );
    }
}
