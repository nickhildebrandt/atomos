// SPDX-License-Identifier: Apache-2.0

//! A project's machines tested beside each other (rule 3.3, roadmap M0.146,
//! REQ-TEST-852, REQ-TEST-853): how many at once, which first, and the
//! tests run so.
//!
//! Each machine's test is a world of its own -- the machine, the project's
//! other machines booted beside it, the prober -- in a run directory of its
//! own, with its own sockets, switches, disks, firmware and keys: nothing of
//! one is another's. So the tests can run at once, and their number is
//! bounded only by what the host carries:
//!
//! - **What a test needs** is the memory and the processors of every
//!   machine it boots at once ([`Need`]): each as its QEMU is told, the
//!   memory with what QEMU itself takes beside the guest's
//!   ([`HYPERVISOR`]). The breaking run and a disturbance's restart boot
//!   the same machines again, one boot after another, never beside them.
//! - **What the host has** is measured once, at the start ([`Room`]): the
//!   memory free -- the kernel's estimate of what programs can be given
//!   without swapping, or the process's control group's room where that is
//!   less -- and the processors idle over a window of [`WINDOW`], of those
//!   this process may run on ([`atomos_hardware::free`], the one reader of
//!   each). A processor another program keeps busy is no room: two tests
//!   at once on a host busy with other work share its busy processors, and
//!   each takes longer, its claims bounded by time with less of them
//!   (measurement 0426). Where how busy they are cannot be read, the tests
//!   run one at a time.
//! - **How many at once** ([`planned`]): the most such that *any* so many
//!   of the tests fit together, the largest needs added up -- so that no
//!   order the tests end in can overcommit the host -- and never more than
//!   a person asks for (`--parallel`), who can lower it and need not raise
//!   it. At least one, as before: a test that needs more than is free runs
//!   alone, as it always did.
//! - **Which first**: the longest, by the claims it asks, each as often as
//!   it is asked -- once, twice again for each disturbance, while degraded
//!   and once clear, and once more where it is broken -- so that the longest does
//!   not start last and end alone. Ties go by the project's order. Each
//!   next test starts as one ends.
//!
//! What runs at once never changes what is found: each test asks the same
//! claims of the same machines whichever runs beside it, its record is its
//! machine's, and a test that fails stops none of the others. The plan is
//! said before the first boot ([`Plan::said`]): which tests run beside
//! which, and why no more.

use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context as _, Error};
use atomos_output::Output;

/// What QEMU takes of the host's memory beside the guest's own, for each
/// machine, with the TPM it runs beside it: its code, the firmware's flash
/// and variables, its devices' rings and the page tables of the guest's
/// memory. Measured with a project's machines booted (measurement 0426):
/// 34 to 42 MiB resident beyond the guest's memory, which the guest
/// touches whole, and 8 MiB its TPM's -- rounded up.
pub(super) const HYPERVISOR: u64 = 64 << 20;

/// The window the processors' idle share is measured over, once before
/// the first boot: two seconds, two hundred ticks of each processor at the
/// kernel's hundred a second -- a tenth of a second's burst of another
/// program moves it by a twentieth -- and nothing beside the tests'
/// twenty minutes and more.
pub(super) const WINDOW: Duration = Duration::from_secs(2);

/// What one test needs of the host at once: the memory and the processors
/// of every machine it boots beside the others, and how long it is, in
/// claims asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Need {
    /// Bytes: each machine's memory and [`HYPERVISOR`].
    pub(super) memory: u64,
    /// The processors QEMU is told, added up.
    pub(super) processors: u64,
    /// The claims it asks, each counted as often as it is asked.
    pub(super) asks: u64,
}

impl Need {
    /// A test that boots machines of `machines` -- each its memory in
    /// mebibytes and its processors -- and asks `claims` claims in each of
    /// `rounds` rounds.
    pub(super) fn of(
        machines: impl IntoIterator<Item = (u64, u32)>,
        claims: u64,
        rounds: u64,
    ) -> Self {
        machines.into_iter().fold(
            Self {
                memory: 0,
                processors: 0,
                asks: claims.saturating_mul(rounds),
            },
            |need, (mebibytes, processors)| Self {
                memory: need
                    .memory
                    .saturating_add(mebibytes.saturating_mul(1 << 20))
                    .saturating_add(HYPERVISOR),
                processors: need.processors.saturating_add(u64::from(processors)),
                ..need
            },
        )
    }
}

/// What the host has for the tests, measured once at their start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct Room {
    /// The memory free, in bytes.
    pub(super) memory: u64,
    /// The processors idle, of those this process may run on; none where
    /// how busy they are could not be read.
    pub(super) processors: Option<u64>,
    /// The processors this process may run on.
    pub(super) there: u64,
}

impl Room {
    /// What this machine has free now: its processors' idle share measured
    /// over [`WINDOW`].
    ///
    /// # Errors
    ///
    /// Where the kernel's files of its memory cannot be read.
    pub(super) fn here() -> Result<Self, Error> {
        Self::under(Path::new("/"), || {
            #[expect(
                clippy::disallowed_methods,
                reason = "the window the processors' idle share is measured over: the kernel \
                          counts their time and says by no event that they stay idle, so the \
                          measurement's own span is waited, once before the first boot"
            )]
            std::thread::sleep(WINDOW);
        })
    }

    /// What the machine whose kernel's files are under `root` has free,
    /// its processors' ticks read before and after `window` is waited, of
    /// the processors this process may run on.
    fn under(root: &Path, window: impl FnOnce()) -> Result<Self, Error> {
        let memory = atomos_hardware::free::memory(root)
            .context("reading the memory this machine has free, which the tests are sized by")?;
        let there = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
        let there = u64::try_from(there).unwrap_or(u64::MAX);
        // Unread, the tests run one at a time, which the plan says.
        let idle = atomos_hardware::free::idle_over(root, window)
            .ok()
            .flatten();
        Ok(Self {
            memory,
            processors: idle.map(|idle| idle.min(there)),
            there,
        })
    }
}

/// What keeps one more test from running at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Bound {
    /// Nothing: every test runs at once.
    Every,
    /// So many at once could need this many bytes, more than is free.
    Memory(u64),
    /// So many at once could need this many processors, more than are
    /// idle.
    Processors(u64),
    /// How busy the processors are could not be read: one at a time.
    Unread,
    /// The person asked for no more (`--parallel`).
    Asked,
}

/// How a project's machines' tests are run: in which order each starts,
/// how many at once, and what keeps it from more.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Plan {
    /// The tests, by their index, in the order they start: the longest
    /// first.
    pub(super) order: Vec<usize>,
    /// How many run at once.
    pub(super) width: NonZeroUsize,
    /// What keeps it from one more.
    pub(super) bound: Bound,
}

/// What the test of the image that carries `carried` needs of the host
/// at once, with `neighbours` booted beside it, as `asked`: the image in
/// its memory, every neighbour in its own and the prober in its, where the
/// image has wires; and its claims asked once, twice again for each
/// disturbance -- while degraded and once clear -- and once more where
/// the breaking run asks them.
///
/// # Errors
///
/// A line of its networks file, or of a neighbour's, that is no network
/// ([`super::Carried::world_beside`]).
pub(super) fn needed(
    carried: &super::Carried,
    neighbours: &[super::Neighbour],
    asked: &super::Asked<'_>,
) -> Result<Need, Error> {
    let image = (
        asked.memory.unwrap_or(carried.memory).get(),
        carried.processors.get(),
    );
    let prober = (!carried.wires.is_empty()).then_some((super::PROBER_MEMORY.get(), 1));
    let beside = neighbours.iter().map(|neighbour| {
        (
            neighbour.carried.memory.get(),
            neighbour.carried.processors.get(),
        )
    });
    let disturbances =
        super::disturbing::Disturbance::chosen(asked.left_out, carried.world_beside(neighbours)?);
    let count = |count: usize| u64::try_from(count).unwrap_or(u64::MAX);
    let breaking = u64::from(asked.breaking() && !carried.fitted);
    let rounds = 1 + 2 * count(disturbances.len()) + breaking;
    Ok(Need::of(
        std::iter::once(image).chain(prober).chain(beside),
        count(carried.claims.lines().count()),
        rounds,
    ))
}

/// The plan for tests that need `needs`, on a host with `room`, a person
/// having asked for at most `asked` at once.
pub(super) fn planned(needs: &[Need], room: Room, asked: Option<NonZeroUsize>) -> Plan {
    let mut order: Vec<usize> = (0..needs.len()).collect();
    order.sort_by_key(|&index| (std::cmp::Reverse(needs[index].asks), index));
    // The largest needs first: what any so many of the tests could need
    // together is the sum of the largest so many.
    let largest = |of: fn(&Need) -> u64| {
        let mut each: Vec<u64> = needs.iter().map(of).collect();
        each.sort_unstable_by(|one, other| other.cmp(one));
        each
    };
    let memory = largest(|need| need.memory);
    let processors = largest(|need| need.processors);
    let together = |each: &[u64], count: usize| {
        each[..count]
            .iter()
            .fold(0_u64, |sum, one| sum.saturating_add(*one))
    };
    let mut width = NonZeroUsize::MIN;
    let mut bound = Bound::Every;
    while width.get() < needs.len() {
        let more = width.saturating_add(1).get();
        let (memory, processors) = (together(&memory, more), together(&processors, more));
        if memory > room.memory {
            bound = Bound::Memory(memory);
            break;
        }
        let Some(idle) = room.processors else {
            bound = Bound::Unread;
            break;
        };
        if processors > idle {
            bound = Bound::Processors(processors);
            break;
        }
        width = width.saturating_add(1);
    }
    // A person's number that keeps any test from starting at once is said
    // as theirs, where the host would carry no more either: what they
    // asked holds whatever the host has.
    if let Some(asked) = asked.filter(|asked| *asked <= width && asked.get() < needs.len()) {
        width = asked;
        bound = Bound::Asked;
    }
    Plan {
        order,
        width,
        bound,
    }
}

impl Plan {
    /// The plan in a sentence, the tests called `names` and needing
    /// `needs`, on a host with `room`: which start at once and which as one
    /// ends, and why no more run at once.
    pub(super) fn said(&self, names: &[&str], needs: &[Need], room: Room) -> String {
        let width = self.width.get();
        let listed = |indices: &[usize]| {
            let mut names: Vec<&str> = indices.iter().map(|&index| names[index]).collect();
            let last = names.pop().unwrap_or_default();
            if names.is_empty() {
                last.to_owned()
            } else {
                format!("{} and {last}", names.join(", "))
            }
        };
        let (first, rest) = self.order.split_at(width.min(self.order.len()));
        let how = if rest.is_empty() {
            format!("all at once, the longest first: {}", listed(first))
        } else if width == 1 {
            let each: Vec<&str> = self.order.iter().map(|&index| names[index]).collect();
            format!("one at a time, the longest first: {}", each.join(", then "))
        } else {
            format!(
                "{width} at once, the longest first: {}, then {} as one ends",
                listed(first),
                listed(rest)
            )
        };
        let all: u64 = first.iter().map(|&index| needs[index].memory).sum();
        let processors: u64 = first.iter().map(|&index| needs[index].processors).sum();
        let why = match self.bound {
            Bound::Every => format!(
                "they need {} of the {} free and {processors} of the {} processors idle",
                atomos_output::size(all),
                atomos_output::size(room.memory),
                room.processors.unwrap_or_default()
            ),
            Bound::Memory(more) => format!(
                "{} at once could need {}, and {} is free",
                width + 1,
                atomos_output::size(more),
                atomos_output::size(room.memory)
            ),
            Bound::Processors(more) => format!(
                "{} at once could need {more} processors, and {} of the {} are idle",
                width + 1,
                room.processors.unwrap_or_default(),
                room.there
            ),
            Bound::Unread => "how busy this machine's processors are could not be read".to_owned(),
            Bound::Asked => format!("--parallel {width} asks for no more"),
        };
        format!("The machines' tests run {how} -- {why}")
    }
}

/// Each of `tests` -- a name, what `test` tests, and what it needs --
/// tested by `test`, at most `parallel` at once, as [`planned`] plans them
/// on what this machine has free ([`Room::here`]), which is measured only
/// where there is more than one: the plan said first, each failure said as
/// it comes, and each tested whether another failed or not.
///
/// # Errors
///
/// What kept this machine's free memory from being read; the first
/// failure in the order of `tests`, whatever order they ended in.
pub(super) fn tested<T: Sync>(
    tests: &[(&str, T, Need)],
    (parallel, room): (Option<NonZeroUsize>, impl FnOnce() -> Result<Room, Error>),
    output: &Output,
    test: impl Fn(&T) -> Result<(), Error> + Sync,
) -> Result<(), Error> {
    let together = tests.len() > 1;
    let room = if together { room()? } else { Room::default() };
    let needs: Vec<Need> = tests.iter().map(|(.., need)| *need).collect();
    let plan = planned(&needs, room, parallel);
    if together {
        let names: Vec<&str> = tests.iter().map(|(name, ..)| *name).collect();
        output.note(&plan.said(&names, &needs, room));
    }
    let came = run(&plan, |index| {
        let (name, under, _) = &tests[index];
        let tested = test(under);
        if let Err(error) = &tested {
            output.note(&format!("{name}: {}", atomos_error::said(error.as_ref())));
        }
        tested
    });
    // The first failure in their order, as collecting the results stops there.
    came.into_iter().collect()
}

/// `work` done for each test of `plan`, by its index: as many at once as
/// it says, each next one in its order as one ends. What each came to, by
/// its index -- whatever order they ended in.
pub(super) fn run<T: Send>(plan: &Plan, work: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let next = AtomicUsize::new(0);
    let done: Mutex<Vec<Option<T>>> = Mutex::new(plan.order.iter().map(|_| None).collect());
    std::thread::scope(|scope| {
        for _ in 0..plan.width.get() {
            scope.spawn(|| {
                // Ordering: Relaxed -- each turn is taken once, by the read-modify-write
                // alone; what a test came to is handed back through the mutex.
                while let Some(&index) = plan.order.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let came = work(index);
                    done.lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)[index] = Some(came);
                }
            });
        }
    });
    done.into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .into_iter()
        .flatten()
        .collect()
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Condvar, Mutex};

    use proptest::prelude::*;

    use super::{Bound, HYPERVISOR, Need, Plan, Room, planned, run};

    const GIB: u64 = 1 << 30;

    fn need(memory: u64, processors: u64, asks: u64) -> Need {
        Need {
            memory,
            processors,
            asks,
        }
    }

    fn at_most(count: usize) -> Option<NonZeroUsize> {
        NonZeroUsize::new(count)
    }

    /// Verifies: REQ-TEST-852. Technique: partition. Oracle: specification.
    #[test]
    fn a_test_needs_every_machine_it_boots_at_once_and_what_qemu_takes_beside_each() {
        // The router of 3.5 GiB and a processor, the desk of 4 and two, the
        // prober of 1.5 and one.
        let need = Need::of([(3584, 1), (4096, 2), (1536, 1)], 40, 11);
        assert_eq!(need.memory, 9 * GIB + 3 * HYPERVISOR);
        assert_eq!(need.processors, 4);
        assert_eq!(need.asks, 440);
    }

    /// Verifies: REQ-TEST-852. Technique: decision-table. Oracle: specification.
    #[test]
    fn as_many_run_at_once_as_any_so_many_fit_and_never_more_than_asked() {
        let needs = [
            need(10 * GIB, 4, 300),
            need(6 * GIB, 2, 900),
            need(4 * GIB, 2, 100),
        ];
        let roomy = Room {
            memory: 64 * GIB,
            processors: Some(64),
            there: 64,
        };
        // Every one at once, the longest first.
        assert_eq!(
            planned(&needs, roomy, None),
            Plan {
                order: vec![1, 0, 2],
                width: NonZeroUsize::new(3).expect("three"),
                bound: Bound::Every,
            }
        );
        // The memory: the two largest need 16 GiB, the three 20, 18 free.
        let plan = planned(
            &needs,
            Room {
                memory: 18 * GIB,
                processors: Some(64),
                there: 64,
            },
            None,
        );
        assert_eq!((plan.width.get(), plan.bound), (2, Bound::Memory(20 * GIB)));
        // Two of the smallest would fit in 10 GiB; the two largest would
        // not, and any two may run at once.
        let plan = planned(
            &needs,
            Room {
                memory: 15 * GIB,
                processors: Some(64),
                there: 64,
            },
            None,
        );
        assert_eq!((plan.width.get(), plan.bound), (1, Bound::Memory(16 * GIB)));
        // The processors: 4 and 2 are 6, 7 idle, all three need 8.
        let plan = planned(
            &needs,
            Room {
                memory: 64 * GIB,
                processors: Some(7),
                there: 64,
            },
            None,
        );
        assert_eq!((plan.width.get(), plan.bound), (2, Bound::Processors(8)));
        // Exactly what two need, and a byte or a processor less.
        let exactly = |memory, processors| {
            let plan = planned(
                &needs,
                Room {
                    memory,
                    processors: Some(processors),
                    there: 64,
                },
                None,
            );
            (plan.width.get(), plan.bound)
        };
        assert_eq!(exactly(16 * GIB, 64), (2, Bound::Memory(20 * GIB)));
        assert_eq!(exactly(16 * GIB - 1, 64), (1, Bound::Memory(16 * GIB)));
        assert_eq!(exactly(64 * GIB, 6), (2, Bound::Processors(8)));
        assert_eq!(exactly(64 * GIB, 5), (1, Bound::Processors(6)));
        // A person's lower number holds; a higher one changes nothing.
        let plan = planned(&needs, roomy, at_most(1));
        assert_eq!((plan.width.get(), plan.bound), (1, Bound::Asked));
        let plan = planned(&needs, roomy, at_most(9));
        assert_eq!((plan.width.get(), plan.bound), (3, Bound::Every));
        // At least one, where none fits: as a test always ran.
        let plan = planned(
            &needs,
            Room {
                memory: GIB,
                processors: Some(1),
                there: 64,
            },
            None,
        );
        assert_eq!((plan.width.get(), plan.bound), (1, Bound::Memory(16 * GIB)));
        // As many asks: the project's order.
        let plan = planned(&[need(GIB, 1, 5), need(GIB, 1, 5)], roomy, None);
        assert_eq!(plan.order, [0, 1]);
    }

    /// Verifies: REQ-TEST-852. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_person_s_number_that_lowers_the_count_is_said_as_theirs() {
        let needs = [
            need(10 * GIB, 4, 300),
            need(6 * GIB, 2, 900),
            need(4 * GIB, 2, 100),
        ];
        let room = |memory| Room {
            memory,
            processors: Some(64),
            there: 64,
        };
        // The host carries two, and so many are asked: the person's word.
        let plan = planned(&needs, room(18 * GIB), at_most(2));
        assert_eq!((plan.width.get(), plan.bound), (2, Bound::Asked));
        // The host carries one, and one is asked: the person's word too.
        let plan = planned(&needs, room(GIB), at_most(1));
        assert_eq!((plan.width.get(), plan.bound), (1, Bound::Asked));
        // As many as there are tests, or more, lowers nothing: the host's.
        let plan = planned(&needs, room(64 * GIB), at_most(3));
        assert_eq!((plan.width.get(), plan.bound), (3, Bound::Every));
        let plan = planned(&needs, room(18 * GIB), at_most(3));
        assert_eq!((plan.width.get(), plan.bound), (2, Bound::Memory(20 * GIB)));
    }

    /// Verifies: REQ-TEST-852. Technique: decision-table. Oracle: specification.
    #[test]
    fn where_how_busy_the_processors_are_is_unread_the_tests_run_one_at_a_time() {
        let needs = [
            need(10 * GIB, 4, 300),
            need(6 * GIB, 2, 900),
            need(4 * GIB, 2, 100),
        ];
        let unread = Room {
            memory: 64 * GIB,
            processors: None,
            there: 64,
        };
        // One at a time, whatever the memory, and whatever a person asks
        // that lowers nothing; a person's one is said as theirs.
        for asked in [None, at_most(3)] {
            let plan = planned(&needs, unread, asked);
            assert_eq!(
                (plan.width.get(), plan.bound),
                (1, Bound::Unread),
                "{asked:?}"
            );
        }
        let plan = planned(&needs, unread, at_most(1));
        assert_eq!((plan.width.get(), plan.bound), (1, Bound::Asked));
        // The memory said first where both bound.
        let plan = planned(
            &needs,
            Room {
                memory: GIB,
                ..unread
            },
            None,
        );
        assert_eq!((plan.width.get(), plan.bound), (1, Bound::Memory(16 * GIB)));
        // One test alone needs no processors' word.
        let plan = planned(&needs[..1], unread, None);
        assert_eq!((plan.width.get(), plan.bound), (1, Bound::Every));
    }

    /// Verifies: REQ-TEST-852. Technique: partition. Oracle: specification.
    #[test]
    fn the_plan_says_which_run_beside_which_and_why_no_more() {
        let names = ["router", "desk", "kiosk"];
        let needs = [
            need(10 * GIB, 4, 900),
            need(6 * GIB, 2, 300),
            need(4 * GIB, 2, 100),
        ];
        let room = |memory, processors| Room {
            memory,
            processors: Some(processors),
            there: 64,
        };
        let said = |memory, processors, asked| {
            planned(&needs, room(memory, processors), asked).said(
                &names,
                &needs,
                room(memory, processors),
            )
        };
        assert_eq!(
            said(64 * GIB, 64, None),
            "The machines' tests run all at once, the longest first: router, desk and kiosk -- they \
             need 20.0 GiB of the 64.0 GiB free and 8 of the 64 processors idle"
        );
        assert_eq!(
            said(18 * GIB, 64, None),
            "The machines' tests run 2 at once, the longest first: router and desk, then kiosk as \
             one ends -- 3 at once could need 20.0 GiB, and 18.0 GiB is free"
        );
        assert_eq!(
            said(64 * GIB, 7, None),
            "The machines' tests run 2 at once, the longest first: router and desk, then kiosk as \
             one ends -- 3 at once could need 8 processors, and 7 of the 64 are idle"
        );
        assert_eq!(
            said(64 * GIB, 64, super::NonZeroUsize::new(1)),
            "The machines' tests run one at a time, the longest first: router, then desk, then \
             kiosk -- --parallel 1 asks for no more"
        );
        let unread = Room {
            memory: 64 * GIB,
            processors: None,
            there: 64,
        };
        assert_eq!(
            planned(&needs, unread, None).said(&names, &needs, unread),
            "The machines' tests run one at a time, the longest first: router, then desk, then \
             kiosk -- how busy this machine's processors are could not be read"
        );
    }

    /// Verifies: REQ-TEST-853. Technique: metamorphic. Oracle: relation.
    #[test]
    fn what_each_test_comes_to_is_the_same_at_any_width_and_in_its_own_place() {
        let needs: Vec<Need> = (0..7_u64).map(|index| need(GIB, 1, index % 3)).collect();
        let room = Room {
            memory: 64 * GIB,
            processors: Some(64),
            there: 64,
        };
        let alone = run(&planned(&needs, room, at_most(1)), |index| index * 10);
        for width in 1..=8 {
            let plan = planned(&needs, room, at_most(width));
            let came = run(&plan, |index| index * 10);
            assert_eq!(came, alone, "{width} at once");
        }
        assert_eq!(alone, [0, 10, 20, 30, 40, 50, 60]);
    }

    /// Verifies: REQ-TEST-852, REQ-TEST-853. Technique: scenario. Oracle: observation.
    #[test]
    fn never_more_run_at_once_than_the_plan_says_and_one_failing_stops_none() {
        let needs: Vec<Need> = (0..6_u64).map(|rounds| need(GIB, 1, rounds)).collect();
        let room = Room {
            memory: 64 * GIB,
            processors: Some(64),
            there: 64,
        };
        for width in 1..=6 {
            let plan = planned(&needs, room, at_most(width));
            let running = AtomicUsize::new(0);
            let most = AtomicUsize::new(0);
            let started = (Mutex::new(Vec::new()), Condvar::new());
            let came = run(&plan, |index| {
                // Ordering: SeqCst -- a count of the tests under way, read back by this
                // test alone; the simplest order suffices.
                let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                most.fetch_max(now, Ordering::SeqCst);
                let (begun, more) = &started;
                let mut begun = begun.lock().expect("not poisoned");
                begun.push(index);
                more.notify_all();
                // Held until as many have started as may run at once: so
                // that each width is reached, not only allowed -- within
                // the patience of an answer from a thread.
                let (begun, waited) = more
                    .wait_timeout_while(
                        begun,
                        atomos_testkit::timeout::Timeout::Answer.duration(),
                        |begun| begun.len() < width,
                    )
                    .expect("not poisoned");
                assert!(!waited.timed_out(), "{} of {width} started", begun.len());
                drop(begun);
                running.fetch_sub(1, Ordering::SeqCst);
                if index == 2 {
                    Err(format!("test {index} failed"))
                } else {
                    Ok(index)
                }
            });
            assert_eq!(most.load(Ordering::SeqCst), width, "{width} at once");
            assert_eq!(
                came,
                [
                    Ok(0),
                    Ok(1),
                    Err("test 2 failed".to_owned()),
                    Ok(3),
                    Ok(4),
                    Ok(5)
                ]
            );
            // The first to start are the longest.
            let started = started.0.into_inner().expect("not poisoned");
            let mut first = started[..width].to_vec();
            first.sort_unstable();
            let mut longest = plan.order[..width].to_vec();
            longest.sort_unstable();
            assert_eq!(first, longest, "{width} at once");
        }
    }

    /// Verifies: REQ-TEST-853. Technique: scenario. Oracle: specification.
    #[test]
    fn every_test_is_tested_and_the_first_failure_in_the_project_s_order_is_the_command_s() {
        let output = atomos_output::Output::new(false);
        // The router fails, and so does the kiosk; the router's, first in
        // the project's order, is the command's, whichever ended first.
        let tests = [
            ("router", 0_usize, need(GIB, 1, 1)),
            ("desk", 1, need(GIB, 1, 3)),
            ("kiosk", 2, need(GIB, 1, 2)),
        ];
        let tested = Mutex::new(Vec::new());
        let ended = super::tested(&tests, (None, Room::here), &output, |&index| {
            tested.lock().expect("not poisoned").push(index);
            match index {
                1 => Ok(()),
                _ => Err(anyhow::anyhow!("test {index} failed")),
            }
        });
        assert_eq!(
            ended.map_err(|error| error.to_string()),
            Err("test 0 failed".to_owned())
        );
        let mut tested = tested.into_inner().expect("not poisoned");
        tested.sort_unstable();
        assert_eq!(
            tested,
            [0, 1, 2],
            "each tested whether another failed or not"
        );
        // One alone, the machine's memory not asked for.
        let unread = || Err(anyhow::anyhow!("no memory said"));
        let alone = super::tested(&tests[1..2], (None, unread), &output, |_| Ok(()));
        assert!(alone.is_ok());
        // Several, where it cannot be said: none tested.
        let refused = super::tested(&tests, (None, unread), &output, |_| {
            Err(anyhow::anyhow!("tested"))
        });
        assert_eq!(
            refused.map_err(|error| error.to_string()),
            Err("no memory said".to_owned())
        );
    }

    /// Verifies: REQ-TEST-852. Technique: partition. Oracle: observation.
    #[test]
    fn the_room_is_what_this_machine_has_free_and_the_processors_idle_it_runs_on() {
        let room = Room::here().expect("this machine's memory read");
        let total = atomos_syscall::system::total_memory().expect("this machine's memory");
        assert!(room.memory <= total, "{room:?} of {total}");
        let there = u64::try_from(std::thread::available_parallelism().expect("known").get())
            .expect("fits");
        assert_eq!(room.there, there);
        // Read over the window: this machine's /proc/stat says it.
        let idle = room.processors.expect("how busy the processors are, read");
        assert!(idle <= there, "{room:?}");
        // A machine whose memory the kernel's files do not say.
        let nothing = tempfile::tempdir().expect("a directory of the test's own");
        let unread = Room::under(nothing.path(), || ()).expect_err("no /proc/meminfo");
        assert_eq!(
            unread.to_string(),
            "reading the memory this machine has free, which the tests are sized by"
        );
    }

    /// Verifies: REQ-TEST-852. Technique: scenario. Oracle: specification.
    #[test]
    fn the_processors_are_counted_as_they_are_idle_across_the_window() {
        let machine = tempfile::tempdir().expect("a directory of the test's own");
        let proc = machine.path().join("proc");
        std::fs::create_dir_all(&proc).expect("made");
        std::fs::write(proc.join("meminfo"), "MemAvailable: 67108864 kB\n").expect("written");
        let there = u64::try_from(std::thread::available_parallelism().expect("known").get())
            .expect("fits");
        // Two processors, over the window a quarter of their time busy:
        // one and a half idle, one counted -- never more than this process
        // may run on.
        let stat = proc.join("stat");
        std::fs::write(&stat, "cpu  100 0 0 300 0 0 0 0\ncpu0 1\ncpu1 1\n").expect("written");
        let window = || {
            std::fs::write(&stat, "cpu  200 0 0 600 0 0 0 0\ncpu0 1\ncpu1 1\n").expect("written");
        };
        let room = Room::under(machine.path(), window).expect("read");
        assert_eq!(
            room,
            Room {
                memory: 64 * GIB,
                processors: Some(1.min(there)),
                there,
            }
        );
        // The same reading at both ends, and none at all: unread, so one
        // at a time.
        let still = Room::under(machine.path(), || ()).expect("read");
        assert_eq!(still.processors, None);
        std::fs::remove_file(&stat).expect("removed");
        let gone = Room::under(machine.path(), || ()).expect("its memory read");
        assert_eq!(gone.processors, None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-TEST-852. Technique: property. Oracle: relation.
        ///
        /// Whatever the needs, the room and the number asked: at least
        /// one at once and no more than there are tests or than asked;
        /// any so many of the tests fit beside each other where more than
        /// one runs; one more would not fit, unless every test runs or the
        /// person asked for no more; and the order is every test once, the
        /// longest first.
        #[test]
        fn any_tests_that_run_at_once_fit(
            needs in prop::collection::vec((0..64 * GIB, 0..64_u64, 0..2000_u64), 1..9),
            memory in 0..256 * GIB,
            processors in prop::option::of(1..128_u64),
            asked in 0..10_usize,
        ) {
            let needs: Vec<Need> = needs
                .into_iter()
                .map(|(memory, processors, rounds)| need(memory, processors, rounds))
                .collect();
            let room = Room { memory, processors, there: 128 };
            let plan = planned(&needs, room, at_most(asked));
            let width = plan.width.get();
            prop_assert!(width <= needs.len());
            prop_assert!(asked == 0 || width <= asked);
            let mut by_memory: Vec<u64> = needs.iter().map(|need| need.memory).collect();
            by_memory.sort_unstable_by(|one, other| other.cmp(one));
            let mut by_processors: Vec<u64> = needs.iter().map(|need| need.processors).collect();
            by_processors.sort_unstable_by(|one, other| other.cmp(one));
            if width > 1 {
                prop_assert!(by_memory[..width].iter().sum::<u64>() <= memory);
                let together: u64 = by_processors[..width].iter().sum();
                let fit = processors.is_some_and(|idle| together <= idle);
                prop_assert!(fit, "{} processors", together);
            }
            match plan.bound {
                Bound::Every => prop_assert_eq!(width, needs.len()),
                Bound::Asked => {
                    prop_assert_eq!(width, asked);
                    prop_assert!(asked < needs.len());
                }
                Bound::Memory(more) => {
                    prop_assert_eq!(more, by_memory[..=width].iter().sum::<u64>());
                    prop_assert!(more > memory);
                }
                Bound::Processors(more) => {
                    prop_assert_eq!(more, by_processors[..=width].iter().sum::<u64>());
                    prop_assert!(processors.is_some_and(|idle| more > idle));
                }
                Bound::Unread => {
                    prop_assert_eq!(width, 1);
                    prop_assert!(processors.is_none() && needs.len() > 1);
                }
            }
            let mut every = plan.order.clone();
            every.sort_unstable();
            prop_assert_eq!(every, (0..needs.len()).collect::<Vec<_>>());
            let longest_first = plan.order.windows(2).all(|pair| {
                let (one, next) = (needs[pair[0]].asks, needs[pair[1]].asks);
                one > next || (one == next && pair[0] < pair[1])
            });
            prop_assert!(longest_first, "{:?}", plan.order);
        }
    }
}
