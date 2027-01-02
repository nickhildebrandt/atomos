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
//!   memory at what the machine is reserved at -- all it is given and what
//!   its QEMU and its TPM hold beside it, by the display it shows on
//!   (`atomos_qemu::reservation::needed`, measurement 0436), as its boot
//!   reserves it at a run's broker and the CI admits it: one figure of a
//!   machine's memory for `atomos test` and the CI. The breaking run and a
//!   disturbance's restart boot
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
//! - **What does not fit is refused** ([`refused`]): a test whose machines
//!   need more memory together than is free is not started -- a guest the
//!   host cannot give its memory is swapped or killed, and its claims fail
//!   for the host's want, not the machine's -- and says so before the first
//!   boot, with what it needs, what is free and `--memory`, which gives the
//!   machine under test less. The others are tested.
//! - **How many at once** ([`planned`]): the most such that *any* so many
//!   of the tests fit together, the largest needs added up -- so that no
//!   order the tests end in can overcommit the host -- and never more than
//!   a person asks for (`--parallel`), who can lower it and need not raise
//!   it. At least one: a test that fits alone runs alone.
//! - **Which first**: the longest, by the claims it asks, each as often as
//!   it is asked -- once, twice again for each disturbance, while degraded
//!   and once clear, and once more where it is broken -- so that the longest does
//!   not start last and end alone. Ties go by the project's order. Each
//!   next test starts as one ends.
//!
//! What runs at once never changes what is found: each test asks the same
//! claims of the same machines whichever runs beside it, its record is its
//! machine's, and a test that fails stops none of the others. The plan is
//! said before the first boot ([`Plan::said`]), of one test too: what it
//! needs of what is free, and of several which run beside which, and why no
//! more.

use std::num::{NonZeroU64, NonZeroUsize};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use atomos_error::{Context as _, Error};
use atomos_output::Output;
use atomos_qemu::machine::Display;
use atomos_qemu::reservation::needed;
use atomos_quantity_notation::{Memory, Notation, Rounding};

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
    /// Bytes: each machine at what it is reserved at
    /// (`atomos_qemu::reservation::needed`).
    pub(super) memory: u64,
    /// The processors QEMU is told, added up.
    pub(super) processors: u64,
    /// The claims it asks, each counted as often as it is asked.
    pub(super) asks: u64,
}

impl Need {
    /// A test that boots machines of `machines` -- each its memory in
    /// mebibytes, its processors and the display it shows on -- and asks
    /// `claims` claims in each of `rounds` rounds.
    pub(super) fn of(
        machines: impl IntoIterator<Item = (NonZeroU64, u32, Display)>,
        claims: u64,
        rounds: u64,
    ) -> Self {
        machines.into_iter().fold(
            Self {
                memory: 0,
                processors: 0,
                asks: claims.saturating_mul(rounds),
            },
            |need, (mebibytes, processors, display)| Self {
                memory: need
                    .memory
                    .saturating_add(needed(mebibytes, display).saturating_mul(1 << 20)),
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
    /// Whether a broker of the host's memory is named for the run
    /// (`atomos_qemu::reservation::BROKER`), which admits each test's
    /// machines as their memory comes free: a test waits there for what the
    /// tests beside it hold, rather than being refused for it.
    pub(super) brokered: bool,
}

impl Room {
    /// What this machine has free now: its processors' idle share measured
    /// over [`WINDOW`].
    ///
    /// # Errors
    ///
    /// Where the kernel's files of its memory cannot be read.
    pub(super) fn here() -> Result<Self, Error> {
        let window = || {
            #[expect(
                clippy::disallowed_methods,
                reason = "the window the processors' idle share is measured over: the kernel \
                          counts their time and says by no event that they stay idle, so the \
                          measurement's own span is waited, once before the first boot"
            )]
            std::thread::sleep(WINDOW);
        };
        Self::under(Path::new("/"), window, |name| std::env::var_os(name))
    }

    /// What the machine whose kernel's files are under `root` has free,
    /// its processors' ticks read before and after `window` is waited, of
    /// the processors this process may run on; brokered where `variable`
    /// names a broker of its memory, set and not empty.
    fn under(
        root: &Path,
        window: impl FnOnce(),
        variable: impl Fn(&str) -> Option<std::ffi::OsString>,
    ) -> Result<Self, Error> {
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
            brokered: atomos_qemu::reservation::brokered(variable),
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
        if let &[only] = self.order.as_slice() {
            let need = needs[only];
            let processors = match room.processors {
                Some(idle) => format!("{} of the {idle} processors idle", need.processors),
                None => format!(
                    "{} processors, and how busy this machine's are could not be read",
                    need.processors
                ),
            };
            return format!(
                "The test of {} needs {} of the {} free and {processors}",
                names[only],
                Memory(need.memory).written_rounded(Rounding::Up, &Notation::ENGLISH),
                Memory(room.memory).written_rounded(Rounding::Down, &Notation::ENGLISH)
            );
        }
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
                Memory(all).written_rounded(Rounding::Up, &Notation::ENGLISH),
                Memory(room.memory).written_rounded(Rounding::Down, &Notation::ENGLISH),
                room.processors.unwrap_or_default()
            ),
            Bound::Memory(more) => format!(
                "{} at once could need {}, and {} is free",
                width + 1,
                Memory(more).written_rounded(Rounding::Up, &Notation::ENGLISH),
                Memory(room.memory).written_rounded(Rounding::Down, &Notation::ENGLISH)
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

/// Why a test that needs `need` is not started on a host with `room`,
/// where its machines need more memory together than is free; none where
/// they fit, or where a broker admits them as the memory comes free
/// ([`Room::brokered`]) -- it refuses only what never fits.
pub(super) fn refused(need: Need, room: Room) -> Option<String> {
    (!room.brokered && need.memory > room.memory).then(|| {
        format!(
            "not tested: its machines need {} together, QEMU's own beside each, and {} is \
             free -- a machine given memory the host does not have is swapped or killed, and \
             its claims fail for that. Free memory -- or, where the machine under test's own \
             is what does not fit, give it less with --memory <MiB>",
            Memory(need.memory).written_rounded(Rounding::Up, &Notation::ENGLISH),
            Memory(room.memory).written_rounded(Rounding::Down, &Notation::ENGLISH)
        )
    })
}

/// Each of `tests` -- a name, what `test` tests, and what it needs --
/// tested by `test`, at most `parallel` at once, as [`planned`] plans them
/// on what this machine has free ([`Room::here`]): each that does not fit
/// refused and said first ([`refused`]), the plan of the rest said next,
/// each failure of several said as it comes, and each tested whether
/// another failed or not.
///
/// # Errors
///
/// What kept this machine's free memory from being read; the first
/// failure in the order of `tests`, a refusal among them, whatever order
/// they ended in.
pub(super) fn tested<T: Sync>(
    tests: &[(&str, T, Need)],
    (parallel, room): (Option<NonZeroUsize>, impl FnOnce() -> Result<Room, Error>),
    output: &Output,
    test: impl Fn(&T) -> Result<(), Error> + Sync,
) -> Result<(), Error> {
    let room = room()?;
    // Of several, each failure said as it comes; one alone's is the
    // command's, said once.
    let said = |name: &str, why: &str| {
        if tests.len() > 1 {
            output.note(&format!("{name}: {why}"));
        }
    };
    let mut ended: Vec<Option<Result<(), Error>>> = tests.iter().map(|_| None).collect();
    let mut fitting = Vec::with_capacity(tests.len());
    for (index, (name, _, need)) in tests.iter().enumerate() {
        match refused(*need, room) {
            Some(why) => {
                said(name, &why);
                ended[index] = Some(Err(Error::message(format!("{name}: {why}"))));
            }
            None => fitting.push(index),
        }
    }
    let needs: Vec<Need> = fitting.iter().map(|&index| tests[index].2).collect();
    let plan = planned(&needs, room, parallel);
    if !fitting.is_empty() {
        let names: Vec<&str> = fitting.iter().map(|&index| tests[index].0).collect();
        output.note(&plan.said(&names, &needs, room));
    }
    let came = run(&plan, |planned| {
        let (name, under, _) = &tests[fitting[planned]];
        let tested = test(under);
        if let Err(error) = &tested {
            said(name, &atomos_error::said(error.as_ref()));
        }
        tested
    });
    for (index, came) in fitting.into_iter().zip(came) {
        ended[index] = Some(came);
    }
    // The first failure in their order, as collecting the results stops there.
    ended.into_iter().flatten().collect()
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
    use std::num::{NonZeroU64, NonZeroUsize};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Condvar, Mutex};

    use atomos_qemu::machine::Display;
    use atomos_qemu::reservation::{OWN, OWN_SHOWN};
    use proptest::prelude::*;

    use super::{Bound, Need, Plan, Room, planned, run};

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

    /// Verifies: REQ-TEST-852. Technique: partition (a machine that shows
    /// on a screen, one that does not). Oracle: specification -- each
    /// machine at what its boot reserves it at
    /// (`atomos_qemu::reservation::needed`, measurement 0436).
    #[test]
    fn a_test_needs_every_machine_it_boots_at_once_and_what_qemu_takes_beside_each() {
        // The router of 3.5 GiB and a processor, the desk of 4 and two,
        // each on a screen, the prober of 1.5 and one, on none.
        let mebibytes = |count| NonZeroU64::new(count).expect("some");
        let need = Need::of(
            [
                (mebibytes(3584), 1, Display::OF_A_MACHINE),
                (mebibytes(4096), 2, Display::OF_A_MACHINE),
                (mebibytes(1536), 1, Display::None),
            ],
            40,
            11,
        );
        assert_eq!(need.memory, 9 * GIB + (3 * OWN + 2 * OWN_SHOWN) * (1 << 20));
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
            brokered: false,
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
                brokered: false,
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
                brokered: false,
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
                brokered: false,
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
                    brokered: false,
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
                brokered: false,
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
            brokered: false,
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
            brokered: false,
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
            brokered: false,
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
             need 20\u{a0}GiB of the 64\u{a0}GiB free and 8 of the 64 processors idle"
        );
        assert_eq!(
            said(18 * GIB, 64, None),
            "The machines' tests run 2 at once, the longest first: router and desk, then kiosk as \
             one ends -- 3 at once could need 20\u{a0}GiB, and 18\u{a0}GiB is free"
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
            brokered: false,
        };
        assert_eq!(
            planned(&needs, unread, None).said(&names, &needs, unread),
            "The machines' tests run one at a time, the longest first: router, then desk, then \
             kiosk -- how busy this machine's processors are could not be read"
        );
        // One test: what it needs of what is free, the processors where read.
        assert_eq!(
            planned(&needs[1..2], unread, None).said(&names[1..2], &needs[1..2], unread),
            "The test of desk needs 6\u{a0}GiB of the 64\u{a0}GiB free and 2 processors, and how busy \
             this machine's are could not be read"
        );
        assert_eq!(
            planned(&needs[..1], room(64 * GIB, 12), None).said(
                &names[..1],
                &needs[..1],
                room(64 * GIB, 12)
            ),
            "The test of router needs 10\u{a0}GiB of the 64\u{a0}GiB free and 4 of the 12 processors idle"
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
            brokered: false,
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
            brokered: false,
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
        let test = |&index: &usize| {
            tested.lock().expect("not poisoned").push(index);
            match index {
                1 => Ok(()),
                _ => Err(atomos_error::Error::message(format!("test {index} failed"))),
            }
        };
        let ended = super::tested(&tests, (None, Room::here), &output, test);
        assert_eq!(
            ended.map_err(|error| error.to_string()),
            Err("test 0 failed".to_owned())
        );
        // Where the memory free cannot be said, one alone or several: none
        // tested, as none could be told it fits.
        let unread = || Err(atomos_error::Error::message("no memory said"));
        for some in [&tests[1..2], &tests[..]] {
            let refused = super::tested(some, (None, unread), &output, test);
            assert_eq!(
                refused.map_err(|error| error.to_string()),
                Err("no memory said".to_owned())
            );
        }
        let mut tested = tested.into_inner().expect("not poisoned");
        tested.sort_unstable();
        assert_eq!(
            tested,
            [0, 1, 2],
            "each tested whether another failed or not, and none where the memory was not said"
        );
    }

    /// Verifies: REQ-TEST-900. Technique: decision-table, boundary. Oracle: specification.
    ///
    /// The run says first what its guests need, and refuses a test whose
    /// machines need more memory than is free, naming --memory (realuse-r2:
    /// four guests held 20 GiB): one test that fits; of several, the first
    /// in the project's order refused, the others fitting; every one
    /// refused; and exactly what is free, and a byte more.
    #[test]
    fn a_test_whose_machines_need_more_memory_than_is_free_is_refused_before_any_boots() {
        let room = || {
            Ok(Room {
                memory: 12 * GIB,
                processors: Some(16),
                there: 16,
                brokered: false,
            })
        };
        let started = Mutex::new(Vec::new());
        let start = |index: &usize| -> Result<(), atomos_error::Error> {
            started.lock().expect("not poisoned").push(*index);
            Ok(())
        };
        let taken = || std::mem::take(&mut *started.lock().expect("not poisoned"));
        // One alone that fits: its need said of what is free, and tested.
        let (output, kept) = atomos_output::Output::kept(false);
        let alone = [("files", 0_usize, need(11 * GIB, 9, 300))];
        assert!(super::tested(&alone, (None, room), &output, start).is_ok());
        assert_eq!(taken(), [0]);
        assert!(
            kept.status().contains(
                "The test of files needs 11\u{a0}GiB of the 12\u{a0}GiB free and 9 of the 16 \
                 processors idle"
            ),
            "{}",
            kept.status()
        );
        // The office's file server with its router and the prober beside
        // it: more than is free, refused before anything boots, and the
        // others tested.
        let (output, kept) = atomos_output::Output::kept(false);
        let tests = [
            ("files", 0_usize, need(20 * GIB, 9, 300)),
            ("gw01", 1, need(5 * GIB, 3, 200)),
            ("desk", 2, need(4 * GIB, 3, 100)),
        ];
        let ended = super::tested(&tests, (None, room), &output, start);
        let refusal = "not tested: its machines need 20\u{a0}GiB together, QEMU's own beside each, \
                       and 12\u{a0}GiB is free -- a machine given memory the host does not have is \
                       swapped or killed, and its claims fail for that. Free memory -- or, where \
                       the machine under test's own is what does not fit, give it less with \
                       --memory <MiB>";
        assert_eq!(
            ended.map_err(|error| error.to_string()),
            Err(format!("files: {refusal}"))
        );
        let mut others = taken();
        others.sort_unstable();
        assert_eq!(others, [1, 2], "the others tested");
        let said = kept.status();
        let (refused, planned) = (
            said.find(&format!("files: {refusal}")).expect("refused"),
            said.find("The machines' tests run").expect("planned"),
        );
        assert!(refused < planned, "the refusal said first:\n{said}");
        assert!(
            said.contains("all at once, the longest first: gw01 and desk"),
            "{said}"
        );
        // Every one too large: each refused, none started, nothing planned.
        let (output, kept) = atomos_output::Output::kept(false);
        let large = [
            ("files", 0_usize, need(13 * GIB, 9, 300)),
            ("gw01", 1, need(16 * GIB, 3, 200)),
        ];
        assert!(super::tested(&large, (None, room), &output, start).is_err());
        assert_eq!(taken(), Vec::<usize>::new());
        let said = kept.status();
        assert!(!said.contains("The machines' tests run"), "{said}");
        assert_eq!(said.matches("not tested:").count(), 2, "{said}");
        // Exactly what is free fits.
        let free = room().expect("a room");
        assert_eq!(super::refused(need(12 * GIB, 1, 1), free), None);
        assert!(super::refused(need(12 * GIB + 1, 1, 1), free).is_some());
        // Where a broker admits the machines as their memory comes free,
        // the test waits there for what others hold: refused by it alone,
        // where it never fits, and so tested here.
        let brokered = Room {
            brokered: true,
            ..free
        };
        assert_eq!(super::refused(need(12 * GIB + 1, 1, 1), brokered), None);
        let (output, kept) = atomos_output::Output::kept(false);
        let room = || Ok(brokered);
        assert!(super::tested(&large, (None, room), &output, start).is_ok());
        assert_eq!(
            taken(),
            [0, 1],
            "both tested, one at a time, the longest first"
        );
        assert!(
            kept.status().contains(
                "The machines' tests run one at a time, the longest first: files, then gw01"
            ),
            "planned, none refused: {}",
            kept.status()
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
        let unread = Room::under(nothing.path(), || (), |_| None).expect_err("no /proc/meminfo");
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
        let room = Room::under(machine.path(), window, |_| None).expect("read");
        assert_eq!(
            room,
            Room {
                memory: 64 * GIB,
                processors: Some(1.min(there)),
                there,
                brokered: false,
            }
        );
        // The same reading at both ends, and none at all: unread, so one
        // at a time.
        let still = Room::under(machine.path(), || (), |_| None).expect("read");
        assert_eq!(still.processors, None);
        std::fs::remove_file(&stat).expect("removed");
        let gone = Room::under(machine.path(), || (), |_| None).expect("its memory read");
        assert_eq!(gone.processors, None);
        // A broker of the host's memory named for the run, and named empty,
        // which names none.
        let broker = |value: &'static str| {
            move |name: &str| {
                (name == atomos_qemu::reservation::BROKER).then(|| std::ffi::OsString::from(value))
            }
        };
        for (value, brokered) in [("/run/broker.socket", true), ("", false)] {
            let room = Room::under(machine.path(), || (), broker(value)).expect("read");
            assert_eq!(room.brokered, brokered, "{value:?}");
        }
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
            let room = Room {
                memory,
                processors,
                there: 128,
                brokered: false,
            };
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
