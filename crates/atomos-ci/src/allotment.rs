// SPDX-License-Identifier: Apache-2.0

//! The allotment of what the running jobs hold of the machine: its cores, as
//! the tokens of one GNU make jobserver, and its memory (decision 0200).
//!
//! The driver owns the jobserver, a token for each core the run may use,
//! and every cargo it starts inherits it: concurrent builds then share the
//! cores instead of each taking `CARGO_BUILD_JOBS` of its own. A running
//! job holds one token, the one a jobserver's client counts as its own
//! (GNU make's rule for a recipe), and its cargo draws the rest from the
//! same pool; a job whose test harness runs on threads of its own
//! ([`Tests::Threaded`]) holds one too, its threads as many as its cores.
//! A job is started where the cores the plan gives it are free in the
//! allotment and its token has come, its memory fits
//! beside what the running jobs hold within the machine's less
//! [`RESERVE`], no job that admits its tests by the whole machine's load
//! ([`Tests::Whole`]) runs beside another test job, and no other builds
//! into its build directory ([`Need::build`]); a job that runs alone
//! ([`Need::alone`]) starts only where no other runs, and none starts
//! beside it. Test jobs whose programs the jobserver admits run side by
//! side: their programs share the cores through the same tokens every
//! cargo draws. One job always runs: a job larger than the machine runs
//! alone, rather than never.

use std::time::{Duration, Instant};

use crate::plan::{Need, RESERVE, Tests};

/// What the running jobs hold, against what the machine has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allotment {
    cores: usize,
    memory: u64,
    held_cores: usize,
    held_memory: u64,
    /// How many running jobs run test programs.
    testing: usize,
    /// Whether one of them admits its tests by the whole machine's load.
    whole: bool,
    builds: Vec<&'static str>,
    running: usize,
    alone: bool,
}

impl Allotment {
    /// The allotment of a machine of `cores` and `memory`, nothing held.
    #[must_use]
    pub fn new(cores: usize, memory: u64) -> Self {
        Self {
            cores: cores.max(1),
            memory: memory.saturating_sub(RESERVE.min(memory / 2)),
            held_cores: 0,
            held_memory: 0,
            testing: 0,
            whole: false,
            builds: Vec::new(),
            running: 0,
            alone: false,
        }
    }

    /// The cores the allotment counts a job of `need` holding: its own, no
    /// more than the machine has.
    #[must_use]
    pub fn counted(&self, need: &Need) -> usize {
        need.cores.clamp(1, self.cores)
    }

    /// Whether a job of `need` fits beside the running ones.
    #[must_use]
    pub fn fits(&self, need: &Need) -> bool {
        if self.running == 0 {
            return true;
        }
        !need.alone
            && !self.alone
            && self.held_cores + self.counted(need) <= self.cores
            && self.held_memory.saturating_add(need.memory) <= self.memory
            && match need.tests {
                Tests::None => true,
                Tests::Whole => self.testing == 0,
                Tests::Admitted | Tests::Threaded => !self.whole,
            }
            && need.build.is_none_or(|build| !self.builds.contains(&build))
    }

    /// A job of `need` started.
    pub fn take(&mut self, need: &Need) {
        self.held_cores += self.counted(need);
        self.held_memory = self.held_memory.saturating_add(need.memory);
        if need.tests != Tests::None {
            self.testing += 1;
        }
        self.whole |= need.tests == Tests::Whole;
        self.builds.extend(need.build);
        self.alone |= need.alone;
        self.running += 1;
    }

    /// A job of `need` ended.
    pub fn give(&mut self, need: &Need) {
        self.held_cores = self.held_cores.saturating_sub(self.counted(need));
        self.held_memory = self.held_memory.saturating_sub(need.memory);
        if need.tests != Tests::None {
            self.testing = self.testing.saturating_sub(1);
        }
        if need.tests == Tests::Whole {
            self.whole = false;
        }
        if need.alone {
            self.alone = false;
        }
        if let Some(index) = need
            .build
            .and_then(|build| self.builds.iter().position(|held| *held == build))
        {
            self.builds.swap_remove(index);
        }
        self.running = self.running.saturating_sub(1);
    }

    /// How many jobs run.
    #[must_use]
    pub fn running(&self) -> usize {
        self.running
    }

    /// The cores the running jobs hold.
    #[must_use]
    pub fn held_cores(&self) -> usize {
        self.held_cores
    }

    /// The memory the running jobs hold.
    #[must_use]
    pub fn held_memory(&self) -> u64 {
        self.held_memory
    }

    /// The memory jobs may hold together.
    #[must_use]
    pub fn memory(&self) -> u64 {
        self.memory
    }

    /// The cores jobs may hold together.
    #[must_use]
    pub fn cores(&self) -> usize {
        self.cores
    }
}

/// The jobserver's tokens a job holds while it runs; given back to the
/// jobserver when dropped.
#[derive(Debug, Default)]
pub struct Tokens(Vec<jobserver::Acquired>);

impl Tokens {
    /// How many it holds.
    #[must_use]
    pub fn held(&self) -> usize {
        self.0.len()
    }
}

/// The driver's side of the jobserver: tokens asked for on a thread of the
/// jobserver's own, which waits for each as a cargo gives one back, and
/// handed to a job once it has all it needs. A cargo the run started draws
/// its tokens from the same pool, so a core the allotment counts free may be
/// a compiler's for a moment more: the job waits for its token. (The
/// jobserver crate answers a pipe's `try_acquire` with `Unsupported`; a
/// thread that blocks is how a pipe is waited on.)
#[derive(Debug)]
pub struct Bank {
    helper: jobserver::HelperThread,
    arriving: std::sync::mpsc::Receiver<std::io::Result<jobserver::Acquired>>,
    held: Vec<jobserver::Acquired>,
    asked: usize,
}

impl Bank {
    /// The bank of `jobserver`'s tokens, none held.
    ///
    /// # Errors
    ///
    /// The jobserver's thread could not be started.
    pub fn new(jobserver: &jobserver::Client) -> Result<Self, std::io::Error> {
        let (sender, arriving) = std::sync::mpsc::channel();
        let helper = jobserver.clone().into_helper_thread(move |token| {
            // A bank dropped takes no more tokens; the token goes back.
            let _ = sender.send(token);
        })?;
        Ok(Self {
            helper,
            arriving,
            held: Vec::new(),
            asked: 0,
        })
    }

    /// `count` tokens, where that many have arrived; otherwise as many asked
    /// for as are missing, and none handed out yet.
    ///
    /// # Errors
    ///
    /// What the jobserver answered a request with.
    pub fn take(&mut self, count: usize) -> Result<Option<Tokens>, std::io::Error> {
        while let Ok(token) = self.arriving.try_recv() {
            self.arrived(token)?;
        }
        if self.held.len() >= count {
            return Ok(Some(Tokens(self.held.drain(..count).collect())));
        }
        while self.held.len() + self.asked < count {
            self.helper.request_token();
            self.asked += 1;
        }
        Ok(None)
    }

    /// `count` tokens, taken as [`Bank::take`] takes them, each missing one
    /// waited for as the jobserver's thread hands it over, `within` at most;
    /// none where they have not all arrived by then.
    ///
    /// # Errors
    ///
    /// What the jobserver answered a request with.
    #[expect(
        clippy::disallowed_methods,
        reason = "the tokens are waited for until the caller's deadline, the rest of it each time one arrives: a bound the caller hands in"
    )]
    pub fn waited(
        &mut self,
        count: usize,
        within: Duration,
    ) -> Result<Option<Tokens>, std::io::Error> {
        let deadline = Instant::now() + within;
        loop {
            if let Some(tokens) = self.take(count)? {
                return Ok(Some(tokens));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            match self.arriving.recv_timeout(left) {
                Ok(token) => self.arrived(token)?,
                Err(_) => return Ok(None),
            }
        }
    }

    /// A token the jobserver's thread handed over, held, and no longer
    /// asked for.
    fn arrived(
        &mut self,
        token: Result<jobserver::Acquired, std::io::Error>,
    ) -> Result<(), std::io::Error> {
        self.asked = self.asked.saturating_sub(1);
        self.held.push(token?);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use atomos_testkit::timeout::Timeout;
    use proptest::prelude::*;

    use super::{Allotment, Bank};
    use crate::plan::{COVERAGE, GIB, Need, Tests};

    const ALL_TESTS: [Tests; 4] = [Tests::None, Tests::Admitted, Tests::Threaded, Tests::Whole];

    fn need(cores: usize, gibibytes: u64, tests: Tests) -> Need {
        Need {
            cores,
            memory: gibibytes * GIB,
            tests,
            build: None,
            alone: false,
            own: &[],
        }
    }

    fn building(build: &'static str) -> Need {
        Need {
            build: Some(build),
            ..need(1, 1, Tests::None)
        }
    }

    /// Verifies: REQ-CI-6086. Technique: partition (a job alone after
    /// others, others beside a job alone, after it ended). Oracle:
    /// specification -- the absolute budgets' job starts once no other runs,
    /// and none starts beside it.
    #[test]
    fn a_job_alone_starts_where_none_runs_and_none_starts_beside_it() {
        let mut allotment = Allotment::new(64, 128 * GIB);
        let alone = Need {
            alone: true,
            ..need(64, 64, Tests::Whole)
        };
        let small = need(1, 1, Tests::None);
        allotment.take(&small);
        assert!(!allotment.fits(&alone), "beside a running job");
        allotment.give(&small);
        assert!(allotment.fits(&alone));
        allotment.take(&alone);
        assert!(!allotment.fits(&small), "a job beside the one alone");
        assert!(!allotment.fits(&need(1, 0, Tests::None)));
        allotment.give(&alone);
        assert!(allotment.fits(&small));
        allotment.take(&small);
        assert!(
            allotment.fits(&need(1, 1, Tests::None)),
            "two jobs side by side again"
        );
    }

    /// Verifies: REQ-CI-357. Technique: state-transition. Oracle: specification.
    #[test]
    fn two_jobs_never_build_into_one_directory_at_once() {
        let mut allotment = Allotment::new(64, 128 * GIB);
        let clippy = building("target");
        assert!(allotment.fits(&clippy));
        allotment.take(&clippy);
        assert!(
            !allotment.fits(&building("target")),
            "a second build into the target directory waits"
        );
        assert!(allotment.fits(&building(COVERAGE)));
        let plain = need(1, 1, Tests::None);
        assert!(allotment.fits(&plain), "a job that builds nothing");
        allotment.take(&plain);
        let coverage = building(COVERAGE);
        allotment.take(&coverage);
        allotment.give(&plain);
        assert!(
            !allotment.fits(&building("target")),
            "a job that held no directory gives none back"
        );
        allotment.give(&clippy);
        assert!(
            allotment.fits(&building("target")),
            "given back as it ended"
        );
        assert!(!allotment.fits(&building(COVERAGE)));
        allotment.give(&coverage);
        assert_eq!(allotment, Allotment::new(64, 128 * GIB));
    }

    /// Verifies: REQ-CI-356. Technique: decision-table, boundary. Oracle: specification.
    #[test]
    fn a_job_fits_by_its_cores_and_its_memory() {
        let mut allotment = Allotment::new(8, 16 * GIB);
        assert_eq!((allotment.cores(), allotment.memory()), (8, 12 * GIB));
        let tests = need(1, 8, Tests::Admitted);
        assert!(allotment.fits(&tests));
        allotment.take(&tests);
        assert!(allotment.fits(&need(7, 4, Tests::None)));
        assert!(
            !allotment.fits(&need(8, 1, Tests::None)),
            "no core left for it"
        );
        assert!(
            !allotment.fits(&need(1, 5, Tests::None)),
            "no memory left for it"
        );
        allotment.give(&tests);
        assert_eq!(
            (
                allotment.running(),
                allotment.held_cores(),
                allotment.held_memory()
            ),
            (0, 0, 0)
        );
    }

    /// Verifies: REQ-CI-664. Technique: decision table over the test kinds
    /// of a running job and of the job that asks. Oracle: specification --
    /// docs/ci.md, "The allotment": test jobs whose programs share the
    /// jobserver's tokens run side by side; one that admits its programs by
    /// the whole machine's load runs beside no other test job.
    #[test]
    fn two_test_jobs_run_side_by_side_but_not_beside_one_of_the_whole_machine() {
        for running in ALL_TESTS {
            for asking in ALL_TESTS {
                let mut allotment = Allotment::new(64, 128 * GIB);
                allotment.take(&need(1, 1, running));
                let shares = running == Tests::None
                    || asking == Tests::None
                    || (running != Tests::Whole && asking != Tests::Whole);
                assert_eq!(
                    allotment.fits(&need(1, 1, asking)),
                    shares,
                    "{asking:?} beside {running:?}"
                );
                allotment.give(&need(1, 1, running));
                assert!(
                    allotment.fits(&need(1, 1, asking)),
                    "{asking:?} once it ended"
                );
            }
        }
        // Two test jobs running: one that ends leaves the other's mark.
        let mut allotment = Allotment::new(64, 128 * GIB);
        allotment.take(&need(1, 1, Tests::Admitted));
        allotment.take(&need(16, 1, Tests::Threaded));
        allotment.give(&need(1, 1, Tests::Admitted));
        assert!(
            !allotment.fits(&need(1, 1, Tests::Whole)),
            "one test job still runs"
        );
        allotment.give(&need(16, 1, Tests::Threaded));
        assert!(allotment.fits(&need(1, 1, Tests::Whole)));
    }

    /// Verifies: REQ-CI-356. Technique: partition. Oracle: specification.
    #[test]
    fn a_job_larger_than_the_machine_runs_alone() {
        let mut allotment = Allotment::new(4, 2 * GIB);
        assert_eq!(
            allotment.memory(),
            GIB,
            "half of a small machine kept back at most"
        );
        let whole = need(64, 128, Tests::Whole);
        assert!(allotment.fits(&whole));
        assert_eq!(allotment.counted(&whole), 4);
        allotment.take(&whole);
        assert!(!allotment.fits(&need(1, 0, Tests::None)));
        assert_eq!(Allotment::new(0, 0).cores(), 1);
    }

    /// `count` tokens of `bank`, waited for a start's bound at most.
    fn waited(bank: &mut Bank, count: usize) -> Option<super::Tokens> {
        bank.waited(count, Timeout::Start.duration())
            .expect("asked")
    }

    /// Verifies: REQ-CI-355. Technique: state-transition. Oracle: observation (the jobserver's
    /// count, three tokens in all).
    #[test]
    fn tokens_are_handed_out_whole_once_they_arrived() {
        let jobserver = jobserver::Client::new(3).expect("a jobserver");
        let mut bank = Bank::new(&jobserver).expect("a bank");
        let two = waited(&mut bank, 2).expect("two arrive");
        assert_eq!(two.held(), 2);
        let one = waited(&mut bank, 1).expect("the last arrives");
        assert!(bank.take(1).expect("asked").is_none(), "none is left");
        drop(two);
        let again = waited(&mut bank, 2).expect("given back on drop, and arrived again");
        assert_eq!((again.held(), one.held()), (2, 1));
    }

    /// Verifies: REQ-CI-355. Technique: boundary. Oracle: observation (the jobserver's count,
    /// one token in all).
    ///
    /// A token that does not arrive within the bound is none, and the
    /// request made for it is answered once the token is given back.
    #[test]
    fn tokens_that_do_not_arrive_within_the_bound_are_none() {
        let jobserver = jobserver::Client::new(1).expect("a jobserver");
        let mut bank = Bank::new(&jobserver).expect("a bank");
        let one = waited(&mut bank, 1).expect("the one arrives");
        assert!(
            bank.waited(1, std::time::Duration::ZERO)
                .expect("asked")
                .is_none(),
            "none is left"
        );
        drop(one);
        assert_eq!(waited(&mut bank, 1).map(|tokens| tokens.held()), Some(1));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-356, REQ-CI-357. Technique: property. Oracle: invariant.
        #[test]
        fn the_allotment_never_holds_more_than_the_machine_beside_a_running_job(
            jobs in proptest::collection::vec(
                (1usize..80, 0u64..200, proptest::sample::select(ALL_TESTS.to_vec()), proptest::option::of(proptest::sample::select(vec!["target", "fuzz/target"]))),
                1..40,
            ),
            cores in 1usize..128,
            memory in 1u64..512,
        ) {
            let mut allotment = Allotment::new(cores, memory * GIB);
            let mut running: Vec<Need> = Vec::new();
            for (index, (cores, gibibytes, tests, build)) in jobs.into_iter().enumerate() {
                let job = Need { build, ..need(cores, gibibytes, tests) };
                if allotment.fits(&job) {
                    allotment.take(&job);
                    running.push(job);
                    if running.len() > 1 {
                        prop_assert!(allotment.held_cores() <= allotment.cores());
                        prop_assert!(allotment.held_memory() <= allotment.memory());
                        let whole = running.iter().filter(|job| job.tests == Tests::Whole).count();
                        let testing = running.iter().filter(|job| job.tests != Tests::None).count();
                        prop_assert!(whole == 0 || testing == 1);
                        for build in ["target", "fuzz/target"] {
                            prop_assert!(running.iter().filter(|job| job.build == Some(build)).count() <= 1);
                        }
                    }
                } else {
                    prop_assert!(allotment.running() > 0, "a job is refused only beside another");
                }
                if index % 3 == 2 && !running.is_empty() {
                    let ended = running.remove(0);
                    allotment.give(&ended);
                }
            }
        }
    }
}
