// SPDX-License-Identifier: Apache-2.0

//! Room for a test's open descriptors, whatever soft limit the test was
//! started with: a gate over ssh, the release lane's unit and a run by hand
//! each start their tests with their own (1024 is common), and a test that
//! holds real descriptors -- or serves a bus that admits its connections by
//! the process's own limit (`atomos_bus::program::descriptor_limit`) --
//! fails by that number, not by its code. [`room_for`] raises the process's
//! soft limit of open descriptors to its hard one, the one home of that.
//! A bus served so gives a lone user half of what its users share, and
//! each connection of no unit -- a test's, run under its user's manager --
//! a place's reserve of `atomos_bus::broker::CONNECTION_DESCRIPTORS`
//! (decision 0240, amended 2026-12-29): the build machines' hard limit,
//! 524 288, holds 515 such connections at once, the floor of [`BUDGET`]
//! three.
//!
//! A bus a test drives without sockets holds no descriptors: it is given
//! the number the product runs with (`atomos_bus::program::DESCRIPTORS`)
//! and needs no room.
//!
//! The process's table of descriptors held full ([`Full`]): what a server
//! meets when its clients or a leak have taken every descriptor it may
//! have -- `accept(2)` and every `open(2)` fail with `EMFILE` -- made by
//! the process's own soft limit, never by opening descriptors until the
//! kernel refuses one.
//!
//! The limit is the whole process's: a test holds the table full only in a
//! process of its own, its test binary run again for that one test, so
//! that no other test of the run meets it.

use std::os::fd::{AsRawFd as _, OwnedFd};

use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};

/// The most descriptors the tests of one binary that pass many hold at
/// once, side by side: three of them, each within [`PER_TEST`], and room
/// for every other test's few.
pub const BUDGET: u64 = 4096;

/// The most descriptors one test that passes many holds at once.
pub const PER_TEST: usize = 1024;

/// Why a test's room for its descriptors cannot be kept.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum NoRoom {
    /// The test holds more at once than its share of the budget.
    #[error(
        "a test holds {need} descriptors at once, more than the {PER_TEST} the budget gives one"
    )]
    OverItsShare {
        /// The descriptors the test holds at once.
        need: usize,
    },
    /// The hard limit leaves no room for the tests side by side.
    #[error(
        "the hard limit of open descriptors is {hard}, below the {BUDGET} the descriptor tests \
         need side by side: raise it (ulimit -Hn)"
    )]
    HardLimit {
        /// The process's hard limit of open descriptors.
        hard: u64,
    },
}

/// How many descriptors this process has open now: the entries of its own
/// table, `/proc/self/fd` -- never another process's, nor the machine's --
/// the one the directory's own reading holds among them. What a test or a
/// fuzz target compares before and after what it drives, so that a
/// descriptor the code under test kept is seen.
///
/// # Errors
///
/// Where the process's table cannot be read: `/proc` not mounted.
pub fn open() -> Result<usize, std::io::Error> {
    Ok(std::fs::read_dir("/proc/self/fd")?.count())
}

/// `limit` with its soft limit raised to its hard one, for a test that
/// holds `need` descriptors at once -- or why the budget cannot be kept.
///
/// # Errors
///
/// [`NoRoom`]: `need` over [`PER_TEST`], or a hard limit below
/// [`BUDGET`].
pub fn raised(limit: Rlimit, need: usize) -> Result<Rlimit, NoRoom> {
    if need > PER_TEST {
        return Err(NoRoom::OverItsShare { need });
    }
    match limit.maximum {
        Some(hard) if hard < BUDGET => Err(NoRoom::HardLimit { hard }),
        hard => Ok(Rlimit {
            current: hard,
            maximum: hard,
        }),
    }
}

/// Room for a test that holds `need` descriptors at once, whatever the
/// soft limit it was started with and whatever other tests run beside
/// it: the process's soft limit of open descriptors raised to its hard
/// one.
///
/// # Panics
///
/// Where the limit cannot be read or raised, or the budget cannot be
/// kept ([`NoRoom`]).
pub fn room_for(need: usize) {
    let limit = getrlimit(Resource::Nofile).expect("the limit of open descriptors");
    let wanted = raised(limit, need).unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
    setrlimit(Resource::Nofile, wanted).expect("the soft limit of open descriptors raised");
}

/// The process's table of descriptors held full: its soft limit lowered to
/// the descriptors it holds, the last of them a spare the test frees
/// ([`Full::free`]) for one descriptor to be taken again; the limit as it
/// was once this is dropped.
///
/// ```standalone_crate
/// use atomos_testkit::descriptors::Full;
///
/// // A doc test of its own crate is a process of its own, as a test that
/// // holds the table full must be.
/// let mut full = Full::held();
/// let refused = std::fs::File::open("/dev/null").expect_err("no descriptor left");
/// assert_eq!(refused.raw_os_error(), Some(24));
/// // One freed, and taken: the table full again.
/// full.free();
/// let taken = std::fs::File::open("/dev/null")?;
/// assert!(std::fs::File::open("/dev/null").is_err());
/// // Dropped, the limit is as it was.
/// drop((taken, full));
/// std::fs::File::open("/dev/null")?;
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Debug)]
pub struct Full {
    spare: Option<OwnedFd>,
    before: Rlimit,
}

impl Full {
    /// The table held full from now on.
    ///
    /// # Panics
    ///
    /// Where the limit cannot be read or lowered, or `/dev/null` not
    /// opened: a test that cannot fill the table cannot run.
    #[must_use]
    pub fn held() -> Self {
        let before = getrlimit(Resource::Nofile).expect("the limit of descriptors read");
        // open(2) takes the lowest descriptor free: every one below the
        // spare is held already, and a limit one past it leaves none.
        let spare = OwnedFd::from(std::fs::File::open("/dev/null").expect("/dev/null opened"));
        let past = u64::try_from(spare.as_raw_fd()).expect("a descriptor is no negative") + 1;
        setrlimit(
            Resource::Nofile,
            Rlimit {
                current: Some(past),
                maximum: before.maximum,
            },
        )
        .expect("the limit of descriptors lowered");
        Self {
            spare: Some(spare),
            before,
        }
    }

    /// The spare closed: one descriptor is free, and the next taken fills
    /// the table again.
    pub fn free(&mut self) {
        self.spare = None;
    }
}

impl Drop for Full {
    fn drop(&mut self) {
        // The limit the process had before: raising the soft limit back to
        // what it was never exceeds the hard one, which was not lowered.
        let _ = setrlimit(Resource::Nofile, self.before);
    }
}

#[cfg(test)]
mod tests {
    use atomos_syscall::net::MAX_DESCRIPTORS;
    use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit};

    use super::{Full, PER_TEST, open, raised, room_for};

    #[test]
    fn the_descriptor_budget_raises_the_soft_limit_or_says_why_it_cannot() {
        let ssh = Rlimit {
            current: Some(1024),
            maximum: Some(524_288),
        };
        assert_eq!(
            raised(ssh, 2 * MAX_DESCRIPTORS + 1),
            Ok(Rlimit {
                current: Some(524_288),
                maximum: Some(524_288),
            })
        );
        let unlimited = Rlimit {
            current: Some(1024),
            maximum: None,
        };
        assert_eq!(
            raised(unlimited, 1),
            Ok(Rlimit {
                current: None,
                maximum: None,
            })
        );
        // A hard limit too low for the tests side by side, and a test over
        // its share: each said, never a test that fails later as EMFILE.
        let low = Rlimit {
            current: Some(1024),
            maximum: Some(2048),
        };
        assert_eq!(
            raised(low, 1).map_err(|why| why.to_string()),
            Err(
                "the hard limit of open descriptors is 2048, below the 4096 the descriptor tests \
                 need side by side: raise it (ulimit -Hn)"
                    .to_owned()
            )
        );
        assert_eq!(
            raised(ssh, PER_TEST + 1).map_err(|why| why.to_string()),
            Err(
                "a test holds 1025 descriptors at once, more than the 1024 the budget gives one"
                    .to_owned()
            )
        );
        // And the process's own: raised, kept so.
        room_for(1);
        let now = getrlimit(Resource::Nofile).expect("the limit");
        assert_eq!(now.current, now.maximum);
    }

    /// The test that runs alone in a child, the table held full.
    const CHILD: &str = "ATOMOS_TESTKIT_DESCRIPTORS_CHILD";

    #[test]
    fn a_full_table_refuses_a_descriptor_until_the_spare_is_freed_and_then_one() {
        let name = "descriptors::tests::a_full_table_refuses_a_descriptor_until_the_spare_is_freed_and_then_one";
        if std::env::var_os(CHILD).is_none() {
            let output = crate::run::Run::new(std::env::current_exe().expect("the test binary"))
                .args(["--exact", name, "--test-threads=1"])
                .env(CHILD, "1")
                .timeout(crate::timeout::Timeout::Answer)
                .stderr_to_stdout()
                .output()
                .expect("the test again");
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            return;
        }
        let opened = || std::fs::File::open("/dev/null").map_err(|error| error.raw_os_error());
        let mut full = Full::held();
        assert_eq!(opened().err(), Some(Some(24)), "EMFILE while it is full");
        full.free();
        let taken = opened().expect("the freed descriptor taken");
        assert_eq!(opened().err(), Some(Some(24)), "full again after one");
        drop(full);
        let _another = opened().expect("the limit as it was");
        drop(taken);
    }

    /// The test that counts the table alone in a child.
    const COUNTING: &str = "ATOMOS_TESTKIT_DESCRIPTORS_COUNTING";

    /// Verifies: M22.294. Technique: state transition -- a pipe's two ends
    /// opened, then closed. Oracle: specification (proc(5): one entry of
    /// `/proc/self/fd` an open descriptor) -- the count rises by two and
    /// falls back. Alone in a process of its own, where no other test opens
    /// one meanwhile.
    #[test]
    fn the_descriptors_open_are_counted_from_the_process_s_own_table() {
        let name =
            "descriptors::tests::the_descriptors_open_are_counted_from_the_process_s_own_table";
        if std::env::var_os(COUNTING).is_none() {
            let output = crate::run::Run::new(std::env::current_exe().expect("the test binary"))
                .args(["--exact", name, "--test-threads=1"])
                .env(COUNTING, "1")
                .timeout(crate::timeout::Timeout::Answer)
                .stderr_to_stdout()
                .output()
                .expect("the test again");
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            return;
        }
        let before = open().expect("the table read");
        let (reader, writer) = std::io::pipe().expect("a pipe");
        assert_eq!(open().expect("the table read"), before + 2);
        drop((reader, writer));
        assert_eq!(open().expect("the table read"), before);
    }
}
