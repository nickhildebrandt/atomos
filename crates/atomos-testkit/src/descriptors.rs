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

#[cfg(test)]
mod tests {
    use atomos_syscall::net::MAX_DESCRIPTORS;
    use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit};

    use super::{PER_TEST, raised, room_for};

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
}
