// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! The cores a process may use, counted once for every program that sizes
//! its work by them: the CI's driver, its allotment's tokens a core each
//! (decision 0200), and the engine's job server, a token a core for every
//! recipe of a run (roadmap M15.122; cioneworld §4.3 item 5, "the one
//! function the CI's allotment uses, moved to a leaf").
//!
//! The count is the processors this process may run on as the standard
//! library counts them -- its affinity and its control group's CPU quota
//! (`std::thread::available_parallelism`) -- unless the environment says
//! otherwise: `ATOMOS_CI_CORES` exactly, `CARGO_BUILD_JOBS` as at most
//! so many, as cargo itself takes it.

/// Where a process is told otherwise than the kernel says.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Told {
    /// `ATOMOS_CI_CORES`: the cores, exactly.
    pub cores: Option<String>,
    /// `CARGO_BUILD_JOBS`: at most so many, as cargo itself takes it.
    pub cargo_jobs: Option<String>,
}

impl Told {
    /// What the environment tells: each variable where it is set and not
    /// empty.
    #[must_use]
    pub fn from_environment() -> Self {
        let read = |name| {
            std::env::var(name)
                .ok()
                .filter(|value: &String| !value.is_empty())
        };
        Self {
            cores: read("ATOMOS_CI_CORES"),
            cargo_jobs: read("CARGO_BUILD_JOBS"),
        }
    }
}

atomos_error::error! {
    /// A number told that is no count of cores.
    #[error("{name}={value} is no number of cores, one or more")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Uncounted {
        /// The variable.
        pub name: &'static str,
        /// What it said.
        pub value: String,
    }
}

/// The cores a process may use: `told.cores` where it says, or else
/// `available`, the processors it may run on as the standard library counts
/// them, one at least, and no more than `told.cargo_jobs` where that says
/// less.
///
/// # Errors
///
/// [`Uncounted`]: a count told that is no number of one or more.
pub fn cores(told: &Told, available: usize) -> Result<usize, Uncounted> {
    let number = |name: &'static str, value: &String| {
        value
            .parse::<usize>()
            .ok()
            .filter(|cores| *cores > 0)
            .ok_or_else(|| Uncounted {
                name,
                value: value.clone(),
            })
    };
    if let Some(value) = &told.cores {
        return number("ATOMOS_CI_CORES", value);
    }
    let available = available.max(1);
    match &told.cargo_jobs {
        Some(value) => Ok(number("CARGO_BUILD_JOBS", value)?.min(available)),
        None => Ok(available),
    }
}

/// The cores this process may use, as its environment tells and the
/// standard library counts the processors it may run on ([`cores`]).
///
/// # Errors
///
/// [`Uncounted`], as [`cores`].
pub fn cores_here() -> Result<usize, Uncounted> {
    cores(
        &Told::from_environment(),
        std::thread::available_parallelism().map_or(1, std::num::NonZero::get),
    )
}

#[cfg(test)]
mod tests {
    use super::{Told, cores};

    fn told(cores: Option<&str>, cargo_jobs: Option<&str>) -> Told {
        Told {
            cores: cores.map(str::to_owned),
            cargo_jobs: cargo_jobs.map(str::to_owned),
        }
    }

    /// Verifies: REQ-BUILD-782. Technique: equivalence partitioning over
    /// what is told and what is there. Oracle: specification (decision
    /// 0200) -- the processors the process may run on, one at least, unless
    /// `ATOMOS_CI_CORES` says exactly or `CARGO_BUILD_JOBS` says fewer, and
    /// a count told that is none refused by its variable.
    #[test]
    fn the_cores_are_the_machine_s_unless_told() {
        assert_eq!(cores(&told(None, None), 64).ok(), Some(64));
        assert_eq!(cores(&told(None, None), 0).ok(), Some(1), "one at least");
        assert_eq!(cores(&told(None, Some("6")), 16).ok(), Some(6));
        assert_eq!(
            cores(&told(None, Some("48")), 8).ok(),
            Some(8),
            "never more than there are"
        );
        assert_eq!(
            cores(&told(Some("100"), Some("6")), 8).ok(),
            Some(100),
            "told exactly"
        );
        for wrong in ["0", "-1", "many"] {
            assert_eq!(
                cores(&told(Some(wrong), None), 8).map_err(|error| error.to_string()),
                Err(format!(
                    "ATOMOS_CI_CORES={wrong} is no number of cores, one or more"
                ))
            );
        }
        assert_eq!(
            cores(&told(None, Some("x")), 8).map_err(|error| error.to_string()),
            Err("CARGO_BUILD_JOBS=x is no number of cores, one or more".to_owned())
        );
    }

    /// Verifies: REQ-BUILD-782. Technique: example-based, against this
    /// process. Oracle: the same function called with the environment and
    /// the standard library's count -- the driver and the engine count one
    /// way.
    #[test]
    fn this_process_s_cores_are_counted_by_the_one_function() {
        let available = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
        assert_eq!(
            super::cores_here(),
            cores(&Told::from_environment(), available)
        );
    }
}
