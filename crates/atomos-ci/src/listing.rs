// SPDX-License-Identifier: Apache-2.0

//! The tests of a test program a stage runs, from what the program lists
//! (§5d rule 33).
//!
//! A program of libtest's lists every test with `--list --format terse`, an
//! ignored one among them, written no differently; `--list --ignored` lists
//! the ignored alone. An ignored test run by its name without `--ignored`
//! is not run, and the program still exits 0: a stage that runs every test
//! its program listed, each by its name, takes an ignored one for passed
//! (finding 5 of the hermeticdns review, 2026-12-22). The tests a stage
//! runs are therefore those listed less those ignored; the ignored are a
//! measurement's or an oracle's, which a stage of their own runs with
//! `--ignored` ([`Asked::Ignored`]), or none.
//!
//! The measurements stage asks for the ignored tests of one module alone
//! ([`in_module`]): those that ask services outside the host, `real_world`
//! (§5d rule 33), and not a person's wait, which is measured by hand on a
//! machine reserved for it (§5d rule 45). The module is named by its path,
//! never matched as a part of a name, and a module that lists none is
//! refused: a module renamed or moved never leaves a stage that runs
//! nothing (construction, §5d rule 33).

/// A line of a listing that is not a test's or a benchmark's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unlisted {
    /// A line of a listing that libtest's terse format never writes.
    #[error("not a line of a test program's terse listing: {line:?}")]
    Malformed {
        /// The line.
        line: String,
    },
    /// A test listed as ignored that the whole listing does not have: the
    /// two listings are not of the same program.
    #[error("{name} is listed as ignored and not among the program's tests")]
    Unknown {
        /// The test's name.
        name: String,
    },
    /// A module asked for that holds none of the tests: renamed, moved or
    /// emptied.
    #[error("no test of the module {module} is among those asked for")]
    NoneInModule {
        /// The module, by its path in the program.
        module: String,
    },
}

/// The tests of a terse listing, in its order: `<name>: test` lines, a
/// benchmark's `<name>: bench` left out, as no stage runs one by its name.
///
/// # Errors
///
/// [`Unlisted::Malformed`] for a line of neither kind.
pub fn tests(listing: &str) -> Result<Vec<&str>, Unlisted> {
    let mut tests = Vec::new();
    for line in listing.lines().filter(|line| !line.is_empty()) {
        if let Some(name) = line.strip_suffix(": test") {
            tests.push(name);
        } else if line.strip_suffix(": bench").is_none() {
            return Err(Unlisted::Malformed {
                line: line.to_owned(),
            });
        }
    }
    Ok(tests)
}

/// Which of a program's tests a stage asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asked {
    /// Those it runs by their names alone: every test not ignored.
    Gating,
    /// The ignored alone, which it runs by their names with `--ignored`:
    /// the measurements stage's.
    Ignored,
}

/// The tests a stage asks for of a program, from `listed`, its whole
/// listing, and `ignored`, its `--ignored` listing, in the listing's order.
///
/// # Errors
///
/// A malformed line of either listing, or an ignored test the whole
/// listing does not have.
pub fn asked<'listing>(
    which: Asked,
    listed: &'listing str,
    ignored: &str,
) -> Result<Vec<&'listing str>, Unlisted> {
    let listed = tests(listed)?;
    let ignored = tests(ignored)?;
    if let Some(name) = ignored.iter().find(|name| !listed.contains(name)) {
        return Err(Unlisted::Unknown {
            name: (*name).to_owned(),
        });
    }
    Ok(listed
        .into_iter()
        .filter(|name| ignored.contains(name) == (which == Asked::Ignored))
        .collect())
}

/// Of `tests`, those of the module `module`, by its path in the test
/// program: the names that begin with `module::`, in their order.
///
/// # Errors
///
/// [`Unlisted::NoneInModule`] where none is.
pub fn in_module<'listing>(
    tests: Vec<&'listing str>,
    module: &str,
) -> Result<Vec<&'listing str>, Unlisted> {
    let path = format!("{module}::");
    let within: Vec<&str> = tests
        .into_iter()
        .filter(|name| name.starts_with(&path))
        .collect();
    if within.is_empty() {
        return Err(Unlisted::NoneInModule {
            module: module.to_owned(),
        });
    }
    Ok(within)
}

/// [`asked`] for the tests a stage runs by their names alone: every listed
/// test that is not ignored.
///
/// # Errors
///
/// As [`asked`].
pub fn gating<'listing>(
    listed: &'listing str,
    ignored: &str,
) -> Result<Vec<&'listing str>, Unlisted> {
    asked(Asked::Gating, listed, ignored)
}

#[cfg(test)]
mod tests {
    use super::{Asked, Unlisted, asked, gating, in_module, tests};

    /// What a program of libtest's lists of three tests, the second ignored,
    /// and a benchmark: the ignored test written as the others are.
    const LISTED: &str = "routed::a_router_serves: test\n\
                          real_world::a_router_asks_the_real_quad9: test\n\
                          sealed::a_key_survives: test\n\
                          a_benchmark: bench\n";

    /// What the same program lists with `--ignored`.
    const IGNORED: &str = "real_world::a_router_asks_the_real_quad9: test\n";

    /// Verifies: REQ-CI-498. Technique: partition. Oracle: specification.
    #[test]
    fn an_ignored_test_is_none_a_stage_runs_by_its_name() {
        assert_eq!(
            gating(LISTED, IGNORED),
            Ok(vec!["routed::a_router_serves", "sealed::a_key_survives"])
        );
    }

    /// Verifies: REQ-CI-498. Technique: partition. Oracle: specification.
    #[test]
    fn the_measurements_stage_asks_for_the_ignored_alone() {
        assert_eq!(
            asked(Asked::Ignored, LISTED, IGNORED),
            Ok(vec!["real_world::a_router_asks_the_real_quad9"])
        );
        assert_eq!(asked(Asked::Ignored, LISTED, ""), Ok(vec![]));
        assert_eq!(
            asked(Asked::Ignored, LISTED, "elsewhere::a_test: test\n"),
            Err(Unlisted::Unknown {
                name: "elsewhere::a_test".to_owned()
            })
        );
    }

    #[test]
    fn a_module_s_tests_are_those_its_path_names_and_a_module_of_none_is_refused() {
        // Partition: in the module, in a module whose name begins alike,
        // in a module of the same name deeper down, at the top.
        let tests = vec![
            "real_world::a_router_asks_the_real_quad9",
            "real_world_x::elsewhere",
            "desktop::real_world::nested",
            "real_world_at_the_top",
            "real_world::a_second",
        ];
        assert_eq!(
            in_module(tests.clone(), "real_world"),
            Ok(vec![
                "real_world::a_router_asks_the_real_quad9",
                "real_world::a_second"
            ])
        );
        let refused = in_module(tests, "renamed");
        assert_eq!(
            refused,
            Err(Unlisted::NoneInModule {
                module: "renamed".to_owned()
            })
        );
        assert_eq!(
            refused.map_err(|error| error.to_string()),
            Err("no test of the module renamed is among those asked for".to_owned())
        );
        assert_eq!(
            in_module(Vec::new(), "real_world"),
            Err(Unlisted::NoneInModule {
                module: "real_world".to_owned()
            })
        );
    }

    /// Verifies: REQ-CI-498. Technique: partition. Oracle: specification.
    #[test]
    fn a_program_that_ignores_nothing_has_every_test_run() {
        assert_eq!(
            gating(LISTED, ""),
            Ok(vec![
                "routed::a_router_serves",
                "real_world::a_router_asks_the_real_quad9",
                "sealed::a_key_survives",
            ])
        );
        assert_eq!(gating("", ""), Ok(vec![]));
    }

    /// Verifies: REQ-CI-498. Technique: syntax. Oracle: specification (libtest's terse listing).
    #[test]
    fn a_listing_is_read_as_libtest_writes_it() {
        assert_eq!(tests("a: test\n\nb: bench\nc: test"), Ok(vec!["a", "c"]));
        assert_eq!(
            tests("a: test\n2 tests, 0 benchmarks\n"),
            Err(Unlisted::Malformed {
                line: "2 tests, 0 benchmarks".to_owned()
            })
        );
        assert_eq!(
            gating("a: test\n", "running 1 test\n"),
            Err(Unlisted::Malformed {
                line: "running 1 test".to_owned()
            })
        );
    }

    #[test]
    fn an_ignored_listing_of_another_program_is_refused() {
        assert_eq!(
            gating(LISTED, "elsewhere::a_test: test\n"),
            Err(Unlisted::Unknown {
                name: "elsewhere::a_test".to_owned()
            })
        );
        assert_eq!(
            Unlisted::Unknown {
                name: "x".to_owned()
            }
            .to_string(),
            "x is listed as ignored and not among the program's tests"
        );
        assert_eq!(
            Unlisted::Malformed {
                line: "y".to_owned()
            }
            .to_string(),
            "not a line of a test program's terse listing: \"y\""
        );
    }
}
