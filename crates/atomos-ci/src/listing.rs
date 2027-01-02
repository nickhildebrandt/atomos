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
//!
//! Beside the module, the stage runs the tests [`NAMED`] names, each by its
//! whole path in its program: measurements of a landed tree that no other
//! stage runs, none of them a person's wait. A test named there that its
//! program does not list as ignored is refused by its name, so that a test
//! renamed, moved or no longer ignored fails the stage rather than leave it
//! unrun ([`chosen`]).

use crate::suites::MEASURED;

/// A test the measurements stage runs by its name, beside the module
/// [`MEASURED`] of its program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Named {
    /// The crate whose test target holds it.
    pub package: &'static str,
    /// The test target, as Cargo names it.
    pub target: &'static str,
    /// Its whole path in the target's program, as libtest lists it.
    pub test: &'static str,
    /// The file that holds it, from the repository's root.
    pub file: &'static str,
}

/// The file of atomos-cli's acceptance tests on a pooled machine.
const POOLS: &str = "crates/atomos-cli/tests/qemu/pools.rs";

/// The tests the measurements stage runs by their names: the measurements
/// of atomos-cli's acceptance target on a pooled machine, which ask nothing
/// outside the host and no person's wait. Each is recorded and fails
/// nothing (CONTRIBUTING 5d rule 33): the nine figures by what they are, so
/// that a figure a measurement's record or a module's page cites is taken
/// again on every tree the stage runs on (the memory bomb's stall of the
/// base at the flagship's shape among them, asked with none of the
/// variables its test reads set, as in measurement 0544's quiet run), and
/// the two claims asked again and again in one boot because a red of theirs
/// cannot yet be told from the base's own -- its start held at the serial
/// console's lock, a thread of its own starved beside a fork bomb in the
/// workload (roadmap M4.248, M4.266, measurement 0484); the row M4.266
/// moves them where a red fails the stage once it is met, the second once
/// M4.249 is met too (its writers left running beside the claims after it).
pub const NAMED: [Named; 11] = [
    // Measurement 0250: OpenZFS's open defects met by their loads.
    Named {
        package: "atomos-cli",
        target: "qemu",
        test: "pools::openzfs_s_open_defects_are_met_by_their_loads_on_a_machine_with_a_pool",
        file: POOLS,
    },
    // Measurement 0348: what a copy costs, block cloning on and off.
    Named {
        package: "atomos-cli",
        target: "qemu",
        test: "pools::what_a_copy_costs_with_block_cloning_on_and_off_is_measured_on_a_machine_with_a_pool",
        file: POOLS,
    },
    // Measurement 0529: a pool of data whose every write fails.
    Named {
        package: "atomos-cli",
        target: "qemu",
        test: "pools::what_a_pool_of_data_whose_writes_fail_does_to_its_machine_is_measured",
        file: POOLS,
    },
    // Measurement 0529: what /dev/zfs root's alone breaks.
    Named {
        package: "atomos-cli",
        target: "qemu",
        test: "pools::what_a_narrower_dev_zfs_breaks_is_measured_on_a_machine_with_a_pool",
        file: POOLS,
    },
    // Measurement 0529: each failmode, normalised names and /dev/zfs.
    Named {
        package: "atomos-cli",
        target: "qemu",
        test: "pools::what_each_failmode_normalised_names_and_dev_zfs_do_is_measured_on_a_machine_with_a_pool",
        file: POOLS,
    },
    // Measurement 0494: a draft's write beside a large copy.
    Named {
        package: "atomos-cli",
        target: "qemu",
        test: "pools::a_draft_s_write_beside_a_large_copy_is_measured_on_a_machine_with_a_pool",
        file: POOLS,
    },
    // Measurement 0544: the memory bomb's stall of the base, quiet.
    Named {
        package: "atomos-cli",
        target: "qemu",
        test: "pools::the_memory_bomb_s_claim_asked_again_at_the_flagship_s_shape_sixteen_times_in_one_boot",
        file: POOLS,
    },
    // Decision 0094 as amended 2026-12-25: the journal's rooms.
    Named {
        package: "atomos-cli",
        target: "qemu",
        test: "pools::the_journal_s_rooms_are_measured_where_journald_s_files_are_its_largest",
        file: POOLS,
    },
    // Decisions 0094 and 0100: journald's file size and the least room.
    Named {
        package: "atomos-cli",
        target: "qemu",
        test: "pools::what_journald_s_file_size_costs_a_reader_and_the_least_room_at_its_largest_journal_are_measured",
        file: POOLS,
    },
    // Measurement 0456: the fork bomb's claim asked again after its mend.
    Named {
        package: "atomos-cli",
        target: "qemu",
        test: "pools::the_fork_bomb_s_claim_holds_asked_again_after_its_mend_twenty_times_in_one_boot",
        file: POOLS,
    },
    // Measurement 0456: every other attack's claim asked again.
    Named {
        package: "atomos-cli",
        target: "qemu",
        test: "pools::every_other_attack_s_claim_holds_asked_again_after_its_mend_four_times_in_one_boot",
        file: POOLS,
    },
];

/// The tests of `package`'s test target `target` that [`NAMED`] names, by
/// their paths in its program, in the list's order: none for a target it
/// names none of.
#[must_use]
pub fn named(package: &str, target: &str) -> Vec<&'static str> {
    NAMED
        .iter()
        .filter(|named| named.package == package && named.target == target)
        .map(|named| named.test)
        .collect()
}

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
    /// A test asked for by its name that the program does not list among
    /// those asked for: renamed, moved or no longer ignored.
    #[error(
        "{name} is asked for by its name and not among the program's tests asked for: renamed, \
         moved or no longer ignored"
    )]
    NamedUnlisted {
        /// The test's path in the program.
        name: String,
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

/// What a stage asks `cargo xtask gating` for of a test program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request<'words> {
    /// Which of its tests.
    pub asked: Asked,
    /// The module whose tests alone are asked for, where one is.
    pub module: Option<&'static str>,
    /// The tests asked for by their names beside the module's.
    pub named: Vec<&'static str>,
    /// The file of the program's `--ignored` listing.
    pub ignored: &'words str,
}

/// The request of `gating`'s arguments: `<ignored>`, the tests not
/// ignored; `--ignored <ignored>`, the ignored; `--measured <package>
/// <target> <ignored>`, the measurements stage's of `package`'s target
/// `target`, the ignored of the module [`MEASURED`] and those [`named`]
/// names. None for any other, a flag where a word stands among them.
#[must_use]
pub fn request(arguments: &[String]) -> Option<Request<'_>> {
    let word = |word: &String| !word.starts_with('-');
    let (asked, module, named, ignored) = match arguments {
        // A file, never a flag: `gating --ignored` names none.
        [ignored] if word(ignored) => (Asked::Gating, None, Vec::new(), ignored),
        [flag, ignored] if flag == "--ignored" && word(ignored) => {
            (Asked::Ignored, None, Vec::new(), ignored)
        }
        [flag, package, target, ignored]
            if flag == "--measured" && word(package) && word(target) && word(ignored) =>
        {
            (
                Asked::Ignored,
                Some(MEASURED),
                named(package, target),
                ignored,
            )
        }
        _ => return None,
    };
    Some(Request {
        asked,
        module,
        named,
        ignored: ignored.as_str(),
    })
}

/// The tests `request` asks for of a program, from `listed`, its whole
/// listing, and `ignored`, its `--ignored` listing, in the listing's order:
/// those [`asked`] for, of its module alone where it names one, and those
/// it names besides.
///
/// # Errors
///
/// As [`asked`] and [`in_module`], and [`Unlisted::NamedUnlisted`] for a
/// test named that is not among those asked for.
pub fn chosen<'listing>(
    request: &Request<'_>,
    listed: &'listing str,
    ignored: &str,
) -> Result<Vec<&'listing str>, Unlisted> {
    let tests = asked(request.asked, listed, ignored)?;
    if let Some(name) = request.named.iter().find(|name| !tests.contains(*name)) {
        return Err(Unlisted::NamedUnlisted {
            name: (*name).to_owned(),
        });
    }
    let Some(module) = request.module else {
        return Ok(tests);
    };
    let within = in_module(tests.clone(), module)?;
    Ok(tests
        .into_iter()
        .filter(|test| within.contains(test) || request.named.contains(test))
        .collect())
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;

    use super::{
        Asked, MEASURED, NAMED, Unlisted, asked, chosen, gating, in_module, named, request, tests,
    };

    /// What a program of libtest's lists of three tests, the second ignored,
    /// and a benchmark: the ignored test written as the others are.
    const LISTED: &str = "routed::a_router_serves: test\n\
                          real_world::a_router_asks_the_real_quad9: test\n\
                          sealed::a_key_survives: test\n\
                          a_benchmark: bench\n";

    /// What the same program lists with `--ignored`.
    const IGNORED: &str = "real_world::a_router_asks_the_real_quad9: test\n";

    #[test]
    fn an_ignored_test_is_none_a_stage_runs_by_its_name() {
        assert_eq!(
            gating(LISTED, IGNORED),
            Ok(vec!["routed::a_router_serves", "sealed::a_key_survives"])
        );
    }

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

    /// The words `gating` is given, as the shell hands them.
    fn words(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    /// The lines of a terse listing of `names`, each a test.
    fn listing<'name>(names: impl IntoIterator<Item = &'name str>) -> String {
        names.into_iter().fold(String::new(), |mut listed, name| {
            listed.push_str(name);
            listed.push_str(": test\n");
            listed
        })
    }

    /// What an ignore's reason says where the measurements stage runs the
    /// test by its name.
    const RUN_BY_THE_STAGE: &str = "; stage 3's measurements stage runs it";

    /// A measurement's reason, before what says when (CONTRIBUTING 5d rule 33).
    const MEASUREMENT: &str = "a measurement: run it with --ignored when ";

    /// The ignored tests of `source`, the file of the module `module`, each
    /// by its path in the program, `<module>::<function>`, with its reason:
    /// an `#[ignore = "..."]` read on to the next `fn` across attributes
    /// and comments alone.
    fn ignored_in<'source>(module: &str, source: &'source str) -> BTreeMap<String, &'source str> {
        let mut reason = None;
        let mut ignored = BTreeMap::new();
        for line in source.lines().map(str::trim_start) {
            if let Some(said) = line
                .strip_prefix("#[ignore = \"")
                .and_then(|rest| rest.strip_suffix("\"]"))
            {
                reason = Some(said);
            } else if let Some(function) = line.strip_prefix("fn ")
                && let Some(said) = reason.take()
            {
                let name = function.split('(').next().unwrap_or_default();
                ignored.insert(format!("{module}::{name}"), said);
            } else if !line.starts_with("#[") && !line.starts_with("//") {
                reason = None;
            }
        }
        ignored
    }

    /// Of `ignored`, the measurements whose reason says the measurements
    /// stage runs them by their names.
    fn run_by_the_stage(ignored: &BTreeMap<String, &str>) -> BTreeSet<String> {
        ignored
            .iter()
            .filter(|(_, reason)| {
                reason.starts_with(MEASUREMENT) && reason.contains(RUN_BY_THE_STAGE)
            })
            .map(|(test, _)| test.clone())
            .collect()
    }

    /// Verifies: REQ-TEST-369. Technique: partition over `gating`'s words
    /// (the tests not ignored, the ignored, a module's, the measurements
    /// stage's of a target the list names and of one it does not) and over
    /// where a flag stands for a word. Oracle: specification (the
    /// command's usage).
    #[test]
    fn gating_s_words_are_read_as_one_request_each_and_any_other_refused() {
        let read = |said: &[&str]| {
            request(&words(said)).map(|asked| {
                (
                    asked.asked,
                    asked.module.map(str::to_owned),
                    asked.named,
                    asked.ignored.to_owned(),
                )
            })
        };
        let file = || "ignored".to_owned();
        assert_eq!(
            read(&["ignored"]),
            Some((Asked::Gating, None, vec![], file()))
        );
        assert_eq!(
            read(&["--ignored", "ignored"]),
            Some((Asked::Ignored, None, vec![], file()))
        );
        assert_eq!(
            read(&["--measured", "atomos-cli", "qemu", "ignored"]),
            Some((
                Asked::Ignored,
                Some(MEASURED.to_owned()),
                NAMED.iter().map(|row| row.test).collect(),
                file()
            ))
        );
        assert_eq!(
            read(&["--measured", "atomos-cli", "variants_booted", "ignored"]),
            Some((Asked::Ignored, Some(MEASURED.to_owned()), vec![], file()))
        );
        for refused in [
            &[][..],
            &["--ignored"],
            &["-x"],
            &["--ignored", "-x"],
            &["--module", "m", "ignored"],
            &["--ignored", "--module", "m", "ignored"],
            &["--measured", "atomos-cli", "qemu"],
            &["--measured", "-p", "qemu", "ignored"],
            &["--measured", "atomos-cli", "-t", "ignored"],
            &["--measured", "atomos-cli", "qemu", "-x"],
            &["--measure", "atomos-cli", "qemu", "ignored"],
            &["--ignored", "--measured", "atomos-cli", "qemu", "ignored"],
        ] {
            assert_eq!(read(refused), None, "{refused:?}");
        }
    }

    /// Verifies: REQ-TEST-369. Technique: partition over the crates and
    /// targets the list names and those it does not. Oracle:
    /// specification: the list's rows of the target, in its order.
    #[test]
    fn the_tests_named_of_a_target_are_its_rows_alone() {
        assert_eq!(
            named("atomos-cli", "qemu"),
            NAMED.iter().map(|row| row.test).collect::<Vec<_>>()
        );
        assert_eq!(named("atomos-cli", "variants_booted"), Vec::<&str>::new());
        assert_eq!(named("atomos-engine", "qemu"), Vec::<&str>::new());
    }

    /// Verifies: REQ-TEST-369, REQ-CI-498. Technique: partition over a
    /// program's tests (not ignored, ignored in the module, ignored and
    /// named, ignored and neither -- a person's wait). Oracle:
    /// specification: the measurements stage runs, of atomos-cli's
    /// acceptance target, the ignored of the module `real_world` and each
    /// test the list names, in the listing's order, and no other.
    #[test]
    fn the_measurements_stage_asks_for_its_module_s_ignored_and_the_named_and_no_other() {
        let quad9 = "real_world::a_router_asks_the_real_quad9";
        let wait = "desktop_session::the_desktop_s_time_to_serve";
        let named_tests = NAMED.iter().map(|row| row.test);
        let listed = listing(
            [
                "routed::a_router_serves",
                quad9,
                "pools::a_machine_clones_no_block",
            ]
            .into_iter()
            .chain(named_tests.clone())
            .chain([wait]),
        );
        let ignored = listing([quad9].into_iter().chain(named_tests.clone()).chain([wait]));
        let stage_s = words(&["--measured", "atomos-cli", "qemu", "ignored"]);
        let measured = request(&stage_s).expect("the stage's request");
        assert_eq!(
            chosen(&measured, &listed, &ignored),
            Ok([quad9].into_iter().chain(named_tests).collect::<Vec<_>>())
        );
        // A target the list names none of: its module's alone.
        let elsewhere_s = words(&["--measured", "atomos-cli", "elsewhere", "ignored"]);
        let elsewhere = request(&elsewhere_s).expect("the stage's request");
        assert_eq!(chosen(&elsewhere, &listed, &ignored), Ok(vec![quad9]));
        // The module that holds none is refused, the named tests beside it
        // or not.
        let without = |listing: &str| -> String {
            listing
                .lines()
                .filter(|line| !line.starts_with("real_world::"))
                .fold(String::new(), |mut kept, line| {
                    kept.push_str(line);
                    kept.push('\n');
                    kept
                })
        };
        assert_eq!(
            chosen(&measured, &without(&listed), &without(&ignored)),
            Err(Unlisted::NoneInModule {
                module: MEASURED.to_owned()
            })
        );
        // The other requests choose as they did.
        for (said, expected) in [
            (&["ignored"][..], gating(LISTED, IGNORED)),
            (
                &["--ignored", "ignored"][..],
                asked(Asked::Ignored, LISTED, IGNORED),
            ),
        ] {
            let other_s = words(said);
            let other = request(&other_s).expect("a request");
            assert_eq!(chosen(&other, LISTED, IGNORED), expected, "{said:?}");
        }
    }

    /// Verifies: REQ-TEST-369. Technique: breaker -- each named test in turn
    /// renamed in its program, and listed but no longer ignored. Oracle:
    /// specification: a test the list names that its program does not list
    /// as ignored fails the listing, by its name, rather than leave the
    /// stage without it.
    #[test]
    fn a_named_test_its_program_does_not_list_as_ignored_is_refused_by_its_name() {
        let stage_s = words(&["--measured", "atomos-cli", "qemu", "ignored"]);
        let measured = request(&stage_s).expect("the stage's request");
        let quad9 = "real_world::a_router_asks_the_real_quad9";
        for row in NAMED {
            let (test, renamed) = (row.test, format!("{}_renamed", row.test));
            let others = || {
                NAMED
                    .iter()
                    .map(|other| other.test)
                    .filter(move |other| *other != test)
            };
            let listed = listing([quad9, renamed.as_str()].into_iter().chain(others()));
            let refused: Result<Vec<&str>, Unlisted> = Err(Unlisted::NamedUnlisted {
                name: test.to_owned(),
            });
            assert_eq!(chosen(&measured, &listed, &listed), refused, "{test}");
            // Its ignore taken away: listed, and not as ignored.
            let listed = listing([quad9, test].into_iter().chain(others()));
            let ignored = listing([quad9].into_iter().chain(others()));
            assert_eq!(chosen(&measured, &listed, &ignored), refused, "{test}");
        }
        assert_eq!(
            Unlisted::NamedUnlisted {
                name: "m::t".to_owned()
            }
            .to_string(),
            "m::t is asked for by its name and not among the program's tests asked for: \
             renamed, moved or no longer ignored"
        );
    }

    /// Verifies: REQ-TEST-369. Technique: inspection of the tree read as
    /// libtest's attributes are written, against the list. Oracle:
    /// specification (CONTRIBUTING 5d rule 33's measurement's reason): each test the
    /// list names is an ignored measurement in its row's file whose reason
    /// names the stage, and every such test of those files' directory --
    /// the module `real_world` aside, which the stage runs whole -- is in
    /// the list.
    #[test]
    fn each_test_the_stage_runs_by_its_name_is_an_ignored_measurement_that_names_it() {
        // The repository's root as Git says it, the one way both rules allow:
        // no literal that climbs to it (M0.27), none into another crate's
        // tests/ (C-DATA-1).
        let root = crate::repository::root(Path::new(env!("CARGO_MANIFEST_DIR")))
            .expect("the repository's root");
        let mut directories = BTreeSet::new();
        for row in NAMED {
            let file = Path::new(row.file);
            let source = std::fs::read_to_string(root.join(file)).expect("its file read");
            let module = file
                .file_stem()
                .and_then(|stem| stem.to_str())
                .expect("a module's file");
            assert!(
                run_by_the_stage(&ignored_in(module, &source)).contains(row.test),
                "{} is no ignored measurement of {} whose reason names the measurements stage",
                row.test,
                row.file
            );
            directories.insert(file.parent().expect("its directory"));
        }
        let mut claimed = BTreeSet::new();
        for directory in directories {
            for entry in std::fs::read_dir(root.join(directory)).expect("its directory read") {
                let path = entry.expect("an entry").path();
                let module = path
                    .file_stem()
                    .and_then(|stem| stem.to_str())
                    .unwrap_or_default()
                    .to_owned();
                if path.extension().is_some_and(|extension| extension == "rs") && module != MEASURED
                {
                    let source = std::fs::read_to_string(&path).expect("its file read");
                    claimed.extend(run_by_the_stage(&ignored_in(&module, &source)));
                }
            }
        }
        assert_eq!(
            claimed,
            NAMED
                .iter()
                .map(|row| row.test.to_owned())
                .collect::<BTreeSet<_>>(),
            "a test whose reason names the measurements stage that the list does not name"
        );
    }

    /// Verifies: REQ-TEST-369. Technique: breaker -- a test renamed, one
    /// whose reason does not name the stage, one not ignored, an ignore
    /// read past a line that is no attribute, and an oracle's reason that
    /// names the stage. Oracle: specification (CONTRIBUTING 5d rule 33's forms).
    #[test]
    fn a_test_the_stage_runs_by_its_name_is_found_by_its_reason_and_no_other() {
        let source = "\
#[test]
#[ignore = \"a measurement: run it with --ignored when asked; stage 3's measurements stage runs it (measurement 1)\"]
// Its record.
fn a_figure() {
}

#[test]
#[ignore = \"a measurement: run it with --ignored when asked\"]
fn by_hand()
{
}

#[test]
fn a_gate() {}

#[ignore = \"a measurement: run it with --ignored when asked; stage 3's measurements stage runs it\"]
const NOT_A_TEST: u8 = 0;
fn after_a_constant() {}

#[test]
#[ignore = \"an oracle: needs x; stage 3's measurements stage runs it\"]
fn an_oracle() {}
";
        let ignored = ignored_in("m", source);
        assert_eq!(
            ignored.keys().map(String::as_str).collect::<Vec<_>>(),
            ["m::a_figure", "m::an_oracle", "m::by_hand"]
        );
        let found = run_by_the_stage(&ignored);
        assert_eq!(found, BTreeSet::from(["m::a_figure".to_owned()]));
        for absent in [
            "m::a_figure_renamed",
            "m::by_hand",
            "m::a_gate",
            "m::after_a_constant",
        ] {
            assert!(!found.contains(absent), "{absent}");
        }
    }
}
