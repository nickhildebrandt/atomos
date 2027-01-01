// SPDX-License-Identifier: Apache-2.0

//! A binding's header probe, run (decision 0422 section 7.2): the C side
//! the binding's generator writes from the crate's `probe.list` -- a
//! program over the headers of the library's release that says a line
//! `<item> <value>` for each item the binding writes by hand -- compiled by
//! LLVM 19's clang, the compiler the generator reads the headers with, and
//! run; and what it said held line by line to what the Rust side says of
//! the same items. A difference names the item, both values and the line
//! of the header that defines the item, which the generator wrote beside
//! the program.
//!
//! The C program is a test's oracle and nothing else (CONTRIBUTING §3: a
//! test may invoke a reference implementation as an oracle): no C is
//! shipped, and the binding compiles none. A sysroot's headers are named in
//! the program's arguments by [`SYSROOT`]'s placeholder, read from the
//! variable the workspace's cargo configuration sets, so that the
//! generated file is the same on every machine.

use std::collections::BTreeMap;

use crate::run::Run;
use crate::timeout::Timeout;

/// The C compiler a probe is compiled with: LLVM 19's, as Debian installs
/// it and `ci/tools.tsv` names it for the binding job.
pub const CLANG: &str = "/usr/lib/llvm-19/bin/clang";

/// The variable that names the project's sysroot, whose placeholder
/// `$ATOMOS_SYSROOT` an argument of a probe of a sysroot's headers holds.
pub const SYSROOT: &str = "ATOMOS_SYSROOT";

atomos_error::error! {
    /// Why a probe could not be held to the Rust side.
    #[derive(Debug)]
    pub enum Error {
        /// An argument reads the sysroot's headers, and no sysroot is named.
        #[error(
            "the probe reads the sysroot's headers ({argument}), and {SYSROOT} names no sysroot: \
             the workspace's cargo configuration sets it"
        )]
        Unrooted {
            /// The argument.
            argument: String,
        },
        /// The probe's directory or program could not be written.
        #[error("the probe could not be written")]
        Unwritten(#[source] std::io::Error),
        /// clang or the program could not be run to its end: boxed, a run's
        /// error being large beside the others.
        #[error(transparent)]
        Unrun(Box<crate::run::Error>),
        /// clang refused the program over the headers.
        #[error("the probe does not compile against the headers: {said}")]
        Uncompiled {
            /// What clang said.
            said: String,
        },
        /// The program ended otherwise than well.
        #[error("the probe ended with {status}: {said}")]
        Ended {
            /// How it ended.
            status: std::process::ExitStatus,
            /// What it said on its standard error.
            said: String,
        },
        /// The two sides differ.
        #[error("the items written by hand differ from the headers:\n{}", found.join("\n"))]
        Differs {
            /// Each difference, naming the item, both values and its place.
            found: Vec<String>,
        },
    }
}

/// A probe the generator wrote: the C program, the arguments clang reads
/// the headers with, and each item's place in them.
#[derive(Debug, Clone, Copy)]
pub struct Probe<'a> {
    /// The C program: one line `<item> <value>` for each item.
    pub c: &'a str,
    /// clang's arguments for the headers: `-I` directories, a sysroot's by
    /// the placeholder `$ATOMOS_SYSROOT`, and `-D` macros.
    pub arguments: &'a [&'a str],
    /// Where the headers define each item: its C name, and its header and
    /// line, `<openssl/err.h>:220`.
    pub places: &'a [(&'a str, &'a str)],
}

/// The C side of `probe` compiled and run, and what it said held to
/// `rust`, the Rust side's value of each item by its key.
///
/// # Panics
///
/// Where the program cannot be compiled or run, an argument names the
/// sysroot and [`SYSROOT`] does not, or the two sides differ: with every
/// difference, each naming the item and its place.
#[track_caller]
pub fn held(probe: &Probe<'_>, rust: &[(&str, String)]) {
    let sysroot = std::env::var(SYSROOT).ok();
    if let Err(why) = compared(probe, rust, sysroot.as_deref(), CLANG) {
        panic!("{}", atomos_error::said(&why));
    }
}

/// [`held`]'s work, the sysroot `sysroot` and the compiler `clang`: the
/// differences, or why the probe could not be compiled or run.
///
/// # Errors
///
/// [`Error`], saying what failed.
pub fn compared(
    probe: &Probe<'_>,
    rust: &[(&str, String)],
    sysroot: Option<&str>,
    clang: &str,
) -> Result<(), Error> {
    let arguments = arguments(probe.arguments, sysroot)?;
    let directory = tempfile::tempdir().map_err(Error::Unwritten)?;
    let (source, program) = (
        directory.path().join("probe.c"),
        directory.path().join("probe"),
    );
    std::fs::write(&source, probe.c).map_err(Error::Unwritten)?;
    let compiled = Run::new(clang)
        .args(["-std=c11", "-w", "-o"])
        .args([program.as_os_str(), source.as_os_str()])
        .args(&arguments)
        .timeout(Timeout::Start)
        .output()
        .map_err(Box::new)
        .map_err(Error::Unrun)?;
    if !compiled.status.success() {
        return Err(Error::Uncompiled {
            said: String::from_utf8_lossy(&compiled.stderr).into_owned(),
        });
    }
    let answered = Run::new(&program)
        .output()
        .map_err(Box::new)
        .map_err(Error::Unrun)?;
    if !answered.status.success() {
        return Err(Error::Ended {
            status: answered.status,
            said: String::from_utf8_lossy(&answered.stderr).into_owned(),
        });
    }
    let found = differences(
        probe.places,
        &String::from_utf8_lossy(&answered.stdout),
        rust,
    );
    if found.is_empty() {
        Ok(())
    } else {
        Err(Error::Differs { found })
    }
}

/// `arguments` with the placeholder `$ATOMOS_SYSROOT` replaced by
/// `sysroot`.
///
/// # Errors
///
/// [`Error::Unrooted`], where an argument holds the placeholder and
/// `sysroot` is none.
pub fn arguments(arguments: &[&str], sysroot: Option<&str>) -> Result<Vec<String>, Error> {
    let placeholder = format!("${SYSROOT}");
    arguments
        .iter()
        .map(
            |argument| match (argument.contains(&placeholder), sysroot) {
                (false, _) => Ok((*argument).to_owned()),
                (true, Some(sysroot)) => Ok(argument.replace(&placeholder, sysroot)),
                (true, None) => Err(Error::Unrooted {
                    argument: (*argument).to_owned(),
                }),
            },
        )
        .collect()
}

/// The item a key names: its second word, without the arguments of a
/// call -- `ERR_GET_LIB` of `call ERR_GET_LIB(0x1)`.
fn item(key: &str) -> &str {
    let named = key.split(' ').nth(1).unwrap_or(key);
    named.split('(').next().unwrap_or(named)
}

/// Where `places` say the item of `key` is defined.
fn place<'a>(places: &[(&str, &'a str)], key: &str) -> &'a str {
    let item = item(key);
    places
        .iter()
        .find_map(|(name, place)| (*name == item).then_some(*place))
        .unwrap_or("no place the generator found")
}

/// What `c_said` -- the C side's lines, `<key> <value>` -- and `rust`
/// differ in, a line each, in the C side's order and then the Rust side's:
/// a value two sides give differently, a key one side alone gives, and a
/// line of the C side that is no item. None where they agree.
#[must_use]
pub fn differences(places: &[(&str, &str)], c_said: &str, rust: &[(&str, String)]) -> Vec<String> {
    let rust: BTreeMap<&str, &str> = rust
        .iter()
        .map(|(key, value)| (*key, value.as_str()))
        .collect();
    let mut found = Vec::new();
    let mut seen = Vec::new();
    for line in c_said.lines() {
        let Some((key, value)) = line.rsplit_once(' ') else {
            found.push(format!(
                "the C side said a line that names no item: {line:?}"
            ));
            continue;
        };
        seen.push(key);
        let at = place(places, key);
        match rust.get(key) {
            Some(theirs) if *theirs == value => {}
            Some(theirs) => found.push(format!("{key}: C {value} ({at}), Rust {theirs}")),
            None => found.push(format!(
                "{key}: C {value} ({at}), and the Rust side says nothing of it"
            )),
        }
    }
    for (key, value) in &rust {
        if !seen.contains(key) {
            found.push(format!(
                "{key}: Rust {value}, and the C side says nothing of it ({})",
                place(places, key)
            ));
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::{CLANG, Error, Probe, arguments, compared, differences, held};

    /// Where the tests' items are defined.
    const PLACES: &[(&str, &str)] = &[("A", "<a.h>:3"), ("f", "<a.h>:9")];

    /// The Rust side of the tests' items.
    fn rust() -> Vec<(&'static str, String)> {
        vec![
            ("layout A size", "8".to_owned()),
            ("call f(0x1) value", "-2".to_owned()),
        ]
    }

    /// Verifies: REQ-TEST-887. Technique: equivalence partitioning, a case
    /// for each way two sides part. Oracle: specification -- each
    /// difference names the item, both values and the header's line.
    #[test]
    fn each_difference_names_the_item_both_values_and_the_header_s_line() {
        assert_eq!(
            differences(PLACES, "layout A size 8\ncall f(0x1) value -2\n", &rust()),
            Vec::<String>::new()
        );
        assert_eq!(
            differences(PLACES, "layout A size 16\ncall f(0x1) value -2\n", &rust()),
            ["layout A size: C 16 (<a.h>:3), Rust 8"]
        );
        assert_eq!(
            differences(
                PLACES,
                "layout A size 8\nconst B value 1\nnothing\n",
                &rust()
            ),
            [
                "const B value: C 1 (no place the generator found), and the Rust side says \
                 nothing of it",
                "the C side said a line that names no item: \"nothing\"",
                "call f(0x1) value: Rust -2, and the C side says nothing of it (<a.h>:9)",
            ]
        );
    }

    /// Verifies: REQ-TEST-887. Technique: equivalence partitioning.
    /// Oracle: specification -- the placeholder is the sysroot's path,
    /// and refused where no variable names it.
    #[test]
    fn a_sysroot_s_placeholder_is_the_variable_s_path_or_refused() {
        let given = ["-I$ATOMOS_SYSROOT/usr/include/z", "-D_GNU_SOURCE"];
        assert_eq!(
            arguments(&given, Some("/s")).expect("rooted"),
            ["-I/s/usr/include/z", "-D_GNU_SOURCE"]
        );
        assert_eq!(
            arguments(&given[1..], None).expect("no sysroot needed"),
            ["-D_GNU_SOURCE"]
        );
        assert!(
            arguments(&given, None).is_err_and(|why| matches!(
                &why,
                Error::Unrooted { argument } if argument == given[0]
            ) && why
                .to_string()
                .contains("ATOMOS_SYSROOT names no")),
            "a sysroot's headers with no sysroot"
        );
    }

    /// Verifies: REQ-TEST-887. Technique: a worked example and error
    /// guessing, LLVM 19's clang run. Oracle: the C compiler -- a probe
    /// that agrees passes, one that differs fails naming the item, and
    /// one that does not compile, does not end well, names no sysroot it
    /// needs or has no compiler fails saying so.
    #[test]
    fn a_probe_is_compiled_run_and_held_to_the_rust_side() {
        let c = "#include <stdio.h>\nint main(void) {\n  printf(\"layout A size %zu\\n\", \
                 sizeof(long));\n  printf(\"call f(0x1) value %d\\n\", -2);\n  return 0;\n}\n";
        let probe = Probe {
            c,
            arguments: &["-DUNUSED"],
            places: PLACES,
        };
        held(&probe, &rust());
        let said = |probe: &Probe<'_>, rust: &[(&str, String)], clang: &str| {
            atomos_error::said(&compared(probe, rust, None, clang).expect_err("a failure"))
        };
        assert!(
            said(&probe, &[("layout A size", "4".to_owned())], CLANG)
                .contains("layout A size: C 8 (<a.h>:3), Rust 4")
        );
        let broken = Probe {
            c: "int main(void) { return undeclared; }\n",
            ..probe
        };
        assert!(said(&broken, &rust(), CLANG).contains("does not compile"));
        let failing = Probe {
            c: "int main(void) { return 3; }\n",
            ..probe
        };
        assert!(said(&failing, &rust(), CLANG).contains("the probe ended with"));
        let rooted = Probe {
            arguments: &["-I$ATOMOS_SYSROOT/usr/include"],
            ..probe
        };
        assert!(said(&rooted, &rust(), CLANG).contains("names no sysroot"));
        assert!(said(&probe, &rust(), "/nonexistent/clang").contains("could not be started"));
        let unheld = std::panic::catch_unwind(|| held(&failing, &rust()));
        assert!(unheld.is_err(), "held panics where the probe fails");
    }
}
