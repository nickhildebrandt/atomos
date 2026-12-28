// SPDX-License-Identifier: Apache-2.0

//! The workload core (roadmap M5.87, part 1): workloads, the entries that
//! keep their data and the references between them, read from a project
//! file and checked one way whoever declares them (research
//! `platform-services.md` §3, §4).
//!
//! Each test names its technique and its oracle. The oracles are the
//! written rules -- the study's §4.3 table of classes, decision 0100's
//! rulebook, decision 0127's placement -- stated as expected values, never
//! computed by the code under test.

mod choices;
mod contract;
mod disruption;
mod fields;
mod findings;
mod names;
mod objectives;
mod objects;
mod placement;
mod properties;
mod references;
mod secrets;
mod shown;

use std::fmt::Write as _;

use atomos_config::error::{Contradiction, Error, Invalid};
use atomos_config::project::{self, Project};
use atomos_config::workload::{Context, Declared, Platform};

/// The machines a project of [`project`] has, in its order: each a single
/// machine that may hold a workload's data.
const MACHINES: [&str; 3] = ["alpha", "beta", "gamma"];

/// A project of the first `machines` of [`MACHINES`] and a class of kiosks
/// -- whose machines hold no workload's data -- on the network `lan`, its
/// blocks `tail` after them.
fn project_of_machines(machines: usize, tail: &str) -> String {
    let mut source = String::from(
        "name: office\n\
         domain: office.example.com\n\
         networks:\n  \
         - name: lan\n    \
         range: 192.168.10.0/24\n    \
         subdomain: hq\n\
         machines:\n",
    );
    for name in MACHINES.iter().take(machines) {
        write!(source, "  - name: {name}\n    instances: one\n").expect("written to a string");
    }
    source.push_str("  - name: kiosk\n    instances: many\n");
    source.push_str(tail);
    source
}

/// `source`, read as `atomos validate` reads a project file.
fn read_source(source: &str) -> Result<Project, Error> {
    project::read(project::FILE, source)
}

/// `source`, which the rules take.
fn taken_as_valid(source: &str) -> Project {
    read_source(source).unwrap_or_else(|error| {
        panic!(
            "refused:\n{}\n--- of ---\n{source}",
            atomos_error::said(&error)
        )
    })
}

/// The refusal of one field of `source`.
fn refusal_of_project(source: &str) -> Invalid {
    match read_source(source) {
        Err(Error::Invalid(invalid)) => *invalid,
        Err(other) => panic!(
            "refused otherwise:\n{}\n--- of ---\n{source}",
            atomos_error::said(&other)
        ),
        Ok(_) => panic!("taken:\n{source}"),
    }
}

/// The refusal of `source` as lines that do not hold together.
fn contradiction_of(source: &str) -> Contradiction {
    match read_source(source) {
        Err(Error::Contradiction(contradiction)) => *contradiction,
        Err(other) => panic!(
            "refused otherwise:\n{}\n--- of ---\n{source}",
            atomos_error::said(&other)
        ),
        Ok(_) => panic!("taken:\n{source}"),
    }
}

/// The checked model of `project`, as the project's check builds it.
fn platform(project: &Project) -> Platform<'_> {
    Platform::of(
        &Context::of(project, &[]),
        &[Declared::by_the_project(project, project::FILE)],
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The line of `source` that holds `text` first, counted from one.
fn line_of(source: &str, text: &str) -> u64 {
    let index = source
        .lines()
        .position(|line| line.contains(text))
        .unwrap_or_else(|| panic!("no line holds {text:?}"));
    u64::try_from(index + 1).expect("a line number")
}

/// The line of `source` that holds `text` last, counted from one.
fn last_line_of(source: &str, text: &str) -> u64 {
    let lines: Vec<&str> = source.lines().collect();
    let index = lines
        .iter()
        .rposition(|line| line.contains(text))
        .unwrap_or_else(|| panic!("no line holds {text:?}"));
    u64::try_from(index + 1).expect("a line number")
}

/// A digest-pinned image reference, as a workload names its image.
const IMAGE: &str = "registry.example.org/shop@sha256:\
                     4f1c0e5b0d6a2f3e4c5b6a7d8e9f00112233445566778899aabbccddeeff0011";
