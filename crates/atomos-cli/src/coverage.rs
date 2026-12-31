// SPDX-License-Identifier: Apache-2.0

//! `atomos coverage show [-p <path>] [-m <name>]... [--record <file>]`: how
//! much of the surface
//! a machine declares for its own software the project's tests reach
//! (decision 0277 §9, roadmap M3.154) -- each part beside the claims atomos
//! derives for it and the project's tests that ask it, by what they ask and,
//! from a run's record, by what the run saw; for each part no test
//! reaches, a test to copy; and what each of its services may do, the
//! listing the build lays beside its unit (decision 0411 item 5), made
//! from the same manifest before the machine is built.
//!
//! A noun of its own with the standard verb `show` (the command-line
//! standard's grammar, CLI-001, CLI-003 and CLI-010): what is shown is one
//! thing in full, a project's coverage, and it changes nothing. The project
//! is scope, `-p` (CLI-022), and so are its machines, `-m` (CLI-023): the
//! coverage is the object. It reads the configuration as every command does,
//! binds it as `validate` does, so that the claims it names are the ones
//! `validate` lists ([`crate::claiming::bound`]), reads the record named,
//! and writes nothing: the summary on standard error,
//! the proposals -- what a person copies -- on standard output, the
//! command's answer.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use anyhow::{Context as _, Error};
use atomos_config::coverage::record::{self, Record};
use atomos_config::coverage::{Coverage, Covered, covered};
use atomos_output::{Output, Summary};
use atomos_program_manifest::rights::Rights;

use crate::command_line::arguments::{CoverageShowArguments, Coverages, Scope};
use crate::reading::{self, Reading};

/// `atomos coverage <verb>`.
pub(crate) fn command(what: &Coverages, output: &Output) -> Result<(), Error> {
    match what {
        Coverages::Show(arguments) => show(arguments, output),
    }
}

/// `atomos coverage show`: for each machine the configuration names, its
/// surface and what asks it, said; the proposals of all of them answered.
fn show(arguments: &CoverageShowArguments, output: &Output) -> Result<(), Error> {
    let CoverageShowArguments {
        scope: Scope { project, machines },
        record,
    } = arguments;
    let record = match record {
        Some(file) => Some(recorded(file)?),
        None => None,
    };
    let reading::Located {
        places, reminders, ..
    } = reading::located(project.project.as_deref())?;
    let places = reading::chosen(places, machines)?;
    let mut proposals = String::new();
    let mut hosts = Vec::new();
    for place in &places {
        let route = output.route(format!(
            "Show what asks the surface of {}",
            place.file().display()
        ));
        let reading = Reading::on(&route);
        let (display, mut read) = reading::checked(place, &route, &reading)?;
        // The claims `validate` lists, of the machine bound as it binds it.
        let (claimed, ()) = crate::claiming::bound(
            &display,
            &mut read,
            &crate::claiming::Binding::beside(place, None),
            |_| Ok(()),
        )?;
        route.plan();
        // What each of its own services may do, from the manifest its unit
        // is written from (decision 0411, rule 1).
        let rights = read
            .config
            .services
            .iter()
            .map(|service| atomos_modules::services::rights(&read.config, service))
            .collect::<Result<Vec<_>, _>>()?;
        let mut coverage = covered(&read.config, &claimed.claims);
        hosts.push(coverage.host.clone());
        if let Some(record) = &record {
            for note in uncounted(&coverage, record) {
                output.note(&note);
            }
            coverage = coverage.with(record);
        }
        let mut shown = summary(&display, &coverage, record.as_ref());
        for service in &rights {
            may_do(&mut shown, service);
        }
        output.summary(&shown);
        proposals.push_str(&proposed(&coverage));
    }
    if let Some(note) = record.as_ref().and_then(|record| unmatched(record, &hosts)) {
        output.note(&note);
    }
    reading::remind(output, &reminders);
    if !proposals.is_empty() {
        atomos_output::answer(&proposals);
    }
    Ok(())
}

/// For each test of `record`'s whose connections on `coverage`'s machine
/// count for none of its tests, one note naming its ports: a test taken out
/// or renamed since the run, or one that repeats a derived claim.
fn uncounted(coverage: &Coverage, record: &Record) -> Vec<String> {
    let mut by_test: BTreeMap<(&str, &str), Vec<String>> = BTreeMap::new();
    for connection in coverage.uncounted(record) {
        by_test
            .entry((&connection.machine, &connection.test))
            .or_default()
            .push(format!(
                "{} from {}",
                connection.port.written(),
                connection.network
            ));
    }
    by_test
        .into_iter()
        .map(|((host, test), ports)| {
            format!(
                "{}: the record says {host} took a connection on {} while {test} was asked, \
                 which is no test of its that counts -- one taken out or renamed since the \
                 run, or one that repeats a derived claim",
                coverage.machine,
                ports.join(", ")
            )
        })
        .collect()
}

/// Where `record` holds connections and names none of the machines shown,
/// by their host names `hosts`, the note that says the machines it names: a
/// host name a machine's settings gave it, which this command does not
/// read, or the record of another project.
fn unmatched(record: &Record, hosts: &[String]) -> Option<String> {
    if record
        .connections
        .iter()
        .any(|connection| hosts.contains(&connection.machine))
    {
        return None;
    }
    let mut named: Vec<&str> = record
        .connections
        .iter()
        .map(|connection| connection.machine.as_str())
        .collect();
    named.dedup();
    (!named.is_empty()).then(|| {
        format!(
            "the record names no machine shown here by its host name: it names {} -- a host \
             name a machine's settings gave it, or another project's machine",
            named.join(", ")
        )
    })
}

/// The record `file` holds, read.
fn recorded(file: &Path) -> Result<Record, Error> {
    let bytes = std::fs::read(file).with_context(|| format!("reading {}", file.display()))?;
    record::read(&bytes).with_context(|| format!("reading the record {}", file.display()))
}

/// What `coverage` says, laid out: how many parts the project's tests reach,
/// each part with the claims and the tests that ask it -- and what a run
/// saw, where its record was read -- each service's code as a coverage run
/// measured it, where the record holds a coverage run's services (decision
/// 0277 §9: one report beside the surface and atomos's claims), and the
/// tests that repeat a derived claim.
fn summary(display: &str, coverage: &Coverage, record: Option<&Record>) -> Summary {
    let run = record.is_some();
    let measured = record.filter(|record| !record.services.is_empty());
    let mut summary = Summary::new(format!("The surface of {}", coverage.machine));
    summary.row(["File", display]);
    let (reached, of) = coverage.reached();
    summary.row([
        "Reached".to_owned(),
        if of == 0 {
            "nothing declared: the machine runs no service of its own".to_owned()
        } else {
            format!(
                "{reached} of {of} parts by the project's own tests{}",
                if run {
                    ", by what they ask or what the run saw"
                } else {
                    ", by what they ask -- a run's record adds what it saw (--record)"
                }
            )
        },
    ]);
    let mut service: Option<&str> = None;
    for covered in &coverage.items {
        if service != Some(covered.item.service()) {
            if let (Some(record), Some(done)) = (measured, service) {
                summary.row(["Its code".to_owned(), code(record, &coverage.host, done)]);
            }
            service = Some(covered.item.service());
            summary.section(format!("The service {}", covered.item.service()));
        }
        summary.row([covered.item.to_string(), said(covered)]);
    }
    if let (Some(record), Some(done)) = (measured, service) {
        summary.row(["Its code".to_owned(), code(record, &coverage.host, done)]);
    }
    if !coverage.repeated.is_empty() {
        summary.section("Tests that repeat a derived claim (information)");
        for repeated in &coverage.repeated {
            summary.row([
                repeated.test.as_str(),
                &format!("asks exactly what {} asks", repeated.claim),
            ]);
        }
    }
    summary
}

/// What the service `rights` names may do, as its own section of the
/// summary: each part of its listing, and each grant in it with its reason
/// -- the listing the build lays beside its unit, before the machine is
/// built (the brief rightspage's item 4).
fn may_do(summary: &mut Summary, rights: &Rights) {
    summary.section(format!("What the service {} may do", rights.name));
    for section in &rights.sections {
        if section.entries.is_empty() {
            summary.row([section.bound.title(), section.bound.nothing()]);
        } else {
            summary.line(section.bound.title());
        }
        for entry in &section.entries {
            summary.row([entry.grant.as_str(), entry.because.as_str()]);
        }
        if let Some(unsaid) = section.bound.unsaid() {
            summary.line(unsaid);
        }
    }
}

/// What a coverage run's `record` says of the code of `machine`'s -- its
/// host name's -- service `service`: how much of it ran, why no coverage
/// was recorded, or that the run did not measure it.
fn code(record: &Record, machine: &str, service: &str) -> String {
    record.of_service(machine, service).map_or_else(
        || "not measured: the record holds no coverage of it".to_owned(),
        crate::testing::measuring::said,
    )
}

/// What asks one part, in a sentence a row holds.
fn said(covered: &Covered) -> String {
    let named = |ids: &[String]| match ids {
        [] => "none".to_owned(),
        ids => ids.join(", "),
    };
    let mut out = format!(
        "atomos's claims: {}; the project's tests: {}",
        named(&covered.claims),
        named(&covered.tests)
    );
    if !covered.connected.is_empty() {
        let _ = write!(
            out,
            "; connected in the run: {}",
            covered.connected.join(", ")
        );
    }
    if let Some(proposal) = &covered.proposal {
        let _ = write!(out, "; proposed: {}", proposal.name);
    } else if let Some(unproposed) = covered.unproposed {
        let _ = write!(out, "; nothing proposed: {}", unproposed.why());
    }
    out
}

/// The tests proposed for `coverage`'s machine, as lines to copy under its
/// `tests:`, its name and file said first; nothing where none is.
fn proposed(coverage: &Coverage) -> String {
    let entries: Vec<&str> = coverage
        .items
        .iter()
        .filter_map(|covered| covered.proposal.as_ref())
        .map(|proposal| proposal.entry.as_str())
        .collect();
    if entries.is_empty() {
        return String::new();
    }
    format!(
        "# {}: tests to copy under tests:, each with the part only you know to write\ntests:\n{}",
        coverage.machine,
        entries.concat()
    )
}

#[cfg(test)]
mod tests {
    use atomos_config::coverage::record::{Connection, Record};
    use atomos_config::coverage::{Coverage, Covered, Item, Proposal, Repeated, Unproposed};
    use atomos_config::schema::firewall::Port;

    use super::{proposed, said, summary, uncounted, unmatched};
    use crate::reading::Place;
    use crate::reading::chosen;

    /// A part of the release page's surface, asked by `claims` and `tests`.
    fn part(item: Item, claims: &[&str], tests: &[&str]) -> Covered {
        Covered {
            item,
            field: "services.reachable_from".to_owned(),
            line: Some(3),
            claims: claims.iter().map(|id| (*id).to_owned()).collect(),
            tests: tests.iter().map(|id| (*id).to_owned()).collect(),
            connected: Vec::new(),
            proposal: None,
            unproposed: None,
        }
    }

    /// The release page's port from home.
    fn port() -> Item {
        Item::Port {
            service: "releases".to_owned(),
            network: "home".to_owned(),
            port: Port::tcp(80),
        }
    }

    #[test]
    fn connections_that_count_for_no_test_are_said_once_for_each_test() {
        // Technique: equivalence partitioning over a record's connections
        // against the machine's counting tests: one of a test that counts,
        // two of a test that does not, and one of another machine's. Oracle:
        // proportionate findings -- one note for one cause, its ports named.
        let connection = |machine: &str, test: &str, network: &str, port| Connection {
            machine: machine.to_owned(),
            test: test.to_owned(),
            network: network.to_owned(),
            port,
        };
        let coverage = Coverage {
            machine: "gw".to_owned(),
            host: "gw".to_owned(),
            tests: vec!["tests:x".to_owned()],
            items: Vec::new(),
            repeated: Vec::new(),
        };
        let record = Record {
            connections: vec![
                connection("gw", "tests:gone", "home", Port::tcp(80)),
                connection("gw", "tests:gone", "lab", Port::tcp(443)),
                connection("gw", "tests:x", "home", Port::tcp(80)),
                connection("router", "tests:gone", "home", Port::tcp(80)),
            ],
            services: Vec::new(),
        };
        assert_eq!(
            uncounted(&coverage, &record),
            [
                "gw: the record says gw took a connection on tcp/80 from home, tcp/443 from lab \
                 while tests:gone was asked, which is no test of its that counts -- one taken \
                 out or renamed since the run, or one that repeats a derived claim"
            ]
        );
    }

    #[test]
    fn a_record_naming_none_of_the_machines_shown_is_noted_with_the_names_it_has() {
        // Technique: equivalence partitioning over a record against the
        // host names shown: one it names, none it names, and a record
        // that holds none. Oracle: the note's documented text (the manual's
        // "The test record and its reports", "What a run saw of the
        // surface"), each name once.
        let connection = |machine: &str| Connection {
            machine: machine.to_owned(),
            test: "tests:pages".to_owned(),
            network: "home".to_owned(),
            port: Port::tcp(80),
        };
        let record = Record {
            connections: vec![connection("gw"), connection("router"), connection("router")],
            services: Vec::new(),
        };
        let shown = ["gw".to_owned(), "nas".to_owned()];
        assert_eq!(unmatched(&record, &shown), None);
        assert_eq!(
            unmatched(&record, &shown[1..]).as_deref(),
            Some(
                "the record names no machine shown here by its host name: it names gw, router \
                 -- a host name a machine's settings gave it, or another project's machine"
            )
        );
        assert_eq!(unmatched(&Record::default(), &shown[1..]), None);
    }

    #[test]
    fn the_machines_named_are_chosen_of_the_project_s_and_one_it_lacks_refused() {
        // Technique: equivalence partitioning over `-m`: none, every
        // machine; one of the project's; one it lacks -- beside an image
        // named alone, which is no machine of a project. Oracle: the
        // command-line standard's scope (CLI-023) and the refusal's text.
        let machine = |name: &str| {
            crate::reading::machine_at(
                std::path::Path::new("atomos.project.yaml"),
                name,
                std::path::Path::new(&format!("{name}.atomos.yaml")),
            )
        };
        let places = || vec![machine("gw"), machine("nas"), Place::File("gw.efi".into())];
        assert_eq!(chosen(places(), &[]).expect("every one").len(), 3);
        let one = chosen(places(), &["nas".to_owned()]).expect("one");
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].file(), std::path::Path::new("nas.atomos.yaml"));
        let refused = chosen(places(), &["printer".to_owned()]).expect_err("refused");
        assert_eq!(
            atomos_error::said(refused.as_ref()),
            "the project has no machine called \"printer\"; its machines are gw, nas"
        );
    }

    #[test]
    fn a_part_is_said_with_what_asks_it_and_what_is_proposed_or_why_nothing_is() {
        // Technique: equivalence partitioning over a row: asked by both; by
        // atomos alone and a test proposed; by atomos alone and none
        // proposed; seen in a run. Oracle: the row's documented sentence.
        let both = part(
            port(),
            &["services:reachable/releases/home/tcp/80"],
            &["tests:x"],
        );
        assert_eq!(
            said(&both),
            "atomos's claims: services:reachable/releases/home/tcp/80; the project's tests: \
             tests:x"
        );
        let mut gap = part(port(), &["a", "b"], &[]);
        gap.proposal = Some(Proposal {
            name: "releases-home-tcp-80".to_owned(),
            open: "<page>".to_owned(),
            asks: "the page".to_owned(),
            entry: "  - name: releases-home-tcp-80\n".to_owned(),
        });
        assert_eq!(
            said(&gap),
            "atomos's claims: a, b; the project's tests: none; proposed: releases-home-tcp-80"
        );
        let mut unit = part(port(), &[], &[]);
        unit.unproposed = Some(Unproposed::Unit);
        assert_eq!(
            said(&unit),
            format!(
                "atomos's claims: none; the project's tests: none; nothing proposed: {}",
                Unproposed::Unit.why()
            )
        );
        let mut seen = part(port(), &[], &[]);
        seen.connected = vec!["tests:y".to_owned()];
        assert!(said(&seen).ends_with("; connected in the run: tests:y"));
    }

    #[test]
    fn the_proposals_are_answered_under_tests_and_nothing_where_there_are_none() {
        // Technique: equivalence partitioning over a machine's proposals:
        // none, and one. Oracle: the documented answer, the lines to copy
        // under `tests:`.
        let mut coverage = Coverage {
            machine: "gw".to_owned(),
            host: "gw".to_owned(),
            tests: Vec::new(),
            items: vec![part(port(), &[], &["tests:x"])],
            repeated: Vec::new(),
        };
        assert_eq!(proposed(&coverage), "");
        coverage.items[0].proposal = Some(Proposal {
            name: "n".to_owned(),
            open: "<page>".to_owned(),
            asks: "a page".to_owned(),
            entry: "  - name: n\n".to_owned(),
        });
        assert_eq!(
            proposed(&coverage),
            "# gw: tests to copy under tests:, each with the part only you know to write\n\
             tests:\n  - name: n\n"
        );
    }

    #[test]
    fn the_summary_says_how_much_is_reached_each_service_and_the_repetitions() {
        // Technique: equivalence partitioning over a machine's surface: one
        // part, asked, with a repetition, read with a record; and none.
        // Oracle: the summary's documented rows, built as the output lays
        // them out.
        let coverage = Coverage {
            machine: "gw".to_owned(),
            host: "gw".to_owned(),
            tests: Vec::new(),
            items: vec![part(port(), &[], &["tests:x"])],
            repeated: vec![Repeated {
                test: "tests:x".to_owned(),
                claim: "services:running/releases".to_owned(),
            }],
        };
        let expected = {
            let mut summary = atomos_output::Summary::new("The surface of gw");
            summary.row(["File", "gw.atomos.yaml"]);
            summary.row([
                "Reached",
                "1 of 1 parts by the project's own tests, by what they ask or what the run saw",
            ]);
            summary.section("The service releases");
            summary.row([
                "tcp/80 from home",
                "atomos's claims: none; the project's tests: tests:x",
            ]);
            summary.section("Tests that repeat a derived claim (information)");
            summary.row([
                "tests:x",
                "asks exactly what services:running/releases asks",
            ]);
            summary
        };
        assert_eq!(
            summary("gw.atomos.yaml", &coverage, Some(&Record::default())),
            expected
        );
        let empty = Coverage {
            machine: "gw".to_owned(),
            host: "gw".to_owned(),
            tests: Vec::new(),
            items: Vec::new(),
            repeated: Vec::new(),
        };
        let mut nothing = atomos_output::Summary::new("The surface of gw");
        nothing.row(["File", "gw.atomos.yaml"]);
        nothing.row([
            "Reached",
            "nothing declared: the machine runs no service of its own",
        ]);
        assert_eq!(summary("gw.atomos.yaml", &empty, None), nothing);
    }

    #[test]
    fn each_service_s_code_is_said_beside_its_surface_where_a_coverage_run_measured_it() {
        // Decision 0277 §9, roadmap M3.155: one report of the surface,
        // atomos's claims and the person's code. Technique: equivalence
        // partitions of a record's services: one measured with its shares,
        // one said unrecorded, one the run did not measure; and a record of
        // no coverage run, which says nothing of code. Oracle: the
        // summary's documented rows.
        use atomos_config::coverage::record::{Measured, Outcome, Share};
        let unit = |service: &str| {
            part(
                Item::Unit {
                    service: service.to_owned(),
                    unit: format!("{service}.service"),
                },
                &[],
                &[],
            )
        };
        let coverage = Coverage {
            machine: "gw".to_owned(),
            host: "gw".to_owned(),
            tests: Vec::new(),
            items: vec![unit("greeter"), unit("stubborn"), unit("spare")],
            repeated: Vec::new(),
        };
        let measured = |service: &str, outcome| Measured {
            machine: "gw".to_owned(),
            service: service.to_owned(),
            outcome,
        };
        let record = Record {
            connections: Vec::new(),
            services: vec![
                measured(
                    "greeter",
                    Outcome::Recorded {
                        lines: Share { covered: 7, of: 9 },
                        functions: Share { covered: 2, of: 3 },
                    },
                ),
                measured(
                    "stubborn",
                    Outcome::Unrecorded("the service does not exit on SIGTERM".to_owned()),
                ),
                Measured {
                    machine: "nas".to_owned(),
                    ..measured("spare", Outcome::Unrecorded("x".to_owned()))
                },
            ],
        };
        let shown = summary("gw.atomos.yaml", &coverage, Some(&record));
        let mut expected = atomos_output::Summary::new("The surface of gw");
        expected.row(["File", "gw.atomos.yaml"]);
        expected.row([
            "Reached",
            "0 of 3 parts by the project's own tests, by what they ask or what the run saw",
        ]);
        let none = "atomos's claims: none; the project's tests: none";
        for (service, code) in [
            (
                "greeter",
                "7 of 9 lines and 2 of 3 functions of the project's files ran",
            ),
            (
                "stubborn",
                "no coverage recorded: the service does not exit on SIGTERM",
            ),
            ("spare", "not measured: the record holds no coverage of it"),
        ] {
            expected.section(format!("The service {service}"));
            expected.row([format!("the unit {service}.service"), none.to_owned()]);
            expected.row(["Its code".to_owned(), code.to_owned()]);
        }
        assert_eq!(shown, expected);
        // A record of a run that measured nothing says nothing of code.
        let mut unmeasured = atomos_output::Summary::new("The surface of gw");
        unmeasured.row(["File", "gw.atomos.yaml"]);
        unmeasured.row([
            "Reached",
            "0 of 3 parts by the project's own tests, by what they ask or what the run saw",
        ]);
        for service in ["greeter", "stubborn", "spare"] {
            unmeasured.section(format!("The service {service}"));
            unmeasured.row([format!("the unit {service}.service"), none.to_owned()]);
        }
        assert_eq!(
            summary("gw.atomos.yaml", &coverage, Some(&Record::default())),
            unmeasured
        );
    }
}
