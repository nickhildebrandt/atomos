// SPDX-License-Identifier: Apache-2.0

//! The prober's own state beside a claim that failed (docs/boot/testd.md,
//! "The prober's state beside a failure"): every namespace it made, and in
//! each it stands in, its links with what each received and sent, its
//! addresses, its routes, its neighbours and what listens there -- the echo
//! a crossing connects to among them. Said before the failed claim's own
//! line, the moment it is final, so that a connection that did not get
//! through is told apart by what the prober held: a listener gone, a
//! neighbour of the machine's gone stale, a wire that received nothing, a
//! namespace a claim before left behind. `atomos test` reads the machine's
//! side of the same moment on the machine's line (`network`).

use std::time::Duration;

use atomos_test_world::network_state::{Probed, Stood, Subject};

use crate::answer::output_within;

/// How long each command is given: `ip` and `ss` print a namespace's state
/// in milliseconds.
const PATIENCE: Duration = Duration::from_secs(10);

/// What the prober holds in each of `namespaces`, a line each
/// ([`atomos_test_world::network_state::Probed`]): each namespace `ip netns
/// list` names, then for each of `namespaces` each line of each part --
/// `links`, `addresses`, `routes`, `neighbours`, `listening` -- or why it
/// could not be read. `run` runs a command and says what it printed, or why
/// it did not.
pub(super) fn said<'n>(
    namespaces: impl IntoIterator<Item = &'n str>,
    run: impl Fn(&[&str]) -> Result<String, String>,
) -> Vec<String> {
    let mut said = Vec::new();
    let mut part = |subject: Subject, argv: &[&str]| match run(argv) {
        Ok(printed) => said.extend(printed.lines().map(|line| {
            Probed::Printed {
                subject: subject.clone(),
                line: line.to_owned(),
            }
            .written()
        })),
        Err(why) => said.push(Probed::Failed { subject, why }.written()),
    };
    part(Subject::Namespaces, &["ip", "netns", "list"]);
    for namespace in namespaces {
        let parts: [(Stood, &[&str]); 5] = [
            (Stood::Links, &["ip", "-n", namespace, "-s", "link", "show"]),
            (
                Stood::Addresses,
                &["ip", "-n", namespace, "-br", "addr", "show"],
            ),
            (Stood::Routes, &["ip", "-n", namespace, "route", "show"]),
            (Stood::Neighbours, &["ip", "-n", namespace, "neigh", "show"]),
            (
                Stood::Listening,
                &["ss", "-N", namespace, "-H", "-l", "-n", "-t", "-u"],
            ),
        ];
        for (part_of, argv) in parts {
            part(
                Subject::Namespace {
                    name: namespace.to_owned(),
                    part: part_of,
                },
                argv,
            );
        }
    }
    said
}

/// `argv` run within the patience: what it printed, or why it did not.
pub(super) fn run(argv: &[&str]) -> Result<String, String> {
    match output_within(argv, PATIENCE) {
        Ok(ran) if ran.worked => Ok(ran.printed),
        Ok(ran) => Err(ran.said.trim().to_owned()),
        Err(why) => Err(why.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::{run, said};

    #[test]
    fn a_command_says_what_it_printed_or_why_it_did_not() {
        assert_eq!(run(&["printf", "probe1\n"]), Ok("probe1\n".to_owned()));
        assert!(run(&["false"]).is_err());
        assert!(run(&["/nonexistent/atomos-testd/ip"]).is_err());
    }

    #[test]
    fn every_namespace_and_each_part_of_one_stood_in_is_said_or_why_not() {
        // Technique: partition -- a part read, one printed nothing, one that
        // could not be read. Oracle: docs/boot/testd.md, "The prober's state
        // beside a failure": the namespaces first, then each part of each
        // namespace stood in, a line each, escaped, and `failed` with why.
        let said = said(["probe2"], |argv| match argv {
            ["ip", "netns", "list"] => Ok("probe1\nprobe2\n".to_owned()),
            ["ip", "-n", "probe2", "-br", "addr", "show"] => {
                Ok("wire\tUP\t172.16.20.254/24\n".to_owned())
            }
            ["ss", "-N", "probe2", ..] => Err("ss: no such namespace".to_owned()),
            _ => Ok(String::new()),
        });
        assert_eq!(
            said,
            [
                "TESTD probed network namespaces\tprobe1",
                "TESTD probed network namespaces\tprobe2",
                "TESTD probed network probe2 addresses\twire\\tUP\\t172.16.20.254/24",
                "TESTD probed network probe2 listening failed\tss: no such namespace",
            ]
        );
    }

    #[test]
    fn a_line_of_the_prober_s_state_is_no_answer() {
        // Oracle: docs/boot/testd.md, "What it says" -- a line whose word
        // after `TESTD probed ` is no verdict is no answer, so that `atomos
        // test` counts none of these as a claim.
        for line in said(["probe2"], |_| Ok("x\n".to_owned())) {
            assert_eq!(
                atomos_test_world::answer::Answer::read(&line),
                None,
                "{line}"
            );
        }
    }
}
