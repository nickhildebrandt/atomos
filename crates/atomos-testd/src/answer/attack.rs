// SPDX-License-Identifier: Apache-2.0

//! An attack's answer (decision 0152): its command answered as the claim
//! of a command that succeeds is ([`succeeded`]), once what it takes may be
//! taken -- this server's voter of its cluster's etcd only while the other
//! voters keep the quorum without it (decision 0148, amended 2026-12-26).

use atomos_test_world::answer::Takes;

use super::Answer;
use super::command::succeeded;

/// An attack, `fields` what it takes and its command (decision 0152):
/// its command answered as any other's -- made only once `kept` says the
/// other voters keep the cluster's quorum without this server, where it
/// takes the voter (decision 0148, amended 2026-12-26), and failed saying
/// why where they do not.
pub(super) fn attacked(fields: &[&str], kept: impl FnOnce() -> Result<(), String>) -> Answer {
    let [takes, argv @ ..] = fields else {
        return Answer::Failed("an attack that says nothing of what it takes".to_owned());
    };
    match Takes::read(takes) {
        Some(Takes::Workload) => succeeded(argv),
        Some(Takes::Voter) => match kept() {
            Ok(()) => succeeded(argv),
            Err(why) => Answer::Failed(format!("not made: {why}")),
        },
        None => Answer::Failed(format!(
            "an attack that takes {takes:?}, which is neither the workload nor a voter"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::super::Answer;

    #[test]
    fn an_attack_on_a_voter_is_made_only_once_the_others_keep_the_quorum() {
        // Requirement: decision 0148, amended 2026-12-26 -- an attack that
        // takes this server's voter is made only once the other voters keep
        // the quorum without it, and fails naming why where they do not;
        // one that takes the workload alone asks nothing. Technique:
        // equivalence partitioning over what it takes (the workload, the
        // voter, a word of neither, nothing said) and over the quorum's
        // answer. Oracle: the command's own end, and whether the quorum was
        // asked.
        let asked = std::cell::Cell::new(0);
        let kept = |answer: Result<(), String>| {
            let asked = &asked;
            move || {
                asked.set(asked.get() + 1);
                answer
            }
        };
        assert_eq!(
            super::attacked(&["voter", "true"], kept(Ok(()))),
            Answer::Ok(super::super::content(""))
        );
        assert!(super::attacked(&["voter", "false"], kept(Ok(()))).fails());
        assert_eq!(asked.get(), 2);
        // Without the quorum: not made -- `false` would fail otherwise for
        // its own reason -- and said why.
        assert_eq!(
            super::attacked(
                &["voter", "false"],
                kept(Err("1 of the 2 other voters answered".to_owned()))
            ),
            Answer::Failed("not made: 1 of the 2 other voters answered".to_owned())
        );
        // The workload's alone: the quorum never asked.
        assert_eq!(
            super::attacked(&["workload", "true"], kept(Err("unasked".to_owned()))),
            Answer::Ok(super::super::content(""))
        );
        assert_eq!(asked.get(), 3);
        for (fields, why) in [
            (
                &["the pool", "true"][..],
                "an attack that takes \"the pool\", which is neither the workload nor a voter",
            ),
            (&[][..], "an attack that says nothing of what it takes"),
            (&["workload"][..], "no command to run"),
        ] {
            assert_eq!(
                super::attacked(fields, kept(Ok(()))),
                Answer::Failed(why.to_owned()),
                "{fields:?}"
            );
        }
    }
}
