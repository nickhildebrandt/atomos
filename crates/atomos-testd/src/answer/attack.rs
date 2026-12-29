// SPDX-License-Identifier: Apache-2.0

//! An attack's answer (decision 0152): its command answered as the claim
//! of a command that succeeds is ([`succeeded`]), once what it takes may be
//! taken -- this server's voter of its cluster's etcd only while the other
//! voters keep the quorum without it (decision 0148, amended 2026-12-26).

use atomos_test_world::answer::Takes;
use atomos_test_world::claim::Argv;

use super::Answer;
use super::command::succeeded;

/// An attack that `takes` what it says, `argv` its command (decision
/// 0152): its command answered as any other's -- made only once `kept` says
/// the other voters keep the cluster's quorum without this server, where it
/// takes the voter (decision 0148, amended 2026-12-26), and failed saying
/// why where they do not.
pub(super) fn attacked(
    takes: Takes,
    argv: &Argv,
    kept: impl FnOnce() -> Result<(), String>,
) -> Answer {
    match takes {
        Takes::Workload => succeeded(argv),
        Takes::Voter => match kept() {
            Ok(()) => succeeded(argv),
            Err(why) => Answer::Failed(format!("not made: {why}")),
        },
    }
}

#[cfg(test)]
mod tests {
    use atomos_test_world::answer::Takes;
    use atomos_test_world::claim::Argv;

    use super::super::Answer;

    #[test]
    fn an_attack_on_a_voter_is_made_only_once_the_others_keep_the_quorum() {
        // Requirement: decision 0148, amended 2026-12-26 -- an attack that
        // takes this server's voter is made only once the other voters keep
        // the quorum without it, and fails naming why where they do not;
        // one that takes the workload alone asks nothing. Technique:
        // equivalence partitioning over what it takes (the workload, the
        // voter) and over the quorum's answer; a word of neither is no
        // claim at all (the claims file's reader refuses it). Oracle: the
        // command's own end, and whether the quorum was asked.
        let asked = std::cell::Cell::new(0);
        let kept = |answer: Result<(), String>| {
            let asked = &asked;
            move || {
                asked.set(asked.get() + 1);
                answer
            }
        };
        assert_eq!(
            super::attacked(Takes::Voter, &Argv::from(["true"]), kept(Ok(()))),
            Answer::Ok(super::super::content(""))
        );
        assert!(super::attacked(Takes::Voter, &Argv::from(["false"]), kept(Ok(()))).fails());
        assert_eq!(asked.get(), 2);
        // Without the quorum: not made -- `false` would fail otherwise for
        // its own reason -- and said why.
        assert_eq!(
            super::attacked(
                Takes::Voter,
                &Argv::from(["false"]),
                kept(Err("1 of the 2 other voters answered".to_owned()))
            ),
            Answer::Failed("not made: 1 of the 2 other voters answered".to_owned())
        );
        // The workload's alone: the quorum never asked.
        assert_eq!(
            super::attacked(
                Takes::Workload,
                &Argv::from(["true"]),
                kept(Err("unasked".to_owned()))
            ),
            Answer::Ok(super::super::content(""))
        );
        assert_eq!(asked.get(), 3);
    }
}
