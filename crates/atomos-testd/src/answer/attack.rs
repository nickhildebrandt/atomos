// SPDX-License-Identifier: Apache-2.0

//! An attack's answer (decision 0152): its command answered as the claim
//! of a command that succeeds is, its attacker watched meanwhile for the
//! first sight of it outside its bound's reach ([`watched`]; decision 0152,
//! amended 2026-12-27), once what it takes may be taken -- this server's
//! voter of its cluster's etcd only while the other voters keep the quorum
//! without it (decision 0148, amended 2026-12-26).

use atomos_test_world::answer::{Overrun, Takes};

use super::Answer;
use super::command::watched;

/// An attack, `fields` what it takes, what its attacker is watched for and
/// its command (decision 0152): its command answered as any other's, its
/// attacker watched -- made only once `kept` says the other voters keep the
/// cluster's quorum without this server, where it takes the voter
/// (decision 0148, amended 2026-12-26), and failed saying why where they do
/// not.
pub(super) fn attacked(fields: &[&str], kept: impl FnOnce() -> Result<(), String>) -> Answer {
    let [takes, rest @ ..] = fields else {
        return Answer::Failed("an attack that says nothing of what it takes".to_owned());
    };
    let [overrun, argv @ ..] = rest else {
        return Answer::Failed("an attack that says nothing of what it is watched for".to_owned());
    };
    let Some(overrun) = Overrun::read(overrun) else {
        return Answer::Failed(format!(
            "an attack watched for {overrun:?}, which is no overrun the daemon watches for"
        ));
    };
    match Takes::read(takes) {
        Some(Takes::Workload) => watched(argv, overrun),
        Some(Takes::Voter) => match kept() {
            Ok(()) => watched(argv, overrun),
            Err(why) => Answer::Failed(format!("not made: {why}")),
        },
        None => Answer::Failed(format!(
            "an attack that takes {takes:?}, which is neither the workload nor a voter"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Answer, content};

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
            super::attacked(&["voter", "unwatched", "true"], kept(Ok(()))),
            Answer::Ok(super::super::content(""))
        );
        assert!(super::attacked(&["voter", "unwatched", "false"], kept(Ok(()))).fails());
        assert_eq!(asked.get(), 2);
        // Without the quorum: not made -- `false` would fail otherwise for
        // its own reason -- and said why.
        assert_eq!(
            super::attacked(
                &["voter", "unwatched", "false"],
                kept(Err("1 of the 2 other voters answered".to_owned()))
            ),
            Answer::Failed("not made: 1 of the 2 other voters answered".to_owned())
        );
        // The workload's alone: the quorum never asked.
        assert_eq!(
            super::attacked(
                &["workload", "unwatched", "true"],
                kept(Err("unasked".to_owned()))
            ),
            Answer::Ok(super::super::content(""))
        );
        assert_eq!(asked.get(), 3);
        for (fields, why) in [
            (
                &["the pool", "unwatched", "true"][..],
                "an attack that takes \"the pool\", which is neither the workload nor a voter",
            ),
            (&[][..], "an attack that says nothing of what it takes"),
            (&["workload", "unwatched"][..], "no command to run"),
        ] {
            assert_eq!(
                super::attacked(fields, kept(Ok(()))),
                Answer::Failed(why.to_owned()),
                "{fields:?}"
            );
        }
    }

    /// Verifies: REQ-BOOT-222. Technique: partition. Oracle: specification.
    #[test]
    fn an_attack_that_says_no_watch_of_the_daemon_s_is_failed_saying_so() {
        // Decision 0152, amended 2026-12-27: an attack's second field
        // names what its attacker is watched for; none, or a word the
        // daemon does not watch for, fails the claim unmade, saying so.
        // Partitions over the field: missing, unknown, known; the quorum
        // is never asked of a workload's attack.
        for (fields, why) in [
            (
                &["workload"][..],
                "an attack that says nothing of what it is watched for",
            ),
            (
                &["workload", "memory", "true"][..],
                "an attack watched for \"memory\", which is no overrun the daemon watches for",
            ),
        ] {
            assert_eq!(
                super::attacked(fields, || Err("unasked".to_owned())),
                Answer::Failed(why.to_owned()),
                "{fields:?}"
            );
        }
        assert_eq!(
            super::attacked(&["workload", "unwatched", "true"], || Err(
                "unasked".to_owned()
            )),
            Answer::Ok(content("")),
            "a workload's attack watched for nothing, ended well: what each watch reads is \
             the watch's own tests'"
        );
    }
}
