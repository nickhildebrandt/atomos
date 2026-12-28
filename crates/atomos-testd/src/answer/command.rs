// SPDX-License-Identifier: Apache-2.0

//! The claim of a command that succeeds: its command run, and its end the
//! answer -- which an attack's command is answered by too, once what it
//! takes may be taken ([`super::attack`]), its attacker watched meanwhile
//! for the first sight of it outside its bound's reach ([`watched`]).

use atomos_test_world::answer::Overrun;
use atomos_test_world::patience::patience_of;

use super::{Answer, Ran, content, ended, output_of, ran_once, with_command};
use crate::overrun::Watch;

/// How a `timeout(1)` that ran out says it ended, as the standard library
/// says a status: 124.
const RAN_OUT: &str = "exit status: 124";

/// Whether `argv` ends well: the claim of a command that succeeds.
pub(super) fn succeeded(argv: &[&str]) -> Answer {
    if argv.is_empty() {
        return Answer::Failed("no command to run".to_owned());
    }
    answered(argv, output_of(argv))
}

/// Whether the attack `argv` ends well, its attacker watched for `overrun`
/// meanwhile (decision 0152, amended 2026-12-27): where the watch saw the
/// attacker past its bound, its script is ended by its `TERM` and the claim
/// fails saying what was seen, and how the command then ended beside it.
pub(super) fn watched(argv: &[&str], overrun: Overrun) -> Answer {
    if argv.is_empty() {
        return Answer::Failed("no command to run".to_owned());
    }
    let mut watch = Watch::on_the_machine(overrun);
    answered(
        argv,
        ran_once(argv, patience_of(argv), &mut || watch.seen()),
    )
}

/// The answer of a command `argv` that ran as `ran` says: it held where it
/// ended well and was not ended for a reason of the daemon's; otherwise
/// failed, saying that reason first, and after it how the command ended,
/// what it said and the command, cut where it is long ([`with_command`]).
/// A claim's own `timeout` that ran out -- its status 124 (GNU coreutils'
/// `timeout(1)`), the daemon having ended nothing -- is said first as such:
/// the script's `TERM` came from its time, which the script's own note,
/// written for either sender of it, does not tell.
fn answered(argv: &[&str], ran: Result<Ran, String>) -> Answer {
    match ran {
        // What it said, printed and complained of: what it was judged by.
        Ok(ran) if ran.worked && ran.ended_for.is_none() => Answer::Ok(content(&ran.said)),
        // How it ended and what it said whole -- the reason a claim gives,
        // which a script says as it fails -- and after it the command, cut
        // where it is long: a script's text is the claims file's, which
        // the answer's `asked=` says too (roadmap M0.649).
        Ok(Ran {
            status,
            said,
            ended_for,
            ..
        }) => {
            let exited = with_command(&ended(&format!("exited with {status}"), &said), argv);
            let timed = argv
                .first()
                .is_some_and(|program| std::path::Path::new(program).ends_with("timeout"));
            Answer::Failed(match ended_for {
                Some(why) => format!("{why}; and {exited}"),
                None if timed && status == RAN_OUT => format!("its timeout ran out; and {exited}"),
                None => exited,
            })
        }
        Err(why) => Answer::Failed(why),
    }
}

#[cfg(test)]
mod tests {
    use atomos_test_world::answer::Overrun;

    use super::{Answer, Ran, answered, content, succeeded, watched};

    /// Verifies: REQ-BOOT-222. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_command_ended_for_the_daemon_s_reason_fails_saying_it_first() {
        // Decision table over how the command ended and whether the daemon
        // ended it: it holds only where it ended well by itself; ended by
        // the daemon, it fails with the daemon's reason first, however it
        // ended; no command at all is none to run. Oracle: the claim's
        // specification, docs/boot/testd.md's `attack` row.
        let ran = |worked, ended_for: Option<&str>| {
            Ok(Ran {
                worked,
                status: if worked {
                    "exit status: 0"
                } else {
                    "exit status: 124"
                }
                .to_owned(),
                printed: String::new(),
                said: "noted\n".to_owned(),
                whole: true,
                ended_for: ended_for.map(str::to_owned),
            })
        };
        assert_eq!(
            answered(&["x"], ran(true, None)),
            Answer::Ok(content("noted\n"))
        );
        assert_eq!(
            answered(&["x"], ran(false, None)),
            Answer::Failed("exited with exit status: 124: noted; the command: x".to_owned())
        );
        for worked in [true, false] {
            let Answer::Failed(why) = answered(&["x"], ran(worked, Some("seen past its bound")))
            else {
                panic!("held although ended");
            };
            assert!(
                why.starts_with("seen past its bound; and exited with exit status: "),
                "{why}"
            );
        }
        // A claim's own time ran out, and the daemon ended nothing: said
        // first, of a `timeout` alone.
        let Answer::Failed(why) = answered(&["timeout", "5", "x"], ran(false, None)) else {
            panic!("held although its time ran out");
        };
        assert_eq!(
            why,
            "its timeout ran out; and exited with exit status: 124: noted; the command: timeout 5 x"
        );
        let Answer::Failed(why) = answered(&["/usr/bin/timeout", "5", "x"], ran(false, None))
        else {
            panic!("held although its time ran out");
        };
        assert!(why.starts_with("its timeout ran out; and "), "{why}");
        let none = Answer::Failed("no command to run".to_owned());
        assert_eq!(succeeded(&[]), none);
        assert_eq!(watched(&[], Overrun::Slice), none);
    }
}
