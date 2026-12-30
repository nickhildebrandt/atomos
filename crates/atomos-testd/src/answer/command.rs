// SPDX-License-Identifier: Apache-2.0

//! The claim of a command that succeeds: its command run, and its end the
//! answer -- which an attack's command is answered by too, once what it
//! takes may be taken ([`super::attack`]).

use super::{Answer, Ran, content, ended, output_of, with_command};

/// Whether `argv` ends well: the claim of a command that succeeds, and of
/// an attack.
pub(super) fn succeeded(argv: &[&str]) -> Answer {
    if argv.is_empty() {
        return Answer::Failed("no command to run".to_owned());
    }
    match output_of(argv) {
        // What it said, printed and complained of: what it was judged by.
        Ok(ran) if ran.worked => Answer::Ok(content(&ran.said)),
        // How it ended and what it said whole -- the reason a claim gives,
        // which a script says as it fails -- and after it the command, cut
        // where it is long: a script's text is the claims file's, which
        // the answer's `asked=` says too (roadmap M0.649).
        Ok(Ran { status, said, .. }) => {
            let ended = ended(&format!("exited with {status}"), &said);
            Answer::Failed(with_command(&ended, argv))
        }
        Err(why) => Answer::Failed(why),
    }
}
