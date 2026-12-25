// SPDX-License-Identifier: Apache-2.0

//! The claim of a command that succeeds: its command run, and its end the
//! answer -- which an attack's command is answered by too, once what it
//! takes may be taken ([`super::attack`]).

use super::{Answer, Ran, complaint, content, output_of};

/// Whether `argv` ends well: the claim of a command that succeeds, and of
/// an attack.
pub(super) fn succeeded(argv: &[&str]) -> Answer {
    if argv.is_empty() {
        return Answer::Failed("no command to run".to_owned());
    }
    match output_of(argv) {
        // What it said, printed and complained of: what it was judged by.
        Ok(ran) if ran.worked => Answer::Ok(content(&ran.said)),
        // The command whole: it is the evidence, and its end -- a
        // script's last test -- is often what failed.
        Ok(Ran { status, said, .. }) => Answer::Failed(format!(
            "{} exited with {status}: {}",
            argv.join(" "),
            complaint(said.trim())
        )),
        Err(why) => Answer::Failed(why),
    }
}
