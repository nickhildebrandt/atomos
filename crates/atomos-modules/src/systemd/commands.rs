// SPDX-License-Identifier: Apache-2.0

//! The commands of a service beyond its one program -- the steps of a
//! oneshot that runs several, and what decides whether it runs
//! ([`atomos_program_manifest::Command`]) -- each said as a line of its own,
//! with how systemd runs it.

use std::fmt::Write as _;

use atomos_program_manifest::Command;

use super::escaping::command_line;

/// `command` as the unit says it after `directive`: why it runs outside
/// the sandbox on the line before it, where it does, and its prefixes
/// before its words.
pub(super) fn said(command: &Command, directive: &str) -> String {
    let mut out = String::new();
    if let Some(why) = command.outside {
        let _ = writeln!(out, "# Outside the sandbox (+): {}.", why.because());
    }
    let prefix = match (command.may_fail, command.outside.is_some()) {
        (true, true) => "-+",
        (true, false) => "-",
        (false, true) => "+",
        (false, false) => "",
    };
    let _ = writeln!(out, "{directive}={prefix}{}", command_line(&command.argv));
    out
}

#[cfg(test)]
mod tests {
    //! The line a command is said in, held to systemd.service(5)'s prefixes
    //! (technique: equivalence partitioning over the two flags; oracle: the
    //! manual's table of `ExecStart=` prefixes, where `-` and `+` combine).

    use atomos_program_manifest::{Command, Outside};

    use super::said;

    #[test]
    fn each_way_a_command_runs_is_said_by_the_prefix_systemd_reads_it_by() {
        let plain = Command::of(&["/usr/bin/true"]);
        assert_eq!(said(&plain, "ExecStart"), "ExecStart=/usr/bin/true\n");
        assert_eq!(
            said(&plain.clone().may_fail(), "ExecStart"),
            "ExecStart=-/usr/bin/true\n"
        );
        let outside = plain.clone().outside(Outside::AsksTheManager);
        assert_eq!(
            said(&outside, "ExecCondition"),
            "# Outside the sandbox (+): it asks systemd, which nothing in the sandbox \
             reaches.\nExecCondition=+/usr/bin/true\n"
        );
        assert!(said(&outside.may_fail(), "ExecStart").ends_with("\nExecStart=-+/usr/bin/true\n"));
        for why in [Outside::AsksTheClock, Outside::ReadsTheBootLoader] {
            let line = said(&plain.clone().outside(why), "ExecStart");
            assert!(line.starts_with("# Outside the sandbox (+): it "), "{line}");
            assert!(line.ends_with(".\nExecStart=+/usr/bin/true\n"), "{line}");
        }
    }

    #[test]
    fn a_script_s_dollars_and_percents_reach_the_shell_as_they_were_written() {
        // systemd expands `$` and `%` in a command line; the words are
        // escaped so that the shell receives the script as written.
        let line = said(
            &Command::of(&["/bin/sh", "-c", "echo \"$x\" 50%"]),
            "ExecStart",
        );
        assert_eq!(line, "ExecStart=/bin/sh -c \"echo \\\"$$x\\\" 50%%\"\n");
    }
}
