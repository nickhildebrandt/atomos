// SPDX-License-Identifier: Apache-2.0

//! The commands of a service beyond its one program -- the steps of a
//! oneshot that runs several, and what decides whether it runs
//! ([`atomos_program_manifest::Command`]) -- each said as a line of its own,
//! with how systemd runs it.

use atomos_composition::escaping::command_line;
use atomos_program_manifest::Command;

/// `command` as the unit says it after `directive`: its prefix before its
/// words, where it may fail. None runs outside the unit's confinement: the
/// builder has no `+`.
pub(super) fn said(command: &Command, directive: &str) -> String {
    let prefix = if command.may_fail { "-" } else { "" };
    format!("{directive}={prefix}{}\n", command_line(&command.argv))
}

#[cfg(test)]
mod tests {
    //! The line a command is said in, held to systemd.service(5)'s prefixes
    //! (technique: equivalence partitioning over the one flag; oracle: the
    //! manual's table of `ExecStart=` prefixes).

    use atomos_program_manifest::Command;

    use super::said;

    #[test]
    fn each_way_a_command_runs_is_said_by_the_prefix_systemd_reads_it_by() {
        let plain = Command::of(&["/usr/bin/true"]);
        assert_eq!(said(&plain, "ExecStart"), "ExecStart=/usr/bin/true\n");
        assert_eq!(
            said(&plain.may_fail(), "ExecCondition"),
            "ExecCondition=-/usr/bin/true\n"
        );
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
