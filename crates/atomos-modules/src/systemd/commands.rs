// SPDX-License-Identifier: Apache-2.0

//! The commands of a service beyond its one program: the steps of a oneshot
//! that runs several, and what decides whether it runs -- each said as a
//! line of its own, with how systemd runs it.

use super::escaping::command_line;

/// A command of a service's, as systemd runs it: its words, and whether its
/// failing fails the unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    /// The program and its arguments, as the program is to receive them,
    /// each escaped on the way into the unit as [`super::Service::start`]'s
    /// are.
    pub argv: Vec<String>,
    /// Whether its failing is no failure of the unit (`-`): the next step
    /// runs all the same.
    pub may_fail: bool,
}

impl Command {
    /// A command run as the service is, whose failure fails the unit.
    #[must_use]
    pub fn of(argv: &[&str]) -> Self {
        Self {
            argv: argv.iter().map(|word| (*word).to_owned()).collect(),
            may_fail: false,
        }
    }

    /// The same command, whose failing fails nothing.
    #[must_use]
    pub fn may_fail(mut self) -> Self {
        self.may_fail = true;
        self
    }

    /// The command as the unit says it after `directive`: its prefix before
    /// its words, where it may fail. None runs outside the unit's
    /// confinement: the builder has no `+`.
    pub(super) fn said(&self, directive: &str) -> String {
        let prefix = if self.may_fail { "-" } else { "" };
        format!("{directive}={prefix}{}\n", command_line(&self.argv))
    }
}

#[cfg(test)]
mod tests {
    //! The line a command is said in, held to systemd.service(5)'s prefixes
    //! (technique: equivalence partitioning over the one flag; oracle: the
    //! manual's table of `ExecStart=` prefixes).

    use super::Command;

    #[test]
    fn each_way_a_command_runs_is_said_by_the_prefix_systemd_reads_it_by() {
        let plain = Command::of(&["/usr/bin/true"]);
        assert_eq!(plain.said("ExecStart"), "ExecStart=/usr/bin/true\n");
        assert_eq!(
            plain.may_fail().said("ExecCondition"),
            "ExecCondition=-/usr/bin/true\n"
        );
    }

    #[test]
    fn a_script_s_dollars_and_percents_reach_the_shell_as_they_were_written() {
        // systemd expands `$` and `%` in a command line; the words are
        // escaped so that the shell receives the script as written.
        let said = Command::of(&["/bin/sh", "-c", "echo \"$x\" 50%"]).said("ExecStart");
        assert_eq!(said, "ExecStart=/bin/sh -c \"echo \\\"$$x\\\" 50%%\"\n");
    }
}
