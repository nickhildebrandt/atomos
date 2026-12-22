// SPDX-License-Identifier: Apache-2.0

//! The commands of a service beyond its one program: the steps of a oneshot
//! that runs several, and what decides whether it runs -- each said as a
//! line of its own, with how systemd runs it.

use std::fmt::Write as _;

use super::escaping::command_line;

/// A command of a service's, as systemd runs it: its words, and the two
/// ways a line may be run otherwise than as the service's program is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    /// The program and its arguments, as the program is to receive them,
    /// each escaped on the way into the unit as [`super::Service::start`]'s
    /// are.
    pub argv: Vec<String>,
    /// Run outside the unit's confinement (`+`), and why: a closed list of
    /// cases, each a reach the sandbox refuses even to root -- never a way
    /// to lift a directive. Only in a unit of root's: `+` runs a command as
    /// root whatever the unit's user.
    pub outside: Option<Outside>,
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
            outside: None,
            may_fail: false,
        }
    }

    /// The same command, run outside the unit's confinement, for `why`.
    #[must_use]
    pub fn outside(mut self, why: Outside) -> Self {
        self.outside = Some(why);
        self
    }

    /// The same command, whose failing fails nothing.
    #[must_use]
    pub fn may_fail(mut self) -> Self {
        self.may_fail = true;
        self
    }

    /// The command as the unit says it after `directive`: why it runs
    /// outside the sandbox on the line before it, where it does, and its
    /// prefixes before its words.
    pub(super) fn said(&self, directive: &str) -> String {
        let mut out = String::new();
        if let Some(why) = self.outside {
            let _ = writeln!(out, "# Outside the sandbox (+): {}.", why.because());
        }
        let prefix = match (self.may_fail, self.outside.is_some()) {
            (true, true) => "-+",
            (true, false) => "-",
            (false, true) => "+",
            (false, false) => "",
        };
        let _ = writeln!(out, "{directive}={prefix}{}", command_line(&self.argv));
        out
    }
}

/// Why a command of a unit of root's runs outside its confinement: what it
/// reaches, which the sandbox refuses even to root, and which no directive
/// of the unit's could hand it without handing it to every other command.
/// A closed list, as [`super::Root`] is (§12b).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outside {
    /// It asks systemd, over its private socket, which a confined `/run`
    /// and its address families keep from the unit: `systemctl reboot`.
    AsksTheManager,
    /// It asks chrony whether it set the clock: `ProtectClock=` refuses even
    /// reading the kernel's state of the clock, and chronyc reaches chrony
    /// over a socket of `/run` alone.
    AsksTheClock,
    /// It reads the firmware's variables and the ESP, which
    /// `ProtectKernelTunables=` and the device policy keep from the unit:
    /// whether the version that runs is marked good, or on trial.
    ReadsTheBootLoader,
}

impl Outside {
    /// Why, in the unit, for whoever reads it there.
    fn because(self) -> &'static str {
        match self {
            Self::AsksTheManager => "it asks systemd, which nothing in the sandbox reaches",
            Self::AsksTheClock => {
                "it asks chrony whether it set the clock, which ProtectClock= and the sandbox's \
                 /run keep from it"
            }
            Self::ReadsTheBootLoader => {
                "it reads the firmware's variables and the ESP, which the sandbox keeps from it"
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! The line a command is said in, held to systemd.service(5)'s prefixes
    //! (technique: equivalence partitioning over the two flags; oracle: the
    //! manual's table of `ExecStart=` prefixes, where `-` and `+` combine).

    use super::{Command, Outside};

    #[test]
    fn each_way_a_command_runs_is_said_by_the_prefix_systemd_reads_it_by() {
        let plain = Command::of(&["/usr/bin/true"]);
        assert_eq!(plain.said("ExecStart"), "ExecStart=/usr/bin/true\n");
        assert_eq!(
            plain.clone().may_fail().said("ExecStart"),
            "ExecStart=-/usr/bin/true\n"
        );
        let outside = plain.clone().outside(Outside::AsksTheManager);
        assert_eq!(
            outside.said("ExecCondition"),
            "# Outside the sandbox (+): it asks systemd, which nothing in the sandbox \
             reaches.\nExecCondition=+/usr/bin/true\n"
        );
        assert!(
            outside
                .may_fail()
                .said("ExecStart")
                .ends_with("\nExecStart=-+/usr/bin/true\n")
        );
        for why in [Outside::AsksTheClock, Outside::ReadsTheBootLoader] {
            let said = plain.clone().outside(why).said("ExecStart");
            assert!(said.starts_with("# Outside the sandbox (+): it "), "{said}");
            assert!(said.ends_with(".\nExecStart=+/usr/bin/true\n"), "{said}");
        }
    }

    #[test]
    fn a_script_s_dollars_and_percents_reach_the_shell_as_they_were_written() {
        // systemd expands `$` and `%` in a command line; the words are
        // escaped so that the shell receives the script as written.
        let said = Command::of(&["/bin/sh", "-c", "echo \"$x\" 50%"]).said("ExecStart");
        assert_eq!(said, "ExecStart=/bin/sh -c \"echo \\\"$$x\\\" 50%%\"\n");
    }
}
