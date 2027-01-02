// SPDX-License-Identifier: Apache-2.0

//! The units of a test's fittings, started and stopped on the daemon's
//! line (decision 0414, points 2 and 4; roadmap M3.387).
//!
//! What a test needs on a machine is in its image, by a declared fitting of
//! `atomos-test-image`, never put there while the machine runs. A fitting
//! that lays a unit lays it at rest: a flood of the journal, a load in a
//! person's slice, wait until the test asks for them. The test asks on the
//! daemon's line -- `start <unit>`, `stop <unit>` -- and the daemon asks
//! the machine's service manager for that declared unit, as an operator
//! does with `systemctl`. A load in a person's slice is started by the
//! person's own manager by itself (`start <account> <unit> <amount>`,
//! `stop <account> <unit>`): the daemon connects, as root, to a socket her
//! manager listens on, and the load her manager starts for the connection
//! ends once the daemon ends the line ([`crate::loads`]). On the machine
//! under test nothing takes on a person's identity and no manager of hers
//! is asked (CONTRIBUTING §7, the owner's D-20261227-1526-4); her
//! session's bus admits her alone. The daemon starts no program of its own
//! for it, asks for no transient unit, and names no unit but one of the
//! test's fittings ([`FITTED_UNIT`]): a line that names another is no
//! command.

use std::path::Path;
use std::time::Duration;

use atomos_test_world::answer::{FITTED_UNIT, START, STOP};

use crate::loads::Loads;

/// What a manager is given to start or stop a unit: its own limits of a
/// start and of a stop, and `systemctl`'s own time, as for a step's
/// restart -- past them systemd has failed the job, and said so.
const PATIENCE: Duration = atomos_test_world::steps::RESTARTING;

/// What asks the machine's manager, and where a person's loads are asked
/// for.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Managers<'a> {
    /// systemd's own `systemctl`, as for a step's restart.
    pub(crate) systemctl: &'a str,
    /// The accounts and the persons' runtime directories.
    pub(crate) persons: crate::loads::Persons<'a>,
}

/// The machine's own.
pub(crate) const MANAGERS: Managers<'static> = Managers {
    systemctl: "systemctl",
    persons: crate::loads::PERSONS,
};

/// What the line asks of a unit of the test's fittings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Asked {
    /// Started, or stopped.
    act: Act,
    /// The account whose own service manager starts the unit, and what
    /// the start asks of it; none for the machine's.
    person: Option<(String, Option<String>)>,
    /// The unit, one of the test's fittings.
    unit: String,
}

/// What is done to the unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Act {
    /// `start`.
    Start,
    /// `stop`.
    Stop,
}

impl Act {
    /// Its word on the line, and `systemctl`'s.
    const fn word(self) -> &'static str {
        match self {
            Self::Start => START,
            Self::Stop => STOP,
        }
    }

    /// Its word in the answer.
    const fn done(self) -> &'static str {
        match self {
            Self::Start => "started",
            Self::Stop => "stopped",
        }
    }
}

/// What the line `<word> <rest>` asks, where `word` is [`START`] or
/// [`STOP`] and `rest` names a unit of the test's fittings -- for a load
/// of a person's, after her account, and for its start with the amount
/// after it, a number.
pub(crate) fn read(word: &str, rest: &str) -> Option<Asked> {
    let act = match word {
        START => Act::Start,
        STOP => Act::Stop,
        _ => return None,
    };
    let words: Vec<&str> = rest.split(' ').collect();
    let (person, unit) = match (act, words.as_slice()) {
        (_, [unit]) => (None, *unit),
        (Act::Stop, [account, unit]) => (Some((*account, None)), *unit),
        (Act::Start, [account, unit, amount])
            if !amount.is_empty() && amount.chars().all(|c| c.is_ascii_digit()) =>
        {
            (Some((*account, Some(*amount))), *unit)
        }
        _ => return None,
    };
    if !fitted(unit) || person.is_some_and(|(account, _)| !an_account(account)) {
        return None;
    }
    Some(Asked {
        act,
        person: person.map(|(account, amount)| (account.to_owned(), amount.map(str::to_owned))),
        unit: unit.to_owned(),
    })
}

/// Whether `unit` is the name of a unit of the test's fittings: past
/// [`FITTED_UNIT`], of the characters systemd takes in a unit's name
/// (systemd.unit(5): ASCII letters, digits, `:`, `-`, `_`, `.`, `\`, and
/// `@` before an instance), and something.
fn fitted(unit: &str) -> bool {
    unit.strip_prefix(FITTED_UNIT).is_some_and(|rest| {
        !rest.is_empty()
            && rest
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || ":-_.\\@".contains(c))
    })
}

/// Whether `account` is the name of an account as atomos names a person's:
/// a lowercase letter or `_`, then lowercase letters, digits, `_` and `-`
/// -- nothing `systemctl` could take for an option or a host.
fn an_account(account: &str) -> bool {
    account.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
        && account
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "_-".contains(c))
}

/// The user and group ids of `account`, as the accounts at `passwd` name
/// them: the daemon's one reader of a person's account.
pub(crate) fn account_of(passwd: &Path, account: &str) -> Result<(u32, u32), String> {
    let accounts = std::fs::read_to_string(passwd)
        .map_err(crate::answer::said_after(&passwd.display().to_string()))?;
    atomos_accounts::passwd::entries(&accounts)
        .find(|entry| entry.name == account)
        .map(|entry| (entry.uid, entry.gid))
        .ok_or_else(|| format!("{} names no account {account}", passwd.display()))
}

/// The line that answers `asked`, `managers` asked for it: `TESTD started
/// <unit>` or `TESTD stopped <unit>`, with why after a tab where it was
/// not. The machine's manager is asked with `systemctl <act> -- <unit>`; a
/// person's load is started and stopped by her own manager, on a line
/// `loads` keeps ([`crate::loads`]).
pub(crate) fn answered(asked: &Asked, managers: Managers<'_>, loads: &mut Loads) -> String {
    let said = format!(
        "{}{} {}",
        atomos_test_world::answer::PREFIX,
        asked.act.done(),
        asked.unit
    );
    let done = match (&asked.person, asked.act) {
        (Some((person, Some(amount))), Act::Start) => loads.started(
            managers.persons,
            (person.as_str(), asked.unit.as_str(), amount.as_str()),
            PATIENCE,
        ),
        (Some((person, _)), _) => loads.stopped((person.as_str(), asked.unit.as_str()), PATIENCE),
        (None, _) => machine_s_manager_asked(asked, managers.systemctl),
    };
    match done {
        Ok(()) => said,
        Err(why) => format!("{said}\t{why}"),
    }
}

/// `asked` of the machine's manager: `systemctl <act> -- <unit>`, which
/// returns once the unit started as its `Type=` says, or stopped.
fn machine_s_manager_asked(asked: &Asked, systemctl: &str) -> Result<(), String> {
    let argv = [systemctl, asked.act.word(), "--", asked.unit.as_str()];
    let ran = crate::answer::output_within(&argv, PATIENCE)?;
    if ran.worked {
        Ok(())
    } else {
        Err(format!(
            "{} exited with {}: {}",
            argv.join(" "),
            ran.status(),
            crate::answer::shorten(ran.said.trim())
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::{Act, Asked, Loads, Managers, account_of, answered, read};

    /// Verifies: decision 0414, point 2. Technique: example-based, and an
    /// account that is none. Oracle: passwd(5).
    /// The daemon's one reader of a person's account: her user and group,
    /// and the file that has no such account named.
    #[test]
    fn a_person_s_account_is_read_from_the_accounts() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let passwd = directory.path().join("passwd");
        std::fs::write(&passwd, "ada:x:1000:1001::/home/ada:/bin/bash\n").expect("the accounts");
        assert_eq!(account_of(&passwd, "ada"), Ok((1000, 1001)));
        assert_eq!(
            account_of(&passwd, "eve"),
            Err(format!("{} names no account eve", passwd.display()))
        );
        let missing = directory.path().join("none");
        assert!(
            account_of(&missing, "ada")
                .is_err_and(|why| why.starts_with(&format!("{}: ", missing.display()))),
        );
    }

    /// Verifies: decision 0414, point 4. Technique: partition -- each
    /// word, with and without an account, a start with and without an
    /// amount, a unit of the fittings and one of the image's, an account
    /// that is none, and a word that is neither. Oracle: specification.
    /// The line names a unit of the test's fittings, by the machine's
    /// manager or as a person's load, and nothing else.
    #[test]
    fn the_line_names_a_unit_of_the_test_s_fittings_and_whose_manager_starts_it() {
        let asked = |act, person: Option<(&str, Option<&str>)>, unit: &str| Asked {
            act,
            person: person.map(|(account, amount)| (account.to_owned(), amount.map(str::to_owned))),
            unit: unit.to_owned(),
        };
        assert_eq!(
            read("start", "atomos-test-flood@atomos-test-8mib.service"),
            Some(asked(
                Act::Start,
                None,
                "atomos-test-flood@atomos-test-8mib.service"
            ))
        );
        assert_eq!(
            read("start", "ada atomos-test-ballast.socket 512"),
            Some(asked(
                Act::Start,
                Some(("ada", Some("512"))),
                "atomos-test-ballast.socket"
            ))
        );
        assert_eq!(
            read("stop", "ada atomos-test-ballast.socket"),
            Some(asked(
                Act::Stop,
                Some(("ada", None)),
                "atomos-test-ballast.socket"
            ))
        );
        for (word, rest) in [
            ("start", "atomos-desktop.service"),
            ("start", "atomos-test-"),
            ("stop", "ada atomos-keyring.service"),
            ("start", "ada atomos-test-ballast.socket"),
            ("start", "ada atomos-test-ballast.socket many"),
            ("start", "ada atomos-test-ballast.socket "),
            ("stop", "ada atomos-test-ballast.socket 512"),
            ("start", "-M atomos-test-flood.service"),
            ("start", "Ada atomos-test-flood.service 512"),
            ("start", "ada root@ atomos-test-flood.service"),
            ("start", "atomos-test-flood.service;reboot"),
            ("restart", "atomos-test-flood.service"),
        ] {
            assert_eq!(read(word, rest), None, "{word} {rest}");
        }
    }

    /// Verifies: decision 0414, points 2 and 4; CONTRIBUTING §7.
    /// Technique: example-based over a stand-in `systemctl` that logs its
    /// arguments and refuses one unit, and a person's runtime directory of
    /// the test's own where her manager listens on nothing. Oracle:
    /// systemctl(1)'s command line and exit status; specification.
    /// The machine's manager is asked as `systemctl <act> -- <unit>`; a
    /// person's load is asked for at her manager's socket, in no one's
    /// name -- no program run for it. What either refuses is said after a
    /// tab: an account the machine has not, a socket nobody listens on, and
    /// a stop of a load not started.
    #[test]
    fn the_manager_asked_starts_or_stops_the_unit_and_a_refusal_is_said() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (systemctl, log) = (
            directory.path().join("systemctl"),
            directory.path().join("log"),
        );
        atomos_testkit::executable::write(
            &systemctl,
            format!(
                "#!/bin/sh\necho \"$*\" >> {log}\ncase \"$*\" in *refused*) echo \"Unit is \
                 masked.\" >&2; exit 1;; esac\n",
                log = log.display()
            ),
            0o755,
        );
        let passwd = directory.path().join("passwd");
        std::fs::write(&passwd, "ada:x:1000:1001::/home/ada:/bin/bash\n").expect("the accounts");
        let runtime = directory.path().join("user");
        let managers = Managers {
            systemctl: systemctl.to_str().expect("a path in UTF-8"),
            persons: crate::loads::Persons {
                passwd: passwd.to_str().expect("a path in UTF-8"),
                runtime: runtime.to_str().expect("a path in UTF-8"),
            },
        };
        let mut loads = Loads::default();
        let flood = read("start", "atomos-test-flood.service").expect("a unit of the fittings");
        assert_eq!(
            answered(&flood, managers, &mut loads),
            "TESTD started atomos-test-flood.service"
        );
        let stop = read("stop", "atomos-test-flood.service").expect("a unit of the fittings");
        assert_eq!(
            answered(&stop, managers, &mut loads),
            "TESTD stopped atomos-test-flood.service"
        );
        let refused = read("start", "atomos-test-refused.service").expect("a unit of the fittings");
        let said = answered(&refused, managers, &mut loads);
        assert!(
            said.starts_with(&format!(
                "TESTD started atomos-test-refused.service\t{} start -- \
                 atomos-test-refused.service exited with exit status: 1: Unit is masked.",
                managers.systemctl
            )),
            "{said}"
        );
        let nobody = read("start", "eve atomos-test-ballast.socket 512").expect("an account");
        assert_eq!(
            answered(&nobody, managers, &mut loads),
            format!(
                "TESTD started atomos-test-ballast.socket\t{} names no account eve",
                passwd.display()
            )
        );
        let unheard = read("start", "ada atomos-test-ballast.socket 512").expect("ada's");
        let said = answered(&unheard, managers, &mut loads);
        assert!(
            said.starts_with(&format!(
                "TESTD started atomos-test-ballast.socket\ther manager hears nothing at \
                 {}/1000/atomos-test-ballast.line: ",
                runtime.display()
            )),
            "{said}"
        );
        let unstarted = read("stop", "ada atomos-test-ballast.socket").expect("ada's");
        assert_eq!(
            answered(&unstarted, managers, &mut loads),
            "TESTD stopped atomos-test-ballast.socket\tatomos-test-ballast.socket of ada's was \
             not started on this line"
        );
        // The machine's manager alone ran `systemctl`.
        assert_eq!(
            std::fs::read_to_string(&log).expect("what systemctl was asked"),
            "start -- atomos-test-flood.service\nstop -- atomos-test-flood.service\nstart -- \
             atomos-test-refused.service\n"
        );
        let unrunnable = answered(
            &flood,
            Managers {
                systemctl: "/nonexistent/systemctl",
                ..managers
            },
            &mut loads,
        );
        assert!(
            unrunnable.starts_with("TESTD started atomos-test-flood.service\t"),
            "{unrunnable}"
        );
    }
}
