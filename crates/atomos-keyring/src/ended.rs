// SPDX-License-Identifier: Apache-2.0

//! The keyring's end at a start, said (the coordinator's ruling on speed-r15
//! D-1 (a), 2026-12-31; Q-499; decision 0152 §7): `atomos-keyring ended`,
//! the unit the keyring's own unit names to start as it fails
//! (`OnFailure=`, systemd.unit(5)) -- with no credential, no network and
//! nothing of the vault. It says the keyring's end once, at the critical
//! priority, where nothing said it: told apart by what systemd hands the
//! unit a failure starts (`MONITOR_SERVICE_RESULT`, `MONITOR_EXIT_CODE`,
//! `MONITOR_EXIT_STATUS`, `MONITOR_INVOCATION_ID`; systemd.exec(5)) -- never
//! by searching or waiting on the journal. A keyring that stopped on its own
//! error said so itself ([`STOPPED`], `keyring-stopped`); every other end --
//! a signal, the kernel's out-of-memory killer, a crash, a start that ran
//! out of time -- is said here.

/// The exit status the keyring ends with where it stopped on its own error
/// and said so (`keyring-stopped`): the C library's `EXIT_FAILURE`, which
/// no other end of the keyring's is.
pub const STOPPED: u8 = 1;

use std::collections::BTreeSet;

/// The word before the units the build names as given a secret of the
/// vault's as systemd starts them ([`Named::given`]).
pub const GIVEN: &str = "given";

/// The word before the units the build names as taking their secret
/// themselves and keeping it across their restarts ([`Named::keeping`]).
pub const KEEPING: &str = "keeping";

/// The units the build names to the unit that says the keyring's end, as
/// its words, read off the keyring's tables as the build writes them (the
/// coordinator's decision on the review of keyringend, 2026-12-31): the
/// unit reads nothing of the machine's, and runs as a user of the moment.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Named {
    /// Each unit systemd gives a secret of the vault's as it starts it,
    /// which does not start again once the keyring ended.
    pub given: BTreeSet<String>,
    /// Each unit whose own program takes its secret itself, and keeps it
    /// across its own restarts.
    pub keeping: BTreeSet<String>,
}

/// Which of [`Named`]'s lists the words that follow go to.
#[derive(Clone, Copy)]
enum Into {
    /// None yet: a unit here is no list's.
    Neither,
    /// [`Named::given`].
    Given,
    /// [`Named::keeping`].
    Keeping,
}

impl Named {
    /// The units `words` name: [`GIVEN`] and the units given a secret,
    /// [`KEEPING`] and those keeping what they took, each list after its
    /// word, in either order, either left out where it is empty. None
    /// where a word is neither and no unit's name, or a unit comes before
    /// either word.
    #[must_use]
    pub fn of(words: &[String]) -> Option<Self> {
        let mut named = Self::default();
        let mut into = Into::Neither;
        for word in words {
            match word.as_str() {
                GIVEN => into = Into::Given,
                KEEPING => into = Into::Keeping,
                unit => {
                    crate::credentials::unit_name(unit).ok()?;
                    match into {
                        Into::Neither => return None,
                        Into::Given => named.given.insert(unit.to_owned()),
                        Into::Keeping => named.keeping.insert(unit.to_owned()),
                    };
                }
            }
        }
        Some(named)
    }
}

/// How the keyring's run ended, as systemd tells the unit its failure
/// starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct End {
    /// `MONITOR_SERVICE_RESULT`: `exit-code`, `signal`, `core-dump`,
    /// `oom-kill`, `timeout`, `watchdog` and systemd's other words.
    pub result: String,
    /// `MONITOR_EXIT_CODE`: `exited`, `killed` or `dumped`.
    pub code: String,
    /// `MONITOR_EXIT_STATUS`: the status it exited with, or the signal's
    /// name.
    pub status: String,
    /// `MONITOR_INVOCATION_ID`: the run's own identifier.
    pub invocation: String,
}

impl End {
    /// The end `variable` says -- the process's environment, or a test's
    /// -- where systemd said one: none where `MONITOR_SERVICE_RESULT` is not
    /// set, as where the unit was started by hand.
    #[must_use]
    pub fn told(variable: impl Fn(&str) -> Option<String>) -> Option<Self> {
        let said = |name| variable(name).unwrap_or_default();
        variable("MONITOR_SERVICE_RESULT").map(|result| Self {
            result,
            code: said("MONITOR_EXIT_CODE"),
            status: said("MONITOR_EXIT_STATUS"),
            invocation: said("MONITOR_INVOCATION_ID"),
        })
    }

    /// Whether the keyring said this end itself: it exited with
    /// [`STOPPED`], having said `keyring-stopped`.
    #[must_use]
    pub fn said_by_the_keyring(&self) -> bool {
        self.result == "exit-code" && self.code == "exited" && self.status == STOPPED.to_string()
    }

    /// The line said of it, naming the units `named` -- the build's
    /// reading of the keyring's tables -- as given a secret of the vault's
    /// as systemd starts them, which do not start again, and those whose
    /// own program took its secret and keeps it across its restarts.
    #[must_use]
    pub fn line(&self, named: &Named) -> String {
        let listed = |units: &BTreeSet<String>| {
            units
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        };
        let waiting = if named.given.is_empty() {
            "a unit given a secret of it does not start again".to_owned()
        } else {
            format!(
                "a unit given a secret of it does not start again ({})",
                listed(&named.given)
            )
        };
        let keeping = if named.keeping.is_empty() {
            String::new()
        } else {
            format!(
                "; what {} took is kept across its own restarts, so logins over SSH go on",
                listed(&named.keeping)
            )
        };
        format!(
            "atomos-keyring.service ended at this start ({}: {} {}, its run {}) and is not \
             started again (decision 0031): the vault's secrets are given no more, {waiting}, \
             and the certificates the keyring renews are not renewed{keeping}. Start the \
             machine again when it suits: the vault opens at its start",
            self.result, self.code, self.status, self.invocation
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{End, GIVEN, KEEPING, Named, STOPPED};

    /// The end systemd tells as `(result, code, status)`.
    fn told(result: &str, code: &str, status: &str) -> Option<End> {
        let told = [
            ("MONITOR_SERVICE_RESULT", result),
            ("MONITOR_EXIT_CODE", code),
            ("MONITOR_EXIT_STATUS", status),
            ("MONITOR_INVOCATION_ID", "38f597f74826467095a301fe82287437"),
        ];
        End::told(|name| {
            told.iter()
                .find(|(variable, _)| *variable == name)
                .map(|(_, value)| (*value).to_owned())
        })
    }

    /// Verifies: one line for one end (the coordinator's ruling on
    /// speed-r15 D-1 (a), 2026-12-31): the keyring's own said stop is said
    /// once, by the keyring; every other end by the unit its failure
    /// starts. Technique: decision table over systemd's results. Oracle:
    /// systemd.exec(5) (`$MONITOR_*`) and systemd.service(5) (the results),
    /// and what systemd 257 told an `OnFailure=` unit of a `SIGKILL`
    /// (measured: `signal`, `killed`, `KILL`).
    #[test]
    fn the_keyring_s_own_stop_is_said_once_and_every_other_end_here() {
        let own = told("exit-code", "exited", &STOPPED.to_string()).expect("told");
        assert!(own.said_by_the_keyring());
        for (result, code, status) in [
            ("signal", "killed", "KILL"),
            ("core-dump", "dumped", "ABRT"),
            ("oom-kill", "killed", "KILL"),
            ("timeout", "killed", "TERM"),
            ("watchdog", "killed", "ABRT"),
            ("exit-code", "exited", "2"),
            ("exit-code", "killed", "1"),
            ("signal", "exited", "1"),
        ] {
            let end = told(result, code, status).expect("told");
            assert!(!end.said_by_the_keyring(), "{end:?}");
            assert!(
                end.line(&Named::default()).starts_with(&format!(
                    "atomos-keyring.service ended at this start ({result}: {code} {status}, \
                     its run 38f597f74826467095a301fe82287437) and is not started again"
                )),
                "{}",
                end.line(&Named::default())
            );
        }
        assert_eq!(End::told(|_| None), None, "started by hand: nothing told");
    }

    /// Verifies: the line names the units that do not start again -- each
    /// one systemd gives a secret of the vault's as it starts it, the NTS
    /// server's among them where the machine serves NTS -- and those whose
    /// own program took its secret and keeps it, as the build names them,
    /// and names none where it names none (the coordinator's ruling on
    /// speed-r15 D-1 (a), 2026-12-31; speed-r16-3, measured on a router:
    /// `atomos-time-serve` is given `nts.key`). Technique: equivalence
    /// partitioning over the words. Oracle: the words.
    #[test]
    fn the_line_names_what_does_not_start_again_and_what_keeps_its_key() {
        let end = told("signal", "killed", "KILL").expect("told");
        let words = |words: &[&str]| {
            words
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>()
        };
        let named = Named::of(&words(&[
            KEEPING,
            "atomos-ssh-host-key-agent.service",
            GIVEN,
            "atomos-time-serve.service",
            "atomos-backup.service",
            "atomos-backup.service",
        ]))
        .expect("named");
        let line = end.line(&named);
        assert!(
            line.contains(
                "a unit given a secret of it does not start again (atomos-backup.service, \
                 atomos-time-serve.service), and the certificates the keyring renews are not \
                 renewed; what atomos-ssh-host-key-agent.service took is kept across its own \
                 restarts, so logins over SSH go on. Start"
            ),
            "{line}"
        );
        for words in [words(&[]), words(&[GIVEN, KEEPING])] {
            let line = end.line(&Named::of(&words).expect("named"));
            assert!(
                line.contains(
                    "a unit given a secret of it does not start again, and the certificates \
                     the keyring renews are not renewed. Start"
                ),
                "{line}"
            );
        }
        // A unit before either word, or a word that is no unit's name.
        for refused in [
            words(&["atomos-backup.service"]),
            words(&[GIVEN, "no unit"]),
            words(&[KEEPING, ""]),
        ] {
            assert_eq!(Named::of(&refused), None, "{refused:?}");
        }
    }
}
