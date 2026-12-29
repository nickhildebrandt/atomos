// SPDX-License-Identifier: Apache-2.0

//! Whether a person is logged in, as logind keeps it in
//! `/run/systemd/users/<uid>`: its `STATE=` line, which is what sd-login's
//! `sd_uid_get_state(3)` reads, and the person's display session, its
//! `DISPLAY=` line, which `sd_uid_get_display(3)` reads. logind marks the
//! file's other lines its own business; they are not read.
//!
//! **The format is systemd's**, the one atomos builds (Nick, 2026-12-23
//! 07:20, D-20261223-0720; systemd 263): logind writes the file in
//! `user_save_internal()` (`src/login/logind-user.c` :182-198 -- `STATE=`
//! always, `DISPLAY=` where the person has a display session), and
//! sd-login reads it as here (`src/libsystemd/sd-login/sd-login.c`:
//! `sd_uid_get_state` :571, a missing file `offline`; `sd_uid_get_display`
//! :592, a missing or empty line no display session).

/// A person's state, as `sd_uid_get_state(3)` names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Not logged in.
    Offline,
    /// Not logged in, the service manager kept running for them.
    Lingering,
    /// Logged in, no session in the foreground.
    Online,
    /// Logged in, a session in the foreground.
    Active,
    /// Logging out.
    Closing,
}

impl State {
    /// Every state.
    pub const ALL: [Self; 5] = [
        Self::Offline,
        Self::Lingering,
        Self::Online,
        Self::Active,
        Self::Closing,
    ];

    /// The word logind writes for it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Offline => "offline",
            Self::Lingering => "lingering",
            Self::Online => "online",
            Self::Active => "active",
            Self::Closing => "closing",
        }
    }

    /// Whether the person is logged in: a session of theirs is open.
    #[must_use]
    pub fn logged_in(self) -> bool {
        matches!(self, Self::Online | Self::Active)
    }
}

/// Why a file says no state.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// No `STATE=` line.
    #[error("logind's record of the person says no state")]
    Missing,
    /// A state logind does not write.
    #[error("logind's record of the person says the state {word:?}, which is none of logind's")]
    Unknown {
        /// The word, its first characters.
        word: String,
    },
}

/// The characters of a word an error repeats at most.
const QUOTED: usize = 32;

/// The state of logind's record of a person.
///
/// # Errors
///
/// [`Error`] for a record without a state, or with one logind does not
/// write.
pub fn read(text: &str) -> Result<State, Error> {
    let word = text
        .lines()
        .find_map(|line| line.strip_prefix("STATE="))
        .ok_or(Error::Missing)?;
    State::ALL
        .into_iter()
        .find(|state| state.word() == word)
        .ok_or_else(|| Error::Unknown {
            word: word.chars().take(QUOTED).collect(),
        })
}

/// The person's display session, as logind's record of the person names
/// it: the session polkitd hands a request of the person's to where the
/// process asking is in no session of its own (`sd_uid_get_display(3)`).
/// None where the record names none.
#[must_use]
pub fn display(text: &str) -> Option<&str> {
    text.lines()
        .find_map(|line| line.strip_prefix("DISPLAY="))
        .filter(|id| !id.is_empty())
}

/// The display session of person `uid`, as logind's record of them under
/// `users` (`/run/systemd/users` on a machine) names it: none where it
/// names none, or the record is not there or cannot be read -- as
/// `sd_uid_get_display(3)` answers no session then. The one way a program
/// of atomos's finds a person's graphical session: the settings daemon, and
/// polkitd's placement of a subject ([`crate::admission::placed_session`]).
#[must_use]
pub fn display_of(users: &std::path::Path, uid: u32) -> Option<String> {
    std::fs::read_to_string(users.join(uid.to_string()))
        .ok()
        .as_deref()
        .and_then(display)
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::{Error, State, display, display_of, read};

    /// Verifies: REQ-PERM-171. Technique: partition. Oracle: specification.
    ///
    /// A person's display session is their record's `DISPLAY=` line, none
    /// where there is no record, as `sd_uid_get_display(3)` answers.
    #[test]
    fn a_person_s_display_session_is_read_from_their_record_or_is_none() {
        let at = atomos_syscall_process::temporary::TemporaryDirectory::for_test(option_env!(
            "CARGO_TARGET_TMPDIR"
        ))
        .expect("a directory of the test's own");
        std::fs::write(
            at.path().join("1000"),
            "NAME=ada\nSTATE=active\nDISPLAY=c1\n",
        )
        .expect("a record");
        assert_eq!(display_of(at.path(), 1000).as_deref(), Some("c1"));
        // No record, and a record that is no file.
        assert_eq!(display_of(at.path(), 1001), None);
        std::fs::create_dir(at.path().join("1002")).expect("a directory");
        assert_eq!(display_of(at.path(), 1002), None);
    }

    #[test]
    fn the_display_session_is_read_where_the_record_names_one() {
        assert_eq!(
            display("NAME=ada\nSTATE=active\nDISPLAY=4\nSESSIONS=4 3\n"),
            Some("4")
        );
        assert_eq!(display("NAME=ada\nSTATE=online\n"), None);
        assert_eq!(display("DISPLAY=\n"), None);
    }

    #[test]
    fn the_state_line_is_read_and_only_it() {
        let record = "# This is private data. Do not parse.\nNAME=ada\nSTATE=active\n\
                      STOPPING=no\nSESSIONS=4 3\n";
        assert_eq!(read(record), Ok(State::Active));
        for state in State::ALL {
            assert_eq!(read(&format!("STATE={}\n", state.word())), Ok(state));
        }
    }

    #[test]
    fn only_an_online_or_active_person_is_logged_in() {
        let logged_in: Vec<State> = State::ALL
            .into_iter()
            .filter(|state| state.logged_in())
            .collect();
        assert_eq!(logged_in, [State::Online, State::Active]);
    }

    #[test]
    fn a_record_without_a_known_state_is_refused() {
        assert_eq!(read("NAME=ada\n"), Err(Error::Missing));
        assert_eq!(
            read("STATE=asleep\n"),
            Err(Error::Unknown {
                word: "asleep".to_owned()
            })
        );
        assert_eq!(
            Error::Unknown {
                word: "asleep".to_owned()
            }
            .to_string(),
            "logind's record of the person says the state \"asleep\", which is none of logind's"
        );
    }
}
