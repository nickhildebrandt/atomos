// SPDX-License-Identifier: Apache-2.0

//! Whether a person is logged in, as logind keeps it in
//! `/run/systemd/users/<uid>`: its `STATE=` line, which is what sd-login's
//! `sd_uid_get_state(3)` reads; the person's display session, its
//! `DISPLAY=` line, which `sd_uid_get_display(3)` reads; and the seats the
//! person is in the foreground of, its `ACTIVE_SEATS=` line, which is what
//! `sd_uid_get_seats(3)` reads when asked for the active ones. logind marks
//! the file's other lines its own business; they are not read.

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

/// The seats logind's record of a person says the person has a session in
/// the foreground of (`ACTIVE_SEATS=`, the names a space apart): none
/// where the line is not there, as logind leaves it out for a person with
/// no session at all.
#[must_use]
pub fn active_seats(text: &str) -> Vec<&str> {
    text.lines()
        .find_map(|line| line.strip_prefix("ACTIVE_SEATS="))
        .map_or_else(Vec::new, |seats| seats.split_ascii_whitespace().collect())
}

#[cfg(test)]
mod tests {
    use super::{Error, State, active_seats, display, read};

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
    fn the_seats_a_person_is_in_the_foreground_of_are_read_and_only_they() {
        // As logind writes them: the person at seat0's screen, and logged
        // in over SSH besides.
        let record = "NAME=ada\nSTATE=active\nSESSIONS=4 c1\nSEATS=seat0\n\
                      ACTIVE_SESSIONS=4 c1\nONLINE_SESSIONS=4 c1\nACTIVE_SEATS=seat0\n\
                      ONLINE_SEATS=seat0\n";
        assert_eq!(active_seats(record), ["seat0"]);
        assert_eq!(
            active_seats("ACTIVE_SEATS=seat0 seat-usb\n"),
            ["seat0", "seat-usb"]
        );
        // Logged in over SSH alone: no seat at all, or none in front.
        let none: Vec<&str> = Vec::new();
        assert_eq!(
            active_seats("STATE=active\nSESSIONS=4\nACTIVE_SESSIONS=4\nACTIVE_SEATS=\n"),
            none
        );
        assert_eq!(
            active_seats("STATE=online\nSEATS=seat0\nONLINE_SEATS=seat0\n"),
            none
        );
        assert_eq!(active_seats(""), none);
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
