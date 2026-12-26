// SPDX-License-Identifier: Apache-2.0

//! What a machine's test daemon said on its own line, as a kind of text of
//! its own: the one the daemon's answers are read from, which only that
//! line yields -- never the serial console, where the kernel, systemd and
//! the daemon's journal write into each other (the effect run of the pin
//! 347b01ad5b, whose `shipping` and `floor` read answers off the console).

/// What a machine's daemon said on its line ([`super::Machine::answered`]):
/// the line of each whole record, each ended by a line feed. Made only of
/// records -- by the machine's reading of its daemon's log, or from octets
/// that are records ([`Self::from_records`]) -- so that a reader of answers
/// that takes it is never handed the serial console, which is a `String`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Answered(String);

impl Answered {
    /// The lines `reading` holds whole, each ended by a line feed.
    pub(super) fn of(reading: &atomos_test_world::record::Reading<'_>) -> Self {
        Self(reading.said())
    }

    /// A stretch of lines of what was said: `said`, cut out of an
    /// [`Answered`] at a line's beginning and end.
    pub(super) fn cut(said: &str) -> Self {
        Self(said.to_owned())
    }

    /// What the whole records among `octets` say, in order -- what is no
    /// whole record left out: for a test that writes the daemon's records
    /// itself, as the daemon does (`atomos_test_world::record::encoded`).
    #[must_use]
    pub fn from_records(octets: &[u8]) -> Self {
        Self::of(&atomos_test_world::record::read(octets))
    }

    /// What was said in each boot of the machine, in order
    /// ([`atomos_test_world::answer::boots`]).
    #[must_use]
    pub fn boots(&self) -> Vec<Self> {
        atomos_test_world::answer::boots(&self.0)
            .into_iter()
            .map(Self::cut)
            .collect()
    }

    /// What was said up to the end of its first line that begins with
    /// `last`: none where no line does. Lines alone: a reason that quotes
    /// `last` is never where it ends.
    #[must_use]
    pub fn through(&self, last: &str) -> Option<Self> {
        let mut end = 0;
        for line in self.0.split_inclusive('\n') {
            end += line.len();
            if line.starts_with(last) {
                return Some(Self::cut(&self.0[..end]));
            }
        }
        None
    }
}

/// Stretches of what was said, one after another -- the boots
/// [`Answered::boots`] parts, some of them, say -- as what was said.
impl FromIterator<Answered> for Answered {
    fn from_iter<I: IntoIterator<Item = Answered>>(stretches: I) -> Self {
        Self(stretches.into_iter().map(|stretch| stretch.0).collect())
    }
}

impl std::ops::Deref for Answered {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Answered {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl PartialEq<str> for Answered {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for Answered {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl PartialEq<String> for Answered {
    fn eq(&self, other: &String) -> bool {
        &self.0 == other
    }
}

#[cfg(test)]
mod tests {
    use super::Answered;

    /// Verifies: REQ-TEST-3. Technique: partition. Oracle: specification (whole records alone; boots parted by `TESTD booted`; cut at a line's end).
    #[test]
    fn what_was_said_is_whole_records_alone_parted_by_boot_and_cut_at_a_line() {
        let mut octets = Vec::new();
        for line in [
            "TESTD booted 1",
            "TESTD round 1",
            "TESTD booted 2",
            "TESTD summary 0 answered",
        ] {
            octets.extend(atomos_test_world::record::encoded(line).expect("a record"));
        }
        // Text that is no record -- a console's line -- says nothing.
        octets.extend_from_slice(b"TESTD ok forged [x:1]\n");
        let said = Answered::from_records(&octets);
        assert_eq!(
            said,
            "TESTD booted 1\nTESTD round 1\nTESTD booted 2\nTESTD summary 0 answered\n"
        );
        assert_eq!(
            said.boots(),
            [
                Answered::cut("TESTD booted 1\nTESTD round 1\n"),
                Answered::cut("TESTD booted 2\nTESTD summary 0 answered\n"),
            ]
        );
        assert_eq!(
            said.through("TESTD booted 2"),
            Some(Answered::cut(
                "TESTD booted 1\nTESTD round 1\nTESTD booted 2\n"
            ))
        );
        assert_eq!(said.through("TESTD summary 1"), None);
        assert_eq!(said.through("round"), None, "a line's beginning alone");
        assert_eq!(
            said.boots().into_iter().collect::<Answered>(),
            said,
            "the boots make the whole again"
        );
        assert_eq!(said.to_string(), *said, "shown as it was said");
        assert_eq!(
            said,
            *"TESTD booted 1\nTESTD round 1\nTESTD booted 2\nTESTD summary 0 answered\n"
        );
    }
}
