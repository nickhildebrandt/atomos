// SPDX-License-Identifier: Apache-2.0

//! What the broker is asked and what it answers, on its socket
//! (`SOCK_SEQPACKET`, decision 0138): one record each way, nothing to parse
//! but a number.
//!
//! - **A request** is eight bytes, a little-endian `u64`: the moment of the
//!   boot clock (`CLOCK_BOOTTIME`, nanoseconds since the boot) to wake the
//!   machine at, or nought to wake it for nothing. A record of any other
//!   length is no request, and ends the connection.
//! - **An answer** is one byte, [`Answer`]: the request held, or why it was
//!   refused; a refused request changes nothing.
//!
//! The alarm service is the one client: it writes [`Request::encoded`] and
//! reads [`Answer::read`], and the broker [`read`] and [`Answer::byte`] --
//! one definition of each side's bytes, which the GPL-licensed service may
//! link as it links every Apache-licensed crate of atomos's (CONTRIBUTING
//! §11).

use std::time::Duration;

/// The bytes of a request.
pub const REQUEST_LENGTH: usize = 8;

/// What a person's service asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    /// Wake the machine at this moment of the boot clock.
    Wake(Duration),
    /// Wake it for nothing: the wake asked before is given up.
    Nothing,
}

impl Request {
    /// The record that asks it.
    #[must_use]
    pub fn encoded(self) -> [u8; REQUEST_LENGTH] {
        let nanoseconds = match self {
            // A moment past what 64 bits of nanoseconds hold (584 years
            // after the boot) is asked as the last they hold, which the
            // broker's horizon refuses.
            Self::Wake(at) => u64::try_from(at.as_nanos()).unwrap_or(u64::MAX).max(1),
            Self::Nothing => 0,
        };
        nanoseconds.to_le_bytes()
    }
}

impl From<Option<Duration>> for Request {
    /// A wake at the moment `at`, or none.
    fn from(at: Option<Duration>) -> Self {
        at.map_or(Self::Nothing, Self::Wake)
    }
}

atomos_error::error! {
    /// A record that is no request.
    #[error("a request is {REQUEST_LENGTH} bytes, and this record is {length}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Error {
        /// How many bytes the record had.
        pub length: usize,
    }
}

/// The request a record holds.
///
/// # Errors
///
/// [`Error`] for a record of any other length than [`REQUEST_LENGTH`].
pub fn read(record: &[u8]) -> Result<Request, Error> {
    let bytes: [u8; REQUEST_LENGTH] = record.try_into().map_err(|_| Error {
        length: record.len(),
    })?;
    Ok(match u64::from_le_bytes(bytes) {
        0 => Request::Nothing,
        nanoseconds => Request::Wake(Duration::from_nanos(nanoseconds)),
    })
}

/// What the broker answers a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// Done: the wake is held at the moment asked, or given up.
    Held,
    /// Refused: the moment has passed on the boot clock.
    Past,
    /// Refused: the moment is further ahead than the broker's horizon.
    BeyondHorizon,
    /// Refused: more requests in a minute than a connection may make; the
    /// connection ends.
    TooOften,
    /// Refused: the record was no request; the connection ends.
    Malformed,
    /// Not done: the request was within its bounds, but the kernel would not
    /// set the timer that wakes the machine. No wake is held -- not the one
    /// asked, nor the one held before.
    Unset,
}

impl Answer {
    /// Every answer, in the order of its byte.
    pub const ALL: [Self; 6] = [
        Self::Held,
        Self::Past,
        Self::BeyondHorizon,
        Self::TooOften,
        Self::Malformed,
        Self::Unset,
    ];

    /// The byte it is sent as.
    #[must_use]
    pub fn byte(self) -> u8 {
        match self {
            Self::Held => 0,
            Self::Past => 1,
            Self::BeyondHorizon => 2,
            Self::TooOften => 3,
            Self::Malformed => 4,
            Self::Unset => 5,
        }
    }

    /// The answer a byte is; `None` for a byte no answer is sent as.
    #[must_use]
    pub fn read(byte: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|answer| answer.byte() == byte)
    }

    /// Whether the connection ends with this answer.
    #[must_use]
    pub fn ends(self) -> bool {
        matches!(self, Self::TooOften | Self::Malformed)
    }
}

impl std::fmt::Display for Answer {
    /// What the answer means, for the journal and an error of the client's.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Held => "held",
            Self::Past => "refused, as the moment has passed",
            Self::BeyondHorizon => "refused, as the moment is beyond the horizon",
            Self::TooOften => "refused, as the connection asked too often",
            Self::Malformed => "refused, as the record was no request",
            Self::Unset => "not set, as the kernel would not set the timer",
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use proptest::prelude::proptest;

    use super::{Answer, Error, REQUEST_LENGTH, Request, read};

    /// Verifies: REQ-PERM-266. Technique: example, decision 0138's own vector.
    /// Oracle: specification, decision 0138: a request is nanoseconds of the
    /// boot clock, a little-endian `u64`, nought for none.
    #[test]
    fn a_request_is_its_moment_in_nanoseconds_little_endian() {
        let wake = Request::Wake(Duration::new(3, 7));
        let bytes = wake.encoded();
        assert_eq!(bytes, 3_000_000_007_u64.to_le_bytes());
        assert_eq!(read(&bytes), Ok(wake));
        assert_eq!(Request::Nothing.encoded(), [0; REQUEST_LENGTH]);
        assert_eq!(read(&[0; REQUEST_LENGTH]), Ok(Request::Nothing));
    }

    /// Verifies: REQ-PERM-266. Technique: example, the moment the service asks
    /// while it wants a wake and while it wants none. Oracle: specification,
    /// decision 0138: a wake at its moment, and nought for none.
    #[test]
    fn a_wake_wanted_is_asked_at_its_moment_and_none_as_nought() {
        assert_eq!(
            Request::from(Some(Duration::new(3, 7))).encoded(),
            3_000_000_007_u64.to_le_bytes()
        );
        assert_eq!(Request::from(None).encoded(), [0; REQUEST_LENGTH]);
    }

    /// Verifies: REQ-PERM-266. Technique: boundary, the boot's first moment.
    /// Oracle: specification, nought means none.
    #[test]
    fn a_wake_at_the_boot_s_first_moment_is_asked_as_a_nanosecond_later() {
        // Nought means nothing, so a wake at nought cannot be said as it;
        // the boot clock has long passed it anyway.
        assert_eq!(Request::Wake(Duration::ZERO).encoded(), 1_u64.to_le_bytes());
    }

    /// Verifies: REQ-PERM-266. Technique: boundary, past the largest moment 64
    /// bits hold. Oracle: specification, the broker's horizon refuses the last
    /// they hold.
    #[test]
    fn a_moment_past_sixty_four_bits_is_asked_as_the_last_they_hold() {
        assert_eq!(
            Request::Wake(Duration::MAX).encoded(),
            [0xff; REQUEST_LENGTH]
        );
    }

    /// Verifies: REQ-PERM-266. Technique: boundary, a byte fewer and a byte
    /// more. Oracle: specification, a request is eight bytes.
    #[test]
    fn a_record_of_another_length_is_no_request() {
        assert_eq!(read(&[]), Err(Error { length: 0 }));
        assert_eq!(read(&[1; 7]), Err(Error { length: 7 }));
        assert_eq!(read(&[1; 9]), Err(Error { length: 9 }));
        assert_eq!(
            Error { length: 9 }.to_string(),
            "a request is 8 bytes, and this record is 9"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-PERM-266. Technique: property, any moment of the boot
        /// clock to the nanosecond. Oracle: invariant, what the service writes
        /// the broker reads back as the request it was written from.
        #[test]
        fn any_wake_asked_reads_back_as_itself(nanoseconds in 1_u64..) {
            let wake = Request::Wake(Duration::from_nanos(nanoseconds));
            assert_eq!(read(&wake.encoded()), Ok(wake));
        }
    }

    /// Verifies: REQ-PERM-266. Technique: exhaustive, every byte. Oracle:
    /// specification, decision 0138's answers and their bytes.
    #[test]
    fn every_answer_reads_back_from_its_byte_and_no_other_byte_reads() {
        // The bytes, as decision 0138's protocol numbers them.
        let bytes: Vec<u8> = Answer::ALL.into_iter().map(Answer::byte).collect();
        assert_eq!(bytes, [0, 1, 2, 3, 4, 5]);
        for answer in Answer::ALL {
            assert_eq!(Answer::read(answer.byte()), Some(answer));
        }
        assert_eq!(Answer::read(6), None);
        assert_eq!(Answer::read(0xff), None);
        let ending: Vec<Answer> = Answer::ALL
            .into_iter()
            .filter(|answer| answer.ends())
            .collect();
        assert_eq!(ending, [Answer::TooOften, Answer::Malformed]);
        let said: Vec<String> = Answer::ALL.iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [
                "held",
                "refused, as the moment has passed",
                "refused, as the moment is beyond the horizon",
                "refused, as the connection asked too often",
                "refused, as the record was no request",
                "not set, as the kernel would not set the timer",
            ]
        );
    }
}
