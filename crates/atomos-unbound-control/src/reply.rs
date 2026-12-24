// SPDX-License-Identifier: Apache-2.0

//! Unbound's answer to a command, read.
//!
//! Unbound writes its answer as lines of text and closes the connection
//! (`daemon/remote.c`): `ok` alone for a command done that has nothing to
//! say; lines of what it says otherwise -- `zone <name> has no contents`
//! for a zone reloaded empty, its statistics for `stats`; and a first line
//! that begins with `error` where it refused the command, saying why (`error
//! no auth-zone <name>`, `error failed to read <name>`). Its own client
//! tells a refusal by that first line alone (`smallapp/unbound-control.c`,
//! `go_cmd`), and so does [`read`].
//!
//! The answer comes from Unbound's process, over a socket only its group
//! reaches; it is read as any input is all the same: total, within
//! [`MOST`] bytes, and as text a journal line may carry, every character
//! but the line's end and a tab a printable one.

/// The most bytes of an answer read: the longest atomos asks for is a line
/// that names a zone, and `stats` of a machine with many threads is some
/// kilobytes.
pub const MOST: usize = 64 * 1024;

/// What Unbound answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// `ok`: done, with nothing to say.
    Done,
    /// Done, and what it said, its lines as written.
    Said(String),
    /// Refused, and why: its whole answer, the first line beginning with
    /// `error`.
    Refused(String),
}

/// Why an answer does not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// Nothing: Unbound closed the connection without an answer, as it does
    /// with a request it does not read at all.
    #[error("Unbound closed the connection without an answer")]
    Empty,
    /// More than [`MOST`] bytes.
    #[error("the answer is longer than the {MOST} bytes read of one")]
    TooLong,
    /// A byte that is no printable character, a tab or a line's end.
    #[error("the byte at {at} of the answer is no text Unbound writes")]
    NotText {
        /// Where, from the answer's first byte.
        at: usize,
    },
    /// The answer stops within a line: the connection closed before
    /// Unbound ended it.
    #[error("the answer ends within its last line")]
    CutShort,
}

/// `answer`, all Unbound wrote before it closed the connection, read.
///
/// # Errors
///
/// [`Malformed`]: an empty answer, one longer than [`MOST`], one with a
/// byte that is no text of Unbound's, or one that stops within a line.
pub fn read(answer: &[u8]) -> Result<Reply, Malformed> {
    if answer.is_empty() {
        return Err(Malformed::Empty);
    }
    if answer.len() > MOST {
        return Err(Malformed::TooLong);
    }
    if let Some(at) = answer
        .iter()
        .position(|&byte| !(byte.is_ascii_graphic() || matches!(byte, b' ' | b'\t' | b'\n')))
    {
        return Err(Malformed::NotText { at });
    }
    if answer.last() != Some(&b'\n') {
        return Err(Malformed::CutShort);
    }
    // ASCII alone, by the check above.
    let text = String::from_utf8_lossy(answer).into_owned();
    if text.starts_with("error") {
        return Ok(Reply::Refused(text));
    }
    if text == "ok\n" {
        return Ok(Reply::Done);
    }
    Ok(Reply::Said(text))
}

#[cfg(test)]
mod tests {
    use super::{MOST, Malformed, Reply, read};

    /// Verifies: REQ-UNBOUND-2. Technique: partition. Oracle: specification.
    #[test]
    fn ok_is_done_an_error_first_is_refused_and_anything_else_is_said() {
        assert_eq!(read(b"ok\n"), Ok(Reply::Done));
        assert_eq!(
            read(b"error no auth-zone a.example\n"),
            Ok(Reply::Refused("error no auth-zone a.example\n".to_owned()))
        );
        // A refusal is told by its first line alone, as Unbound's own
        // client tells it; `error:` with its colon is one too.
        assert_eq!(
            read(b"error: no SOA in zone after read a.example\nmore\n"),
            Ok(Reply::Refused(
                "error: no SOA in zone after read a.example\nmore\n".to_owned()
            ))
        );
        assert_eq!(
            read(b"zone a.example has no contents\n"),
            Ok(Reply::Said("zone a.example has no contents\n".to_owned()))
        );
        // `ok` among other lines, or an error that is not first, is said.
        assert_eq!(read(b"ok\nok\n"), Ok(Reply::Said("ok\nok\n".to_owned())));
        assert_eq!(
            read(b"thread0.num.queries=1\nerror later\n"),
            Ok(Reply::Said(
                "thread0.num.queries=1\nerror later\n".to_owned()
            ))
        );
        assert_eq!(read(b"a\tb\n"), Ok(Reply::Said("a\tb\n".to_owned())));
    }

    /// Verifies: REQ-UNBOUND-3. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn an_answer_empty_too_long_not_text_or_cut_short_is_malformed() {
        assert_eq!(read(b""), Err(Malformed::Empty));
        let mut longest = vec![b'a'; MOST - 1];
        longest.push(b'\n');
        assert!(matches!(read(&longest), Ok(Reply::Said(_))));
        longest.insert(0, b'a');
        assert_eq!(read(&longest), Err(Malformed::TooLong));
        assert_eq!(read(b"ok\r\n"), Err(Malformed::NotText { at: 2 }));
        assert_eq!(read(b"\0"), Err(Malformed::NotText { at: 0 }));
        assert_eq!(read(b"ok\n\xc3\xa9\n"), Err(Malformed::NotText { at: 3 }));
        assert_eq!(read(b"\x7f\n"), Err(Malformed::NotText { at: 0 }));
        assert_eq!(read(b"ok"), Err(Malformed::CutShort));
        assert_eq!(read(b"ok\nerr"), Err(Malformed::CutShort));
    }

    mod properties {
        use proptest::prelude::*;

        use super::super::{MOST, Malformed, Reply, read};

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            /// Verifies: REQ-UNBOUND-3. Technique: property. Oracle: invariant.
            #[test]
            fn any_bytes_read_to_a_reply_or_a_reason(answer in proptest::collection::vec(any::<u8>(), 0..512)) {
                match read(&answer) {
                    Ok(Reply::Done) => prop_assert_eq!(&answer[..], b"ok\n"),
                    Ok(Reply::Said(text) | Reply::Refused(text)) => {
                        prop_assert_eq!(text.as_bytes(), &answer[..]);
                    }
                    Err(Malformed::NotText { at }) => {
                        let byte = answer[at];
                        prop_assert!(!(byte.is_ascii_graphic() || matches!(byte, b' ' | b'\t' | b'\n')));
                    }
                    Err(Malformed::Empty) => prop_assert!(answer.is_empty()),
                    Err(Malformed::CutShort) => prop_assert_ne!(answer.last(), Some(&b'\n')),
                    Err(Malformed::TooLong) => prop_assert!(answer.len() > MOST),
                }
            }

            /// Verifies: REQ-UNBOUND-2. Technique: property. Oracle: specification.
            #[test]
            fn every_answer_whose_first_line_begins_with_error_is_a_refusal(
                rest in "[ -~]{0,40}",
                more in "([ -~]{0,20}\n){0,3}",
            ) {
                let answer = format!("error{rest}\n{more}");
                prop_assert_eq!(read(answer.as_bytes()), Ok(Reply::Refused(answer.clone())));
            }
        }
    }
}
