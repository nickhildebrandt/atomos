// SPDX-License-Identifier: GPL-3.0-or-later

//! polkit's agent helper protocol, as `polkit-agent-helper-1
//! --socket-activated` speaks it on `/run/polkit/agent-helper.socket`
//! (polkit 127 and later; `src/polkitagent/polkitagenthelper-pam.c` and
//! `polkitagenthelperprivate.c` of polkit 128 read for every rule below).
//!
//! The agent connects, and writes two lines: the account to authenticate
//! and the cookie polkitd gave the request ([`opening`]). The helper, run
//! by systemd as root for that one connection, starts PAM's `polkit-1`
//! service for the account and says each of PAM's messages as a line
//! ([`Said`]): a prompt with its echo, an error, an information. It reads
//! one line back for each prompt ([`answer`]). When PAM has judged, it
//! tells polkitd itself, with the cookie, the account and the agent's
//! process (its pidfd and user, from the socket), and then says `SUCCESS`
//! or `FAILURE`. The agent never tells polkitd anything of the
//! authentication: polkitd hears it from root alone.
//!
//! **Bounds.** The helper reads each of the opening lines into a buffer of
//! 4 096 bytes and a newline, and refuses a longer one ([`COOKIE_LIMIT`]).
//! It reads an answer with `fgets` into PAM's `PAM_MAX_RESP_SIZE` of 512
//! bytes: a longer answer would be cut, and its rest read as the answer to
//! the next prompt -- so an answer is refused here before it is written,
//! as one with a line break or a NUL is, which would end it early
//! ([`ANSWER_LIMIT`]). A line the helper says is held to [`LINE_LIMIT`].
//!
//! **Escaping.** The helper writes a message escaped by GLib's
//! `g_strescape`, and the agent library reads it with `g_strcompress`;
//! [`unescaped`] is that reading.

use atomos_secret::Bytes;

/// Where polkit's socket-activated helper listens on a machine.
pub const SOCKET: &str = "/run/polkit/agent-helper.socket";

/// The longest line of the opening, the account or the cookie, in bytes:
/// the helper's `POLKIT_AGENT_MAX_COOKIE`.
pub const COOKIE_LIMIT: usize = 4096;

/// The longest answer, in bytes: PAM's `PAM_MAX_RESP_SIZE` (512), less the
/// line's newline and `fgets`'s NUL.
pub const ANSWER_LIMIT: usize = 510;

/// The longest line the helper says, in bytes, its newline included: a
/// message of PAM's is at most `PAM_MAX_MSG_SIZE` (512) bytes, each byte
/// escaped as at most four, after a word of at most 20.
pub const LINE_LIMIT: usize = 4096;

/// What the helper says in one line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Said {
    /// PAM asks for an answer: `PAM_PROMPT_ECHO_OFF` (a password, not
    /// shown) or `PAM_PROMPT_ECHO_ON` (shown as it is typed).
    Prompt {
        /// What it asks, as PAM's module words it.
        text: String,
        /// Whether the answer is shown as it is typed.
        echo: bool,
    },
    /// PAM's `PAM_ERROR_MSG`: something went wrong, said to the person.
    Error(String),
    /// PAM's `PAM_TEXT_INFO`: something to know.
    Info(String),
    /// PAM authenticated the account, and polkitd was told.
    Success,
    /// The authentication failed, or polkitd could not be told.
    Failure,
}

/// Why a line of the helper's does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A line longer than [`LINE_LIMIT`].
    #[error("the authentication helper said a line longer than {LINE_LIMIT} bytes")]
    TooLong,
    /// A line that ends in a lone backslash.
    #[error("the authentication helper said a line that ends in an unfinished escape")]
    Unfinished,
    /// A line whose message holds a NUL.
    #[error("the authentication helper said a message that holds a NUL")]
    Nul,
    /// A line that is none of the protocol's.
    #[error("the authentication helper said a line the protocol has no word for: {0:?}")]
    Unknown(String),
}

/// Why the opening or an answer cannot be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unwritable {
    /// An empty account or cookie: the helper refuses an empty line.
    #[error("an empty line cannot be written to the authentication helper")]
    Empty,
    /// A line break or a NUL in it, which would end the line early.
    #[error("a line break or a NUL cannot be written to the authentication helper")]
    Break,
    /// Longer than the helper reads.
    #[error("the line is longer than the authentication helper reads")]
    TooLong,
}

/// The characters of an unknown line an error repeats at most.
const QUOTED: usize = 32;

/// The words of the lines, as the helper writes them.
const PROMPT_ECHO_OFF: &str = "PAM_PROMPT_ECHO_OFF ";
/// A prompt whose answer is shown.
const PROMPT_ECHO_ON: &str = "PAM_PROMPT_ECHO_ON ";
/// An error.
const ERROR_MESSAGE: &str = "PAM_ERROR_MSG ";
/// An information.
const TEXT_INFO: &str = "PAM_TEXT_INFO ";
/// The end, authenticated.
const SUCCESS: &str = "SUCCESS";
/// The end, not authenticated.
const FAILURE: &str = "FAILURE";

/// The two lines the agent opens a conversation with: the account to
/// authenticate, then the request's cookie.
///
/// # Errors
///
/// [`Unwritable`] where either is empty, holds a line break or a NUL, or is
/// longer than [`COOKIE_LIMIT`].
pub fn opening(account: &str, cookie: &str) -> Result<Vec<u8>, Unwritable> {
    let mut written = Vec::with_capacity(account.len() + cookie.len() + 2);
    for line in [account, cookie] {
        if line.is_empty() {
            return Err(Unwritable::Empty);
        }
        written.extend_from_slice(&checked(line, COOKIE_LIMIT)?);
    }
    Ok(written)
}

/// The line that answers a prompt, a secret: wiped when it goes and never
/// printed, in the buffer it was written into.
///
/// # Errors
///
/// [`Unwritable`] where `text` holds a line break or a NUL, or is longer
/// than [`ANSWER_LIMIT`]. An empty answer is one PAM may be given.
pub fn answer(text: &str) -> Result<Bytes, Unwritable> {
    checked(text, ANSWER_LIMIT).map(Bytes::from)
}

/// `text` and a newline, where it holds no line break or NUL and is at
/// most `limit` bytes.
fn checked(text: &str, limit: usize) -> Result<Vec<u8>, Unwritable> {
    if text.contains(['\n', '\0']) {
        return Err(Unwritable::Break);
    }
    if text.len() > limit {
        return Err(Unwritable::TooLong);
    }
    let mut line = Vec::with_capacity(text.len() + 1);
    line.extend_from_slice(text.as_bytes());
    line.push(b'\n');
    Ok(line)
}

/// Reads one line the helper said, without its newline.
///
/// # Errors
///
/// [`Error`] for a line longer than [`LINE_LIMIT`], one that does not
/// unescape or holds a NUL, or one the protocol has no word for.
pub fn read(line: &[u8]) -> Result<Said, Error> {
    if line.len() >= LINE_LIMIT {
        return Err(Error::TooLong);
    }
    let unescaped = unescaped(line)?;
    if unescaped.contains(&0) {
        return Err(Error::Nul);
    }
    let text = String::from_utf8_lossy(&unescaped);
    let message = |word: &str| text.strip_prefix(word).map(str::to_owned);
    if let Some(prompt) = message(PROMPT_ECHO_OFF) {
        Ok(Said::Prompt {
            text: prompt,
            echo: false,
        })
    } else if let Some(prompt) = message(PROMPT_ECHO_ON) {
        Ok(Said::Prompt {
            text: prompt,
            echo: true,
        })
    } else if let Some(error) = message(ERROR_MESSAGE) {
        Ok(Said::Error(error))
    } else if let Some(info) = message(TEXT_INFO) {
        Ok(Said::Info(info))
    } else if text == SUCCESS {
        Ok(Said::Success)
    } else if text == FAILURE {
        Ok(Said::Failure)
    } else {
        Err(Error::Unknown(text.chars().take(QUOTED).collect()))
    }
}

/// `line` with GLib's escapes read, as `g_strcompress` reads them: a
/// backslash and one to three octal digits is the byte they make, modulo
/// 256; `\b`, `\f`, `\n`, `\r`, `\t` and `\v` the control characters; a
/// backslash and any other byte that byte.
///
/// # Errors
///
/// [`Error::Unfinished`] for a backslash that ends the line, which
/// `g_strcompress` warns of and stops at.
pub fn unescaped(line: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(line.len());
    let mut bytes = line.iter().copied().peekable();
    while let Some(byte) = bytes.next() {
        if byte != b'\\' {
            out.push(byte);
            continue;
        }
        let escaped = bytes.next().ok_or(Error::Unfinished)?;
        out.push(match escaped {
            b'0'..=b'7' => {
                let mut value = u32::from(escaped - b'0');
                for _ in 0..2 {
                    match bytes.peek() {
                        Some(digit @ b'0'..=b'7') => {
                            value = value * 8 + u32::from(digit - b'0');
                            bytes.next();
                        }
                        _ => break,
                    }
                }
                // Three octal digits make at most 511; GLib keeps the low
                // byte, as a `gchar` does.
                value.to_le_bytes()[0]
            }
            b'b' => 0x08,
            b'f' => 0x0c,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'v' => 0x0b,
            other => other,
        });
    }
    Ok(out)
}

/// The lines a connection to the helper carries, read as they come: bytes
/// are given as they arrive, and each line they complete is read. The
/// first line that does not read ends the reading: nothing after it is
/// read, so the lines read are the same however the bytes are cut.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Lines {
    /// What came after the last newline.
    pending: Vec<u8>,
    /// Whether a line did not read, which ended the reading.
    broken: bool,
}

impl Lines {
    /// Reads the lines `bytes` complete, with what came before them, each
    /// line as it reads: the lines before one that does not read are read,
    /// and that line's [`Error`] is the last item -- [`Error::TooLong`] for
    /// a line that grows past [`LINE_LIMIT`] before it ends. Once a line
    /// did not read, nothing more is read.
    pub fn read(&mut self, bytes: &[u8]) -> Vec<Result<Said, Error>> {
        let mut said = Vec::new();
        for &byte in bytes {
            if self.broken {
                break;
            }
            if byte == b'\n' {
                let line = read(&self.pending);
                self.broken = line.is_err();
                said.push(line);
                self.pending.clear();
            } else if self.pending.len() + 1 >= LINE_LIMIT {
                self.broken = true;
                said.push(Err(Error::TooLong));
            } else {
                self.pending.push(byte);
            }
        }
        said
    }

    /// Whether a line was begun and not ended.
    #[must_use]
    pub fn unfinished(&self) -> bool {
        !self.pending.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        ANSWER_LIMIT, COOKIE_LIMIT, Error, LINE_LIMIT, Lines, Said, Unwritable, answer, opening,
        read, unescaped,
    };

    /// `text` escaped as GLib's `g_strescape` escapes it with no
    /// exceptions: the named control characters by name, every other byte
    /// below a space or from 0x7f on as three octal digits, a backslash and
    /// a double quote with a backslash.
    fn escaped(text: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for &byte in text {
            match byte {
                0x08 => out.extend_from_slice(b"\\b"),
                0x0c => out.extend_from_slice(b"\\f"),
                b'\n' => out.extend_from_slice(b"\\n"),
                b'\r' => out.extend_from_slice(b"\\r"),
                b'\t' => out.extend_from_slice(b"\\t"),
                0x0b => out.extend_from_slice(b"\\v"),
                b'\\' => out.extend_from_slice(b"\\\\"),
                b'"' => out.extend_from_slice(b"\\\""),
                byte if !(b' '..0x7f).contains(&byte) => {
                    out.extend_from_slice(format!("\\{byte:03o}").as_bytes());
                }
                byte => out.push(byte),
            }
        }
        out
    }

    #[test]
    fn every_word_of_the_protocol_is_read() {
        assert_eq!(
            read(b"PAM_PROMPT_ECHO_OFF Password: "),
            Ok(Said::Prompt {
                text: "Password: ".to_owned(),
                echo: false
            })
        );
        assert_eq!(
            read(b"PAM_PROMPT_ECHO_ON Login: "),
            Ok(Said::Prompt {
                text: "Login: ".to_owned(),
                echo: true
            })
        );
        assert_eq!(
            read(b"PAM_ERROR_MSG The account is locked"),
            Ok(Said::Error("The account is locked".to_owned()))
        );
        assert_eq!(
            read(b"PAM_TEXT_INFO Touch the key"),
            Ok(Said::Info("Touch the key".to_owned()))
        );
        assert_eq!(read(b"SUCCESS"), Ok(Said::Success));
        assert_eq!(read(b"FAILURE"), Ok(Said::Failure));
    }

    #[test]
    fn a_message_is_read_as_glib_unescapes_it() {
        // What the helper writes for "Passwort f\xc3\xbcr \"ada\":\n" --
        // UTF-8 bytes as octal, a quote and a newline by name.
        assert_eq!(
            read(b"PAM_PROMPT_ECHO_OFF Passwort f\\303\\274r \\\"ada\\\":\\n"),
            Ok(Said::Prompt {
                text: "Passwort f\u{fc}r \"ada\":\n".to_owned(),
                echo: false
            })
        );
        assert_eq!(
            unescaped(b"\\b\\f\\n\\r\\t\\v\\\\\\q"),
            Ok(b"\x08\x0c\n\r\t\x0b\\q".to_vec())
        );
        // One to three octal digits, the fourth a byte of its own.
        assert_eq!(unescaped(b"\\7\\77\\1234"), Ok(vec![7, 63, 83, b'4']));
        // \777 is 511, of which GLib keeps the low byte.
        assert_eq!(unescaped(b"\\777"), Ok(vec![0xff]));
        // An octal escape ends at a byte that is no octal digit.
        assert_eq!(unescaped(b"\\18"), Ok(vec![1, b'8']));
    }

    #[test]
    fn a_line_that_is_none_of_the_protocol_s_is_refused() {
        assert_eq!(
            read(b"SUCCESS "),
            Err(Error::Unknown("SUCCESS ".to_owned()))
        );
        assert_eq!(
            read(b"PAM_PROMPT_ECHO_OFF"),
            Err(Error::Unknown("PAM_PROMPT_ECHO_OFF".to_owned()))
        );
        assert_eq!(read(b""), Err(Error::Unknown(String::new())));
        assert_eq!(
            read(&[b'x'; 40]),
            Err(Error::Unknown("x".repeat(32))),
            "an error repeats the line's first characters alone"
        );
        assert_eq!(read(b"PAM_TEXT_INFO a\\"), Err(Error::Unfinished));
        assert_eq!(read(b"PAM_TEXT_INFO a\\000b"), Err(Error::Nul));
    }

    #[test]
    fn a_message_that_is_no_utf_8_is_shown_with_replacements() {
        assert_eq!(
            read(b"PAM_ERROR_MSG \\377"),
            Ok(Said::Error("\u{fffd}".to_owned()))
        );
    }

    #[test]
    fn a_line_at_the_limit_is_refused_and_one_short_of_it_read() {
        let mut line = b"PAM_TEXT_INFO ".to_vec();
        line.resize(LINE_LIMIT - 1, b'a');
        assert!(matches!(read(&line), Ok(Said::Info(_))));
        line.push(b'a');
        assert_eq!(read(&line), Err(Error::TooLong));
    }

    /// Verifies: REQ-LOGIN-87. Technique: syntax, boundary. Oracle: specification
    /// (polkit's helper reads two lines, each at most `POLKIT_AGENT_MAX_COOKIE` bytes).
    #[test]
    fn the_opening_is_the_account_and_the_cookie_each_a_line() {
        assert_eq!(
            opening("ada", "1-0123abcd-1"),
            Ok(b"ada\n1-0123abcd-1\n".to_vec())
        );
        assert_eq!(opening("", "cookie"), Err(Unwritable::Empty));
        assert_eq!(opening("ada", ""), Err(Unwritable::Empty));
        assert_eq!(opening("ada\nroot", "cookie"), Err(Unwritable::Break));
        assert_eq!(opening("ada", "a\0b"), Err(Unwritable::Break));
        let longest = "c".repeat(COOKIE_LIMIT);
        assert!(opening("ada", &longest).is_ok());
        assert_eq!(
            opening("ada", &format!("{longest}c")),
            Err(Unwritable::TooLong)
        );
    }

    /// Verifies: REQ-LOGIN-84. Technique: boundary, partition. Oracle: specification
    /// (510 bytes; a line break or a NUL).
    #[test]
    fn an_answer_the_helper_would_cut_or_split_is_refused() {
        let written = |text: &str| answer(text).map(|line| line.expose_secret().to_vec());
        assert_eq!(written("secret"), Ok(b"secret\n".to_vec()));
        assert_eq!(written(""), Ok(b"\n".to_vec()));
        assert_eq!(answer("se\ncret").err(), Some(Unwritable::Break));
        assert_eq!(answer("se\0cret").err(), Some(Unwritable::Break));
        assert!(answer(&"a".repeat(ANSWER_LIMIT)).is_ok());
        assert_eq!(
            answer(&"a".repeat(ANSWER_LIMIT + 1)).err(),
            Some(Unwritable::TooLong)
        );
        // Bytes, not characters: 128 four-byte characters are 512 bytes.
        assert_eq!(
            answer(&"\u{1f511}".repeat(128)).err(),
            Some(Unwritable::TooLong)
        );
    }

    #[test]
    fn lines_are_read_however_the_bytes_arrive() {
        let mut lines = Lines::default();
        assert_eq!(lines.read(b"PAM_TEXT_INFO hel"), []);
        assert!(lines.unfinished());
        assert_eq!(
            lines.read(b"lo\nPAM_PROMPT_ECHO_OFF Password: \nSUCC"),
            [
                Ok(Said::Info("hello".to_owned())),
                Ok(Said::Prompt {
                    text: "Password: ".to_owned(),
                    echo: false
                })
            ]
        );
        assert_eq!(lines.read(b"ESS\n"), [Ok(Said::Success)]);
        assert!(!lines.unfinished());
    }

    #[test]
    fn a_line_that_grows_past_the_limit_is_refused_before_it_ends() {
        let mut lines = Lines::default();
        assert_eq!(lines.read(&vec![b'a'; LINE_LIMIT - 1]), []);
        assert_eq!(lines.read(b"a\nSUCCESS\n"), [Err(Error::TooLong)]);
        assert_eq!(lines.read(b"SUCCESS\n"), [], "the reading has ended");
    }

    #[test]
    fn the_lines_before_one_that_does_not_read_are_read() {
        let mut lines = Lines::default();
        assert_eq!(
            lines.read(b"PAM_TEXT_INFO Starting\nBOGUS\nSUCCESS\n"),
            [
                Ok(Said::Info("Starting".to_owned())),
                Err(Error::Unknown("BOGUS".to_owned()))
            ]
        );
        assert_eq!(lines.read(b"SUCCESS\n"), [], "the reading has ended");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_message_escaped_as_the_helper_does_reads_back_whole(
            message in proptest::collection::vec(1_u8..=255, 0..600),
            word in 0_usize..4,
        ) {
            let (prefix, expected): (&[u8], fn(String) -> Said) = match word {
                0 => (b"PAM_PROMPT_ECHO_OFF ", |text| Said::Prompt { text, echo: false }),
                1 => (b"PAM_PROMPT_ECHO_ON ", |text| Said::Prompt { text, echo: true }),
                2 => (b"PAM_ERROR_MSG ", Said::Error),
                _ => (b"PAM_TEXT_INFO ", Said::Info),
            };
            let mut line = prefix.to_vec();
            line.extend_from_slice(&escaped(&message));
            prop_assert_eq!(unescaped(&escaped(&message)), Ok(message.clone()));
            prop_assert_eq!(
                read(&line),
                Ok(expected(String::from_utf8_lossy(&message).into_owned()))
            );
        }

        #[test]
        fn any_bytes_in_any_pieces_read_as_the_whole_does(
            bytes in proptest::collection::vec(any::<u8>(), 0..300),
            cut in 0_usize..300,
        ) {
            let mut whole = Lines::default();
            let at_once = whole.read(&bytes);
            let mut pieces = Lines::default();
            let cut = cut.min(bytes.len());
            let mut in_pieces = pieces.read(&bytes[..cut]);
            in_pieces.extend(pieces.read(&bytes[cut..]));
            prop_assert!(at_once.iter().rev().skip(1).all(Result::is_ok), "an error is last");
            prop_assert_eq!(at_once, in_pieces);
        }

        /// Verifies: REQ-LOGIN-84. Technique: property. Oracle: invariant.
        #[test]
        fn an_answer_written_is_one_line_the_helper_reads_whole(text in "\\PC{0,200}") {
            match answer(&text) {
                Ok(line) => {
                    let line = line.expose_secret();
                    prop_assert_eq!(line.last(), Some(&b'\n'));
                    prop_assert!(!line[..line.len() - 1].contains(&b'\n'));
                    prop_assert!(line.len() <= ANSWER_LIMIT + 1);
                    prop_assert_eq!(&line[..line.len() - 1], text.as_bytes());
                }
                Err(Unwritable::TooLong) => prop_assert!(text.len() > ANSWER_LIMIT),
                Err(error) => prop_assert_eq!(error, Unwritable::Break),
            }
        }
    }
}
