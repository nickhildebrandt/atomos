// SPDX-License-Identifier: Apache-2.0

//! The world's clock as a line (decision 0132): on the virtual clock the
//! prober asks the world's time on a port of its own, `de.ts13.atomos.clock`, a
//! numbered question ([`question`]), and `atomos test` answers it a line
//! ([`answer`]) -- the question's number, then the nanoseconds since the
//! Unix epoch or `!` and why there are none -- which the prober reads
//! ([`read`]). The prober's daemon answers its own socket the same way
//! ([`serve`]), to itself run again as the time servers' relay. Three sides
//! hold one line, so it is said here once, as the world file is.
//!
//! The number tells a late answer from the one awaited: an asker that gave
//! up on a question and asks the next passes over the answer to the first
//! when it comes after all, rather than taking a time read seconds before.

use std::io::{BufRead, Write};
use std::str::FromStr;

/// The word a question begins with.
pub const ASKED: &str = "now";

atomos_error::error! {
    /// A line that is no answer.
    #[error("the world's clock answered {0:?}, which is no answer")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Error(pub String);
}

atomos_error::error! {
    /// Why an answer has no time, as it says.
    #[error("the world's clock: {0}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unanswered(pub String);
}

/// An answer, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The number of the question it answers.
    pub number: u64,
    /// The nanoseconds since the Unix epoch, or why there are none.
    pub time: Result<u128, Unanswered>,
}

/// The line asking the world's time as question `number`.
#[must_use]
pub fn question(number: u64) -> String {
    format!("{ASKED} {number}\n")
}

/// The number `line` asks the world's time under, where it is a
/// [`question`]; none where it is not one.
#[must_use]
pub fn asked(line: &str) -> Option<u64> {
    let line = line.strip_suffix('\n').unwrap_or(line);
    decimal(line.strip_prefix(ASKED)?.strip_prefix(' ')?)
}

/// The line answering question `number` with `time`: the number, a space,
/// and the nanoseconds since the Unix epoch, or `!` and why there are none
/// -- a line break in why made a space, so that the answer stays one line,
/// ended by a newline.
#[must_use]
pub fn answer(number: u64, time: Result<u128, &str>) -> String {
    match time {
        Ok(nanoseconds) => format!("{number} {nanoseconds}\n"),
        Err(why) => format!("{number} !{}\n", why.replace(['\n', '\r'], " ")),
    }
}

/// The answer `line` is ([`answer`]), its line break or none.
///
/// # Errors
///
/// A line that is not one: more than one line, no number of a question, or
/// neither a time nor why there is none after it.
pub fn read(line: &str) -> Result<Answer, Error> {
    let body = line.strip_suffix('\n').unwrap_or(line);
    let no_answer = || Error(body.to_owned());
    if body.contains(['\n', '\r']) {
        return Err(no_answer());
    }
    let (number, said) = body.split_once(' ').ok_or_else(no_answer)?;
    let number = decimal(number).ok_or_else(no_answer)?;
    let time = match said.strip_prefix('!') {
        Some(why) => Err(Unanswered(why.to_owned())),
        None => Ok(decimal(said).ok_or_else(no_answer)?),
    };
    Ok(Answer { number, time })
}

/// Each question `reader` asks answered on `writer` with what `now` says,
/// until `reader` ends; a line that is no question answered as question 0,
/// which no asker asks, with why.
///
/// # Errors
///
/// Either side failed.
pub fn serve(
    mut reader: impl BufRead,
    mut writer: impl Write,
    mut now: impl FnMut() -> Result<u128, String>,
) -> Result<(), std::io::Error> {
    let mut line = String::new();
    while reader.read_line(&mut line)? > 0 {
        let (number, time) = match asked(&line) {
            Some(number) => (number, now()),
            None => (
                0,
                Err(format!(
                    "{:?} is not asked here: `{ASKED}` and a number is",
                    line.trim_end()
                )),
            ),
        };
        writer
            .write_all(answer(number, time.as_ref().copied().map_err(String::as_str)).as_bytes())?;
        writer.flush()?;
        line.clear();
    }
    Ok(())
}

/// `text` as a number written in decimal digits alone -- none of the sign or
/// the spaces Rust's own reading of a number takes -- where it is one in
/// range.
pub(crate) fn decimal<T: FromStr>(text: &str) -> Option<T> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use proptest::prelude::*;

    use super::{Answer, Error, Unanswered, answer, asked, question, read, serve};

    #[test]
    fn a_question_is_numbered() {
        assert_eq!(question(7), "now 7\n");
        assert_eq!(asked("now 7\n"), Some(7));
        assert_eq!(asked("now 7"), Some(7));
        for line in [
            "now\n",
            "now \n",
            "now +7\n",
            "now  7\n",
            "now 7 \n",
            "when 7\n",
            "now 18446744073709551616\n",
        ] {
            assert_eq!(asked(line), None, "{line:?}");
        }
    }

    #[test]
    fn an_answer_is_its_question_s_number_and_a_time_or_why_there_is_none() {
        assert_eq!(
            answer(3, Ok(1_800_000_000_123_456_789)),
            "3 1800000000123456789\n"
        );
        assert_eq!(
            read("3 1800000000123456789\n"),
            Ok(Answer {
                number: 3,
                time: Ok(1_800_000_000_123_456_789)
            })
        );
        assert_eq!(answer(4, Err("no account")), "4 !no account\n");
        let unanswered = read("4 !no account\n").expect("an answer");
        assert_eq!(unanswered.number, 4);
        assert_eq!(
            unanswered.time.map_err(|why| why.to_string()),
            Err("the world's clock: no account".to_owned())
        );
    }

    #[test]
    fn why_stays_on_its_line() {
        let written = answer(1, Err("first\nsecond\r\nthird"));
        assert_eq!(written, "1 !first second  third\n");
        assert_eq!(written.matches('\n').count(), 1);
        assert_eq!(
            read(&written),
            Ok(Answer {
                number: 1,
                time: Err(Unanswered("first second  third".to_owned()))
            })
        );
    }

    #[test]
    fn what_is_no_answer_is_said_so() {
        for line in [
            "soon",
            "",
            "\n",
            "7",
            "1800000000123456789\n",
            "x 7\n",
            "+1 7\n",
            "1 +7\n",
            "1 -7\n",
            "1  7\n",
            "1 7 \n",
            "1 1.5\n",
            "1 7\n\n",
            "1 \n",
            "1 !a\nb\n",
            "1 !a\rb\n",
        ] {
            assert!(read(line).is_err(), "{line:?} read as {:?}", read(line));
        }
        // Beyond `u128`, and a question's number beyond `u64`.
        assert_eq!(
            read("1 340282366920938463463374607431768211456").map_err(|error| error.to_string()),
            Err(
                "the world's clock answered \"1 340282366920938463463374607431768211456\", which \
                 is no answer"
                    .to_owned()
            )
        );
        assert_eq!(
            read("18446744073709551616 7"),
            Err(Error("18446744073709551616 7".to_owned()))
        );
    }

    #[test]
    fn each_question_is_answered_under_its_number_until_the_asker_ends() {
        let mut times = [Ok(5), Err("busy".to_owned())].into_iter();
        let mut written = Vec::new();
        serve(Cursor::new("now 1\nwhen\nnow 2\n"), &mut written, || {
            times.next().unwrap_or(Ok(0))
        })
        .expect("served");
        assert_eq!(
            String::from_utf8(written).expect("text"),
            "1 5\n0 !\"when\" is not asked here: `now` and a number is\n2 !busy\n"
        );
        // A writer that fails ends it, said.
        assert!(serve(Cursor::new("now 1\n"), Unwritable, || Ok(0)).is_err());
    }

    /// A writer whose writes fail, as a closed port's do.
    struct Unwritable;

    impl std::io::Write for Unwritable {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("unplugged"))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_line_reads_back_as_written(number: u64, time: u128, why in ".*") {
            prop_assert_eq!(asked(&question(number)), Some(number));
            prop_assert_eq!(read(&answer(number, Ok(time))), Ok(Answer { number, time: Ok(time) }));
            let said = answer(number, Err(&why));
            prop_assert_eq!(said.matches('\n').count(), 1);
            prop_assert_eq!(
                read(&said),
                Ok(Answer { number, time: Err(Unanswered(why.replace(['\n', '\r'], " "))) })
            );
        }
    }
}
