// SPDX-License-Identifier: Apache-2.0

//! A `pcre` (Suricata 8, "Payload Keywords", "pcre"): its regular
//! expression kept as the text written between its slashes, and its flags
//! typed -- PCRE's own (`i s m x A E G`) and Suricata's (`R`, `O`, and the
//! buffer flags `U I P Q H D M C S V W`, which put the expression into a
//! buffer: the normal form binds it there and keeps no flag for it; `B`,
//! which the documentation keeps for compatibility alone, is read and
//! dropped). The expression's body is read by the one pattern engine,
//! not here (decision 0402 §4): there is one reader of that dialect.

use std::fmt;

use crate::buffer::Buffer;
use crate::refusal::Error;

/// A `pcre`: an expression and its flags.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Pcre {
    /// The expression as written between its slashes, its escapes as
    /// written.
    pub expression: String,
    /// `!`: the buffer must not match.
    pub negated: bool,
    /// The flags the normal form keeps.
    pub flags: Flags,
}

/// The flags of a `pcre` that the normal form keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag of the rule language is one switch of its own, as PCRE has them"
)]
pub struct Flags {
    /// `i`: letters match either case.
    pub caseless: bool,
    /// `s`: a dot matches a line's end too.
    pub dot_all: bool,
    /// `m`: `^` and `$` match at each line.
    pub multiline: bool,
    /// `x`: white space and comments in the expression are ignored.
    pub extended: bool,
    /// `A`: the match is anchored at the buffer's start.
    pub anchored: bool,
    /// `E`: `$` matches at the very end only.
    pub dollar_end_only: bool,
    /// `G`: quantifiers are lazy unless followed by `?`.
    pub ungreedy: bool,
    /// `R`: from the end of the match before it in the buffer.
    pub relative: bool,
    /// `O`: the configured limit on PCRE's work does not hold.
    pub unlimited: bool,
}

/// The switch of a flag in [`Flags`].
type Switch = fn(&mut Flags) -> &mut bool;

/// The flags in their one order, each with its letter.
const LETTERS: [(char, Switch); 9] = [
    ('i', |flags| &mut flags.caseless),
    ('s', |flags| &mut flags.dot_all),
    ('m', |flags| &mut flags.multiline),
    ('x', |flags| &mut flags.extended),
    ('A', |flags| &mut flags.anchored),
    ('E', |flags| &mut flags.dollar_end_only),
    ('G', |flags| &mut flags.ungreedy),
    ('R', |flags| &mut flags.relative),
    ('O', |flags| &mut flags.unlimited),
];

/// The buffer each buffer flag names (Suricata 8, "Suricata's
/// modifiers"). `Y`, which names `http.stat_msg`, is left out with its
/// buffer: no enabled rule of the pinned set names either (the census),
/// so both are outside the carried set; Suricata 8.0.9 loads `Y` (the
/// comparison lab).
const BUFFERS: [(char, Buffer); 11] = [
    ('U', Buffer::HttpUri),
    ('I', Buffer::HttpUriRaw),
    ('P', Buffer::HttpRequestBody),
    ('Q', Buffer::FileData),
    ('H', Buffer::HttpHeader),
    ('D', Buffer::HttpHeaderRaw),
    ('M', Buffer::HttpMethod),
    ('C', Buffer::HttpCookie),
    ('S', Buffer::HttpStatCode),
    ('V', Buffer::HttpUserAgent),
    ('W', Buffer::HttpHost),
];

impl Pcre {
    /// The `pcre` `text` writes -- `!` for its negation, then
    /// `"/<expression>/<flags>"` -- with the buffer a buffer flag names.
    pub(crate) fn read(text: &str) -> Result<(Self, Option<Buffer>), Error> {
        let (negated, quoted) = match text.strip_prefix('!') {
            Some(rest) => (true, rest.trim_start()),
            None => (false, text),
        };
        let inside = quoted
            .strip_prefix("\"/")
            .and_then(|rest| rest.strip_suffix('"'))
            .ok_or_else(|| {
                Error::Malformed(format!(
                    "{text}: a pcre is written \"/<expression>/<flags>\""
                ))
            })?;
        let (expression, letters) = inside
            .rsplit_once('/')
            .ok_or_else(|| Error::Malformed(format!("{text}: the expression is closed by /")))?;
        if expression.is_empty() {
            return Err(Error::Malformed(
                "a pcre's expression is not empty".to_owned(),
            ));
        }
        let mut flags = Flags::default();
        let mut buffer = None;
        for letter in letters.chars() {
            if let Some((_, field)) = LETTERS.iter().find(|(known, _)| *known == letter) {
                *field(&mut flags) = true;
            } else if let Some((_, named)) = BUFFERS.iter().find(|(known, _)| *known == letter) {
                if buffer.is_some_and(|before| before != *named) {
                    return Err(Error::Malformed(format!(
                        "{text}: two buffer flags name two buffers for one expression"
                    )));
                }
                buffer = Some(*named);
            } else if letter != 'B' {
                return Err(Error::Malformed(format!(
                    "{text}: {letter:?} is no flag of the carried set (i s m x A E G R O B and the buffer flags U I P Q H D M C S V W; Y names http.stat_msg, a buffer outside it)"
                )));
            }
        }
        Ok((
            Self {
                expression: expression.to_owned(),
                negated,
                flags,
            },
            buffer,
        ))
    }
}

impl fmt::Display for Pcre {
    /// The option as written, its flags in one order and no buffer flag.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut flags = self.flags;
        let letters: String = LETTERS
            .iter()
            .filter(|(_, field)| *field(&mut flags))
            .map(|(letter, _)| *letter)
            .collect();
        write!(
            formatter,
            "pcre:{}\"/{}/{letters}\";",
            if self.negated { "!" } else { "" },
            self.expression
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{BUFFERS, Flags, Pcre};
    use crate::buffer::Buffer;
    use crate::refusal::Error;

    /// Verifies: REQ-IDS-7. Technique: syntax. Oracle: specification.
    /// A pcre reads into its expression as written and its flags, a
    /// buffer flag into the buffer it names, `B` into nothing (Suricata
    /// 8, "Payload Keywords", "pcre").
    #[test]
    fn a_pcre_reads_into_its_expression_and_flags() {
        let (pcre, buffer) =
            Pcre::read(r#""/^Host\x3a[^\r\n]+\.example(?:\x3a\d{1,5})?\r?$/Hmi""#).expect("a pcre");
        assert_eq!(
            pcre.expression,
            r"^Host\x3a[^\r\n]+\.example(?:\x3a\d{1,5})?\r?$"
        );
        assert_eq!(buffer, Some(Buffer::HttpHeader));
        assert_eq!(
            pcre.flags,
            Flags {
                caseless: true,
                multiline: true,
                ..Flags::default()
            }
        );
        let (pcre, buffer) = Pcre::read(r#"!"/a\/b\;c/ismxAEGROB""#).expect("every flag");
        assert!(pcre.negated);
        assert_eq!(pcre.expression, r"a\/b\;c");
        assert_eq!(buffer, None);
        assert_eq!(pcre.to_string(), r#"pcre:!"/a\/b\;c/ismxAEGRO";"#);
        for (letter, named) in BUFFERS {
            let text = format!("\"/x/{letter}R{letter}\"");
            assert_eq!(
                Pcre::read(&text).map(|(_, buffer)| buffer),
                Ok(Some(named)),
                "{text}"
            );
        }
    }

    /// Verifies: REQ-IDS-7. Technique: partition. Oracle: specification.
    /// What is no pcre of the carried set is refused: no quotes or
    /// slashes, an empty expression, a flag outside the set (`Y`, the
    /// status message's, among them), two buffer flags naming two
    /// buffers, a capture of variables after the flags.
    #[test]
    fn what_is_no_pcre_of_the_carried_set_is_refused() {
        for text in [
            "/x/",
            r#""x""#,
            r#""/x""#,
            r#""//i""#,
            r#""/x/Y""#,
            r#""/x/UH""#,
            r#""/x/q""#,
            r#""/(a)/R, flow:name""#,
        ] {
            assert!(Pcre::read(text).is_err(), "{text}");
        }
        assert!(matches!(
            Pcre::read(r#""/x/Y""#),
            Err(Error::Malformed(why)) if why.contains("Y names http.stat_msg")
        ));
    }

    /// Verifies: REQ-IDS-8. Technique: partition. Oracle: relation.
    /// A pcre written in its one spelling reads back as itself.
    #[test]
    fn a_pcre_written_reads_back_as_itself() {
        let (pcre, _) = Pcre::read(r#""/[a-z]{3}\x3b/GsiR""#).expect("a pcre");
        let written = pcre.to_string();
        assert_eq!(written, r#"pcre:"/[a-z]{3}\x3b/isGR";"#);
        let value = written
            .strip_prefix("pcre:")
            .and_then(|rest| rest.strip_suffix(';'))
            .expect("the value");
        assert_eq!(Pcre::read(value), Ok((pcre, None)));
    }
}
