// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The line a refusal is about, as the refusal shows it: the keys, the
//! indentation and the punctuation as written, and every value in asterisks
//! (D-20261225-0413-6; the owner's answer to r61-3, option (a)).
//!
//! A person who reads a refusal sees where in the line the mistake is, under
//! the mark beneath it, as a compiler shows it. What a value says is never
//! shown: any value may be a secret written where a reference belongs, and a
//! refusal goes to terminals, logs and screenshots. A value is one asterisk
//! for each of its characters, so that the mark under it stands where the
//! value stands -- but where the caller's [`Mask`] says the value may be a
//! secret, a fixed [`WHOLE`] asterisks stand for it whatever its length, so
//! that not even its length is shown. A comment's text is masked as a value
//! is: a person writes anything there.
//!
//! Under a field a secret may be written in, everything is the secret's: a
//! table put where its text belongs is masked keys and all, and on each
//! line, from the first of it to the line's end, all is drawn as one
//! [`WHOLE`] -- a quote, a bracket, a key nobody knows or a comment beside
//! a secret may be the rest of it, and a secret broken over lines is so on
//! each of them.
//!
//! The line is read by the one grammar ([`crate::events::prefix`]), so that
//! what is a key and what a value is the reader's answer, never a guess. On
//! a line the grammar stopped in, nothing after the last thing it read can
//! be told apart -- not even what it read without saying it, a quoted value
//! up to a bad escape: all of it, keys and punctuation too, is drawn as
//! [`WHOLE`] asterisks either side of the one character the refusal points
//! at, where it is punctuation, which is what the refusal is about.

use std::ops::Range;

use atomos_text_location::Span;

use crate::events::{Event, Notation, Prefix, Style, prefix};

/// How many asterisks stand for a value that may be a secret: the same for
/// every such value, so that its length is not shown.
pub const WHOLE: usize = 8;

/// How a value is masked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mask {
    /// One asterisk for each character: a value of a field no secret is
    /// written in.
    Each,
    /// [`WHOLE`] asterisks, whatever its length: a value that may be a
    /// secret.
    Whole,
}

/// A line of a text as a refusal shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Excerpt {
    /// The line's number, counted from one.
    pub line: u64,
    /// The line, masked: every value and comment in asterisks.
    pub text: String,
    /// What the refusal is about, in characters of [`Excerpt::text`]: at
    /// least one.
    pub marked: Range<usize>,
}

/// One stretch of the line drawn otherwise than as written.
#[derive(Debug, Clone, Copy)]
struct Masked {
    /// Its bytes in the text.
    span: Span,
    /// How.
    mask: Mask,
}

/// What a reader of the events is inside of.
enum Open {
    /// A list.
    Sequence,
    /// A table: whether its next scalar is a key, and the key its value is
    /// under.
    Mapping { key_next: bool, key: String },
}

/// The line of `text` that holds `line`, `column` (each from one, the column
/// in characters), as a refusal shows it, with what begins at that place
/// marked; `mask` says how a value is masked, given the keys from the
/// root to it -- a list's items under the key of the list.
///
/// `None` where the text has no such line.
#[must_use]
pub fn excerpt(
    text: &str,
    (line, column): (u64, u64),
    mask: &dyn Fn(&[&str]) -> Mask,
) -> Option<Excerpt> {
    let (start, end) = line_bounds(text, line)?;
    let at = offset_in(text, start, end, column);
    let read = prefix(text);
    let mut stretches = Vec::new();
    let mut open: Vec<Open> = Vec::new();
    let mut marked: Option<Span> = None;
    // A list or a table in brackets that begins where the refusal points,
    // and how deep in it the reading is: marked to its closing bracket.
    let mut collection: Option<(usize, usize)> = None;
    for (event, span) in &read.events {
        let span = *span;
        let on_the_line = span.start < end && span.end.max(span.start + 1) > start;
        match event {
            Event::Scalar { style, .. } => {
                if on_the_line && span.start == at {
                    marked.get_or_insert(span);
                } else if on_the_line {
                    // A place inside a scalar -- a `${name}` in quotes --
                    // is marked from there to the scalar's end on the line.
                    let content = inside(text, span, *style);
                    let last = content.end.min(end);
                    if content.start <= at && at < last {
                        marked.get_or_insert(Span::new(at, last));
                    }
                }
                // A table's key: what its value is under. Under a field a
                // secret may be written in -- a table put where the secret
                // belongs -- the key is masked as the value is.
                let parent = open.len().saturating_sub(1);
                if on_the_line
                    && matches!(open.last(), Some(Open::Mapping { key_next: true, .. }))
                    && mask(&keys(&open[..parent])) == Mask::Whole
                {
                    stretches.push(Masked {
                        span: inside(text, span, *style),
                        mask: Mask::Whole,
                    });
                }
                if let Some(Open::Mapping { key_next, key }) = open.last_mut()
                    && *key_next
                {
                    *key_next = false;
                    // A quoted key is the key without its quotes.
                    text.get(inside(text, span, *style).range())
                        .unwrap_or_default()
                        .clone_into(key);
                    continue;
                }
                if on_the_line {
                    let path = keys(&open);
                    stretches.push(Masked {
                        span: inside(text, span, *style),
                        mask: mask(&path),
                    });
                }
                value_ended(&mut open);
            }
            Event::Comment(said) => {
                if on_the_line {
                    // Its text, from the first character after the `#` and
                    // the spaces that set it apart.
                    let apart = said.len() - said.trim_start_matches(' ').len();
                    stretches.push(Masked {
                        span: Span::new(span.start + 1 + apart, span.end),
                        mask: Mask::Each,
                    });
                }
            }
            Event::SequenceStart(notation) | Event::MappingStart(notation) => {
                if *notation == Notation::Flow && span.start == at && marked.is_none() {
                    collection = Some((span.start, open.len()));
                }
                open.push(if matches!(event, Event::SequenceStart(_)) {
                    Open::Sequence
                } else {
                    Open::Mapping {
                        key_next: true,
                        key: String::new(),
                    }
                });
            }
            Event::SequenceEnd | Event::MappingEnd => {
                open.pop();
                if let Some((from, depth)) = collection
                    && depth == open.len()
                {
                    marked.get_or_insert(Span::new(from, span.end));
                    collection = None;
                }
                value_ended(&mut open);
            }
        }
    }
    let (unread, pointed) = unread(&read, text, (start, end), at);
    // What is unread is drawn by its own stretches, the character pointed
    // at among them.
    let read_to = unread.map_or(end, |unread| unread.start.max(start));
    secret_to_the_end(text, (start, read_to), &mut stretches);
    if let Some(unread) = unread {
        stretches.extend(unread_stretches(text, unread, pointed));
    }
    let drawn = drawn(text, (start, end), &stretches);
    let marked = drawn.columns(marked.unwrap_or_else(|| Span::new(at, at)));
    Some(Excerpt {
        line,
        text: drawn.text,
        marked,
    })
}

/// The keys from the root to the value about to be read.
fn keys(open: &[Open]) -> Vec<&str> {
    open.iter()
        .filter_map(|open| match open {
            Open::Mapping { key, .. } => Some(key.as_str()),
            Open::Sequence => None,
        })
        .collect()
}

/// What of the line from `start` to `end` is past the place the grammar
/// stopped, where it stopped on or before the line -- nothing there can be
/// told apart, so all of it is masked -- and the character at `at` the
/// refusal points at, shown where it is punctuation, as the grammar refused
/// it.
fn unread(
    read: &Prefix<'_>,
    text: &str,
    (start, end): (usize, usize),
    at: usize,
) -> (Option<Span>, Option<usize>) {
    let stopped = read
        .stopped
        .as_ref()
        .map(|error| error.location().offset())
        .filter(|&stop| stop < end);
    // The grammar may have read a stretch before it stopped without saying
    // it as an event -- a quoted scalar up to a bad escape, a key before a
    // refused colon, a line up to a refused character: everything after the
    // last event said on the line is unread too.
    let unread = stopped.map(|stop| {
        let said = read
            .events
            .iter()
            .map(|(_, span)| span.end)
            .filter(|&ended| ended > start && ended <= stop)
            .max()
            .unwrap_or(start);
        Span::new(said.max(start), end)
    });
    let pointed = stopped
        .filter(|&stop| stop == at)
        .and_then(|stop| text[stop..end].chars().next())
        .filter(char::is_ascii_punctuation)
        .map(|_| at);
    (unread, pointed)
}

/// What is unread of a line, `unread`, as the stretches it is masked in:
/// each side of the character `pointed` at, its spaces at either end left
/// out, drawn whole -- what cannot be told apart is no value whose
/// characters may be counted, so a secret there shows not even its length.
fn unread_stretches(text: &str, unread: Span, pointed: Option<usize>) -> Vec<Masked> {
    let pieces = match pointed {
        Some(at) if unread.start <= at && at < unread.end => {
            let after = at + text[at..].chars().next().map_or(0, char::len_utf8);
            vec![Span::new(unread.start, at), Span::new(after, unread.end)]
        }
        _ => vec![unread],
    };
    pieces
        .into_iter()
        .filter_map(|piece| {
            let written = text.get(piece.range())?;
            let from = piece.start + (written.len() - written.trim_start().len());
            let to = piece.start + written.trim_end().len();
            (from < to).then(|| Masked {
                span: Span::new(from, to),
                mask: Mask::Whole,
            })
        })
        .collect()
}

/// The first stretch drawn whole on the line from `start` to `end` -- a
/// secret -- and all that follows it, drawn whole to `end`, where the line
/// or what the grammar read of it ends: a key, a value, a quote, a bracket
/// or a comment beside a secret may be the rest of it. It is put first, so
/// that every byte after its start is drawn in it. A secret begun on a
/// line above is drawn whole from the line's first character that is no
/// indentation.
fn secret_to_the_end(text: &str, (start, end): (usize, usize), stretches: &mut Vec<Masked>) {
    let Some(from) = stretches
        .iter()
        .filter(|stretch| stretch.mask == Mask::Whole && stretch.span.end > start)
        .map(|stretch| stretch.span.start.max(start))
        .min()
    else {
        return;
    };
    let indented = text
        .get(from..end)
        .map_or(0, |rest| rest.len() - rest.trim_start_matches(' ').len());
    let from = if from == start { from + indented } else { from };
    if from < end {
        stretches.insert(
            0,
            Masked {
                span: Span::new(from, end),
                mask: Mask::Whole,
            },
        );
    }
}

/// A value of the collection open last read: a table's next scalar is a
/// key again.
fn value_ended(open: &mut [Open]) {
    if let Some(Open::Mapping { key_next, .. }) = open.last_mut() {
        *key_next = true;
    }
}

/// The bytes of a scalar that are its value: inside its quotes, or below a
/// literal block's header.
fn inside(text: &str, span: Span, style: Style) -> Span {
    match style {
        Style::Plain => span,
        Style::SingleQuoted | Style::DoubleQuoted => {
            Span::new((span.start + 1).min(span.end), span.end.saturating_sub(1))
        }
        Style::Literal => {
            let header = text
                .get(span.range())
                .and_then(|written| written.find('\n'))
                .map_or(span.end, |at| span.start + at + 1);
            Span::new(header, span.end)
        }
    }
}

/// The bytes of line `line` of `text`, without its line break; `None` where
/// the text has no such line.
fn line_bounds(text: &str, line: u64) -> Option<(usize, usize)> {
    let index = usize::try_from(line.checked_sub(1)?).ok()?;
    let mut start = 0;
    for _ in 0..index {
        start += text.get(start..)?.find('\n')? + 1;
    }
    let end = text[start..].find('\n').map_or(text.len(), |at| start + at);
    if start == 0 && text.starts_with('\u{feff}') {
        start = '\u{feff}'.len_utf8().min(end);
    }
    Some((start, end))
}

/// The byte of the line from `start` to `end` at `column`, counted in
/// characters from one: the line's end where it is shorter.
fn offset_in(text: &str, start: usize, end: usize, column: u64) -> usize {
    let skipped = usize::try_from(column.saturating_sub(1)).unwrap_or(usize::MAX);
    text[start..end]
        .char_indices()
        .nth(skipped)
        .map_or(end, |(at, _)| start + at)
}

/// A line as drawn, with where each of its bytes went.
struct Drawn {
    text: String,
    /// For each byte of the line from its start, the characters of `text`
    /// it is drawn as.
    columns: Vec<Range<usize>>,
    start: usize,
}

impl Drawn {
    /// The characters of the drawn line `span` is drawn as: one at least,
    /// the line's end past it.
    fn columns(&self, span: Span) -> Range<usize> {
        let width = self.text.chars().count();
        let column = |at: usize| {
            at.checked_sub(self.start)
                .and_then(|at| self.columns.get(at))
        };
        let first = column(span.start).map_or(width, |range| range.start);
        let last = (span.start..span.end)
            .rev()
            .find_map(column)
            .map_or(first, |range| range.end);
        first..last.max(first + 1)
    }
}

/// The line from `start` to `end` drawn: each masked stretch in its
/// asterisks, a tab as a space, a control character as an asterisk, and the
/// indentation of a block's line as it is.
fn drawn(text: &str, (start, end): (usize, usize), stretches: &[Masked]) -> Drawn {
    let mut out = String::new();
    let mut count = 0;
    let mut columns = vec![0..0; end - start];
    // The stretch drawn whole last, and the characters it was drawn as.
    let mut whole: Option<(Span, Range<usize>)> = None;
    let mut indented = true;
    for (offset, character) in text[start..end].char_indices() {
        let at = start + offset;
        let bytes = offset..offset + character.len_utf8();
        indented &= character == ' ';
        let stretch = stretches
            .iter()
            .find(|stretch| stretch.span.start <= at && at < stretch.span.end);
        let drawn_as = match stretch {
            Some(Masked {
                span,
                mask: Mask::Whole,
            }) => match &whole {
                Some((drawn, columns)) if drawn == span => columns.clone(),
                _ => {
                    out.push_str(&"*".repeat(WHOLE));
                    count += WHOLE;
                    whole = Some((*span, count - WHOLE..count));
                    count - WHOLE..count
                }
            },
            masking => {
                out.push(match masking {
                    Some(_) if indented => ' ',
                    Some(_) => '*',
                    None if character == '\t' => ' ',
                    // A control character is never written to a terminal.
                    None if character.is_control() => '*',
                    None => character,
                });
                count += 1;
                count - 1..count
            }
        };
        for column in &mut columns[bytes] {
            *column = drawn_as.clone();
        }
    }
    Drawn {
        text: out,
        columns,
        start,
    }
}

#[cfg(test)]
mod tests {
    use super::{Excerpt, Mask, WHOLE, excerpt};

    /// Every value one asterisk a character, but under `password`.
    fn mask(path: &[&str]) -> Mask {
        if path.contains(&"password") {
            Mask::Whole
        } else {
            Mask::Each
        }
    }

    fn shown(text: &str, place: (u64, u64)) -> (String, String) {
        let Excerpt { text, marked, .. } = excerpt(text, place, &mask).expect("a line");
        let carets = format!("{}{}", " ".repeat(marked.start), "^".repeat(marked.len()));
        (text, carets)
    }

    #[test]
    fn a_value_is_an_asterisk_a_character_and_its_key_is_as_written() {
        let text = "name: gw\nnetworks:\n  - network: admn # the admin one\n";
        assert_eq!(
            shown(text, (3, 14)),
            (
                "  - network: **** # *************".to_owned(),
                "             ^^^^".to_owned()
            )
        );
        assert_eq!(
            shown(text, (1, 1)),
            ("name: **".to_owned(), "^^^^".to_owned())
        );
    }

    /// Verifies: REQ-CONFIG-708. Technique: partition. Oracle: specification.
    #[test]
    fn a_value_that_may_be_a_secret_is_the_same_asterisks_whatever_its_length() {
        let text = "pppoe:\n  password: \"pppoe isp XYZZY\"\n  user: abc\n";
        // The closing quote is drawn in it: what follows a secret on its
        // line may be the rest of it.
        let (line, carets) = shown(text, (2, 13));
        assert_eq!(line, format!("  password: \"{}", "*".repeat(WHOLE)));
        assert_eq!(carets, format!("            ^{}", "^".repeat(WHOLE)));
        let short = "pppoe:\n  password: x\n";
        assert_eq!(
            shown(short, (2, 13)).0,
            format!("  password: {}", "*".repeat(WHOLE))
        );
    }

    #[test]
    fn values_in_brackets_are_masked_and_the_brackets_shown() {
        let text = "dns:\n  upstream: [9.9.9.9, 'a b']\n";
        assert_eq!(
            shown(text, (2, 23)),
            (
                "  upstream: [*******, '***']".to_owned(),
                "                      ^^^^^".to_owned()
            )
        );
        let table = "a: {b: one, c: [two]}\n";
        assert_eq!(shown(table, (1, 8)).0, "a: {b: ***, c: [***]}");
        // A list or a table in brackets refused whole is marked whole.
        assert_eq!(
            shown(table, (1, 4)),
            (
                "a: {b: ***, c: [***]}".to_owned(),
                "   ^^^^^^^^^^^^^^^^^^".to_owned()
            )
        );
        assert_eq!(shown(table, (1, 16)).1, "               ^^^^^");
        // Under a secret's field, from its first value to the line's end.
        let secret = "password: [x, y]\n";
        assert_eq!(
            shown(secret, (1, 11)),
            (
                format!("password: [{}", "*".repeat(WHOLE)),
                format!("          {}", "^".repeat(WHOLE + 1))
            )
        );
    }

    #[test]
    fn a_place_inside_a_scalar_is_marked_to_its_end() {
        // A `${name}` a value was put in at: from it to the closing quote.
        let text = "files:\n  - from: \"${motd}\"\n";
        assert_eq!(
            shown(text, (2, 12)),
            (
                "  - from: \"*******\"".to_owned(),
                "           ^^^^^^^".to_owned()
            )
        );
        // Under a secret's field the mark is the field's fixed width, too.
        let secret = "password: \"x ${pw}\"\n";
        let (line, carets) = shown(secret, (1, 14));
        assert_eq!(line, format!("password: \"{}", "*".repeat(WHOLE)));
        let first = carets.find('^').expect("a mark");
        assert!(first >= 11 && carets.len() <= 11 + WHOLE, "{carets}");
    }

    /// Verifies: REQ-CONFIG-708. Technique: error guessing. Oracle:
    /// specification.
    #[test]
    fn a_table_where_a_secret_belongs_is_masked_keys_and_all() {
        let whole = "*".repeat(WHOLE);
        // On the lines below its field: each key is the secret's as well.
        let below = "pppoe:\n  password:\n    user: alice\n    hunter2: x\n  user: bob\n";
        assert_eq!(shown(below, (3, 5)).0, format!("    {whole}"));
        assert_eq!(shown(below, (4, 5)).0, format!("    {whole}"));
        assert_eq!(shown(below, (5, 3)).0, "  user: ***");
        // In brackets: from its first key to the line's end.
        let flow = "password: {hunter2: x, b: [c]}\n";
        assert_eq!(shown(flow, (1, 11)).0, format!("password: {{{whole}"));
    }

    /// Verifies: REQ-CONFIG-708. Technique: error guessing. Oracle:
    /// specification.
    #[test]
    fn a_secret_broken_over_lines_is_masked_on_each() {
        // Plain or quoted, on every line it stands on and wherever the
        // refusal points: where the grammar reads it, as the secret's; where
        // it stops at it, as what cannot be told apart. A block scalar is
        // read over its lines, an empty one and one of spaces among them.
        for text in [
            "password: hunter2\n  and more\nuser: x\n",
            "password: \"hunter2\n  and more\"\nuser: x\n",
            "password: |\n  hunter2\n\n   \n  and more\nuser: x\n",
        ] {
            for (line, written) in text.lines().enumerate() {
                for column in 1..=written.len() + 1 {
                    let place = (
                        u64::try_from(line + 1).expect("a line"),
                        u64::try_from(column).expect("a column"),
                    );
                    let (drawn, _) = shown(text, place);
                    assert!(
                        !["hunter", "and", "more"]
                            .iter()
                            .any(|part| drawn.contains(part)),
                        "{place:?}: {drawn}"
                    );
                }
            }
        }
    }

    /// Verifies: REQ-CONFIG-708. Technique: error guessing. Oracle:
    /// specification.
    #[test]
    fn what_follows_a_secret_on_its_line_is_masked_with_it() {
        let whole = "*".repeat(WHOLE);
        // A key nobody knows beside it, and a comment.
        let beside = "password: {ref: vault:a, typo: hunter2}\n";
        assert_eq!(shown(beside, (1, 32)).0, format!("password: {{{whole}"));
        let commented = "password: vault:a  # hunter2\n";
        assert_eq!(shown(commented, (1, 11)).0, format!("password: {whole}"));
        // A comment beside any other value is masked as a value is.
        assert_eq!(shown("user: a # hunter2\n", (1, 7)).0, "user: * # *******");
    }

    #[test]
    fn a_quoted_key_is_its_field_as_a_plain_one_is() {
        let text = "\"password\": hunter2\n";
        assert_eq!(
            shown(text, (1, 13)).0,
            format!("\"password\": {}", "*".repeat(WHOLE))
        );
    }

    #[test]
    fn a_block_s_lines_are_masked_below_its_header() {
        let text = "script: |\n  echo secret\n  done\nnext: 1\n";
        assert_eq!(shown(text, (1, 9)).0, "script: |");
        assert_eq!(shown(text, (2, 3)).0, "  ***********");
        assert_eq!(shown(text, (4, 1)).0, "next: *");
    }

    #[test]
    fn past_where_the_grammar_stopped_all_is_masked_but_what_is_pointed_at() {
        // An anchor: the reader stops at the `&`; the rest of the line could
        // be anything, a key among it.
        let text = "a: 1\nb: &x secret: c\n";
        assert_eq!(
            shown(text, (2, 4)),
            (
                format!("b{0} &{0}", "*".repeat(WHOLE)),
                format!("{}^", " ".repeat(WHOLE + 2))
            )
        );
        // What the grammar read before it stopped without saying it: a
        // quoted scalar up to a bad escape, a key before a refused colon, a
        // line up to a character refused -- masked all the same, and the
        // refused character never written as it is.
        let escaped = "password: \"P@ss\\w0rd\"\n";
        let (line, _) = shown(escaped, (1, 16));
        assert!(!line.contains("P@ss"), "{line}");
        let braced = "a: {XYZZY:}\n";
        let (line, _) = shown(braced, (1, 10));
        assert!(!line.contains("XYZZY"), "{line}");
        let returned = "a: 1\nb: hunter2\r\n";
        let (line, _) = shown(returned, (2, 11));
        assert!(!line.contains("hunter") && !line.contains('\r'), "{line:?}");
        // A tab where YAML counts indentation: drawn as a space.
        let tabbed = "a:\n\tb: c\n";
        assert_eq!(shown(tabbed, (2, 1)).0, format!(" {}", "*".repeat(WHOLE)));
        // Whatever is unread, its length is not shown: a longer secret
        // past the stop draws the same line.
        let (short, _) = shown("a: 1\nb: &x s3cret\n", (2, 4));
        let (long, _) = shown("a: 1\nb: &x s3cretS3cretS3cret\n", (2, 4));
        assert_eq!(short, long);
    }

    #[test]
    fn a_line_past_the_text_has_no_excerpt_and_a_column_past_the_line_marks_its_end() {
        assert_eq!(excerpt("a: 1\n", (3, 1), &mask), None);
        assert_eq!(excerpt("a: 1\n", (0, 1), &mask), None);
        let Excerpt { text, marked, .. } = excerpt("a: 1\n", (1, 40), &mask).expect("a line");
        assert_eq!((text.as_str(), marked), ("a: *", 4..5));
    }

    #[test]
    fn a_byte_order_mark_is_not_drawn_and_counts_no_column() {
        let text = "\u{feff}a: 1\n";
        assert_eq!(shown(text, (1, 4)), ("a: *".to_owned(), "   ^".to_owned()));
    }

    #[test]
    fn non_ascii_text_is_marked_by_its_characters() {
        let text = "k\u{e9}y: \u{e9}t\u{e9}\n";
        assert_eq!(
            shown(text, (1, 6)),
            ("k\u{e9}y: ***".to_owned(), "     ^^^".to_owned())
        );
    }
}
