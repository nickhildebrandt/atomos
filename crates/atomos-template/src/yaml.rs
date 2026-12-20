// SPDX-License-Identifier: Apache-2.0

//! What a value printed into a configuration becomes in the YAML around it
//! (Q-101).
//!
//! A configuration is rendered, and the text that comes out is parsed. A value
//! printed as it is would be YAML: a file holding `2.4.1` and then a line
//! `ssh:` would give the configuration an `ssh` block nobody wrote, and
//! `nginx, openssh-server` printed into `[{{ name }}]` would be two packages.
//! So every value is printed as **one value**, in the form the place it lands
//! in needs:
//!
//! | Where it lands | What it becomes |
//! | --- | --- |
//! | Where a value goes: after `key: `, after `- `, as a key, or in `[…]` and `{…}` | One whole scalar: text in double quotes, escaped; a number or `true`/`false` bare; `null` for none; a list or a table as `[…]` or `{…}` of those |
//! | Inside `"…"` | The text, escaped for the double quotes, a line break as `\n` |
//! | Inside `'…'` | The text, a quote doubled; refused with a line break, which would carry the quotes past their one line |
//! | In a literal block scalar, `\|` | The text, every further line at the block's indentation |
//! | In a comment | The text, on the comment's one line |
//! | Anywhere else -- against unquoted text, `gw-{{ site }}` | Refused, with what to write instead |
//!
//! What the reader refuses -- a folded block scalar `>`, an anchor, a tag, an
//! alias, quotes over several lines -- it reads as no value at all: a value
//! printed there goes in whole and stays unread, and the configuration is
//! refused at that place as it would be without the value.
//!
//! Where it lands is read from the rendered text rather than from the
//! template, so that a value a loop prints is placed by the line the loop
//! wrote, and it is read by the reader the configuration is read with
//! (decision 0126), so that where this module thinks a value is and where YAML
//! puts it cannot differ. The renderer prints a mark for each value; [`placed`]
//! replaces the marks once the whole text is there, and reads the result again
//! to hold it to what the marks meant.
//!
//! Text is never read as structure, whatever it holds -- and a refusal is the
//! answer wherever this reader cannot be sure what YAML will make of a place,
//! because the other answer is a value that changed the configuration.

use std::cell::OnceCell;
use std::fmt::Write as _;
use std::ops::Range;

use atomos_yaml::Span;
use atomos_yaml::events::{Event, Notation, Prefix, Style, prefix};

/// Why a value cannot be printed into a configuration at all.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Unprintable {
    /// Nested past [`DEEPEST`].
    #[error("a value nested more than {DEEPEST} deep")]
    Deep,
    /// One value past [`MOST_VALUES`].
    #[error("it prints more than {MOST_VALUES} values, which no configuration comes near")]
    Many,
    /// A number that is no finite one, which atomos's YAML has no spelling
    /// for (decision 0126): placed, it would be read as text.
    #[error(
        "a number that is no finite one -- not a number, or an infinity -- which a configuration \
         has no spelling for"
    )]
    NotFinite,
    /// A value the engine cannot go through.
    #[error("a value that cannot be walked: {why}")]
    Unwalkable {
        /// What the engine said.
        why: atomos_jinja::Error,
    },
}

/// Why a value cannot go where it landed, and what to write instead.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub(crate) enum Misplaced {
    /// The value finishes an escape, or a backslash escapes it.
    #[error(
        "the text around this value is no YAML once the value is in it ({error}) -- an escape \
         the value would finish, or a backslash right before it: write the escape whole, and a \
         backslash as `\\\\`"
    )]
    Unescaped {
        /// What the reader said: boxed, a refusal being rare and the
        /// reader's error large beside every other.
        error: Box<atomos_yaml::Error>,
    },
    /// Against unquoted text.
    #[error(
        "a value against unquoted text, where it could be read as more than one value: put the \
         text in quotes and the value inside them -- `name: \"gw-{{{{ site }}}}\"`"
    )]
    AgainstText,
    /// None, inside a scalar.
    #[error(
        "a value that is none, inside {inside}: say what it should be there -- `{{{{ x if x is \
         not none else '' }}}}`"
    )]
    Nothing {
        /// What it is inside.
        inside: &'static str,
    },
    /// A list or a table, inside a scalar.
    #[error(
        "a list or a table inside {inside}, where only text can go: print it where a value goes, \
         or join it into text first -- `{{{{ names | join(', ') }}}}`"
    )]
    Collection {
        /// What it is inside.
        inside: &'static str,
    },
    /// A character single quotes cannot hold.
    #[error(
        "a value holding {}, inside single quotes, which cannot hold it as it is: use double \
         quotes, which escape it",
        named(*character)
    )]
    UnheldInSingle {
        /// The character.
        character: char,
    },
    /// A character a block scalar cannot hold.
    #[error(
        "a value holding {}, inside a block scalar, which cannot hold it as it is: print it where \
         a value goes, or in double quotes, which escape it",
        named(*character)
    )]
    UnheldInBlock {
        /// The character.
        character: char,
    },
    /// First on a block scalar's first line, where it would set the
    /// indentation.
    #[error(
        "a value first on a block scalar's first line that is empty or starts with a space or a \
         line break, from which YAML would read the block's indentation: give the block its \
         indentation -- `|2` -- or put text in front of the value"
    )]
    Indenting,
    /// The end of a mark without its start.
    #[error("the end of a mark without its start")]
    MarkEnd,
    /// A mark no value stands for.
    #[error("a mark no value stands for")]
    MarkUnknown,
    /// Read again, the text is not what it was with the marks.
    #[error(
        "a value that YAML would read as something else here: print it where a value goes, or in \
         double quotes, which hold any text"
    )]
    Reread,
}

/// What a value is, as far as YAML needs to know.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Printed {
    /// Text.
    Text(String),
    /// A number, as the engine prints it.
    Number(String),
    /// True or false.
    Truth(bool),
    /// No value: `none`, or an `if` without an `else` that was false.
    Nothing,
    /// Several values.
    List(Vec<Printed>),
    /// Named values, in the order the engine gave them.
    Table(Vec<(String, Printed)>),
}

/// Where a mark begins: a character set aside for private use, which no text
/// a configuration prints may hold.
pub(crate) const OPEN: char = '\u{e000}';
/// Where a mark ends.
pub(crate) const CLOSE: char = '\u{e001}';

/// How deep a value may be nested: far past any configuration, and half as
/// deep as the reader reads a text, so that a value nested as deep as it may
/// be is still read where a configuration nests it -- the configuration
/// around it takes the other half, and needs a tenth of it.
const DEEPEST: usize = atomos_yaml::MOST_DEPTH / 2;

/// The most values a configuration prints, all its prints together: every
/// item of a list or a table, and the list or the table itself (Q-129). What
/// a printed value costs is mostly its count, not its bytes: each is walked
/// into a [`Printed`] and read again as an event of its own when the result
/// is held to what was meant, some eighty bytes however short its text -- so
/// the count is bounded where the bytes are not. A tenth of what the reader
/// reads in one text ([`atomos_yaml::MOST_VALUES`]), which leaves the
/// configuration around the values the rest.
pub(crate) const MOST_VALUES: usize = 100_000;

/// What the values a configuration prints add up to, as they are walked.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Tally {
    /// What they hold, a byte of text a byte and a value one: bounded like
    /// the text.
    pub(crate) held: usize,
    /// How many there are, bounded at [`MOST_VALUES`].
    pub(crate) values: usize,
}

/// A value as YAML needs to know it, counting it into `tally`.
///
/// # Errors
///
/// [`Unprintable`], for a value nested past [`DEEPEST`], one past
/// [`MOST_VALUES`], a number that is no finite one, or one the engine cannot
/// walk.
pub(crate) fn printed(
    value: &atomos_jinja::Value,
    tally: &mut Tally,
) -> Result<Printed, Unprintable> {
    of(value, tally, 0)
}

fn of(
    value: &atomos_jinja::Value,
    tally: &mut Tally,
    depth: usize,
) -> Result<Printed, Unprintable> {
    use atomos_jinja::ValueKind;

    if depth > DEEPEST {
        return Err(Unprintable::Deep);
    }
    // Counted before it is walked, so that the walk stops at the bound
    // rather than after it.
    tally.values += 1;
    if tally.values > MOST_VALUES {
        return Err(Unprintable::Many);
    }
    tally.held += 1;
    let walked = |why| Unprintable::Unwalkable { why };
    Ok(match value.kind() {
        ValueKind::Undefined | ValueKind::None => Printed::Nothing,
        ValueKind::Bool => Printed::Truth(value.is_true()),
        ValueKind::Number => {
            // As the engine writes them, which is as Python does.
            let number = value.to_string();
            if matches!(number.as_str(), "nan" | "inf" | "-inf") {
                return Err(Unprintable::NotFinite);
            }
            Printed::Number(number)
        }
        ValueKind::Seq | ValueKind::Iterable => Printed::List(
            value
                .try_iter()
                .map_err(walked)?
                .map(|item| of(&item, tally, depth + 1))
                .collect::<Result<_, _>>()?,
        ),
        ValueKind::Map => {
            let mut entries = Vec::new();
            for key in value.try_iter().map_err(walked)? {
                let item = value.get_item(&key).map_err(walked)?;
                let name = key.to_string();
                tally.held += name.len();
                entries.push((name, of(&item, tally, depth + 1)?));
            }
            Printed::Table(entries)
        }
        // Text, and whatever else prints as text: a function, a loop, a
        // namespace.
        ValueKind::String | ValueKind::Plain | ValueKind::Invalid => {
            let text = value
                .as_str()
                .map_or_else(|| value.to_string(), str::to_owned);
            tally.held += text.len();
            Printed::Text(text)
        }
    })
}

/// Why a value could not be placed.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Unplaceable {
    /// Which mark: the value's place among those that reached the text, or
    /// none for a fault that is no value's.
    pub(crate) mark: usize,
    /// The line of the rendered text, counting from one.
    pub(crate) line: usize,
    /// The column, counting from one, in characters.
    pub(crate) column: usize,
    /// What is wrong, and what to write instead.
    pub(crate) why: Misplaced,
}

/// A mark in the rendered text, where it is.
struct Mark {
    /// The value it stands for.
    number: usize,
    /// Where it starts and ends, in bytes -- the reader's unit.
    bytes: Range<usize>,
    /// Where it is, for a person: the line and the column, from one.
    line: usize,
    column: usize,
}

/// How a value is written where it landed.
enum Placement {
    /// Where a value goes: one whole scalar or flow collection.
    Whole,
    /// Inside double quotes.
    Double,
    /// Inside single quotes.
    Single,
    /// In a block scalar whose content is indented this far.
    Block(usize),
    /// In a comment.
    Comment,
}

/// A scalar of the rendered text, as the reader read it.
struct Scalar<'r> {
    style: Style,
    /// Where it is, in bytes: the quotes of a quoted one included, and a
    /// block scalar from its `|` to the end of its last line.
    span: Range<usize>,
    /// What the reader read it as.
    text: &'r str,
    /// For a block scalar a value is in: how its text is indented, read once
    /// however many values are in it.
    block: OnceCell<Block>,
}

/// What a value in a literal block scalar needs to know of the block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Block {
    /// How far its text is indented.
    indentation: usize,
    /// Where its first line of text begins, past the indentation, when the
    /// reader took the indentation from that line: its header gives none.
    first: Option<usize>,
}

impl Scalar<'_> {
    /// The stretch of the text a value in this scalar is in: all of it, and
    /// for a block scalar its lines after the header -- a comment on the
    /// header's line is a comment's, not the block's.
    fn holding(&self, rendered: &str) -> Range<usize> {
        if self.style == Style::Literal {
            line_end(rendered, self.span.start) + 1..self.span.end
        } else {
            self.span.clone()
        }
    }
}

/// The rendered text with every mark replaced by the value it stands for.
///
/// Where each value landed is the reader's answer, not this module's guess:
/// the configuration's own reader reads the rendered text with the marks in
/// it, and a mark is inside a plain scalar, a quoted one, a block scalar, a
/// comment, or nothing it read -- text past where it stopped, or in what it
/// stopped at. Then the result is read again and held to what was meant: the
/// same structure, event for event, every scalar that holds a value holding
/// exactly that value's text, and a value placed where a value goes being
/// exactly that value. Anything else is refused, at the value.
///
/// # Errors
///
/// [`Unplaceable`] where a value lands in a way that would let it be more than
/// one value, or text YAML cannot hold where it lands. A result longer than
/// the reader reads ([`atomos_yaml::MOST_BYTES`]) is not read again: it is
/// the caller's to refuse for its length.
pub(crate) fn placed(rendered: &str, printed: &[Printed]) -> Result<String, Unplaceable> {
    let marks = marks_in(rendered, printed)?;
    if marks.is_empty() {
        return Ok(rendered.to_owned());
    }
    let refuse = |mark: &Mark, why: Misplaced| Unplaceable {
        mark: mark.number,
        line: mark.line,
        column: mark.column,
        why,
    };

    // As far as the reader reads: the configuration's reader reads a text as
    // far as it can, so what comes before a fault is what matters, and what
    // comes after one is never read as anything.
    let Prefix {
        events: read,
        stopped,
    } = prefix(rendered);
    if let Some(error) = stopped
        && *error.kind() == atomos_yaml::Kind::Escape
    {
        // An escape is refused at its backslash: a value that starts within
        // an escape's length after it finishes the escape, or is escaped by
        // a backslash right before it.
        let backslash = error.location().offset();
        if let Some(mark) = marks
            .iter()
            .find(|mark| (backslash + 1..backslash + LONGEST_ESCAPE).contains(&mark.bytes.start))
        {
            return Err(refuse(
                mark,
                Misplaced::Unescaped {
                    error: Box::new(error),
                },
            ));
        }
    }
    let parsed = Parsed::of(rendered, &read, &marks);
    let mut placements = Vec::with_capacity(marks.len());
    for (mark, place) in marks.iter().zip(&parsed.places) {
        let placement = parsed
            .placement(*place, mark, &printed[mark.number])
            .map_err(|error| refuse(mark, error))?;
        placements.push(placement);
    }

    let mut at = 0;
    let out = with_values(rendered, &marks, printed, |_| {
        let placement = std::mem::replace(&mut placements[at], Placement::Whole);
        at += 1;
        placement
    })?;
    // Longer than the reader reads, the text is no configuration whatever
    // the values in it: the caller refuses it for its length, which says so
    // better than a reread that stops at once.
    if out.len() <= atomos_yaml::MOST_BYTES {
        held_to_what_was_meant(&read, &marks, printed, &out)?;
    }
    Ok(out)
}

/// The longest escape double quotes hold, in bytes: a character past the
/// Basic Multilingual Plane as JSON writes it, a surrogate pair --
/// `\uD83D\uDE00`.
const LONGEST_ESCAPE: usize = 12;

/// What the reader made of the rendered text, as far as it read it, and
/// where in it each mark is.
struct Parsed<'r> {
    rendered: &'r str,
    scalars: Vec<Scalar<'r>>,
    /// Where each mark is, in the order of the marks.
    places: Vec<Place>,
}

/// Where a mark is in what the reader read.
#[derive(Debug, Clone, Copy)]
enum Place {
    /// Whole in a scalar, by its place among the scalars.
    Scalar(usize),
    /// In a comment.
    Comment,
    /// In nothing the reader handed on: in text past the fault it stopped
    /// at, or in what it read up to that fault without handing it on -- a
    /// plain scalar inside brackets that goes on to the next line, which it
    /// refuses there, or a comment it held for the next value when it
    /// stopped.
    Unread,
}

impl<'r> Parsed<'r> {
    /// Each scalar and comment is asked only about the marks that start in
    /// it: as many steps as there are marks and events, where asking each
    /// mark about every scalar took that many again for each value. Scalars
    /// and comments are stretches of the text that do not overlap, so a mark
    /// is in one of them at most -- and the events need not come in the order
    /// of the text, which a comment after a block scalar's header does not.
    fn of(rendered: &'r str, read: &'r [(Event<'r>, Span)], marks: &[Mark]) -> Self {
        let mut scalars = Vec::new();
        let mut places = vec![Place::Unread; marks.len()];
        for (event, span) in read {
            match event {
                Event::Scalar { text, style } => {
                    let scalar = Scalar {
                        style: *style,
                        span: span.range(),
                        text,
                        block: OnceCell::new(),
                    };
                    for index in starting_in(marks, &scalar.holding(rendered)) {
                        if marks[index].bytes.end <= span.end {
                            places[index] = Place::Scalar(scalars.len());
                        }
                    }
                    scalars.push(scalar);
                }
                Event::Comment(..) => {
                    for index in starting_in(marks, &span.range()) {
                        places[index] = Place::Comment;
                    }
                }
                _ => {}
            }
        }
        Self {
            rendered,
            scalars,
            places,
        }
    }

    /// How the value a mark stands for is written where the mark is, at
    /// `place`.
    ///
    /// # Errors
    ///
    /// Why it cannot be, there.
    fn placement(
        &self,
        place: Place,
        mark: &Mark,
        value: &Printed,
    ) -> Result<Placement, Misplaced> {
        let scalar = match place {
            Place::Scalar(index) => &self.scalars[index],
            Place::Comment => return Ok(Placement::Comment),
            // Nothing reads it as anything, and the value goes in whole;
            // what it may not do is make that text readable, which the
            // reread refuses.
            Place::Unread => return Ok(Placement::Whole),
        };
        Ok(match scalar.style {
            Style::Plain => {
                if scalar.span != mark.bytes {
                    return Err(Misplaced::AgainstText);
                }
                Placement::Whole
            }
            Style::DoubleQuoted => Placement::Double,
            Style::SingleQuoted => Placement::Single,
            Style::Literal => {
                let block = *scalar.block.get_or_init(|| block_of(self.rendered, scalar));
                if block.first == Some(mark.bytes.start) {
                    decides_no_indentation(value)?;
                }
                Placement::Block(block.indentation)
            }
        })
    }
}

/// The marks that start in `span`, a stretch of the text in bytes, by their
/// places among the marks: found by halving, the marks being in the order of
/// the text.
fn starting_in(marks: &[Mark], span: &Range<usize>) -> Range<usize> {
    let first = marks.partition_point(|mark| mark.bytes.start < span.start);
    first..first + marks[first..].partition_point(|mark| mark.bytes.start < span.end)
}

/// Where the line holding the byte `at` ends: its line feed, or the end of
/// the text.
fn line_end(text: &str, at: usize) -> usize {
    text.get(at..)
        .and_then(|rest| rest.find('\n'))
        .map_or(text.len(), |offset| at + offset)
}

/// A literal block scalar's indentation, and where it was taken from: each
/// line of the text the reader read is the block's line with the
/// indentation taken away, so the first that holds anything says how much
/// that is.
fn block_of(rendered: &str, scalar: &Scalar<'_>) -> Block {
    let header = &rendered[scalar.span.start..line_end(rendered, scalar.span.start)];
    let given = header
        .bytes()
        .skip(1)
        .take_while(|byte| matches!(byte, b'+' | b'-' | b'1'..=b'9'))
        .any(|byte| byte.is_ascii_digit());
    let mut start = scalar.holding(rendered).start;
    let first = scalar.text.split('\n').find_map(|read| {
        let end = line_end(rendered, start);
        let found = (!read.is_empty()).then(|| (start, (end - start).saturating_sub(read.len())));
        start = end + 1;
        found
    });
    let (line, indentation) = first.unwrap_or_default();
    Block {
        indentation,
        first: (!given).then_some(line + indentation),
    }
}

/// Every mark in the rendered text, in order. A mark that stands for no
/// value, or the end of one without its start, is a fault of the renderer's
/// and refused rather than read.
fn marks_in(rendered: &str, printed: &[Printed]) -> Result<Vec<Mark>, Unplaceable> {
    let mut marks = Vec::new();
    let (mut line, mut column) = (1, 1);
    let mut open: Option<(usize, usize, usize)> = None;
    for (offset, character) in rendered.char_indices() {
        match character {
            OPEN => open = Some((offset, line, column)),
            CLOSE => {
                let Some((start, line, column)) = open.take() else {
                    return Err(Unplaceable {
                        mark: usize::MAX,
                        line,
                        column,
                        why: Misplaced::MarkEnd,
                    });
                };
                let number = rendered[start + OPEN.len_utf8()..offset]
                    .parse::<usize>()
                    .unwrap_or(usize::MAX);
                if number >= printed.len() {
                    return Err(Unplaceable {
                        mark: number,
                        line,
                        column,
                        why: Misplaced::MarkUnknown,
                    });
                }
                marks.push(Mark {
                    number,
                    bytes: start..offset + CLOSE.len_utf8(),
                    line,
                    column,
                });
            }
            '\n' => {
                line += 1;
                column = 0;
            }
            _ => {}
        }
        column += 1;
    }
    Ok(marks)
}

/// The rendered text with each mark written as `placing` says.
fn with_values(
    rendered: &str,
    marks: &[Mark],
    printed: &[Printed],
    mut placing: impl FnMut(&Mark) -> Placement,
) -> Result<String, Unplaceable> {
    let mut out = String::with_capacity(rendered.len() + rendered.len() / 4);
    let mut from = 0;
    for mark in marks {
        out.push_str(&rendered[from..mark.bytes.start]);
        let value = &printed[mark.number];
        let written = match placing(mark) {
            Placement::Whole => Ok(whole(value)),
            Placement::Double => in_double(value),
            Placement::Single => in_single(value),
            Placement::Block(indent) => in_a_block(value, indent),
            Placement::Comment => Ok(on_one_line(value)),
        };
        out.push_str(&written.map_err(|why| Unplaceable {
            mark: mark.number,
            line: mark.line,
            column: mark.column,
            why,
        })?);
        from = mark.bytes.end;
    }
    out.push_str(&rendered[from..]);
    Ok(out)
}

/// The text with the values in it, held to what was meant: read again, it
/// has the structure the text with the marks had, every scalar a value went
/// into holds exactly that value's text, and a value placed where a value
/// goes is exactly that value.
fn held_to_what_was_meant(
    read: &[(Event<'_>, Span)],
    marks: &[Mark],
    printed: &[Printed],
    out: &str,
) -> Result<(), Unplaceable> {
    let culprit = |at: usize| {
        let mark = marks
            .iter()
            .rev()
            .find(|mark| mark.bytes.start <= at)
            .unwrap_or(&marks[0]);
        Unplaceable {
            mark: mark.number,
            line: mark.line,
            column: mark.column,
            why: Misplaced::Reread,
        }
    };
    let again = prefix(out).events;
    let mut theirs = again.iter().map(|(event, _)| event);
    for (event, span) in read {
        let within = &marks[starting_in(marks, &span.range())];
        let held = match (event, within) {
            (
                Event::Scalar {
                    style: Style::Plain,
                    ..
                },
                [mark],
            ) if span.range() == mark.bytes => is(&printed[mark.number], &mut theirs),
            (Event::Comment(said), [_, ..]) => {
                let meant = with_marks_as(said, within, |mark| on_one_line(&printed[mark.number]));
                matches!(theirs.next(), Some(Event::Comment(again)) if *again == meant)
            }
            (Event::Scalar { text, style }, [_, ..]) => {
                let meant = with_marks_as(text, within, |mark| {
                    text_of(&printed[mark.number], "a scalar").unwrap_or_default()
                });
                matches!(
                    theirs.next(),
                    Some(Event::Scalar { text: again, style: again_style })
                        if unchomped(again, *style) == unchomped(&meant, *style)
                            && again_style == style
                )
            }
            (event, _) => theirs.next() == Some(event),
        };
        if !held {
            return Err(culprit(span.start));
        }
    }
    // Read no further than before, which would be a value making YAML of
    // what was not. No less is held above, event for event -- and with the
    // same events, the reader stops where it stopped before, or ends where it
    // ended.
    if theirs.next().is_some() {
        return Err(culprit(usize::MAX));
    }
    Ok(())
}

/// A scalar's text without what its chomping decides: a block's last line
/// breaks are its chomping's, whatever is on the line before them, and
/// compared without them the text is the value's or it is refused.
fn unchomped(text: &str, style: Style) -> &str {
    if style == Style::Literal {
        text.trim_end_matches('\n')
    } else {
        text
    }
}

/// How a mark is written.
fn mark_of(number: usize) -> String {
    format!("{OPEN}{number}{CLOSE}")
}

/// `said` with each of `marks` in it, in their order, written as `text` of
/// it: in one pass, where writing one mark after another copied all of it
/// again for each. A mark not in `said` is passed over.
fn with_marks_as<T: AsRef<str>>(
    said: &str,
    marks: &[Mark],
    mut text: impl FnMut(&Mark) -> T,
) -> String {
    let mut meant = String::with_capacity(said.len());
    let mut from = 0;
    for mark in marks {
        let written = mark_of(mark.number);
        if let Some(found) = said[from..].find(&written) {
            meant.push_str(&said[from..from + found]);
            meant.push_str(text(mark).as_ref());
            from += found + written.len();
        }
    }
    meant.push_str(&said[from..]);
    meant
}

/// Whether the next events are exactly `value`, placed whole.
fn is<'e, 'a: 'e>(value: &Printed, theirs: &mut impl Iterator<Item = &'e Event<'a>>) -> bool {
    let scalar =
        |expected: &str, expected_style: Style, theirs: &mut dyn Iterator<Item = &'e Event<'a>>| {
            matches!(
                theirs.next(),
                Some(Event::Scalar { text, style })
                    if text.as_ref() == expected && *style == expected_style
            )
        };
    match value {
        Printed::Text(text) => scalar(text, Style::DoubleQuoted, theirs),
        Printed::Number(_) | Printed::Truth(_) | Printed::Nothing => {
            scalar(&whole(value), Style::Plain, theirs)
        }
        Printed::List(values) => {
            matches!(theirs.next(), Some(Event::SequenceStart(Notation::Flow)))
                && values.iter().all(|value| is(value, theirs))
                && matches!(theirs.next(), Some(Event::SequenceEnd))
        }
        Printed::Table(entries) => {
            matches!(theirs.next(), Some(Event::MappingStart(Notation::Flow)))
                && entries.iter().all(|(key, value)| {
                    scalar(key, Style::DoubleQuoted, theirs) && is(value, theirs)
                })
                && matches!(theirs.next(), Some(Event::MappingEnd))
        }
    }
}

/// A value where a value goes: one whole scalar or flow collection.
fn whole(value: &Printed) -> String {
    match value {
        Printed::Text(text) => format!("\"{}\"", escaped(text)),
        Printed::Number(number) => number.clone(),
        Printed::Truth(truth) => truth.to_string(),
        Printed::Nothing => "null".to_owned(),
        Printed::List(values) => {
            let mut out = String::from("[");
            for (index, value) in values.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                out.push_str(&whole(value));
            }
            out.push(']');
            out
        }
        Printed::Table(entries) => {
            let mut out = String::from("{");
            for (index, (key, value)) in entries.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                let _ = write!(out, "\"{}\": {}", escaped(key), whole(value));
            }
            out.push('}');
            out
        }
    }
}

/// The text a value is inside a scalar.
///
/// # Errors
///
/// For a list or a table, which is not text, and for none, which Jinja would
/// print as the word `none` -- almost never what was meant.
fn text_of<'a>(
    value: &'a Printed,
    inside: &'static str,
) -> Result<std::borrow::Cow<'a, str>, Misplaced> {
    match value {
        Printed::Text(text) | Printed::Number(text) => Ok(text.as_str().into()),
        Printed::Truth(truth) => Ok(truth.to_string().into()),
        Printed::Nothing => Err(Misplaced::Nothing { inside }),
        Printed::List(_) | Printed::Table(_) => Err(Misplaced::Collection { inside }),
    }
}

/// A value inside double quotes, every character they cannot hold as it is
/// escaped -- a line break as `\n`, which keeps the quotes on their one line.
fn in_double(value: &Printed) -> Result<String, Misplaced> {
    text_of(value, "double quotes").map(|text| escaped(&text))
}

/// A value inside single quotes, where the only escape is a quote twice.
fn in_single(value: &Printed) -> Result<String, Misplaced> {
    let text = text_of(value, "single quotes")?;
    if let Some(character) = text.chars().find(|character| !holdable(*character, false)) {
        return Err(Misplaced::UnheldInSingle { character });
    }
    Ok(text.replace('\'', "''"))
}

/// A value inside a block scalar: its text, every further line at the
/// block's indentation, so that no line of it can end the block or be read as
/// indented more than the block's own lines.
fn in_a_block(value: &Printed, indent: usize) -> Result<String, Misplaced> {
    let text = text_of(value, "a block scalar")?;
    if let Some(character) = text.chars().find(|character| !holdable(*character, true)) {
        return Err(Misplaced::UnheldInBlock { character });
    }
    let mut indentation = String::from("\n");
    indentation.extend(std::iter::repeat_n(' ', indent));
    Ok(text.replace('\n', &indentation))
}

/// For a value first on a block scalar's first line, with no indentation
/// given: YAML reads the block's indentation from that line, so a value that
/// starts with a space or a line break -- or is empty -- would set it.
fn decides_no_indentation(value: &Printed) -> Result<(), Misplaced> {
    let text = text_of(value, "a block scalar")?;
    match text.chars().next() {
        Some(first) if !first.is_whitespace() => Ok(()),
        _ => Err(Misplaced::Indenting),
    }
}

/// A value in a comment, on the comment's one line.
fn on_one_line(value: &Printed) -> String {
    let text = match value {
        Printed::Text(text) => text.clone(),
        other => whole(other),
    };
    text.chars()
        .map(|character| {
            if holdable(character, false) {
                character
            } else {
                ' '
            }
        })
        .collect()
}

/// Whether YAML holds a character as it is in a scalar that is not double
/// quoted: printable, and not a line break unless the scalar is a block, which
/// holds `\n` and not `\r`. The byte order mark and the characters that change
/// how text around them is shown are held by YAML, and refused here: a
/// configuration somebody reads is not the place for text that reads
/// differently from what it is.
fn holdable(character: char, in_a_block: bool) -> bool {
    match character {
        '\n' => in_a_block,
        '\t' => true,
        _ => !escaped_always(character),
    }
}

/// Whether a character is escaped wherever it is printed: not printable in
/// YAML, or invisible.
fn escaped_always(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{2069}'
                | '\u{feff}'
                | '\u{fffe}'
                | '\u{ffff}'
        )
}

/// A character as a message says it.
fn named(character: char) -> String {
    match character {
        '\n' => "a line break".to_owned(),
        '\r' => "a carriage return".to_owned(),
        other => format!("U+{:04X}", u32::from(other)),
    }
}

/// Text as a double-quoted YAML scalar holds it.
fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            other if escaped_always(other) => {
                let _ = write!(out, "\\u{:04x}", u32::from(other));
            }
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use atomos_yaml::events::prefix;

    use super::{
        Block, CLOSE, Mark, OPEN, Parsed, Place, Placement, Printed, block_of,
        held_to_what_was_meant, placed, starting_in,
    };

    fn mark(number: usize) -> String {
        format!("{OPEN}{number}{CLOSE}")
    }

    fn text(value: &str) -> Printed {
        Printed::Text(value.to_owned())
    }

    /// The template with each `@` made the mark of the next value.
    fn marked(template: &str, values: &[Printed]) -> String {
        let mut rendered = template.to_owned();
        for number in 0..values.len() {
            rendered = rendered.replacen('@', &mark(number), 1);
        }
        rendered
    }

    fn place(template: &str, values: &[Printed]) -> Result<String, String> {
        placed(&marked(template, values), values).map_err(|unplaceable| unplaceable.why.to_string())
    }

    /// Where a value that cannot be placed is said to be, in what was
    /// rendered.
    fn refused_at(template: &str, values: &[Printed]) -> (usize, usize) {
        let refused = placed(&marked(template, values), values).expect_err("refused");
        (refused.line, refused.column)
    }

    /// A mark made by hand, at the bytes `bytes`.
    fn at(number: usize, bytes: std::ops::Range<usize>, line: usize) -> Mark {
        Mark {
            number,
            column: bytes.start + 1,
            bytes,
            line,
        }
    }

    #[test]
    fn a_value_that_cannot_be_placed_is_said_where_it_was_rendered() {
        // Lines from one, columns from one, in characters.
        assert_eq!(refused_at("a: 1\nname: gw-@\n", &[text("x")]), (2, 10));
        assert_eq!(refused_at("\u{e9}: gw-@\n", &[text("x")]), (1, 7));
    }

    #[test]
    fn a_fault_in_the_text_away_from_a_value_is_none_of_the_value_s() {
        // The text past the fault is never read, and a value before it, or
        // more than an escape's length after it, is placed as anywhere.
        for (template, expected) in [
            ("kk: @\nz: \"\\q\"\n", "kk: \"x\"\nz: \"\\q\"\n"),
            (
                "a: \"\\q is broken\"\nk: @\n",
                "a: \"\\q is broken\"\nk: \"x\"\n",
            ),
        ] {
            assert_eq!(
                place(template, &[text("x")]).as_deref(),
                Ok(expected),
                "{template:?}"
            );
        }
    }

    #[test]
    fn where_a_value_goes_it_is_one_whole_scalar() {
        for (template, value, expected) in [
            ("key: @\n", text("a: b"), "key: \"a: b\"\n"),
            ("- @\n", text("x #y"), "- \"x #y\"\n"),
            ("  - - @\n", text("x"), "  - - \"x\"\n"),
            ("@: v\n", text("k"), "\"k\": v\n"),
            ("- @: v\n", text("k"), "- \"k\": v\n"),
            ("key: [a, @]\n", text("b, c"), "key: [a, \"b, c\"]\n"),
            ("key: {a: @}\n", text("}"), "key: {a: \"}\"}\n"),
            ("key: [\n  @,\n  ]\n", text("x"), "key: [\n  \"x\",\n  ]\n"),
            (
                "key: @ # c\n",
                Printed::Number("5".to_owned()),
                "key: 5 # c\n",
            ),
            ("key: @\n", Printed::Truth(true), "key: true\n"),
            ("key: @\n", Printed::Nothing, "key: null\n"),
            (
                "key: @\n",
                Printed::List(vec![text("a"), Printed::Number("1".to_owned())]),
                "key: [\"a\", 1]\n",
            ),
            (
                "key: @\n",
                Printed::Table(vec![
                    ("n\"".to_owned(), Printed::List(Vec::new())),
                    ("m".to_owned(), Printed::Nothing),
                ]),
                "key: {\"n\\\"\": [], \"m\": null}\n",
            ),
            ("key: @", text("\u{7}\u{202e}"), "key: \"\\u0007\\u202e\""),
        ] {
            assert_eq!(
                place(template, &[value]).as_deref(),
                Ok(expected),
                "{template:?}"
            );
        }
    }

    #[test]
    fn inside_quotes_a_value_is_escaped_for_them() {
        for (template, value, expected) in [
            (
                "key: \"gw-@\"\n",
                text("a\"b\\\n"),
                "key: \"gw-a\\\"b\\\\\\n\"\n",
            ),
            ("key: 'it@'\n", text("'s"), "key: 'it''s'\n"),
            ("key: '''@'\n", text("x"), "key: '''x'\n"),
            // Spaces and tabs at its ends, which quotes on one line keep.
            ("key: 'a @'\n", text(" x "), "key: 'a  x '\n"),
            ("key: \"@\"\n", text(" \tx "), "key: \" \\tx \"\n"),
            ("key: \"a\\\"@\"\n", text("x"), "key: \"a\\\"x\"\n"),
            ("key: \"@\"\n", Printed::Truth(false), "key: \"false\"\n"),
        ] {
            assert_eq!(
                place(template, &[value]).as_deref(),
                Ok(expected),
                "{template:?}"
            );
        }
    }

    #[test]
    fn in_a_block_scalar_every_line_of_a_value_stays_in_the_block() {
        for (template, value, expected) in [
            (
                "run: |\n  echo @\n",
                text("a\nb: c"),
                "run: |\n  echo a\n  b: c\n",
            ),
            (
                "run: |\n  x\n    @\n",
                text("a\nb"),
                "run: |\n  x\n    a\n  b\n",
            ),
            ("- |-\n  @\n", text("a"), "- |-\n  a\n"),
            (
                "- k: |\n    @\n- k: @\n",
                text("a"),
                "- k: |\n    a\n- k: \"a\"\n",
            ),
            ("run: |2\n    @\n", text(" a"), "run: |2\n     a\n"),
            // The indentation the header gives, however deep the lines
            // under it are: the value's further lines are at the block's
            // indentation, not at its own line's.
            ("run: |2\n  @\n", text(""), "run: |2\n  \n"),
            (
                "run: |2\n    x\n    @\n",
                text("a\nb"),
                "run: |2\n    x\n    a\n  b\n",
            ),
            (
                "run: |2\n    x\n  @\n",
                text("a\nb"),
                "run: |2\n    x\n  a\n  b\n",
            ),
            (
                "run: |\n  x\n  @\nnext: 1\n",
                text("a\nb"),
                "run: |\n  x\n  a\n  b\nnext: 1\n",
            ),
            ("run: | # c\n  @\n", text("a # b"), "run: | # c\n  a # b\n"),
            (
                "run: |\n\n  x\n  @\n",
                text("\ta"),
                "run: |\n\n  x\n  \ta\n",
            ),
        ] {
            let values = vec![value; template.matches('@').count()];
            assert_eq!(
                place(template, &values).as_deref(),
                Ok(expected),
                "{template:?}"
            );
        }
    }

    #[test]
    fn a_block_ends_where_its_indentation_does() {
        // After the block, a value is placed as a value again.
        assert_eq!(
            place("a: |\n  x\nb: @\n", &[text("y")]).as_deref(),
            Ok("a: |\n  x\nb: \"y\"\n")
        );
        // A block with no line is no block.
        assert_eq!(
            place("a: |\nb: @\n", &[text("y")]).as_deref(),
            Ok("a: |\nb: \"y\"\n")
        );
        // Under an entry's key, a line at the key's column is the key's
        // sibling, not the block's.
        assert_eq!(
            place("- a: |\n  b: @\n", &[text("y")]).as_deref(),
            Ok("- a: |\n  b: \"y\"\n")
        );
    }

    #[test]
    fn a_block_s_indentation_is_read_from_its_first_line_of_text() {
        // From the text the reader read: its first line that holds anything
        // is the block's line with the indentation taken away.
        let rendered = "run: |\n\n    x\n     y\n";
        let read = prefix(rendered).events;
        let marks: [Mark; 0] = [];
        let parsed = Parsed::of(rendered, &read, &marks);
        let block = block_of(rendered, &parsed.scalars[1]);
        assert_eq!(
            block,
            Block {
                indentation: 4,
                first: Some(12)
            }
        );
        // A block with no text has none to read it from, and no line a value
        // would set it from.
        let rendered = "run: |2\nnext: 1\n";
        let read = prefix(rendered).events;
        let parsed = Parsed::of(rendered, &read, &marks);
        assert_eq!(
            block_of(rendered, &parsed.scalars[1]),
            Block {
                indentation: 0,
                first: None
            }
        );
    }

    #[test]
    fn a_comment_holds_a_value_on_its_one_line() {
        assert_eq!(
            place("a: b # @\n", &[text("x\ny: z")]).as_deref(),
            Ok("a: b # x y: z\n")
        );
        assert_eq!(
            place("# @\n", &[Printed::Number("2".to_owned())]).as_deref(),
            Ok("# 2\n")
        );
        // On a block scalar's header, a value is the comment's, not the
        // block's.
        assert_eq!(
            place("run: | # @\n  x\n", &[text("a\nb")]).as_deref(),
            Ok("run: | # a b\n  x\n")
        );
    }

    #[test]
    fn a_value_that_could_be_more_than_one_is_refused_with_what_to_write() {
        for (template, value, expected) in [
            ("name: gw-@\n", text("x"), "against unquoted text"),
            ("name: @-gw\n", text("x"), "against unquoted text"),
            ("name: a - @\n", text("x"), "against unquoted text"),
            ("name: a, @\n", text("x"), "against unquoted text"),
            ("name:@\n", text("x"), "against unquoted text"),
            ("name: @@\n", text("x"), "against unquoted text"),
            (
                "name: '@'\n",
                text("a\nb"),
                "a line break, inside single quotes",
            ),
            (
                "name: \"@\"\n",
                Printed::List(Vec::new()),
                "a list or a table inside double",
            ),
            (
                "name: \"@\"\n",
                Printed::Nothing,
                "none, inside double quotes",
            ),
            (
                "run: |\n  x @\n",
                text("a\rb"),
                "a carriage return, inside a block",
            ),
            ("run: |\n  @\n", text(" a"), "read the block's indentation"),
            ("run: |\n  @\n", text(""), "read the block's indentation"),
            (
                "name: \"\\@\"\n",
                text("n"),
                "no YAML once the value is in it",
            ),
            (
                "name: \"\\U0001F60@\"\n",
                text("0"),
                "no YAML once the value is in it",
            ),
            (
                "name: \"\\ud83d\\ude0@\"\n",
                text("0"),
                "no YAML once the value is in it",
            ),
            ("name: '@'\n", text("\u{7}"), "holding U+0007"),
            ("key: [a b@]\n", text("x"), "against unquoted text"),
            // Text a value would let the reader read further into than it
            // reads without it.
            ("key: [a@\n  b]\n", text("x: y"), "read as something else"),
        ] {
            let values = vec![value; template.matches('@').count()];
            let why = place(template, &values).expect_err(template);
            assert!(why.contains(expected), "{template:?}: {why}");
        }
    }

    #[test]
    fn a_value_where_the_reader_reads_no_value_goes_in_whole_and_stays_unread() {
        // What the reader refuses it reads as no value: a value printed there
        // goes in whole, and the text is refused where it was without it.
        for (template, expected) in [
            ("key: >\n  x @\n", "key: >\n  x \"v\"\n"),
            ("key: &a @\n", "key: &a \"v\"\n"),
            ("key: !t @\n", "key: !t \"v\"\n"),
            ("key: *@\n", "key: *\"v\"\n"),
            ("key: 'a\n  @'\n", "key: 'a\n  \"v\"'\n"),
            ("key: \"a\n  @\"\n", "key: \"a\n  \"v\"\"\n"),
            ("text\n  @\n", "text\n  \"v\"\n"),
            // Read up to the fault and never handed on: a plain scalar in
            // brackets that goes on to the next line.
            ("key: [a@\n  b]\n", "key: [a\"v\"\n  b]\n"),
            // A comment read before the fault is handed on, and a value in
            // it is the comment's.
            ("a: 1 # @\n  b: 2\n", "a: 1 # v\n  b: 2\n"),
            ("a: | # @\n  x\n b: 1\n", "a: | # v\n  x\n b: 1\n"),
        ] {
            let out = place(template, &[text("v")]);
            assert_eq!(out.as_deref(), Ok(expected), "{template:?}");
            let marked = marked(template, &[text("v")]);
            let (before, after) = (prefix(&marked), prefix(expected));
            assert!(after.stopped.is_some(), "{template:?}");
            assert_eq!(
                before.stopped.map(|error| error.kind().clone()),
                after.stopped.map(|error| error.kind().clone()),
                "{template:?}"
            );
        }
    }

    #[test]
    fn a_value_that_lets_yaml_read_further_than_before_is_refused() {
        // A fault the text had before the values went in, and that they took
        // away: what YAML did not read then, it would read now. Held to by
        // hand, because no value placed here does that.
        let read = prefix("a: [b\n");
        assert!(read.stopped.is_some());
        let marks = [at(0, 100..103, 1)];
        let refused = held_to_what_was_meant(&read.events, &marks, &[text("v")], "a: [b]\n")
            .expect_err("read further");
        assert!(
            refused.why.to_string().contains("read as something else"),
            "{refused:?}"
        );
        assert!(held_to_what_was_meant(&read.events, &marks, &[text("v")], "a: [b\n").is_ok());

        // Past the end of what was read, the value said is the last one.
        let two = [at(0, 100..103, 1), at(1, 200..203, 2)];
        let refused =
            held_to_what_was_meant(&read.events, &two, &[text("v"), text("w")], "a: [b]\n")
                .expect_err("read further");
        assert_eq!((refused.mark, refused.line), (1, 2));
    }

    #[test]
    fn a_value_that_changes_what_yaml_reads_around_it_is_refused() {
        // Read again, the text has another structure than it had with the
        // marks in it -- a list where a scalar was: the value said is the
        // one at or before where the two part.
        let read = prefix("a: b\nc: d\n");
        assert!(read.stopped.is_none());
        let marks = [at(0, 0..3, 1)];
        let refused = held_to_what_was_meant(&read.events, &marks, &[text("v")], "a: [b]\nc: d\n")
            .expect_err("another structure");
        assert!(
            refused.why.to_string().contains("read as something else"),
            "{refused:?}"
        );
        assert_eq!(refused.mark, 0);
    }

    #[test]
    fn the_marks_that_start_in_a_stretch_are_those_from_its_start_to_before_its_end() {
        let marks = [at(0, 0..3, 1), at(1, 5..8, 1), at(2, 9..12, 1)];
        assert_eq!(starting_in(&marks, &(0..5)), 0..1);
        assert_eq!(starting_in(&marks, &(1..10)), 1..3);
        assert_eq!(starting_in(&marks, &(5..9)), 1..2);
    }

    #[test]
    fn a_table_that_cannot_be_gone_through_is_refused_as_one() {
        // No value a template makes is one, but the engine's values may be:
        // a table that says it has entries and lists none is refused by
        // name, not printed as an empty one.
        #[derive(Debug)]
        struct Closed;
        impl atomos_jinja::Object for Closed {
            fn enumerate(self: &std::sync::Arc<Self>) -> atomos_jinja::Enumerator {
                atomos_jinja::Enumerator::NonEnumerable
            }
        }
        let closed = atomos_jinja::Value::from_object(Closed);
        assert_eq!(closed.kind(), atomos_jinja::ValueKind::Map);
        let why = super::of(&closed, &mut super::Tally::default(), 0)
            .expect_err("refused")
            .to_string();
        assert!(why.starts_with("a value that cannot be walked: "), "{why}");
    }

    #[test]
    fn a_mark_that_runs_past_the_scalar_it_starts_in_is_in_nothing_read() {
        // A mark is whole in a scalar or in none: one the scalar ends inside
        // is in nothing the reader handed on, and goes in whole -- the
        // reread holds it to making nothing readable.
        let read = prefix("k: xy\n");
        assert!(read.stopped.is_none());
        let marks = [at(0, 3..9, 1)];
        let parsed = Parsed::of("k: xy\n", &read.events, &marks);
        assert!(
            matches!(parsed.places[..], [Place::Unread]),
            "{:?}",
            parsed.places
        );
        assert!(matches!(
            parsed.placement(parsed.places[0], &marks[0], &Printed::Nothing),
            Ok(Placement::Whole)
        ));
    }

    #[test]
    fn a_plain_scalar_with_text_beside_a_value_is_held_to_the_text_with_the_value_in_it() {
        // Not refused by the reread: it is the same scalar, the value's text
        // in it -- whether text beside a value is allowed is placement's to
        // say, before.
        let template = format!("k: x{}\n", mark(0));
        let read = prefix(&template);
        assert!(read.stopped.is_none());
        let marks = [at(0, 4..4 + mark(0).len(), 1)];
        held_to_what_was_meant(&read.events, &marks, &[text("v")], "k: xv\n")
            .expect("the same scalar");
    }

    #[test]
    fn a_mark_that_is_not_one_is_refused() {
        let refused = placed(&format!("a: {}\n", mark(3)), &[]).expect_err("no value 3");
        assert!(
            refused.why.to_string().contains("no value stands for"),
            "{refused:?}"
        );
        let refused = placed(&format!("a: {CLOSE}\n"), &[]).expect_err("an end alone");
        assert!(
            refused.why.to_string().contains("without its start"),
            "{refused:?}"
        );
        assert_eq!((refused.line, refused.column), (1, 4));
    }
}
