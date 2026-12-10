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
//! | Inside `"…"` | The text, escaped for the double quotes |
//! | Inside `'…'` | The text, a quote doubled; refused with a line break, which single quotes fold away |
//! | In a block scalar, `\|` or `>` | The text, every further line at the block's indentation; refused with a line break in `>`, which folds it away |
//! | In a comment | The text, on the comment's one line |
//! | Anywhere else -- against unquoted text, `gw-{{ site }}` | Refused, with what to write instead |
//!
//! Where it lands is read from the rendered text rather than from the
//! template, so that a value a loop prints is placed by the line the loop
//! wrote, and it is read by the parser the configuration is read with, so that
//! where this module thinks a value is and where YAML puts it cannot differ.
//! The renderer prints a mark for each value; [`placed`] replaces the marks
//! once the whole text is there, and reads the result again to hold it to what
//! the marks meant.
//!
//! Text is never read as structure, whatever it holds -- and a refusal is the
//! answer wherever this reader cannot be sure what YAML will make of a place,
//! because the other answer is a value that changed the configuration.

use std::fmt::Write as _;

use granit_parser::{Event, Parser, ScalarStyle, StructureStyle};

/// Why a value cannot be printed into a configuration at all.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Unprintable {
    /// Nested past [`DEEPEST`].
    #[error("a value nested more than {DEEPEST} deep")]
    Deep,
    /// One value past [`MOST_VALUES`].
    #[error("it prints more than {MOST_VALUES} values, which no configuration comes near")]
    Many,
    /// A value the engine cannot go through.
    #[error("a value that cannot be walked: {why}")]
    Unwalkable {
        /// What the engine said.
        why: atomos_jinja::Error,
    },
}

/// Why a value cannot go where it landed, and what to write instead.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Misplaced {
    /// The value finishes an escape, or a backslash escapes it.
    #[error(
        "the text around this value is no YAML once the value is in it ({error}) -- an escape \
         the value would finish, or a backslash right before it: write the escape whole, and a \
         backslash as `\\\\`"
    )]
    Unescaped {
        /// What the parser said.
        error: granit_parser::ScanError,
    },
    /// In an anchor, a tag or an alias.
    #[error(
        "a value where YAML has no value for it -- in an anchor, a tag or an alias: print it \
         where a value goes, or inside quotes"
    )]
    Valueless,
    /// Against unquoted text.
    #[error(
        "a value against unquoted text, where it could be read as more than one value: put the \
         text in quotes and the value inside them -- `name: \"gw-{{{{ site }}}}\"`"
    )]
    AgainstText,
    /// Spaces at an edge, in single quotes over several lines.
    #[error(
        "a value that starts or ends with a space, inside single quotes over several lines, where \
         YAML folds such spaces away: use double quotes"
    )]
    FoldedSpaces,
    /// Line breaks in a folded block scalar.
    #[error(
        "a value with line breaks in a folded block scalar (`>`), which YAML folds into spaces: \
         use a literal one (`|`)"
    )]
    FoldedBreaks,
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

/// How deep a value may be nested: far past any configuration, and short of a
/// stack that runs out.
const DEEPEST: usize = 64;

/// The most values a configuration prints, all its prints together: every
/// item of a list or a table, and the list or the table itself (Q-129). What
/// a printed value costs is mostly its count -- the parser that holds the
/// result to what was meant (0021) keeps an account of every one, several
/// hundred bytes each -- so the count is bounded where the bytes are not.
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
/// [`MOST_VALUES`], or one the engine cannot walk.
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
        ValueKind::Number => Printed::Number(value.to_string()),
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
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// Where it starts and ends, in bytes.
    bytes: std::ops::Range<usize>,
    /// Where it starts and how long it is, in characters -- the parser's unit.
    at: usize,
    length: usize,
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

/// A scalar of the rendered text, as the parser read it.
struct Scalar {
    style: ScalarStyle,
    /// Where it is, in characters: the quotes of a quoted one included.
    span: std::ops::Range<usize>,
    /// The lines it is on, from one.
    lines: std::ops::RangeInclusive<usize>,
    /// How far its content is indented, for a block scalar a value is in.
    indentation: std::cell::OnceCell<usize>,
}

/// The rendered text with every mark replaced by the value it stands for.
///
/// Where each value landed is the parser's answer, not this module's guess:
/// the configuration's own YAML parser reads the rendered text with the marks
/// in it, and a mark is inside a plain scalar, a quoted one, a block scalar,
/// or nothing -- a comment. Then the result is read again and held to what
/// was meant: the same structure, event for event, every scalar that holds a
/// value holding exactly that value's text, and a value placed where a value
/// goes being exactly that value. Anything else is refused, at the value.
///
/// # Errors
///
/// [`Unplaceable`] where a value lands in a way that would let it be more than
/// one value, or text YAML cannot hold where it lands.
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

    // As far as the parser reads: a configuration's parser reads a document
    // as far as it needs, so what comes before a fault is what matters, and
    // what comes after one is never read as anything.
    let (read, broken) = as_far_as_it_reads(rendered);
    if let Some(error) = &broken {
        let stopped = error.marker().index();
        // The longest escape is ten characters, `\U0001F600`: a fault at a
        // value is the value finishing an escape, or one escaping it.
        if let Some(mark) = marks
            .iter()
            .find(|mark| mark.at <= stopped + 10 && stopped <= mark.at + mark.length)
        {
            return Err(refuse(
                mark,
                Misplaced::Unescaped {
                    error: error.clone(),
                },
            ));
        }
    }
    let unread_from = broken
        .as_ref()
        .map_or(usize::MAX, |error| error.marker().index());
    let parsed = Parsed::of(rendered, &read, &marks);
    let mut placements = Vec::with_capacity(marks.len());
    for (mark, place) in marks.iter().zip(&parsed.places) {
        // Past the fault nothing is read, and the value goes in whole; what
        // it may not do is make that part readable, which is checked below.
        let placement = if mark.at >= unread_from {
            Placement::Whole
        } else {
            parsed
                .placement(*place, mark, &printed[mark.number])
                .map_err(|error| refuse(mark, error))?
        };
        placements.push(placement);
    }

    let mut at = 0;
    let out = with_values(rendered, &marks, printed, |_| {
        let placement = std::mem::replace(&mut placements[at], Placement::Whole);
        at += 1;
        placement
    })?;
    held_to_what_was_meant(&read, &marks, printed, &out)?;
    Ok(out)
}

/// What the parser made of the rendered text, as far as it read it, and
/// where in it each mark is.
struct Parsed<'a> {
    scalars: Vec<Scalar>,
    /// Where each mark is, in the order of the marks.
    places: Vec<Place>,
    lines: Vec<&'a str>,
}

/// Where a mark is in what the parser read.
#[derive(Debug, Clone, Copy)]
enum Place {
    /// Whole in a scalar, by its place among the scalars.
    Scalar(usize),
    /// In a comment.
    Comment,
    /// In neither: in an anchor, a tag or an alias.
    Neither,
}

impl<'a> Parsed<'a> {
    /// Each scalar and comment is asked only about the marks that start in
    /// it: as many steps as there are marks and events, where asking each
    /// mark about every scalar took that many again for each value. Scalars
    /// and comments are stretches of the text that do not overlap, so a mark
    /// is in one of them at most -- and the events need not come in the order
    /// of the text, which a comment after a block scalar's header does not.
    fn of(rendered: &'a str, read: &[(Event<'_>, granit_parser::Span)], marks: &[Mark]) -> Self {
        let mut scalars = Vec::new();
        let mut places = vec![Place::Neither; marks.len()];
        for (event, span) in read {
            let characters = span.start.index()..span.end.index();
            match event {
                Event::Scalar(_, style, ..) => {
                    for index in starting_in(marks, &characters) {
                        if marks[index].at + marks[index].length <= characters.end {
                            places[index] = Place::Scalar(scalars.len());
                        }
                    }
                    // A block scalar's span takes its last line break with
                    // it, and so ends at the start of the line after it --
                    // which holds nothing of the scalar's, and a key there at
                    // the parent's indentation is not the block's.
                    let last = if span.end.col() == 0 {
                        span.end.line().saturating_sub(1)
                    } else {
                        span.end.line()
                    };
                    scalars.push(Scalar {
                        style: *style,
                        span: characters,
                        lines: span.start.line()..=last,
                        indentation: std::cell::OnceCell::new(),
                    });
                }
                Event::Comment(..) => {
                    for index in starting_in(marks, &characters) {
                        places[index] = Place::Comment;
                    }
                }
                _ => {}
            }
        }
        Self {
            scalars,
            places,
            lines: rendered.lines().collect(),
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
            Place::Neither => return Err(Misplaced::Valueless),
        };
        Ok(match scalar.style {
            ScalarStyle::Plain => {
                if scalar.span != (mark.at..mark.at + mark.length) {
                    return Err(Misplaced::AgainstText);
                }
                Placement::Whole
            }
            ScalarStyle::DoubleQuoted => Placement::Double,
            ScalarStyle::SingleQuoted => {
                let text = text_of(value, "single quotes")?;
                if scalar.lines.start() != scalar.lines.end()
                    && text != text.trim_matches([' ', '\t'])
                {
                    return Err(Misplaced::FoldedSpaces);
                }
                Placement::Single
            }
            ScalarStyle::Literal | ScalarStyle::Folded => {
                if scalar.style == ScalarStyle::Folded
                    && text_of(value, "a block scalar").is_ok_and(|text| text.contains('\n'))
                {
                    return Err(Misplaced::FoldedBreaks);
                }
                if mark.at == scalar.span.start {
                    decides_no_indentation(value)?;
                }
                // Read once for the scalar, however many values are in it.
                Placement::Block(
                    *scalar
                        .indentation
                        .get_or_init(|| indentation(&self.lines, scalar)),
                )
            }
        })
    }
}

/// The marks that start in `span`, a stretch of the text in characters, by
/// their places among the marks: found by halving, the marks being in the
/// order of the text.
fn starting_in(marks: &[Mark], span: &std::ops::Range<usize>) -> std::ops::Range<usize> {
    let first = marks.partition_point(|mark| mark.at < span.start);
    first..first + marks[first..].partition_point(|mark| mark.at < span.end)
}

/// The events of a text as far as the parser reads it, and the fault it
/// stopped at, if it stopped.
fn as_far_as_it_reads(
    text: &str,
) -> (
    Vec<(Event<'_>, granit_parser::Span)>,
    Option<granit_parser::ScanError>,
) {
    let mut read = Vec::new();
    for event in Parser::new_from_str(text) {
        match event {
            Ok(event) => read.push(event),
            Err(error) => return (read, Some(error)),
        }
    }
    (read, None)
}

/// Every mark in the rendered text, in order. A mark that stands for no
/// value, or the end of one without its start, is a fault of the renderer's
/// and refused rather than read.
fn marks_in(rendered: &str, printed: &[Printed]) -> Result<Vec<Mark>, Unplaceable> {
    let mut marks = Vec::new();
    let (mut line, mut column, mut characters) = (1, 1, 0);
    let mut open: Option<(usize, usize, usize, usize)> = None;
    for (offset, character) in rendered.char_indices() {
        match character {
            OPEN => open = Some((offset, characters, line, column)),
            CLOSE => {
                let Some((start, at, line, column)) = open.take() else {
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
                    at,
                    length: characters + 1 - at,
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
        characters += 1;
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

/// How far a block scalar's content is indented: the least of its lines that
/// hold anything, which is YAML's indentation for it.
fn indentation(lines: &[&str], scalar: &Scalar) -> usize {
    lines
        .iter()
        .skip(scalar.lines.start().saturating_sub(1))
        .take(scalar.lines.end() + 1 - scalar.lines.start())
        .filter(|line| !line.trim().is_empty())
        .map(|line| line.len() - line.trim_start_matches(' ').len())
        .min()
        .unwrap_or_default()
}

/// The text with the values in it, held to what was meant: read again, it
/// has the structure the text with the marks had, every scalar a value went
/// into holds exactly that value's text, and a value placed where a value
/// goes is exactly that value.
fn held_to_what_was_meant(
    read: &[(Event<'_>, granit_parser::Span)],
    marks: &[Mark],
    printed: &[Printed],
    out: &str,
) -> Result<(), Unplaceable> {
    let culprit = |at: usize| {
        let mark = marks
            .iter()
            .rev()
            .find(|mark| mark.at <= at)
            .unwrap_or(&marks[0]);
        Unplaceable {
            mark: mark.number,
            line: mark.line,
            column: mark.column,
            why: Misplaced::Reread,
        }
    };
    let (again, _) = as_far_as_it_reads(out);
    let mut theirs = again.iter().map(|(event, _)| event);
    for (event, span) in read {
        let within = &marks[starting_in(marks, &(span.start.index()..span.end.index()))];
        let held = match (event, within) {
            (Event::Scalar(value, style, anchor, tag), [mark])
                if *style == ScalarStyle::Plain
                    && span.end.index() - span.start.index() == mark.length =>
            {
                is(&printed[mark.number], *anchor, tag.as_deref(), &mut theirs)
            }
            (Event::Comment(said, placement), [_, ..]) => {
                let meant = with_marks_as(said, within, |mark| on_one_line(&printed[mark.number]));
                matches!(
                    theirs.next(),
                    Some(Event::Comment(again, again_placement))
                        if *again == meant && again_placement == placement
                )
            }
            (Event::Scalar(value, style, anchor, tag), [_, ..]) => {
                let meant = with_marks_as(value, within, |mark| {
                    text_of(&printed[mark.number], "a scalar").unwrap_or_default()
                });
                // A block's last line breaks are its chomping's, whatever is
                // on the line before them: compared without them, the text is
                // the value's or it is refused.
                let block = matches!(style, ScalarStyle::Literal | ScalarStyle::Folded);
                let end = |text: &str| -> String {
                    if block {
                        text.trim_end_matches('\n').to_owned()
                    } else {
                        text.to_owned()
                    }
                };
                matches!(
                    theirs.next(),
                    Some(Event::Scalar(again, again_style, again_anchor, again_tag))
                        if end(again) == end(&meant)
                            && again_style == style
                            && again_anchor == anchor
                            && again_tag == tag
                )
            }
            (event, _) => theirs.next() == Some(event),
        };
        if !held {
            return Err(culprit(span.start.index()));
        }
    }
    // Read no further than before, which would be a value making YAML of
    // what was not. No less is held above, event for event -- and with the
    // same events, the parser stops where it stopped before, or ends where it
    // ended.
    if theirs.next().is_some() {
        return Err(culprit(usize::MAX));
    }
    Ok(())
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
fn is<'e, 'a: 'e>(
    value: &Printed,
    anchor: usize,
    tag: Option<&granit_parser::Tag>,
    theirs: &mut impl Iterator<Item = &'e Event<'a>>,
) -> bool {
    let scalar = |expected: &str,
                  expected_style: ScalarStyle,
                  theirs: &mut dyn Iterator<Item = &'e Event<'a>>| {
        matches!(
            theirs.next(),
            Some(Event::Scalar(again, style, again_anchor, again_tag))
                if again == expected
                    && *style == expected_style
                    && *again_anchor == anchor
                    && again_tag.as_deref() == tag
        )
    };
    match value {
        Printed::Text(text) => scalar(text, ScalarStyle::DoubleQuoted, theirs),
        Printed::Number(_) | Printed::Truth(_) | Printed::Nothing => {
            scalar(&whole(value), ScalarStyle::Plain, theirs)
        }
        Printed::List(values) => {
            matches!(theirs.next(), Some(Event::SequenceStart(StructureStyle::Flow, again, again_tag)) if *again == anchor && again_tag.as_deref() == tag)
                && values.iter().all(|value| is(value, 0, None, theirs))
                && matches!(theirs.next(), Some(Event::SequenceEnd))
        }
        Printed::Table(entries) => {
            matches!(theirs.next(), Some(Event::MappingStart(StructureStyle::Flow, again, again_tag)) if *again == anchor && again_tag.as_deref() == tag)
                && entries.iter().all(|(key, value)| {
                    is(&Printed::Text(key.clone()), 0, None, theirs) && is(value, 0, None, theirs)
                })
                && matches!(theirs.next(), Some(Event::MappingEnd))
        }
    }
}

/// A value where a value goes: one whole scalar or flow collection.
fn whole(value: &Printed) -> String {
    match value {
        Printed::Text(text) => format!("\"{}\"", escaped(text)),
        Printed::Number(number) => match number.as_str() {
            // As the engine writes them, which is as Python does.
            "nan" => ".nan".to_owned(),
            "inf" => ".inf".to_owned(),
            "-inf" => "-.inf".to_owned(),
            _ => number.clone(),
        },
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

/// A value inside double quotes -- its spaces and tabs at either end escaped
/// too, so that a value at the edge of a line of quotes spanning lines keeps
/// what YAML would otherwise fold away.
fn in_double(value: &Printed) -> Result<String, Misplaced> {
    let text = text_of(value, "double quotes")?;
    let inner = text.trim_matches([' ', '\t']);
    let edge = |part: &str| -> String {
        part.chars()
            .map(|character| if character == '\t' { "\\t" } else { "\\x20" })
            .collect()
    };
    let (start, end) = if inner.is_empty() {
        (text.len(), text.len())
    } else {
        let start = text.len() - text.trim_start_matches([' ', '\t']).len();
        (start, start + inner.len())
    };
    Ok(format!(
        "{}{}{}",
        edge(&text[..start]),
        escaped(&text[start..end]),
        edge(&text[end..])
    ))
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
    use super::{
        CLOSE, Mark, OPEN, Parsed, Place, Printed, as_far_as_it_reads, held_to_what_was_meant,
        placed, starting_in,
    };

    fn mark(number: usize) -> String {
        format!("{OPEN}{number}{CLOSE}")
    }

    fn text(value: &str) -> Printed {
        Printed::Text(value.to_owned())
    }

    fn place(template: &str, values: &[Printed]) -> Result<String, String> {
        let mut rendered = template.to_owned();
        for number in 0..values.len() {
            rendered = rendered.replacen('@', &mark(number), 1);
        }
        placed(&rendered, values).map_err(|unplaceable| unplaceable.why.to_string())
    }

    /// Where a value that cannot be placed is said to be, in what was
    /// rendered.
    fn refused_at(template: &str, values: &[Printed]) -> (usize, usize) {
        let mut rendered = template.to_owned();
        for number in 0..values.len() {
            rendered = rendered.replacen('@', &mark(number), 1);
        }
        let refused = placed(&rendered, values).expect_err("refused");
        (refused.line, refused.column)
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
            ("key: @\n", Printed::Number("inf".to_owned()), "key: .inf\n"),
            (
                "key: @\n",
                Printed::Number("-inf".to_owned()),
                "key: -.inf\n",
            ),
            ("key: @\n", Printed::Number("nan".to_owned()), "key: .nan\n"),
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
            // Spaces at its ends on one line, which nothing folds away.
            ("key: 'a @'\n", text(" x "), "key: 'a  x '\n"),
            ("key: \"a\\\"@\"\n", text("x"), "key: \"a\\\"x\"\n"),
            (
                "key: \"two\n  lines @\"\n",
                text("\""),
                "key: \"two\n  lines \\\"\"\n",
            ),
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
            ("- >-\n  @\n", text("a"), "- >-\n  a\n"),
            (
                "- k: |\n    @\n- k: @\n",
                text("a"),
                "- k: |\n    a\n- k: \"a\"\n",
            ),
            ("run: |2\n    @\n", text(" a"), "run: |2\n     a\n"),
            // The block's indentation is its least indented line, the last
            // one too, and nothing after the block's end.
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
    fn a_comment_holds_a_value_on_its_one_line() {
        assert_eq!(
            place("a: b # @\n", &[text("x\ny: z")]).as_deref(),
            Ok("a: b # x y: z\n")
        );
        assert_eq!(
            place("# @\n", &[Printed::Number("2".to_owned())]).as_deref(),
            Ok("# 2\n")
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
            ("text\n  @\n", text("x"), "against unquoted text"),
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
            ("name: '@'\n", text("\u{7}"), "holding U+0007"),
            ("key: [a b@]\n", text("x"), "against unquoted text"),
            ("key: a |\n  @\n", text("x"), "against unquoted text"),
            (
                "name: 'a\n  @'\n",
                text(" x"),
                "starts or ends with a space, inside single quotes",
            ),
            (
                "run: >\n  x @\n",
                text("a\nb"),
                "line breaks in a folded block scalar",
            ),
        ] {
            let values = vec![value; template.matches('@').count()];
            let refused = place(template, &values).expect_err(template);
            assert!(refused.contains(expected), "{template:?}: {refused}");
        }
    }

    #[test]
    fn a_value_that_lets_yaml_read_further_than_before_is_refused() {
        // A fault the text had before the values went in, and that they took
        // away: what YAML did not read then, it would read now. Held to by
        // hand, because no value placed here does that.
        let (read, broken) = as_far_as_it_reads("a: [b\n");
        assert!(broken.is_some());
        let marks = [Mark {
            number: 0,
            bytes: 0..0,
            at: 100,
            length: 3,
            line: 1,
            column: 1,
        }];
        let refused = held_to_what_was_meant(&read, &marks, &[text("v")], "a: [b]\n")
            .expect_err("read further");
        assert!(
            refused.why.to_string().contains("read as something else"),
            "{refused:?}"
        );
        assert!(held_to_what_was_meant(&read, &marks, &[text("v")], "a: [b\n").is_ok());

        // Past the end of what was read, the value said is the last one.
        let two = [
            Mark {
                number: 0,
                bytes: 0..0,
                at: 100,
                length: 3,
                line: 1,
                column: 1,
            },
            Mark {
                number: 1,
                bytes: 0..0,
                at: 200,
                length: 3,
                line: 2,
                column: 1,
            },
        ];
        let refused = held_to_what_was_meant(&read, &two, &[text("v"), text("w")], "a: [b]\n")
            .expect_err("read further");
        assert_eq!((refused.mark, refused.line), (1, 2));
    }

    #[test]
    fn a_value_that_changes_what_yaml_reads_around_it_is_refused() {
        // Read again, the text has another structure than it had with the
        // marks in it -- a list where a scalar was: the value said is the
        // one at or before where the two part.
        let (read, broken) = as_far_as_it_reads("a: b\nc: d\n");
        assert!(broken.is_none());
        let marks = [Mark {
            number: 0,
            bytes: 0..0,
            at: 0,
            length: 3,
            line: 1,
            column: 1,
        }];
        let refused = held_to_what_was_meant(&read, &marks, &[text("v")], "a: [b]\nc: d\n")
            .expect_err("another structure");
        assert!(
            refused.why.to_string().contains("read as something else"),
            "{refused:?}"
        );
        assert_eq!(refused.mark, 0);
    }

    #[test]
    fn the_marks_that_start_in_a_stretch_are_those_from_its_start_to_before_its_end() {
        let at = |at: usize, number: usize| Mark {
            number,
            bytes: 0..0,
            at,
            length: 3,
            line: 1,
            column: at + 1,
        };
        let marks = [at(0, 0), at(5, 1), at(9, 2)];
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
    fn a_mark_that_runs_past_the_scalar_it_starts_in_is_not_placed_in_it() {
        // A mark is whole in a scalar or in none: one the scalar ends inside
        // is held to nothing, and placing it is refused rather than guessed.
        let (read, broken) = as_far_as_it_reads("k: xy\n");
        assert!(broken.is_none());
        let marks = [Mark {
            number: 0,
            bytes: 3..9,
            at: 3,
            length: 6,
            line: 1,
            column: 4,
        }];
        let parsed = Parsed::of("k: xy\n", &read, &marks);
        assert!(
            matches!(parsed.places[..], [Place::Neither]),
            "{:?}",
            parsed.places
        );
        let why = parsed
            .placement(parsed.places[0], &marks[0], &Printed::Nothing)
            .err()
            .expect("refused")
            .to_string();
        assert!(why.contains("where YAML has no value for it"), "{why}");
    }

    #[test]
    fn a_plain_scalar_with_text_beside_a_value_is_held_to_the_text_with_the_value_in_it() {
        // Not refused by the re-read: it is the same scalar, the value's text
        // in it -- whether text beside a value is allowed is placement's to
        // say, before.
        let template = format!("k: x{}\n", mark(0));
        let (read, broken) = as_far_as_it_reads(&template);
        assert!(broken.is_none());
        let marks = [Mark {
            number: 0,
            bytes: 4..4 + mark(0).len(),
            at: 4,
            length: 3,
            line: 1,
            column: 5,
        }];
        held_to_what_was_meant(&read, &marks, &[text("v")], "k: xv\n").expect("the same scalar");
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
