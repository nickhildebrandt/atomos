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
//! | In a block scalar, `\|` or `>` | The text, every further line at the indentation of the line it starts on |
//! | In a comment | The text, on the comment's one line |
//! | Anywhere else -- against unquoted text, `gw-{{ site }}` | Refused, with what to write instead |
//!
//! Where it lands is read from the rendered text rather than from the
//! template, so that a value a loop prints is placed by the line the loop
//! wrote. The renderer prints a mark for each value; [`placed`] replaces the
//! marks once the whole text is there.
//!
//! Text is never read as structure, whatever it holds -- and a refusal is the
//! answer wherever this reader cannot be sure what YAML will make of a place,
//! because the other answer is a value that changed the configuration.

use std::fmt::Write as _;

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

/// A value as YAML needs to know it, counting what it holds into `held`.
///
/// # Errors
///
/// The reason, for a value nested past [`DEEPEST`] or one the engine cannot
/// walk.
pub(crate) fn printed(value: &minijinja::Value, held: &mut usize) -> Result<Printed, String> {
    of(value, held, 0)
}

fn of(value: &minijinja::Value, held: &mut usize, depth: usize) -> Result<Printed, String> {
    use minijinja::value::ValueKind;

    if depth > DEEPEST {
        return Err(format!("a value nested more than {DEEPEST} deep"));
    }
    *held += 1;
    let walked = |error: minijinja::Error| format!("a value that cannot be walked: {error}");
    Ok(match value.kind() {
        ValueKind::Undefined | ValueKind::None => Printed::Nothing,
        ValueKind::Bool => Printed::Truth(value.is_true()),
        ValueKind::Number => Printed::Number(value.to_string()),
        ValueKind::Seq | ValueKind::Iterable => Printed::List(
            value
                .try_iter()
                .map_err(walked)?
                .map(|item| of(&item, held, depth + 1))
                .collect::<Result<_, _>>()?,
        ),
        ValueKind::Map => {
            let mut entries = Vec::new();
            for key in value.try_iter().map_err(walked)? {
                let item = value.get_item(&key).map_err(walked)?;
                let name = key.to_string();
                *held += name.len();
                entries.push((name, of(&item, held, depth + 1)?));
            }
            Printed::Table(entries)
        }
        // Text, and whatever else prints as text: bytes, a macro, a loop.
        _ => {
            let text = value
                .as_str()
                .map_or_else(|| value.to_string(), str::to_owned);
            *held += text.len();
            Printed::Text(text)
        }
    })
}

/// Why a value could not be placed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Unplaceable {
    /// Which mark: the value's place among those that reached the text.
    pub(crate) mark: usize,
    /// The line of the rendered text, counting from one.
    pub(crate) line: usize,
    /// The column, counting from one, in characters.
    pub(crate) column: usize,
    /// What is wrong, and what to write instead.
    pub(crate) why: String,
}

/// How a line is being read, where a mark is met.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Within {
    /// Keys, values, indicators.
    Plain,
    /// A double-quoted scalar, which may go on over lines.
    Double,
    /// A single-quoted scalar, which may too.
    Single,
    /// A comment, to the end of its line.
    Comment,
}

/// A block scalar, from the line that opens it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Block {
    /// Not in one.
    Outside,
    /// Opened on the line before, its first line not yet met: `parent` is the
    /// column of the key or the entry it belongs to, and `indicator` the
    /// indentation it gives itself, when it does.
    Opened {
        parent: usize,
        indicator: Option<usize>,
    },
    /// Inside one, whose lines are indented at least this far.
    Inside { deep: usize },
}

/// Where in a line a whole value can go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Room {
    /// Nowhere: against text, or after something that is not an indicator.
    None,
    /// As a key, which a colon has to follow.
    Key,
    /// As a value.
    Value,
}

/// The rendered text with every mark replaced by the value it stands for.
///
/// # Errors
///
/// [`Unplaceable`] where a value lands in a way that would let it be more than
/// one value, or text YAML cannot hold where it lands.
pub(crate) fn placed(rendered: &str, printed: &[Printed]) -> Result<String, Unplaceable> {
    let mut reader = Reader {
        out: String::with_capacity(rendered.len() + rendered.len() / 4),
        within: Within::Plain,
        flow: 0,
        block: Block::Outside,
    };
    for (index, line) in rendered.split_inclusive('\n').enumerate() {
        let indent = line.len() - line.trim_start_matches(' ').len();
        let first_of_block = reader.line_starts(indent, line.trim().is_empty());
        let starts = reader.out.len();
        let mut comment_at = None;
        let at = |mark: usize, offset: usize, why: String| Unplaceable {
            mark,
            line: index + 1,
            column: line[..offset].chars().count() + 1,
            why,
        };

        let mut characters = line.char_indices().peekable();
        while let Some((offset, character)) = characters.next() {
            match character {
                OPEN => {
                    let mark = mark_in(&mut characters);
                    let value = printed
                        .get(mark)
                        .ok_or_else(|| at(mark, offset, "a mark no value stands for".to_owned()))?;
                    let after = characters.peek().map(|(_, next)| *next);
                    reader
                        .value(value, starts, indent, first_of_block, after)
                        .map_err(|why| at(mark, offset, why))?;
                }
                CLOSE => {
                    return Err(at(
                        usize::MAX,
                        offset,
                        "the end of a mark without its start".to_owned(),
                    ));
                }
                '\\' if reader.within == Within::Double && !reader.in_a_block() => {
                    reader.out.push(character);
                    if characters.peek().is_some_and(|(_, next)| *next == OPEN) {
                        characters.next();
                        return Err(at(
                            mark_in(&mut characters),
                            offset,
                            "a backslash right before a value, which would escape the value's \
                             first character: write it as `\\\\`"
                                .to_owned(),
                        ));
                    }
                    if let Some((_, escaped)) = characters.next() {
                        reader.out.push(escaped);
                    }
                }
                '\'' if reader.within == Within::Single
                    && !reader.in_a_block()
                    && characters.next_if(|(_, next)| *next == '\'').is_some() =>
                {
                    // Two single quotes are one, inside single quotes.
                    reader.out.push_str("''");
                }
                _ => {
                    if reader.character(character, starts) {
                        comment_at = Some(reader.out.len() - starts);
                    }
                    reader.out.push(character);
                }
            }
        }
        reader.line_ends(starts, comment_at);
    }
    Ok(reader.out)
}

/// The number of a mark whose start has just been read, reading its end.
fn mark_in(characters: &mut impl Iterator<Item = (usize, char)>) -> usize {
    let mut number = String::new();
    for (_, digit) in characters.by_ref() {
        if digit == CLOSE {
            break;
        }
        number.push(digit);
    }
    number.parse().unwrap_or(usize::MAX)
}

/// The text placed so far, and how the line it has reached is being read.
struct Reader {
    out: String,
    within: Within,
    /// How many flow collections, `[` or `{`, are open.
    flow: usize,
    block: Block,
}

impl Reader {
    fn in_a_block(&self) -> bool {
        matches!(self.block, Block::Inside { .. })
    }

    /// A line starts: whether a block scalar goes on, ends or starts on it.
    /// True for a block's first line when YAML reads the block's indentation
    /// from it.
    fn line_starts(&mut self, indent: usize, blank: bool) -> bool {
        let mut first = false;
        self.block = match self.block {
            Block::Opened { .. } if blank => self.block,
            Block::Opened { parent, indicator } => {
                let deep = indicator.map_or(indent, |indicator| parent + indicator);
                if indent > parent && indent >= deep {
                    first = indicator.is_none();
                    Block::Inside { deep }
                } else {
                    Block::Outside
                }
            }
            Block::Inside { deep } if !blank && indent < deep => Block::Outside,
            other => other,
        };
        first
    }

    /// A value, placed where the line has reached.
    fn value(
        &mut self,
        value: &Printed,
        starts: usize,
        indent: usize,
        first_of_block: bool,
        after: Option<char>,
    ) -> Result<(), String> {
        let before = &self.out[starts..];
        let written = match self.within {
            _ if self.in_a_block() => {
                if first_of_block && before.trim_start_matches(' ').is_empty() {
                    decides_no_indentation(value)?;
                }
                in_a_block(value, indent)?
            }
            Within::Double => in_double(value)?,
            Within::Single => in_single(value)?,
            Within::Comment => on_one_line(value),
            Within::Plain => match (room(before, self.flow), after) {
                (Room::Key, Some(':'))
                | (Room::Value, None | Some('\n' | '\r' | ' ' | '\t' | ':')) => whole(value),
                (Room::Value, Some(',' | ']' | '}')) if self.flow > 0 => whole(value),
                _ => return Err(against_text()),
            },
        };
        self.out.push_str(&written);
        Ok(())
    }

    /// A character of the template's own text, before it is written: what it
    /// opens or closes. True for one that starts a comment.
    fn character(&mut self, character: char, starts: usize) -> bool {
        if self.in_a_block() {
            return false;
        }
        let before = &self.out[starts..];
        let room = || room(before, self.flow) != Room::None;
        match (self.within, character) {
            (Within::Plain, '"') if room() => self.within = Within::Double,
            (Within::Plain, '\'') if room() => self.within = Within::Single,
            (Within::Plain, '[' | '{') if room() => self.flow += 1,
            (Within::Plain, ']' | '}') if self.flow > 0 => self.flow -= 1,
            (Within::Plain, '#') if before.chars().next_back().is_none_or(char::is_whitespace) => {
                self.within = Within::Comment;
                return true;
            }
            (Within::Double, '"') | (Within::Single, '\'') => self.within = Within::Plain,
            _ => {}
        }
        false
    }

    /// A line ends: a comment with it, and a block scalar may open.
    fn line_ends(&mut self, starts: usize, comment_at: Option<usize>) {
        if self.within == Within::Comment {
            self.within = Within::Plain;
        }
        if self.within == Within::Plain && self.flow == 0 && !self.in_a_block() {
            let written = &self.out[starts..];
            let content = comment_at.map_or(written, |comment| &written[..comment]);
            if let Some((parent, indicator)) = opener(content.trim_end()) {
                self.block = Block::Opened { parent, indicator };
            }
        }
    }
}

/// The refusal for a value against unquoted text.
fn against_text() -> String {
    "a value against unquoted text, where it could be read as more than one value: put \
     the text in quotes and the value inside them -- `name: \"gw-{{ site }}\"` -- or, if the \
     value is meant to be YAML, say so with `| raw`"
        .to_owned()
}

/// Where in a line, with this much of it written, a whole value can go.
///
/// Strict on purpose: these are the places where whatever follows is a node of
/// its own, so a quoted scalar there is one value. After `a - ` or `text, `
/// outside brackets it would be the end of a longer plain scalar, which a `#`
/// inside the value could cut short.
fn room(before: &str, flow: usize) -> Room {
    let trimmed = before.trim_end();
    if flow > 0 {
        return if trimmed.is_empty()
            || trimmed.ends_with(['[', '{', ','])
            || (trimmed.ends_with(':') && before.len() > trimmed.len())
        {
            Room::Value
        } else {
            Room::None
        };
    }
    let (_, entry, rest) = entries(before);
    if rest.is_empty() {
        return if entry.is_some() {
            Room::Value
        } else {
            Room::Key
        };
    }
    if rest.trim_end().ends_with(':') && rest.ends_with([' ', '\t']) {
        Room::Value
    } else {
        Room::None
    }
}

/// A line's indentation and its entries -- `- `, `? ` -- taken off the front:
/// the column after them, the column of the last one, and the rest.
fn entries(line: &str) -> (usize, Option<usize>, &str) {
    let mut column = line.len() - line.trim_start_matches(' ').len();
    let mut rest = &line[column..];
    let mut last = None;
    while let Some(after) = rest
        .strip_prefix(['-', '?'])
        .filter(|after| after.is_empty() || after.starts_with([' ', '\t']))
    {
        last = Some(column);
        let spaces = after.len() - after.trim_start_matches([' ', '\t']).len();
        column += 1 + spaces;
        rest = &after[spaces..];
    }
    (column, last, rest)
}

/// Whether a line opens a block scalar -- `key: |`, `- >-`, `key: |2` -- and
/// if it does, the column of the node it belongs to and the indentation it
/// gives itself.
fn opener(content: &str) -> Option<(usize, Option<usize>)> {
    let (head, token) = content.rsplit_once([' ', '\t'])?;
    let mut indicators = token.chars();
    if !matches!(indicators.next(), Some('|' | '>')) {
        return None;
    }
    let mut indentation = None;
    for indicator in indicators {
        match indicator {
            '+' | '-' => {}
            '1'..='9' if indentation.is_none() => {
                indentation = indicator.to_digit(10).map(|digit| digit as usize);
            }
            _ => return None,
        }
    }
    let (column, entry, rest) = entries(head);
    let rest = rest.trim_end();
    match entry {
        Some(dash) if rest.is_empty() => Some((dash, indentation)),
        _ if rest.ends_with(':') => Some((column, indentation)),
        _ => None,
    }
}

/// A value where a value goes: one whole scalar or flow collection.
fn whole(value: &Printed) -> String {
    match value {
        Printed::Text(text) => format!("\"{}\"", escaped(text)),
        Printed::Number(number) => match number.as_str() {
            "NaN" => ".nan".to_owned(),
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
fn text_of<'a>(value: &'a Printed, inside: &str) -> Result<std::borrow::Cow<'a, str>, String> {
    match value {
        Printed::Text(text) | Printed::Number(text) => Ok(text.as_str().into()),
        Printed::Truth(truth) => Ok(truth.to_string().into()),
        Printed::Nothing => Err(format!(
            "a value that is none, inside {inside}: say what it should be there -- \
             `{{{{ x if x is not none else '' }}}}`"
        )),
        Printed::List(_) | Printed::Table(_) => Err(format!(
            "a list or a table inside {inside}, where only text can go: print it where a value \
             goes, or join it into text first -- `{{{{ names | join(', ') }}}}`"
        )),
    }
}

/// A value inside double quotes.
fn in_double(value: &Printed) -> Result<String, String> {
    text_of(value, "double quotes").map(|text| escaped(&text))
}

/// A value inside single quotes, where the only escape is a quote twice.
fn in_single(value: &Printed) -> Result<String, String> {
    let text = text_of(value, "single quotes")?;
    if let Some(character) = text.chars().find(|character| !holdable(*character, false)) {
        return Err(format!(
            "a value holding {}, inside single quotes, which cannot hold it as it is: use \
             double quotes, which escape it",
            named(character)
        ));
    }
    Ok(text.replace('\'', "''"))
}

/// A value inside a block scalar: its text, every further line at the
/// indentation of the line it starts on, so that no line of it can end the
/// block.
fn in_a_block(value: &Printed, indent: usize) -> Result<String, String> {
    let text = text_of(value, "a block scalar")?;
    if let Some(character) = text.chars().find(|character| !holdable(*character, true)) {
        return Err(format!(
            "a value holding {}, inside a block scalar, which cannot hold it as it is: print it \
             where a value goes, or in double quotes, which escape it",
            named(character)
        ));
    }
    let mut indentation = String::from("\n");
    indentation.extend(std::iter::repeat_n(' ', indent));
    Ok(text.replace('\n', &indentation))
}

/// For a value first on a block scalar's first line, with no indentation
/// given: YAML reads the block's indentation from that line, so a value that
/// starts with a space or a line break -- or is empty -- would set it.
fn decides_no_indentation(value: &Printed) -> Result<(), String> {
    let text = text_of(value, "a block scalar")?;
    match text.chars().next() {
        Some(first) if !first.is_whitespace() => Ok(()),
        _ => Err(
            "a value first on a block scalar's first line that is empty or starts with a space \
             or a line break, from which YAML would read the block's indentation: give the \
             block its indentation -- `|2` -- or put text in front of the value"
                .to_owned(),
        ),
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
    use super::{CLOSE, OPEN, Printed, placed};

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
        placed(&rendered, values).map_err(|unplaceable| unplaceable.why)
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
            ("key: [\n  @,\n]\n", text("x"), "key: [\n  \"x\",\n]\n"),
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
            ("key: @\n", Printed::Number("NaN".to_owned()), "key: .nan\n"),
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
                "run: |\n  x\n    a\n    b\n",
            ),
            ("- >-\n  @\n", text("a"), "- >-\n  a\n"),
            (
                "- k: |\n    @\nk: @\n",
                text("a"),
                "- k: |\n    a\nk: \"a\"\n",
            ),
            ("run: |2\n    @\n", text(" a"), "run: |2\n     a\n"),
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
            ("@\n", text("x"), "against unquoted text"),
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
                "a backslash right before a value",
            ),
            ("name: '@'\n", text("\u{7}"), "holding U+0007"),
            ("key: [a b@]\n", text("x"), "against unquoted text"),
            ("key: a |\n  @\n", text("x"), "against unquoted text"),
        ] {
            let values = vec![value; template.matches('@').count()];
            let refused = place(template, &values).expect_err(template);
            assert!(refused.contains(expected), "{template:?}: {refused}");
        }
    }

    #[test]
    fn a_mark_that_is_not_one_is_refused() {
        let refused = placed(&format!("a: {}\n", mark(3)), &[]).expect_err("no value 3");
        assert!(refused.why.contains("no value stands for"), "{refused:?}");
        let refused = placed(&format!("a: {CLOSE}\n"), &[]).expect_err("an end alone");
        assert!(refused.why.contains("without its start"), "{refused:?}");
        assert_eq!((refused.line, refused.column), (1, 4));
    }
}
