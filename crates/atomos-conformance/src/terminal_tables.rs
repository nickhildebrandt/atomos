// SPDX-License-Identifier: Apache-2.0

//! §5d rule 7, the tables of the terminal's emulator: each generated from
//! the published source that defines it, which `atomos-terminal-emulator`
//! carries byte for byte, and held to it byte for byte.
//!
//! - **The commands** (`src/parser/commands.rs`): the functions the parser's
//!   sequences code for and which sequence codes for which, made as VTE
//!   0.80.1's `parser-seq.py` makes its `parser-cmd.hh`, `parser-c01.hh`,
//!   `parser-esc.hh`, `parser-csi.hh`, `parser-dcs.hh` and `parser-sci.hh`
//!   -- two functions of one sequence joined into one, `A_OR_B`, never a
//!   no-op -- from the list of sequences in `data/vte/parser-seq.py`
//!   ([`sequences`]), and after it the sequences atomos adds, in
//!   `data/added-sequences.tsv` ([`added_sequences`]).
//! - **The modes** (`src/modes/table.rs`): the modes of SM and RM and of
//!   DECSET and DECRST, made as VTE's `modes.py` makes its `modes-ecma.hh`
//!   and `modes-dec.hh`, from the list of modes in `data/vte/modes.py`
//!   ([`modes`]), each row of `data/added-modes.tsv` ([`added_modes`])
//!   in place of VTE's of its number.
//! - **The colour names** (`src/colour/names.rs`): every name of X.Org's
//!   `rgb.txt` that is one word, in lower case and in the order of its bytes,
//!   with its red, green and blue -- the names VTE's `color-names.hh` holds,
//!   made by the same rule -- from `data/x11/rgb.txt` ([`colour_names`]).
//!
//! VTE's lists are Python; [`calls`] reads the subset they are written in,
//! a list of calls whose arguments are texts, numbers, names, alternatives
//! of names and tuples or lists of them, and refuses everything else.
//! `cargo xtask format` writes the tables; the rule fails a table that is
//! not what its sources make, and sources that do not read.

use std::fmt::Write as _;

use atomos_tsv::{Fields, Form, Refused};

use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The paragraph.
const ID: &str = "C-TERMINAL-1";

/// VTE's list of sequences, as VTE 0.80.1 publishes it.
pub const SEQUENCES: &str = "crates/atomos-terminal-emulator/data/vte/parser-seq.py";
/// The sequences atomos adds.
pub const ADDED_SEQUENCES: &str = "crates/atomos-terminal-emulator/data/added-sequences.tsv";
/// The commands' table.
pub const COMMANDS: &str = "crates/atomos-terminal-emulator/src/parser/commands.rs";
/// VTE's list of modes, as VTE 0.80.1 publishes it.
pub const MODES: &str = "crates/atomos-terminal-emulator/data/vte/modes.py";
/// The modes atomos keeps beyond VTE's.
pub const ADDED_MODES: &str = "crates/atomos-terminal-emulator/data/added-modes.tsv";
/// The modes' table.
pub const MODES_TABLE: &str = "crates/atomos-terminal-emulator/src/modes/table.rs";
/// X.Org's `rgb.txt`, as rgb 1.1.1 publishes it.
pub const RGB: &str = "crates/atomos-terminal-emulator/data/x11/rgb.txt";
/// The colour names' table.
pub const NAMES: &str = "crates/atomos-terminal-emulator/src/colour/names.rs";

/// A table and the sources it is made of.
#[derive(Debug, Clone, Copy)]
pub struct Table {
    /// Where the table is, from the repository's root.
    pub path: &'static str,
    /// Where its sources are, in the order `make` takes their texts.
    pub sources: &'static [&'static str],
    /// The table its sources' texts make.
    pub make: fn(&[&str]) -> Result<String, Error>,
}

/// Every table of the emulator's.
pub const TABLES: [Table; 3] = [
    Table {
        path: COMMANDS,
        sources: &[SEQUENCES, ADDED_SEQUENCES],
        make: |texts| match texts {
            [listed, added] => commands(listed, added),
            _ => Err(Error::Sources),
        },
    },
    Table {
        path: MODES_TABLE,
        sources: &[MODES, ADDED_MODES],
        make: |texts| match texts {
            [listed, added] => mode_table(listed, added),
            _ => Err(Error::Sources),
        },
    },
    Table {
        path: NAMES,
        sources: &[RGB],
        make: |texts| match texts {
            [rgb] => colour_names(rgb),
            _ => Err(Error::Sources),
        },
    },
];

/// Why a source does not read, or the sources make no table.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A table was handed another number of sources than it is made of.
    #[error("the table is made of another number of sources")]
    Sources,
    /// The Python file holds no list of that name.
    #[error("no list `{list} = [` begins a line")]
    Unlisted {
        /// The list's name.
        list: &'static str,
    },
    /// Something the subset of Python does not hold.
    #[error("line {line}: {what}")]
    Unread {
        /// The line, from one.
        line: usize,
        /// What was found there, and what was looked for.
        what: String,
    },
    /// A call that is no entry of the list, or an entry's argument that is
    /// missing, unknown or of the wrong kind.
    #[error("line {line}: {what}")]
    Entry {
        /// The line, from one.
        line: usize,
        /// What is wrong with it.
        what: String,
    },
    /// A row of a table of tab-separated values that does not read.
    #[error("row {row}: {what}")]
    Row {
        /// The row, from one.
        row: usize,
        /// What is wrong with it.
        what: String,
    },
    /// One function named by two sequences that say different things of it,
    /// as VTE's generator refuses it.
    #[error("{name} is said two ways: its flags, direction or comment differ")]
    Inconsistent {
        /// The function's name.
        name: String,
    },
    /// Two functions or modes whose names make one name in Rust.
    #[error("{name} and another make one name in Rust")]
    Doubled {
        /// The name in Rust.
        name: String,
    },
}

/// A value of the Python subset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// A text: `'a'`, `"a"`.
    Text(String),
    /// A number: `12`, `0x1b`.
    Number(u32),
    /// A name, or alternatives of names: `Flags.NOP`, `Flags.A | Flags.B`,
    /// `True`.
    Names(Vec<String>),
    /// A tuple or a list: `(Intermediate.SPACE,)`, `['A']`.
    Items(Vec<Value>),
}

/// A call of the list: `seq_CSI('ICH', '@', comment='insert character')`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    /// The function called.
    pub function: String,
    /// The line it begins on, from one.
    pub line: usize,
    /// Its arguments by position.
    pub positional: Vec<Value>,
    /// Its arguments by keyword, in order.
    pub keywords: Vec<(String, Value)>,
}

/// A token of the Python subset.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    /// A name, dotted or not.
    Name(String),
    /// A text.
    Text(String),
    /// A number.
    Number(u32),
    /// A mark: `(`, `)`, `[`, `]`, `,`, `=`, `|`.
    Mark(char),
}

/// The tokens of a Python text, read one at a time from where a list
/// begins, comments and white space skipped.
struct Lexer<'a> {
    /// The text from where the reading began.
    rest: std::iter::Peekable<std::str::Chars<'a>>,
    /// The line the reading is on, from one.
    line: usize,
}

impl Lexer<'_> {
    /// The next token and the line it is on; `None` at the end.
    fn next(&mut self) -> Result<Option<(usize, Token)>, Error> {
        loop {
            match self.rest.peek().copied() {
                Some('\n') => {
                    self.line += 1;
                    self.rest.next();
                }
                Some(' ' | '\t' | '\r') => {
                    self.rest.next();
                }
                Some('#') => {
                    while self.rest.peek().is_some_and(|&next| next != '\n') {
                        self.rest.next();
                    }
                }
                _ => break,
            }
        }
        let line = self.line;
        let Some(first) = self.rest.next() else {
            return Ok(None);
        };
        let token = match first {
            '(' | ')' | '[' | ']' | ',' | '=' | '|' => Token::Mark(first),
            '\'' | '"' => Token::Text(self.text(first)?),
            '0'..='9' => Token::Number(self.number(first)?),
            'a'..='z' | 'A'..='Z' | '_' => {
                let mut name = String::from(first);
                while let Some(&next) = self
                    .rest
                    .peek()
                    .filter(|next| next.is_ascii_alphanumeric() || matches!(next, '_' | '.'))
                {
                    name.push(next);
                    self.rest.next();
                }
                Token::Name(name)
            }
            other => {
                return Err(Error::Unread {
                    line,
                    what: format!("{other:?} begins no token of the subset"),
                });
            }
        };
        Ok(Some((line, token)))
    }

    /// The rest of a text opened by `quote`: its escapes `\\`, `\'` and
    /// `\"`.
    fn text(&mut self, quote: char) -> Result<String, Error> {
        let mut text = String::new();
        loop {
            match self.rest.next() {
                Some(close) if close == quote => return Ok(text),
                Some('\\') => match self.rest.next() {
                    Some(escaped @ ('\\' | '\'' | '"')) => text.push(escaped),
                    other => {
                        return Err(Error::Unread {
                            line: self.line,
                            what: format!("the escape \\{other:?} is none of the subset's"),
                        });
                    }
                },
                Some('\n') | None => {
                    return Err(Error::Unread {
                        line: self.line,
                        what: "a text that does not end on its line".to_owned(),
                    });
                }
                Some(character) => text.push(character),
            }
        }
    }

    /// The rest of a number that begins with `first`: decimal, or
    /// hexadecimal after `0x`.
    fn number(&mut self, first: char) -> Result<u32, Error> {
        let mut digits = String::from(first);
        while let Some(&next) = self.rest.peek().filter(|next| next.is_ascii_alphanumeric()) {
            digits.push(next);
            self.rest.next();
        }
        let read = match digits.strip_prefix("0x") {
            Some(hexadecimal) => u32::from_str_radix(hexadecimal, 16),
            None => digits.parse(),
        };
        read.map_err(|_| Error::Unread {
            line: self.line,
            what: format!("{digits} is no number"),
        })
    }
}

/// The calls of the Python list `list` of `text`: the list that begins a
/// line as `<list> = [`, each of its entries a call.
///
/// # Errors
///
/// No such list, and a list that holds what the subset does not.
pub fn calls(text: &str, list: &'static str) -> Result<Vec<Call>, Error> {
    let opening = format!("{list} = [");
    let at = text
        .match_indices(&opening)
        .map(|(at, _)| at)
        .find(|&at| at == 0 || text[..at].ends_with('\n'))
        .ok_or(Error::Unlisted { list })?;
    let mut lexer = Lexer {
        rest: text[at + opening.len()..].chars().peekable(),
        line: text[..at].matches('\n').count() + 1,
    };
    let mut calls = Vec::new();
    loop {
        match expect(&mut lexer)? {
            (_, Token::Mark(']')) => return Ok(calls),
            (line, Token::Name(function)) => {
                mark(&mut lexer, '(')?;
                let (positional, keywords) = arguments(&mut lexer)?;
                calls.push(Call {
                    function,
                    line,
                    positional,
                    keywords,
                });
                match expect(&mut lexer)? {
                    (_, Token::Mark(',')) => {}
                    (_, Token::Mark(']')) => return Ok(calls),
                    (line, other) => return Err(unexpected(line, &other, "`,` or `]`")),
                }
            }
            (line, other) => return Err(unexpected(line, &other, "a call or `]`")),
        }
    }
}

/// The next token, which must be there.
fn expect(lexer: &mut Lexer<'_>) -> Result<(usize, Token), Error> {
    lexer.next()?.ok_or(Error::Unread {
        line: lexer.line,
        what: "the text ends inside the list".to_owned(),
    })
}

/// The next token, which must be the mark `wanted`.
fn mark(lexer: &mut Lexer<'_>, wanted: char) -> Result<(), Error> {
    match expect(lexer)? {
        (_, Token::Mark(found)) if found == wanted => Ok(()),
        (line, other) => Err(unexpected(line, &other, &format!("`{wanted}`"))),
    }
}

/// A token found where another was looked for.
fn unexpected(line: usize, found: &Token, wanted: &str) -> Error {
    Error::Unread {
        line,
        what: format!("{found:?} where {wanted} was looked for"),
    }
}

/// A call's arguments: those by position, and those by keyword with
/// their keywords.
type Arguments = (Vec<Value>, Vec<(String, Value)>);

/// The arguments of a call, after its `(` to its `)`.
fn arguments(lexer: &mut Lexer<'_>) -> Result<Arguments, Error> {
    let mut positional = Vec::new();
    let mut keywords = Vec::new();
    loop {
        let (line, token) = expect(lexer)?;
        if token == Token::Mark(')') {
            return Ok((positional, keywords));
        }
        let (value, after) = value_from(lexer, line, token)?;
        let after = match (value, after) {
            (Value::Names(mut names), (_, Token::Mark('='))) if names.len() == 1 => {
                let keyword = names.remove(0);
                let (line, token) = expect(lexer)?;
                let (value, after) = value_from(lexer, line, token)?;
                keywords.push((keyword, value));
                after
            }
            (value, after) => {
                positional.push(value);
                after
            }
        };
        match after {
            (_, Token::Mark(',')) => {}
            (_, Token::Mark(')')) => return Ok((positional, keywords)),
            (line, other) => return Err(unexpected(line, &other, "`,` or `)`")),
        }
    }
}

/// The value that begins with `token`, and the token after it.
fn value_from(
    lexer: &mut Lexer<'_>,
    line: usize,
    token: Token,
) -> Result<(Value, (usize, Token)), Error> {
    let value = match token {
        Token::Text(text) => Value::Text(text),
        Token::Number(number) => Value::Number(number),
        Token::Name(name) => {
            let mut names = vec![name];
            loop {
                match expect(lexer)? {
                    (_, Token::Mark('|')) => match expect(lexer)? {
                        (_, Token::Name(name)) => names.push(name),
                        (line, other) => return Err(unexpected(line, &other, "a name")),
                    },
                    after => return Ok((Value::Names(names), after)),
                }
            }
        }
        Token::Mark(open @ ('(' | '[')) => {
            let close = if open == '(' { ')' } else { ']' };
            let mut items = Vec::new();
            loop {
                let (line, token) = expect(lexer)?;
                if token == Token::Mark(close) {
                    break;
                }
                let (item, after) = value_from(lexer, line, token)?;
                items.push(item);
                match after {
                    (_, Token::Mark(',')) => {}
                    (_, Token::Mark(found)) if found == close => break,
                    (line, other) => {
                        return Err(unexpected(line, &other, &format!("`,` or `{close}`")));
                    }
                }
            }
            Value::Items(items)
        }
        other @ Token::Mark(_) => return Err(unexpected(line, &other, "a value")),
    };
    Ok((value, expect(lexer)?))
}

/// What a sequence is (VTE's `parser-seq.py`'s `Type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// A command the parser handles otherwise than by its table.
    Command,
    /// A C0 or C1 control.
    Control,
    /// An escape sequence.
    Escape,
    /// A control sequence.
    Csi,
    /// A device control string.
    Dcs,
    /// An operating system command.
    Osc,
    /// A single character function.
    Sci,
    /// An application program command.
    Apc,
    /// A privacy message.
    Pm,
    /// A start of string.
    Sos,
}

impl Kind {
    /// The kind of `word`, as the list's functions (`seq_CSI`) and the added
    /// table (`csi`) write it.
    fn of(word: &str) -> Option<Self> {
        Some(match word.to_ascii_lowercase().as_str() {
            "command" => Self::Command,
            "control" => Self::Control,
            "escape" => Self::Escape,
            "csi" => Self::Csi,
            "dcs" => Self::Dcs,
            "osc" => Self::Osc,
            "sci" => Self::Sci,
            "apc" => Self::Apc,
            "pm" => Self::Pm,
            "sos" => Self::Sos,
            _ => return None,
        })
    }
}

/// A named sequence: one function and the sequence that codes for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sequence {
    /// What it is.
    pub kind: Kind,
    /// The function's name as VTE writes it.
    pub name: String,
    /// The final character; none for a [`Kind::Command`].
    pub terminator: Option<u32>,
    /// The parameter character, `<`, `=`, `>` or `?`.
    pub parameter: Option<char>,
    /// The intermediates, 2/0 to 2/15.
    pub intermediates: Vec<char>,
    /// Its flags, where any are given: whether it is a no-op, and whether
    /// a DCS is dispatched unripe.
    pub flags: Option<Flags>,
    /// Whether the host sends it to the terminal.
    pub to_terminal: bool,
    /// What it does, in VTE's words.
    pub comment: String,
}

/// The flags of a sequence that its table reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flags {
    /// VTE does nothing for it (`NOP`, `NOP_HTT` or `NOP_TTH`).
    pub nop: bool,
    /// A DCS dispatched at its final character too (`UNRIPE`).
    pub unripe: bool,
}

/// The intermediates' names, in the order of their characters from 2/0.
const INTERMEDIATES: [&str; 16] = [
    "SPACE", "BANG", "DQUOTE", "HASH", "CASH", "PERCENT", "AND", "SQUOTE", "POPEN", "PCLOSE",
    "MULT", "PLUS", "COMMA", "MINUS", "DOT", "SLASH",
];

/// The intermediate named `name`.
fn intermediate(name: &str) -> Option<char> {
    INTERMEDIATES
        .iter()
        .position(|&known| known == name)
        .and_then(|at| u32::try_from(at).ok())
        .and_then(|at| char::from_u32(0x20 + at))
}

/// The parameter character named `name`.
fn parameter(name: &str) -> Option<char> {
    Some(match name {
        "LT" => '<',
        "EQUAL" => '=',
        "GT" => '>',
        "WHAT" => '?',
        _ => return None,
    })
}

/// The flags of the alternatives `names`, each `Flags.<name>`.
fn flags_of(names: &[String]) -> Option<Flags> {
    let mut flags = Flags {
        nop: false,
        unripe: false,
    };
    for name in names {
        match name.strip_prefix("Flags.")? {
            "NOP" | "NOP_HTT" | "NOP_TTH" => flags.nop = true,
            "UNRIPE" => flags.unripe = true,
            "HANDLER_RV" => {}
            _ => return None,
        }
    }
    Some(flags)
}

/// Whether a direction, `Direction.<name>`, sends to the terminal.
fn direction_of(name: &str) -> Option<bool> {
    match name.strip_prefix("Direction.")? {
        "HTT" | "BIDI" => Some(true),
        "TTH" => Some(false),
        _ => None,
    }
}

/// The sequences of VTE's `parser-seq.py`, its list `sequences` read.
///
/// # Errors
///
/// A list that does not read; an entry that is no call of a `seq_<TYPE>`,
/// or whose name, final character or keyword argument is missing, unknown
/// or of the wrong kind.
pub fn sequences(text: &str) -> Result<Vec<Sequence>, Error> {
    calls(text, "sequences")?
        .into_iter()
        .map(|call| {
            let line = call.line;
            let wrong = |what: &str| Error::Entry {
                line,
                what: what.to_owned(),
            };
            let kind = call
                .function
                .strip_prefix("seq_")
                .and_then(Kind::of)
                .ok_or_else(|| wrong("no call of a seq_<TYPE>"))?;
            let (name, terminator) = match (kind, call.positional.as_slice()) {
                (Kind::Command, [Value::Text(name)]) => (name.clone(), None),
                (Kind::Control, [Value::Text(name), Value::Number(terminator)]) => {
                    (name.clone(), Some(*terminator))
                }
                (_, [Value::Text(name), Value::Text(terminator)])
                    if !matches!(kind, Kind::Command | Kind::Control) =>
                {
                    (
                        name.clone(),
                        terminator
                            .chars()
                            .next()
                            .map(u32::from)
                            .ok_or_else(|| wrong("an empty final character"))
                            .map(Some)?,
                    )
                }
                _ => return Err(wrong("not a name and the final character its type takes")),
            };
            let mut sequence = Sequence {
                kind,
                name,
                terminator,
                parameter: None,
                intermediates: Vec::new(),
                flags: None,
                to_terminal: true,
                comment: String::new(),
            };
            let mut commented = false;
            for (keyword, value) in call.keywords {
                match (keyword.as_str(), value) {
                    ("pintro", Value::Items(items)) => {
                        sequence.parameter = parameter_of(&items, line)?;
                    }
                    ("intermediates", Value::Items(items)) => {
                        sequence.intermediates = intermediates_of(&items, line)?;
                    }
                    ("flags", Value::Names(names)) => {
                        sequence.flags =
                            Some(flags_of(&names).ok_or_else(|| wrong("an unknown flag"))?);
                    }
                    ("direction", Value::Names(names)) => {
                        sequence.to_terminal = match names.as_slice() {
                            [name] => direction_of(name),
                            _ => None,
                        }
                        .ok_or_else(|| wrong("an unknown direction"))?;
                    }
                    ("source", Value::Names(_)) => {}
                    ("comment", Value::Text(comment)) => {
                        sequence.comment = comment;
                        commented = true;
                    }
                    (keyword, _) => {
                        return Err(wrong(&format!(
                            "the keyword {keyword} is unknown or given a value of the wrong kind"
                        )));
                    }
                }
            }
            if commented {
                Ok(sequence)
            } else {
                Err(wrong("no comment"))
            }
        })
        .collect()
}

/// The parameter character of the items of a `pintro` of the entry on
/// line `line`, none or one.
fn parameter_of(items: &[Value], line: usize) -> Result<Option<char>, Error> {
    let wrong = |what: &str| Error::Entry {
        line,
        what: what.to_owned(),
    };
    match items {
        [] => Ok(None),
        [single] => match single {
            Value::Names(names) => names.first(),
            _ => None,
        }
        .and_then(|name| name.strip_prefix("ParameterIntro."))
        .and_then(parameter)
        .map(Some)
        .ok_or_else(|| wrong("an unknown parameter character")),
        _ => Err(wrong("more than one parameter character")),
    }
}

/// The intermediates the items of an `intermediates` of the entry on line
/// `line` name.
fn intermediates_of(items: &[Value], line: usize) -> Result<Vec<char>, Error> {
    let wrong = |what: &str| Error::Entry {
        line,
        what: what.to_owned(),
    };
    items
        .iter()
        .map(|item| {
            let Value::Names(names) = item else {
                return Err(wrong("an intermediate that is no name"));
            };
            names
                .first()
                .and_then(|name| name.strip_prefix("Intermediate."))
                .and_then(intermediate)
                .ok_or_else(|| wrong("an unknown intermediate"))
        })
        .collect()
}

/// The form of `data/added-sequences.tsv`, a row a sequence atomos adds.
const ADDED_SEQUENCE_FORM: Form<9> = Form::new([
    "kind",
    "name",
    "final",
    "parameter",
    "intermediates",
    "flags",
    "direction",
    "source",
    "comment",
]);

/// The form of `data/added-modes.tsv`, a row a mode atomos keeps beyond
/// VTE's.
const ADDED_MODE_FORM: Form<8> = Form::new([
    "kind",
    "number",
    "name",
    "default",
    "writable",
    "preserved",
    "source",
    "names",
]);

/// A line of an added table that is no row of its form, as this module's
/// error: the line, and why.
fn unfit(refused: &Refused) -> Error {
    Error::Row {
        row: refused.line,
        what: refused.misfit.to_string(),
    }
}

/// The sequences atomos adds, a row each of `data/added-sequences.tsv`:
/// its kind (`csi`), its function's name, its final character in
/// hexadecimal (`-` for a command), its parameter character (`<`, `=`, `>`,
/// `?` or `-`), its intermediates by VTE's names, apart by spaces (`SPACE
/// CASH` or `-`), its flags (`nop`, `nop-host`, `nop-terminal`, `unripe` or
/// `returns`, apart by commas, or `-`), its direction (`to-terminal`,
/// `to-host` or `both`), its source and its comment.
///
/// # Errors
///
/// A row of another number of fields, or a field that does not read.
pub fn added_sequences(text: &str) -> Result<Vec<Sequence>, Error> {
    ADDED_SEQUENCE_FORM
        .rows(text)
        .map(|read| {
            let Fields { line: row, values } = read.map_err(|refused| unfit(&refused))?;
            let wrong = |what: &str| Error::Row {
                row,
                what: what.to_owned(),
            };
            let [
                kind,
                name,
                terminator,
                parameter_field,
                intermediates,
                flags,
                direction,
                _,
                comment,
            ] = values;
            let kind = Kind::of(kind).ok_or_else(|| wrong("an unknown kind"))?;
            let terminator = match terminator {
                "-" if kind == Kind::Command => None,
                hexadecimal if kind != Kind::Command => Some(
                    u32::from_str_radix(hexadecimal, 16)
                        .map_err(|_| wrong("a final character that is no hexadecimal number"))?,
                ),
                _ => return Err(wrong("a final character a command has, or one missing")),
            };
            let parameter = match parameter_field {
                "-" => None,
                "<" | "=" | ">" | "?" => parameter_field.chars().next(),
                _ => return Err(wrong("an unknown parameter character")),
            };
            let intermediates = match intermediates {
                "-" => Vec::new(),
                names => names
                    .split(' ')
                    .map(intermediate)
                    .collect::<Option<Vec<char>>>()
                    .ok_or_else(|| wrong("an unknown intermediate"))?,
            };
            let flags = match flags {
                "-" => None,
                words => Some(
                    flags_of(
                        &words
                            .split(',')
                            .map(|word| {
                                let name = match word {
                                    "nop" => "NOP",
                                    "nop-host" => "NOP_HTT",
                                    "nop-terminal" => "NOP_TTH",
                                    "unripe" => "UNRIPE",
                                    "returns" => "HANDLER_RV",
                                    _ => "",
                                };
                                format!("Flags.{name}")
                            })
                            .collect::<Vec<String>>(),
                    )
                    .ok_or_else(|| wrong("an unknown flag"))?,
                ),
            };
            let to_terminal = match direction {
                "to-terminal" | "both" => true,
                "to-host" => false,
                _ => return Err(wrong("an unknown direction")),
            };
            Ok(Sequence {
                kind,
                name: name.to_owned(),
                terminator,
                parameter,
                intermediates,
                flags,
                to_terminal,
                comment: comment.to_owned(),
            })
        })
        .collect()
}

/// A function's name in Rust: its parts between underscores, each with its
/// first letter upper case and the rest lower (`XTERM_WM`: `XtermWm`).
fn camel(name: &str) -> String {
    name.split('_')
        .map(|part| {
            let mut characters = part.chars();
            characters.next().map_or_else(String::new, |first| {
                first
                    .to_uppercase()
                    .chain(characters.flat_map(char::to_lowercase))
                    .collect()
            })
        })
        .collect()
}

/// A character as a Rust character literal.
fn literal(character: u32) -> String {
    match character {
        0x27 => r"'\''".to_owned(),
        0x5c => r"'\\'".to_owned(),
        0x20..0x7f => {
            char::from_u32(character).map_or_else(String::new, |printable| format!("'{printable}'"))
        }
        _ => format!("'\\u{{{character:x}}}'"),
    }
}

/// The packed intermediates of a sequence: a CSI's or DCS's above its
/// parameter character's three bits, an escape sequence's from the lowest.
fn packed(sequence: &Sequence) -> u32 {
    let (mut packed, base) = match sequence.kind {
        Kind::Escape => (0, 0),
        _ => (
            match sequence.parameter {
                Some('?') => 1,
                Some('>') => 2,
                Some('=') => 3,
                Some('<') => 4,
                _ => 0,
            },
            3,
        ),
    };
    for (at, &character) in (0_u32..).zip(&sequence.intermediates) {
        packed |= (u32::from(character) - 0x20 + 1) << (base + 5 * at);
    }
    packed
}

/// A sequence's identity: its kind, its final character (a command's name
/// in its place), its parameter character and its intermediates.
type Key = (Kind, Result<u32, String>, Option<char>, Vec<char>);

/// The sequences of `listed`, then `added`, grouped by their identity in
/// the order each first appears.
fn grouped(listed: Vec<Sequence>, added: Vec<Sequence>) -> Vec<(Key, Vec<Sequence>)> {
    let mut groups: Vec<(Key, Vec<Sequence>)> = Vec::new();
    for sequence in listed.into_iter().chain(added) {
        let key: Key = (
            sequence.kind,
            sequence.terminator.ok_or_else(|| sequence.name.clone()),
            sequence.parameter,
            sequence.intermediates.clone(),
        );
        match groups.iter_mut().find(|(known, _)| *known == key) {
            Some((_, group)) => group.push(sequence),
            None => groups.push((key, vec![sequence])),
        }
    }
    groups
}

/// The name of the function a group of sequences codes for: one's own, or
/// two and more joined by `_OR_` in the order of their names.
fn joined_name(group: &[Sequence]) -> String {
    let mut names: Vec<&str> = group
        .iter()
        .map(|sequence| sequence.name.as_str())
        .collect();
    names.sort_unstable();
    names.join("_OR_")
}

/// What VTE's generator keeps of a function: whether it is a no-op (none
/// for a function without flags), whether it is sent to the terminal, and
/// its comment.
type Function = (Option<bool>, bool, String);

/// The commands' table that VTE's `parser-seq.py`, `listed`, and atomos's
/// added sequences, `added`, make.
///
/// # Errors
///
/// Either does not read ([`sequences`], [`added_sequences`]); a function
/// said two ways; two functions of one name in Rust.
pub fn commands(listed: &str, added: &str) -> Result<String, Error> {
    let groups = grouped(sequences(listed)?, added_sequences(added)?);
    let mut functions: std::collections::BTreeMap<String, Function> =
        std::collections::BTreeMap::new();
    for (_, group) in &groups {
        for sequence in group {
            let function = (
                sequence.flags.map(|flags| flags.nop),
                sequence.to_terminal,
                sequence.comment.clone(),
            );
            if functions
                .insert(sequence.name.clone(), function.clone())
                .is_some_and(|known| known != function)
            {
                return Err(Error::Inconsistent {
                    name: sequence.name.clone(),
                });
            }
        }
        if group.len() > 1 {
            let mut sorted: Vec<&Sequence> = group.iter().collect();
            sorted.sort_by(|one, other| one.name.cmp(&other.name));
            let comment: Vec<&str> = sorted
                .iter()
                .map(|sequence| sequence.comment.as_str())
                .collect();
            // VTE's generator begins the joined flags at none, which no
            // flag changes: a joined function is never a no-op, and it is
            // sent to the terminal.
            functions.insert(joined_name(group), (None, true, comment.join(" or ")));
        }
    }
    let mut variants: Vec<(String, bool, String)> = vec![
        ("NONE".to_owned(), false, "no function known".to_owned()),
        (
            "GRAPHIC".to_owned(),
            false,
            "a graphic character".to_owned(),
        ),
    ];
    variants.extend(
        functions
            .into_iter()
            .filter(|(_, (_, to_terminal, _))| *to_terminal)
            .map(|(name, (nop, _, comment))| (name, nop == Some(true), comment)),
    );
    let mut seen = std::collections::BTreeSet::new();
    for (name, _, _) in &variants {
        if !seen.insert(camel(name)) {
            return Err(Error::Doubled { name: camel(name) });
        }
    }
    Ok(commands_written(&groups, &variants))
}

/// The attributes, each at `indent`, of what clippy is expected to say of a
/// function whose body is one `match` of `arms` -- the arm `_` after them
/// where `wildcard` -- as a table has them, one arm a row: that it is longer
/// than clippy's hundred lines, the `match` and its brace among them; that
/// two arms have one value; that the `_` is its only arm.
fn expected(indent: &str, arms: &[(String, String)], wildcard: bool) -> String {
    let mut attributes = String::new();
    let mut expect = |lint: &str, reason: &str| {
        let _ = writeln!(
            attributes,
            "{indent}#[expect(clippy::{lint}, reason = \"{reason}\")]"
        );
    };
    if arms.len() + usize::from(wildcard) + 2 > 100 {
        expect("too_many_lines", "one arm a row of VTE's table");
    }
    let values: std::collections::BTreeSet<&str> =
        arms.iter().map(|(_, value)| value.as_str()).collect();
    if values.len() < arms.len() {
        expect("match_same_arms", "one arm a row of VTE's table");
    }
    if arms.is_empty() && wildcard {
        expect("match_single_binding", "VTE lists none yet");
    }
    attributes
}

/// VTE's comment `comment` as documentation: each word clippy would read
/// as code -- of two capitals and a small letter, a capital first, or with
/// an underscore -- marked as code.
fn marked(comment: &str) -> String {
    comment
        .split(' ')
        .map(|word| {
            let core =
                word.trim_matches(|each: char| !(each.is_ascii_alphanumeric() || each == '_'));
            let stem = core.strip_suffix('s').unwrap_or(core);
            let capitals = stem.chars().filter(char::is_ascii_uppercase).count();
            let camel_case = core.starts_with(|each: char| each.is_ascii_uppercase())
                && stem.chars().all(|each| each.is_ascii_alphanumeric())
                && capitals > 1
                && stem.chars().any(|each| each.is_ascii_lowercase());
            if !word.contains('`') && (camel_case || core.contains('_')) {
                word.replacen(core, &format!("`{core}`"), 1)
            } else {
                word.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The commands' table, written.
fn commands_written(
    groups: &[(Key, Vec<Sequence>)],
    variants: &[(String, bool, String)],
) -> String {
    let mut out = String::from(
        "// SPDX-License-Identifier: GPL-3.0-or-later\n\
         // @generated by `cargo xtask format` (atomos_conformance::terminal_tables)\n\
         // from VTE 0.80.1's src/parser-seq.py and data/added-sequences.tsv: never\n\
         // edited by hand.\n\
         \n\
         //! Follows `vte`: `src/parser-seq.py`; generated from\n\
         //! `data/vte/parser-seq.py` and `data/added-sequences.tsv`, the no-ops VTE\n\
         //! compiles out kept and the kitty keyboard protocol's sequences added.\n\
         //!\n\
         //! The functions the parser's sequences code for, and which sequence codes\n\
         //! for which: VTE's generated parser-cmd.hh, parser-c01.hh, parser-esc.hh,\n\
         //! parser-csi.hh, parser-dcs.hh and parser-sci.hh, each sequence VTE leaves\n\
         //! out of its library (a no-op, `_VTE_NOQ`) kept and marked by\n\
         //! [`Command::is_nop`].\n\
         \n\
         /// A function a sequence codes for (VTE's `VTE_CMD_*`).\n\
         #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]\n\
         pub enum Command {\n",
    );
    for (name, _, comment) in variants {
        let _ = writeln!(
            out,
            "    /// `{name}`: {}.\n    {},",
            marked(comment),
            camel(name)
        );
    }
    let _ = write!(
        out,
        "}}\n\nimpl Command {{\n    /// Every function, in the order of their names.\n    \
         pub const ALL: [Self; {}] = [\n",
        variants.len()
    );
    for (name, _, _) in variants {
        let _ = writeln!(out, "        Self::{},", camel(name));
    }
    // One arm a function, its name and its no-op together: a pattern of
    // every no-op in one arm would be a run of tokens no rule reads.
    out.push_str(
        "    ];\n\n    /// The function's name as VTE writes it.\n    #[must_use]\n    \
         pub const fn word(self) -> &'static str {\n        self.entry().0\n    }\n\n    \
         /// Whether VTE does nothing for the function: its library leaves the\n    \
         /// sequence out, and its handler is a documented no-op.\n    #[must_use]\n    \
         pub const fn is_nop(self) -> bool {\n        self.entry().1\n    }\n\n    \
         /// The function's row of VTE's list: its name and whether it is a no-op.\n",
    );
    let arms: Vec<(String, String)> = variants
        .iter()
        .map(|(name, nop, _)| {
            (
                format!("Self::{}", camel(name)),
                format!("(\"{name}\", {nop})"),
            )
        })
        .collect();
    out.push_str(&expected("    ", &arms, false));
    out.push_str("    const fn entry(self) -> (&'static str, bool) {\n        match self {\n");
    for (pattern, value) in &arms {
        let _ = writeln!(out, "            {pattern} => {value},");
    }
    out.push_str("        }\n    }\n}\n");
    lookups_written(&mut out, groups);
    out
}

/// The lookups of a sequence's function by its type, each a function of
/// one `match`, written to `out`.
fn lookups_written(out: &mut String, groups: &[(Key, Vec<Sequence>)]) {
    let lookups: [(&[&str], &str, Kind, &str); 5] = [
        (
            &["The function of the C0 or C1 control `control`."],
            "pub(crate) const fn control(control: char) -> Command",
            Kind::Control,
            "control",
        ),
        (
            &[
                "The function of the escape sequence of final `terminator` and the packed",
                "intermediates `intermediates`, none or `#` (2/3).",
            ],
            "pub(crate) const fn escape(terminator: char, intermediates: u32) -> Command",
            Kind::Escape,
            "(terminator, intermediates)",
        ),
        (
            &[
                "The function of the control sequence of final `terminator` and the packed",
                "parameter character and intermediates `intermediates`.",
            ],
            "pub(crate) const fn csi(terminator: char, intermediates: u32) -> Command",
            Kind::Csi,
            "(terminator, intermediates)",
        ),
        (
            &[
                "The function of the device control string of final `terminator` and the",
                "packed parameter character and intermediates `intermediates`, and whether",
                "it is dispatched unripe, at its final character, too.",
            ],
            "pub(crate) const fn dcs(terminator: char, intermediates: u32) -> (Command, bool)",
            Kind::Dcs,
            "(terminator, intermediates)",
        ),
        (
            &["The function of the single character function of final `terminator`."],
            "pub(crate) const fn sci(terminator: char) -> Command",
            Kind::Sci,
            "terminator",
        ),
    ];
    for (documentation, signature, kind, scrutinee) in lookups {
        out.push('\n');
        for line in documentation {
            let _ = writeln!(out, "/// {line}");
        }
        let mut arms = Vec::new();
        for ((_, terminator, _, _), group) in groups {
            let (Some(first), Ok(terminator)) = (group.first(), terminator) else {
                continue;
            };
            if first.kind != kind || !group.iter().any(|sequence| sequence.to_terminal) {
                continue;
            }
            let pattern = match kind {
                Kind::Control | Kind::Sci => literal(*terminator),
                _ => format!("({}, {})", literal(*terminator), packed(first)),
            };
            let command = format!("Command::{}", camel(&joined_name(group)));
            let value = if kind == Kind::Dcs {
                let unripe = group
                    .iter()
                    .all(|sequence| sequence.flags.is_some_and(|flags| flags.unripe));
                format!("({command}, {unripe})")
            } else {
                command
            };
            arms.push((pattern, value));
        }
        let _ = write!(
            out,
            "{}{signature} {{\n    match {scrutinee} {{\n",
            expected("", &arms, true)
        );
        for (pattern, value) in &arms {
            let _ = writeln!(out, "        {pattern} => {value},");
        }
        let none = if kind == Kind::Dcs {
            "(Command::None, false)"
        } else {
            "Command::None"
        };
        let _ = write!(out, "        _ => {none},\n    }}\n}}\n");
    }
}

/// What a mode is set and reset by (VTE's `modes.py`'s `Type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeKind {
    /// SM and RM, `CSI Pm h`.
    Ecma,
    /// DECSET and DECRST, `CSI ? Pm h`.
    Dec,
    /// `CSI > Pm h`, which VTE writes no table of.
    Gt,
}

/// A named mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mode {
    /// What it is set by.
    pub kind: ModeKind,
    /// Its number.
    pub number: u32,
    /// Its name as VTE writes it.
    pub name: String,
    /// Whether it is set by default; for a mode the terminal does not
    /// keep, whether it is always set.
    pub set: bool,
    /// Whether the terminal keeps it, rather than fixing it.
    pub writable: bool,
}

/// The modes of VTE's `modes.py`, its list `modes` read.
///
/// # Errors
///
/// A list that does not read; an entry that is no call of a `mode_<TYPE>`,
/// or whose name, number or keyword argument is missing, unknown or of
/// the wrong kind.
pub fn modes(text: &str) -> Result<Vec<Mode>, Error> {
    calls(text, "modes")?
        .into_iter()
        .map(|call| {
            let line = call.line;
            let wrong = |what: &str| Error::Entry {
                line,
                what: what.to_owned(),
            };
            let kind = match call.function.as_str() {
                "mode_ECMA" => ModeKind::Ecma,
                "mode_WHAT" => ModeKind::Dec,
                "mode_GT" => ModeKind::Gt,
                _ => return Err(wrong("no call of a mode_<TYPE>")),
            };
            let [Value::Text(name), Value::Number(number)] = call.positional.as_slice() else {
                return Err(wrong("not a name and a number"));
            };
            let mut mode = Mode {
                kind,
                number: *number,
                name: name.clone(),
                set: false,
                writable: false,
            };
            let mut defaulted = false;
            for (keyword, value) in call.keywords {
                match (keyword.as_str(), value) {
                    ("default", Value::Names(names)) => {
                        mode.set = match names.as_slice() {
                            [name] if name == "True" => true,
                            [name] if name == "False" => false,
                            _ => return Err(wrong("a default that is neither True nor False")),
                        };
                        defaulted = true;
                    }
                    ("flags", Value::Names(names)) => {
                        mode.writable = match names.as_slice() {
                            [name] if name == "Flags.WRITABLE" => true,
                            [name] if name == "Flags.NONE" => false,
                            _ => return Err(wrong("an unknown flag")),
                        };
                    }
                    ("preserve_decstr" | "source", Value::Names(_))
                    | ("alias", Value::Items(_))
                    | ("comment", Value::Text(_)) => {}
                    (keyword, _) => {
                        return Err(wrong(&format!(
                            "the keyword {keyword} is unknown or given a value of the wrong kind"
                        )));
                    }
                }
            }
            if defaulted {
                Ok(mode)
            } else {
                Err(wrong("no default"))
            }
        })
        .collect()
}

/// The modes atomos keeps beyond VTE's, a row each of
/// `data/added-modes.tsv`: its kind (`ecma`, `dec` or `gt`), its number,
/// its name, its default (`set` or `reset`), whether the terminal keeps it
/// (`writable` or `-`), whether DECSTR leaves it (`preserved` or `-`), its
/// source and its other names (apart by commas, or `-`).
///
/// # Errors
///
/// A row of another number of fields, or a field that does not read.
pub fn added_modes(text: &str) -> Result<Vec<Mode>, Error> {
    ADDED_MODE_FORM
        .rows(text)
        .map(|read| {
            let Fields { line: row, values } = read.map_err(|refused| unfit(&refused))?;
            let wrong = |what: &str| Error::Row {
                row,
                what: what.to_owned(),
            };
            let [kind, number, name, set, writable, _, _, _] = values;
            Ok(Mode {
                kind: match kind {
                    "ecma" => ModeKind::Ecma,
                    "dec" => ModeKind::Dec,
                    "gt" => ModeKind::Gt,
                    _ => return Err(wrong("an unknown kind")),
                },
                number: number
                    .parse()
                    .map_err(|_| wrong("a number that does not read"))?,
                name: name.to_owned(),
                set: match set {
                    "set" => true,
                    "reset" => false,
                    _ => return Err(wrong("a default that is neither set nor reset")),
                },
                writable: match writable {
                    "writable" => true,
                    "-" => false,
                    _ => return Err(wrong("neither writable nor -")),
                },
            })
        })
        .collect()
}

/// The modes' table that VTE's `modes.py`, `listed`, and atomos's added
/// modes, `added`, make.
///
/// # Errors
///
/// Either does not read ([`modes`], [`added_modes`]); two modes of one
/// name in Rust.
pub fn mode_table(listed: &str, added: &str) -> Result<String, Error> {
    let mut all = modes(listed)?;
    for mode in added_modes(added)? {
        all.retain(|known| (known.kind, known.number) != (mode.kind, mode.number));
        all.push(mode);
    }
    let mut out = String::from(
        "// SPDX-License-Identifier: GPL-3.0-or-later\n\
         // @generated by `cargo xtask format` (atomos_conformance::terminal_tables)\n\
         // from VTE 0.80.1's src/modes.py and data/added-modes.tsv: never edited by\n\
         // hand.\n\
         \n\
         //! Follows `vte`: `src/modes.py`; generated from `data/vte/modes.py` and\n\
         //! `data/added-modes.tsv`, modes 2026 and 2027 added.\n\
         //!\n\
         //! The modes VTE knows: VTE's generated modes-ecma.hh and modes-dec.hh, a\n\
         //! mode the terminal keeps one of a set's bits, the others fixed set or\n\
         //! reset.\n\
         \n\
         /// What the number of a mode names (VTE's `mode_from_param`).\n\
         #[derive(Debug, Clone, Copy, PartialEq, Eq)]\n\
         pub enum Lookup<M> {\n    \
         /// A mode the terminal keeps.\n    Kept(M),\n    \
         /// A mode known and always set.\n    AlwaysSet,\n    \
         /// A mode known and always reset.\n    AlwaysReset,\n    \
         /// No mode known.\n    Unknown,\n}\n",
    );
    for (kind, kind_name, function, documentation, setters) in [
        (
            ModeKind::Ecma,
            "EcmaMode",
            "ecma",
            "A mode of SM and RM (CSI Pm h, CSI Pm l) the terminal keeps (VTE's\n/// \
             `modes::ECMA`).",
            "SM and RM",
        ),
        (
            ModeKind::Dec,
            "PrivateMode",
            "private",
            "A mode of DECSET and DECRST (CSI ? Pm h, CSI ? Pm l) the terminal keeps\n/// \
             (VTE's `modes::Private`).",
            "DECSET and DECRST",
        ),
    ] {
        let mut ordered: Vec<&Mode> = all.iter().filter(|mode| mode.kind == kind).collect();
        ordered.sort_by_key(|mode| mode.number);
        let kept: Vec<&Mode> = ordered
            .iter()
            .copied()
            .filter(|mode| mode.writable)
            .collect();
        let mut seen = std::collections::BTreeSet::new();
        for mode in &kept {
            if !seen.insert(camel(&mode.name)) {
                return Err(Error::Doubled {
                    name: camel(&mode.name),
                });
            }
        }
        let _ = write!(
            out,
            "\n/// {documentation}\n#[derive(Debug, Clone, Copy, PartialEq, Eq)]\npub enum {kind_name} {{\n"
        );
        for mode in &kept {
            let _ = writeln!(
                out,
                "    /// `{}`, mode {}.\n    {},",
                mode.name,
                mode.number,
                camel(&mode.name)
            );
        }
        impl_written(&mut out, kind_name, &kept);
        let arms: Vec<(String, String)> = ordered
            .iter()
            .map(|mode| {
                let looked = if mode.writable {
                    format!("Lookup::Kept({kind_name}::{})", camel(&mode.name))
                } else if mode.set {
                    "Lookup::AlwaysSet".to_owned()
                } else {
                    "Lookup::AlwaysReset".to_owned()
                };
                (mode.number.to_string(), looked)
            })
            .collect();
        let _ = write!(
            out,
            "}}\n\n/// What the number `number` of a mode of {setters} names.\n#[must_use]\n{}\
             pub const fn {function}(number: i32) -> Lookup<{kind_name}> {{\n    match number {{\n",
            expected("", &arms, true)
        );
        for (pattern, looked) in &arms {
            let _ = writeln!(out, "        {pattern} => {looked},");
        }
        out.push_str("        _ => Lookup::Unknown,\n    }\n}\n");
    }
    Ok(out)
}

/// An accessor of a kept mode: its documentation, its name, what it
/// returns, and its value for the mode at a bit.
type Accessor = (
    &'static str,
    &'static str,
    &'static str,
    fn(usize, &Mode) -> String,
);

/// The brace that ends the enum `kind_name` of the modes `kept`, and its
/// `impl` to its last accessor, written to `out`: every mode, and each
/// one's name, number and bit.
fn impl_written(out: &mut String, kind_name: &str, kept: &[&Mode]) {
    let _ = write!(
        out,
        "}}\n\nimpl {kind_name} {{\n    /// Every mode kept, in the order of their numbers, which is the order\n    \
         /// of their bits.\n"
    );
    let variants: Vec<String> = kept
        .iter()
        .map(|mode| format!("Self::{}", camel(&mode.name)))
        .collect();
    let one = format!(
        "    pub const ALL: [Self; {}] = [{}];",
        kept.len(),
        variants.join(", ")
    );
    if one.len() <= 100 {
        out.push_str(&one);
        out.push('\n');
    } else {
        let _ = writeln!(out, "    pub const ALL: [Self; {}] = [", kept.len());
        for variant in &variants {
            let _ = writeln!(out, "        {variant},");
        }
        out.push_str("    ];\n");
    }
    let accessors: [Accessor; 3] = [
        (
            "The mode's name as VTE writes it.",
            "word",
            "&'static str",
            |_, mode| format!("\"{}\"", mode.name),
        ),
        ("The mode's number.", "number", "u16", |_, mode| {
            mode.number.to_string()
        }),
        ("The mode's bit in its set.", "bit", "u32", |at, _| {
            at.to_string()
        }),
    ];
    for (documentation, accessor, returned, value) in accessors {
        let arms: Vec<(String, String)> = kept
            .iter()
            .enumerate()
            .map(|(at, mode)| (format!("Self::{}", camel(&mode.name)), value(at, mode)))
            .collect();
        let _ = write!(
            out,
            "\n    /// {documentation}\n    #[must_use]\n{}    pub const fn {accessor}(self) -> \
             {returned} {{\n        match self {{\n",
            expected("    ", &arms, false)
        );
        for (pattern, value) in &arms {
            let _ = writeln!(out, "            {pattern} => {value},");
        }
        out.push_str("        }\n    }\n");
    }
}

/// The colour names' table that X.Org's `rgb.txt`, `rgb`, makes: each line
/// of a red, a green, a blue and a name of one word -- a line of a name of
/// more words, which `rgb.txt` writes beside each such, left out, as VTE
/// leaves it out -- the name in lower case, in the order of the names'
/// bytes.
///
/// # Errors
///
/// A line of four fields whose colour is not three numbers up to 255, or
/// whose name is not ASCII.
pub fn colour_names(rgb: &str) -> Result<String, Error> {
    let mut names = Vec::new();
    for (index, line) in rgb.lines().enumerate() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [red, green, blue, name] = fields[..] else {
            continue;
        };
        let wrong = |what: &str| Error::Row {
            row: index + 1,
            what: what.to_owned(),
        };
        let component = |field: &str| {
            field
                .parse::<u8>()
                .map_err(|_| wrong("a component that is no number up to 255"))
        };
        if !name.is_ascii() {
            return Err(wrong("a name that is not ASCII"));
        }
        names.push((
            name.to_ascii_lowercase(),
            [component(red)?, component(green)?, component(blue)?],
        ));
    }
    names.sort_by(|one, other| one.0.cmp(&other.0));
    let mut out = format!(
        "// SPDX-License-Identifier: GPL-3.0-or-later\n\
         // @generated by `cargo xtask format` (atomos_conformance::terminal_tables)\n\
         // from X.Org's rgb.txt of rgb 1.1.1, data/x11/rgb.txt: never edited by\n\
         // hand.\n\
         \n\
         //! Follows `vte`: `src/color-names.hh`; generated anew from X.Org's\n\
         //! `rgb.txt` 1.1.1 by `atomos_conformance::terminal_tables`.\n\
         //!\n\
         //! The X11 colour names VTE knows (VTE's color-names.hh): each name of\n\
         //! X.Org's rgb.txt that is one word, in lower case, in the order of its\n\
         //! bytes, for a binary search.\n\
         \n\
         /// Every name, in lower case, and its red, green and blue, in the order of\n\
         /// the names' bytes.\n\
         pub(crate) static NAMES: [(&str, [u8; 3]); {}] = [\n",
        names.len()
    );
    for (name, [red, green, blue]) in names {
        let _ = writeln!(out, "    (\"{name}\", [{red}, {green}, {blue}]),");
    }
    out.push_str("];\n");
    Ok(out)
}

/// Every source and table.
const PLACES: &[&str] = &[
    SEQUENCES,
    ADDED_SEQUENCES,
    COMMANDS,
    MODES,
    ADDED_MODES,
    MODES_TABLE,
    RGB,
    NAMES,
];

/// Each table is what its sources make, byte for byte, and its sources
/// read.
fn check(tree: &Tree) -> Vec<Finding> {
    let finding = |path: &str, message: String| Finding {
        path: path.to_owned(),
        line: 0,
        column: 0,
        rule: ID,
        message,
    };
    let mut findings = Vec::new();
    for table in TABLES {
        // A tree that holds none of a table is the driver's to fail: a rule
        // that reads nothing is no pass.
        let mut places = table.sources.to_vec();
        places.push(table.path);
        if tree.under(&places).next().is_none() {
            continue;
        }
        let texts: Result<Vec<&str>, Finding> = table
            .sources
            .iter()
            .map(|&source| match tree.file(source).map(std::str::from_utf8) {
                Some(Ok(text)) => Ok(text),
                Some(Err(_)) => Err(finding(source, "the source is not UTF-8".to_owned())),
                None => Err(finding(
                    source,
                    format!("the source of {} is missing", table.path),
                )),
            })
            .collect();
        let texts = match texts {
            Ok(texts) => texts,
            Err(missing) => {
                findings.push(missing);
                continue;
            }
        };
        match (table.make)(&texts) {
            Err(error) => findings.push(finding(
                table.sources.first().copied().unwrap_or(table.path),
                error.to_string(),
            )),
            Ok(made) if tree.file(table.path) == Some(made.as_bytes()) => {}
            Ok(_) => findings.push(finding(
                table.path,
                "the table is not what its sources make: run cargo xtask format, and change \
                 the sources or the generator, never the table"
                    .to_owned(),
            )),
        }
    }
    findings
}

/// A small `rgb.txt`: a name of one word and its spelling of two.
const SMALL_RGB: &str =
    "255 250 250\t\tsnow\n248 248 255\t\tghost white\n248 248 255\t\tGhostWhite\n";

/// The names' table [`SMALL_RGB`] makes.
const SMALL_NAMES: &str = "// SPDX-License-Identifier: GPL-3.0-or-later\n\
     // @generated by `cargo xtask format` (atomos_conformance::terminal_tables)\n\
     // from X.Org's rgb.txt of rgb 1.1.1, data/x11/rgb.txt: never edited by\n\
     // hand.\n\
     \n\
     //! Follows `vte`: `src/color-names.hh`; generated anew from X.Org's\n\
     //! `rgb.txt` 1.1.1 by `atomos_conformance::terminal_tables`.\n\
     //!\n\
     //! The X11 colour names VTE knows (VTE's color-names.hh): each name of\n\
     //! X.Org's rgb.txt that is one word, in lower case, in the order of its\n\
     //! bytes, for a binary search.\n\
     \n\
     /// Every name, in lower case, and its red, green and blue, in the order of\n\
     /// the names' bytes.\n\
     pub(crate) static NAMES: [(&str, [u8; 3]); 2] = [\n\
     \x20   (\"ghostwhite\", [248, 248, 255]),\n\
     \x20   (\"snow\", [255, 250, 250]),\n\
     ];\n";

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "the terminal emulator's tables are what VTE's lists and X.Org's rgb.txt make of them, \
            byte for byte",
    verifies: &[],
    // Positive (decision 0279): each table is matched to what its generator
    // makes of the sources the tree holds.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Text,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a table edited by hand",
            files: &[(RGB, SMALL_RGB), (NAMES, "// Edited by hand.\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: NAMES,
                line: 0,
                says: "the table is not what its sources make",
            }]),
        },
        Breaker {
            name: "a source that does not read",
            files: &[(RGB, "255 250 256\t\tsnow\n"), (NAMES, SMALL_NAMES)],
            links: &[],
            expects: Cases::of(&[Expected {
                path: RGB,
                line: 0,
                says: "row 1: a component that is no number up to 255",
            }]),
        },
        Breaker {
            name: "a source of a table missing",
            files: &[(NAMES, SMALL_NAMES)],
            links: &[],
            expects: Cases::of(&[Expected {
                path: RGB,
                line: 0,
                says: "the source of crates/atomos-terminal-emulator/src/colour/names.rs is missing",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "the table its source makes",
        files: &[(RGB, SMALL_RGB), (NAMES, SMALL_NAMES)],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use super::{
        ADDED_MODES, ADDED_SEQUENCES, COMMANDS, Call, Error, Flags, Kind, MODES, MODES_TABLE, Mode,
        ModeKind, NAMES, RGB, SEQUENCES, SMALL_NAMES, SMALL_RGB, Sequence, TABLES, Value,
        added_modes, added_sequences, calls, check, colour_names, commands, expected, marked,
        mode_table, modes, parameter, sequences,
    };
    use crate::Tree;

    /// The text of the repository's file at `path`, one of the terminal
    /// emulator's: read beneath that crate, which the path names, so that a
    /// change to its files tests this crate too (roadmap M0.27).
    fn held(path: &str) -> String {
        let emulator =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../atomos-terminal-emulator");
        let within = path
            .strip_prefix("crates/atomos-terminal-emulator/")
            .expect("a file of the terminal emulator's");
        std::fs::read_to_string(emulator.join(within)).expect("the file is held")
    }

    /// Verifies: REQ-TERMINAL-5. Technique: exhaustive (every table and
    /// every entry of VTE's two lists). Oracle: reference (the tables the
    /// emulator holds; VTE 0.80.1's counts of its sequences and modes).
    #[test]
    fn every_table_the_emulator_holds_is_what_its_sources_make() {
        for table in TABLES {
            let texts: Vec<String> = table.sources.iter().map(|path| held(path)).collect();
            let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
            assert_eq!(
                (table.make)(&texts).as_deref(),
                Ok(held(table.path).as_str()),
                "{}",
                table.path
            );
        }
        let listed = sequences(&held(SEQUENCES)).expect("VTE's sequences read");
        let count = |kind: Kind| {
            listed
                .iter()
                .filter(|sequence| sequence.kind == kind)
                .count()
        };
        assert_eq!(listed.len(), 342);
        assert_eq!(
            [
                Kind::Command,
                Kind::Control,
                Kind::Escape,
                Kind::Csi,
                Kind::Dcs
            ]
            .map(count),
            [7, 52, 48, 209, 26]
        );
        assert_eq!(modes(&held(MODES)).map(|modes| modes.len()), Ok(167));
        assert!(held(RGB).is_ascii());
        assert_eq!(
            (TABLES[0].make)(&[]),
            Err(Error::Sources),
            "a table is handed its sources whole"
        );
        assert_eq!((TABLES[1].make)(&[]), Err(Error::Sources));
        assert_eq!((TABLES[2].make)(&[]), Err(Error::Sources));
    }

    /// Verifies: REQ-TERMINAL-5. Technique: syntax (each production of the
    /// subset: a call, positional and keyword arguments, a text in either
    /// quote with each escape, a decimal and a hexadecimal number, a name,
    /// alternatives of names, a tuple, a list, an empty one, a comment, a
    /// trailing comma). Oracle: specification (Python's reading of the
    /// same text).
    #[test]
    fn a_list_of_calls_reads_as_python_reads_it() {
        let text = "x = 1\nitems = [\n    # a comment\n    f('a\\'b', \"c\\\"\\\\\", 12, 0x1b,\n      \
                    k=Flags.A | Flags.B, t=(I.X,), l=['m'], e=()),\n    g(),\n]\nrest = {\n";
        assert_eq!(
            calls(text, "items"),
            Ok(vec![
                Call {
                    function: "f".to_owned(),
                    line: 4,
                    positional: vec![
                        Value::Text("a'b".to_owned()),
                        Value::Text("c\"\\".to_owned()),
                        Value::Number(12),
                        Value::Number(0x1b),
                    ],
                    keywords: vec![
                        (
                            "k".to_owned(),
                            Value::Names(vec!["Flags.A".to_owned(), "Flags.B".to_owned()])
                        ),
                        (
                            "t".to_owned(),
                            Value::Items(vec![Value::Names(vec!["I.X".to_owned()])])
                        ),
                        (
                            "l".to_owned(),
                            Value::Items(vec![Value::Text("m".to_owned())])
                        ),
                        ("e".to_owned(), Value::Items(Vec::new())),
                    ],
                },
                Call {
                    function: "g".to_owned(),
                    line: 6,
                    positional: Vec::new(),
                    keywords: Vec::new(),
                },
            ])
        );
        assert_eq!(calls("items = []\n", "items"), Ok(Vec::new()));
        assert_eq!(
            calls("items = [f()]", "items").map(|calls| calls.len()),
            Ok(1)
        );
    }

    /// Verifies: REQ-TERMINAL-5. Technique: syntax (each production
    /// mutated). Oracle: specification (the error names the line and what
    /// it found).
    #[test]
    fn what_the_subset_does_not_hold_is_refused_by_its_line() {
        assert_eq!(
            calls("other = [\n]\n  items = [\n]\n", "items"),
            Err(Error::Unlisted { list: "items" }),
            "a list that begins no line"
        );
        for (text, line, what) in [
            ("items = [\n f({})]", 2, "'{' begins no token of the subset"),
            (
                "items = [\n f('a\\n')]",
                2,
                "the escape \\Some('n') is none of the subset's",
            ),
            (
                "items = [\n f('a\\",
                2,
                "the escape \\None is none of the subset's",
            ),
            (
                "items = [\n f('a\n')]",
                2,
                "a text that does not end on its line",
            ),
            (
                "items = [\n f('a",
                2,
                "a text that does not end on its line",
            ),
            ("items = [\n f(0xz)]", 2, "0xz is no number"),
            ("items = [\n f(", 2, "the text ends inside the list"),
            ("items = [\n f", 2, "the text ends inside the list"),
            (
                "items = [\n 1]",
                2,
                "Number(1) where a call or `]` was looked for",
            ),
            ("items = [\n f[]", 2, "Mark('[') where `(` was looked for"),
            (
                "items = [\n f() g()]",
                2,
                "Name(\"g\") where `,` or `]` was looked for",
            ),
            (
                "items = [\n f(1 2)]",
                2,
                "Number(2) where `,` or `)` was looked for",
            ),
            (
                "items = [\n f(a | 1)]",
                2,
                "Number(1) where a name was looked for",
            ),
            (
                "items = [\n f((1 2))]",
                2,
                "Number(2) where `,` or `)` was looked for",
            ),
            (
                "items = [\n f(,)]",
                2,
                "Mark(',') where a value was looked for",
            ),
        ] {
            assert_eq!(
                calls(text, "items"),
                Err(Error::Unread {
                    line,
                    what: what.to_owned()
                }),
                "{text:?}"
            );
        }
        assert_eq!(
            Error::Unread {
                line: 3,
                what: "x".to_owned()
            }
            .to_string(),
            "line 3: x"
        );
    }

    /// Verifies: REQ-TERMINAL-5. Technique: partition (each type of
    /// sequence, each keyword and each value of a flag, a direction, a
    /// parameter character and an intermediate). Oracle: specification
    /// (VTE's parser-seq.py, its classes `Type`, `Flags`, `Direction`,
    /// `ParameterIntro` and `Intermediate`).
    #[test]
    fn each_entry_of_the_list_of_sequences_reads_as_its_sequence() {
        let text = "sequences = [\n\
            seq_COMMAND('ACS', source=Source.ECMA35, comment='a'),\n\
            seq_CONTROL('NUL', 0x00, flags=Flags.NOP, comment='b'),\n\
            seq_ESCAPE('DECALN', '8', intermediates=(Intermediate.HASH,), comment='c'),\n\
            seq_CSI('DECSET', 'h', pintro=(ParameterIntro.WHAT,), flags=Flags.NOP_TTH | \
            Flags.HANDLER_RV, direction=Direction.BIDI, comment='d'),\n\
            seq_DCS('X', 'q', intermediates=(Intermediate.SPACE, Intermediate.SLASH), \
            flags=Flags.UNRIPE | Flags.NOP_HTT, direction=Direction.TTH, pintro=(), comment='e'),\n\
            seq_SCI('Y', 'Z', direction=Direction.HTT, comment='f'),\n\
            seq_OSC('O', 'o', comment='g'), seq_APC('A', 'a', comment='h'),\n\
            seq_PM('P', 'p', comment='i'), seq_SOS('S', 's', comment='j'),\n]\n";
        let read = sequences(text).expect("it reads");
        let sequence = |kind,
                        name: &str,
                        terminator,
                        parameter,
                        intermediates: &[char],
                        flags,
                        to_terminal,
                        comment: &str| Sequence {
            kind,
            name: name.to_owned(),
            terminator,
            parameter,
            intermediates: intermediates.to_vec(),
            flags,
            to_terminal,
            comment: comment.to_owned(),
        };
        let nop = Some(Flags {
            nop: true,
            unripe: false,
        });
        assert_eq!(
            read,
            [
                sequence(Kind::Command, "ACS", None, None, &[], None, true, "a"),
                sequence(Kind::Control, "NUL", Some(0), None, &[], nop, true, "b"),
                sequence(
                    Kind::Escape,
                    "DECALN",
                    Some(0x38),
                    None,
                    &['#'],
                    None,
                    true,
                    "c"
                ),
                sequence(
                    Kind::Csi,
                    "DECSET",
                    Some(0x68),
                    Some('?'),
                    &[],
                    nop,
                    true,
                    "d"
                ),
                sequence(
                    Kind::Dcs,
                    "X",
                    Some(0x71),
                    None,
                    &[' ', '/'],
                    Some(Flags {
                        nop: true,
                        unripe: true
                    }),
                    false,
                    "e"
                ),
                sequence(Kind::Sci, "Y", Some(0x5a), None, &[], None, true, "f"),
                sequence(Kind::Osc, "O", Some(0x6f), None, &[], None, true, "g"),
                sequence(Kind::Apc, "A", Some(0x61), None, &[], None, true, "h"),
                sequence(Kind::Pm, "P", Some(0x70), None, &[], None, true, "i"),
                sequence(Kind::Sos, "S", Some(0x73), None, &[], None, true, "j"),
            ]
        );
        for (name, character) in [("LT", '<'), ("EQUAL", '='), ("GT", '>'), ("WHAT", '?')] {
            assert_eq!(parameter(name), Some(character), "{name}");
        }
        assert_eq!(parameter("NONE"), None);
    }

    /// Verifies: REQ-TERMINAL-5. Technique: syntax (each argument of an
    /// entry missing, unknown or of the wrong kind). Oracle: specification
    /// (the error names the entry's line).
    #[test]
    fn an_entry_of_the_list_of_sequences_that_does_not_read_is_refused_by_its_line() {
        for (entry, what) in [
            ("other('A', comment='x')", "no call of a seq_<TYPE>"),
            ("seq_OTHER('A', comment='x')", "no call of a seq_<TYPE>"),
            (
                "seq_COMMAND('A', 'B', comment='x')",
                "not a name and the final character its type takes",
            ),
            (
                "seq_CONTROL('A', 'B', comment='x')",
                "not a name and the final character its type takes",
            ),
            (
                "seq_CSI('A', 1, comment='x')",
                "not a name and the final character its type takes",
            ),
            ("seq_CSI('A', '', comment='x')", "an empty final character"),
            (
                "seq_CSI('A', 'a', pintro=(ParameterIntro.NONE,), comment='x')",
                "an unknown parameter character",
            ),
            (
                "seq_CSI('A', 'a', pintro=(1,), comment='x')",
                "an unknown parameter character",
            ),
            (
                "seq_CSI('A', 'a', pintro=(ParameterIntro.LT, ParameterIntro.GT), comment='x')",
                "more than one parameter character",
            ),
            (
                "seq_CSI('A', 'a', intermediates=(1,), comment='x')",
                "an intermediate that is no name",
            ),
            (
                "seq_CSI('A', 'a', intermediates=(Intermediate.NONE,), comment='x')",
                "an unknown intermediate",
            ),
            (
                "seq_CSI('A', 'a', flags=Flags.OTHER, comment='x')",
                "an unknown flag",
            ),
            (
                "seq_CSI('A', 'a', flags=Other.NOP, comment='x')",
                "an unknown flag",
            ),
            (
                "seq_CSI('A', 'a', direction=Direction.OTHER, comment='x')",
                "an unknown direction",
            ),
            (
                "seq_CSI('A', 'a', direction=Other.HTT, comment='x')",
                "an unknown direction",
            ),
            (
                "seq_CSI('A', 'a', direction=Direction.HTT | Direction.TTH, comment='x')",
                "an unknown direction",
            ),
            (
                "seq_CSI('A', 'a', comment=1)",
                "the keyword comment is unknown or given a value of the wrong kind",
            ),
            (
                "seq_CSI('A', 'a', colour='x', comment='x')",
                "the keyword colour is unknown or given a value of the wrong kind",
            ),
            ("seq_CSI('A', 'a')", "no comment"),
        ] {
            assert_eq!(
                sequences(&format!("sequences = [\n\n{entry}]")),
                Err(Error::Entry {
                    line: 3,
                    what: what.to_owned()
                }),
                "{entry}"
            );
        }
    }

    /// Verifies: REQ-TERMINAL-5. Technique: partition (each field's
    /// values), syntax (each field mutated). Oracle: specification (the
    /// added table's columns as `added_sequences` documents them).
    #[test]
    fn a_row_of_the_added_sequences_reads_as_its_sequence_or_is_refused_by_its_number() {
        let read = added_sequences(
            "# kind\tname\nCSI\tK\t75\t>\tSPACE MINUS\tnop,unripe,returns\tboth\tkitty\tpush flags\n\
             command\tC\t-\t-\t-\t-\tto-host\tvte\tc\ndcs\tD\t71\t<\t-\tnop-host,nop-terminal\tto-terminal\tvte\td\n",
        );
        assert_eq!(
            read.as_ref().map(Vec::len),
            Ok(3),
            "a comment line is no row"
        );
        let read = read.expect("it reads");
        assert_eq!(
            read.first(),
            Some(&Sequence {
                kind: Kind::Csi,
                name: "K".to_owned(),
                terminator: Some(0x75),
                parameter: Some('>'),
                intermediates: vec![' ', '-'],
                flags: Some(Flags {
                    nop: true,
                    unripe: true
                }),
                to_terminal: true,
                comment: "push flags".to_owned(),
            })
        );
        assert_eq!(
            read.get(1).map(|row| (row.terminator, row.to_terminal)),
            Some((None, false))
        );
        assert_eq!(
            read.get(2).and_then(|row| row.flags),
            Some(Flags {
                nop: true,
                unripe: false
            })
        );
        for (row, what) in [
            (
                "csi\tK\t75",
                "has no column `parameter`: write it, a tab before it",
            ),
            (
                "csi\tK\t75\t-\t-\t-\tboth\tkitty\t",
                "has the column `comment` empty: every row writes every column",
            ),
            ("other\tK\t75\t-\t-\t-\tboth\tkitty\tc", "an unknown kind"),
            (
                "csi\tK\t-\t-\t-\t-\tboth\tkitty\tc",
                "a final character that is no hexadecimal number",
            ),
            (
                "command\tK\t75\t-\t-\t-\tboth\tkitty\tc",
                "a final character a command has, or one missing",
            ),
            (
                "csi\tK\t75\t!\t-\t-\tboth\tkitty\tc",
                "an unknown parameter character",
            ),
            (
                "csi\tK\t75\t-\tNONE\t-\tboth\tkitty\tc",
                "an unknown intermediate",
            ),
            ("csi\tK\t75\t-\t-\tlater\tboth\tkitty\tc", "an unknown flag"),
            (
                "csi\tK\t75\t-\t-\t-\tsideways\tkitty\tc",
                "an unknown direction",
            ),
        ] {
            assert_eq!(
                added_sequences(&format!("# a comment\n{row}\n")),
                Err(Error::Row {
                    row: 2,
                    what: what.to_owned()
                }),
                "{row}"
            );
        }
    }

    /// Verifies: REQ-TERMINAL-5. Technique: decision-table (one sequence
    /// to a function; two joined, one of them a no-op; a function on two
    /// sequences; a sequence the host never sends; each type's lookup; a
    /// DCS unripe; an added sequence). Oracle: specification (VTE's
    /// parser-seq.py, `get_commands` and `get_seqs`).
    #[test]
    fn the_commands_join_two_functions_of_one_sequence_and_keep_vte_s_no_ops() {
        let listed = "sequences = [\n\
            seq_CONTROL('NUL', 0x00, flags=Flags.NOP, comment='nul'),\n\
            seq_CONTROL('ST', 0x9c, comment='string terminator'),\n\
            seq_ESCAPE('ST', '\\\\', comment='string terminator'),\n\
            seq_ESCAPE('DECALN', '8', intermediates=(Intermediate.HASH,), comment='alignment'),\n\
            seq_CSI('DECSSL', 'p', flags=Flags.NOP, comment='select setup language'),\n\
            seq_CSI('DECARR', 'p', intermediates=(Intermediate.MINUS,), flags=Flags.NOP, comment='auto repeat rate'),\n\
            seq_CSI('DECSLPP', 't', flags=Flags.NOP, comment='set lines per page'),\n\
            seq_CSI('XTERM_WM', 't', comment='window management'),\n\
            seq_CSI('DECRPM', 'y', pintro=(ParameterIntro.WHAT,), direction=Direction.TTH, comment='report mode'),\n\
            seq_DCS('DECSIXEL', 'q', flags=Flags.UNRIPE, comment='sixel'),\n\
            seq_DCS('DECRQSS', 'q', intermediates=(Intermediate.CASH,), comment='request'),\n\
            seq_SCI('ZZ', \"'\", comment='quote'),\n\
            seq_COMMAND('OSC', comment='operating system command'),\n]\n";
        let added = "csi\tKITTY_QUERY\t75\t?\t-\t-\tto-terminal\tkitty\tquery\n";
        let made = commands(listed, added).expect("it makes the table");
        for wanted in [
            "    /// `DECSLPP_OR_XTERM_WM`: set lines per page or window management.\n    DecslppOrXtermWm,\n",
            "    /// `NONE`: no function known.\n    None,\n    /// `GRAPHIC`: a graphic character.\n    Graphic,\n",
            "    pub const ALL: [Self; 15] = [\n",
            "            Self::KittyQuery => (\"KITTY_QUERY\", false),\n",
            "            Self::Decarr => (\"DECARR\", true),\n",
            "            Self::Decslpp => (\"DECSLPP\", true),\n",
            "            Self::DecslppOrXtermWm => (\"DECSLPP_OR_XTERM_WM\", false),\n",
            "            Self::Decssl => (\"DECSSL\", true),\n",
            "            Self::Nul => (\"NUL\", true),\n",
            "            Self::St => (\"ST\", false),\n",
            "        '\\u{0}' => Command::Nul,\n        '\\u{9c}' => Command::St,\n        _ => Command::None,\n",
            "        ('\\\\', 0) => Command::St,\n        ('8', 4) => Command::Decaln,\n",
            "        ('p', 0) => Command::Decssl,\n        ('p', 112) => Command::Decarr,\n        ('t', 0) => Command::DecslppOrXtermWm,\n        ('u', 1) => Command::KittyQuery,\n        _ => Command::None,\n",
            "        ('q', 0) => (Command::Decsixel, true),\n        ('q', 40) => (Command::Decrqss, false),\n        _ => (Command::None, false),\n",
            "        '\\'' => Command::Zz,\n",
        ] {
            assert!(made.contains(wanted), "{wanted}\n{made}");
        }
        assert!(!made.contains("Decrpm"), "the host never sends a report");
        assert!(!made.contains("('y', 1)"), "nor is it looked up");
        assert_eq!(
            commands(
                "sequences = [seq_CONTROL('A', 0x01, comment='x'), seq_ESCAPE('A', 'a', comment='y')]",
                ""
            ),
            Err(Error::Inconsistent {
                name: "A".to_owned()
            })
        );
        assert_eq!(
            commands(
                "sequences = [seq_CONTROL('A_B', 0x01, comment='x'), seq_CONTROL('a_b', 0x02, comment='y')]",
                ""
            ),
            Err(Error::Doubled {
                name: "AB".to_owned()
            })
        );
        assert!(commands("sequences = [", "").is_err());
        assert!(commands("sequences = []", "x").is_err());
    }

    /// Verifies: REQ-TERMINAL-5. Technique: boundary (a body of a hundred
    /// lines and of one more; arms of one value or of each its own; a
    /// `match` of the `_` alone) and partition (words clippy reads as code
    /// and words it does not). Oracle: specification (clippy's
    /// `too_many_lines` over a body's lines within its braces,
    /// `match_same_arms`, `match_single_binding`, and `doc_markdown`'s
    /// words of two capitals and a small letter, or of an underscore).
    #[test]
    fn a_table_s_shape_is_expected_of_clippy_and_its_comments_marked_as_code() {
        let arms = |count: usize, same: bool| -> Vec<(String, String)> {
            (0..count)
                .map(|at| {
                    let value = if same { 0 } else { at };
                    (at.to_string(), value.to_string())
                })
                .collect()
        };
        let long = "#[expect(clippy::too_many_lines, reason = \"one arm a row of VTE's table\")]\n";
        let same =
            "#[expect(clippy::match_same_arms, reason = \"one arm a row of VTE's table\")]\n";
        assert_eq!(expected("", &arms(97, false), true), "");
        assert_eq!(expected("", &arms(98, false), true), long);
        assert_eq!(expected("", &arms(98, false), false), "");
        assert_eq!(expected("", &arms(2, true), true), same);
        assert_eq!(
            expected("    ", &arms(99, true), false),
            format!("    {long}    {same}")
        );
        assert_eq!(
            expected("", &[], true),
            "#[expect(clippy::match_single_binding, reason = \"VTE lists none yet\")]\n"
        );
        assert_eq!(expected("", &[], false), "");
        for (comment, written) in [
            ("ReGIS graphics", "`ReGIS` graphics"),
            ("(RLogin) music", "(`RLogin`) music"),
            (
                "set DECterms, VTs and XTerms",
                "set `DECterms`, VTs and `XTerms`",
            ),
            ("a FOO_BAR, or _", "a `FOO_BAR`, or `_`"),
            ("the `ReGIS` set  twice", "the `ReGIS` set  twice"),
            ("xTerm DEC Dec 2x3 R2d", "xTerm DEC Dec 2x3 R2d"),
            ("RLogin's macro", "RLogin's macro"),
        ] {
            assert_eq!(marked(comment), written, "{comment}");
        }
    }

    /// Verifies: REQ-TERMINAL-5. Technique: partition (each type of mode,
    /// each keyword, a mode kept and one fixed set or reset, an added row
    /// in place of VTE's and one beside them, a set's modes on one line
    /// and on many). Oracle: specification (VTE's modes.py, `write_modes`).
    #[test]
    fn the_modes_keep_the_writable_ones_and_fix_the_rest() {
        let listed = "modes = [\n\
            mode_ECMA('IRM', 4, default=False, flags=Flags.WRITABLE),\n\
            mode_ECMA('GATM', 1, default=True, source=Source.ECMA48),\n\
            mode_WHAT('DECCKM', 1, default=False, flags=Flags.WRITABLE, alias=['X'], preserve_decstr=True),\n\
            mode_WHAT('SYNC', 2026, default=False, comment='c'),\n\
            mode_WHAT('OFF', 3, default=False, flags=Flags.NONE),\n\
            mode_GT('HP', 1, default=False),\n]\n";
        let added = "dec\t2026\tSYNCHRONISED_OUTPUT\treset\twritable\t-\tcontour\t-\n\
                     gt\t2\tHP_TWO\tset\t-\tpreserved\thp\tY,Z\n";
        let made = mode_table(listed, added).expect("it makes the table");
        for wanted in [
            "pub enum EcmaMode {\n    /// `IRM`, mode 4.\n    Irm,\n}\n",
            "    pub const ALL: [Self; 1] = [Self::Irm];\n",
            "    match number {\n        1 => Lookup::AlwaysSet,\n        4 => Lookup::Kept(EcmaMode::Irm),\n        _ => Lookup::Unknown,\n",
            "        1 => Lookup::Kept(PrivateMode::Decckm),\n        3 => Lookup::AlwaysReset,\n        2026 => Lookup::Kept(PrivateMode::SynchronisedOutput),\n",
            "            Self::SynchronisedOutput => 1,\n",
            "            Self::SynchronisedOutput => 2026,\n",
            "            Self::SynchronisedOutput => \"SYNCHRONISED_OUTPUT\",\n",
        ] {
            assert!(made.contains(wanted), "{wanted}\n{made}");
        }
        assert!(!made.contains("Hp"), "VTE writes no table of CSI > Pm h");
        let many = (1..=8)
            .map(|number| {
                format!(
                    "mode_ECMA('LONG_NAME_{number}', {number}, default=False, flags=Flags.WRITABLE)"
                )
            })
            .collect::<Vec<String>>()
            .join(", ");
        let made = mode_table(&format!("modes = [{many}]"), "").expect("it makes the table");
        assert!(
            made.contains("    pub const ALL: [Self; 8] = [\n        Self::LongName1,\n"),
            "{made}"
        );
        assert_eq!(
            mode_table(
                "modes = [mode_WHAT('A_B', 1, default=False, flags=Flags.WRITABLE), mode_WHAT('a_b', 2, default=False, flags=Flags.WRITABLE)]",
                ""
            ),
            Err(Error::Doubled {
                name: "AB".to_owned()
            })
        );
        assert!(mode_table("modes = [", "").is_err());
        assert!(mode_table("modes = []", "x").is_err());
        assert_eq!(
            added_modes("ecma\t5\tX\tset\t-\t-\tvte\t-\n"),
            Ok(vec![Mode {
                kind: ModeKind::Ecma,
                number: 5,
                name: "X".to_owned(),
                set: true,
                writable: false,
            }])
        );
    }

    /// Verifies: REQ-TERMINAL-5. Technique: syntax (each argument of an
    /// entry, and each field of an added row, missing, unknown or of the
    /// wrong kind). Oracle: specification (the error names the line or
    /// the row).
    #[test]
    fn a_mode_that_does_not_read_is_refused_by_its_line_or_row() {
        for (entry, what) in [
            (
                "mode_OTHER('A', 1, default=False)",
                "no call of a mode_<TYPE>",
            ),
            ("mode_ECMA('A', default=False)", "not a name and a number"),
            (
                "mode_ECMA('A', 1, default=Maybe)",
                "a default that is neither True nor False",
            ),
            (
                "mode_ECMA('A', 1, default=False, flags=Flags.OTHER)",
                "an unknown flag",
            ),
            (
                "mode_ECMA('A', 1, default=False, colour=1)",
                "the keyword colour is unknown or given a value of the wrong kind",
            ),
            ("mode_ECMA('A', 1)", "no default"),
        ] {
            assert_eq!(
                modes(&format!("modes = [\n{entry}]")),
                Err(Error::Entry {
                    line: 2,
                    what: what.to_owned()
                }),
                "{entry}"
            );
        }
        for (row, what) in [
            ("ecma\t1", "has no column `name`: write it, a tab before it"),
            ("other\t1\tA\tset\t-\t-\tvte\t-", "an unknown kind"),
            (
                "ecma\tone\tA\tset\t-\t-\tvte\t-",
                "a number that does not read",
            ),
            (
                "ecma\t1\tA\tmaybe\t-\t-\tvte\t-",
                "a default that is neither set nor reset",
            ),
            (
                "ecma\t1\tA\tset\tfixed\t-\tvte\t-",
                "neither writable nor -",
            ),
        ] {
            assert_eq!(
                added_modes(row),
                Err(Error::Row {
                    row: 1,
                    what: what.to_owned()
                }),
                "{row}"
            );
        }
    }

    /// Verifies: REQ-TERMINAL-5. Technique: partition (a name of one word,
    /// of two, a line of no colour), boundary (255 and 256). Oracle:
    /// reference (VTE's color-names.hh, made from rgb.txt by `showrgb |
    /// sort -k4` and an awk program that skips names of more words and
    /// writes the rest in lower case).
    #[test]
    fn the_colour_names_are_the_names_of_one_word_in_lower_case_in_byte_order() {
        assert_eq!(colour_names(SMALL_RGB).as_deref(), Ok(SMALL_NAMES));
        let made =
            colour_names("! a comment\n0 0 0\t\tZebra\n1 2 3\t\tapple\n255 255 255\t\tMid\n")
                .expect("it makes the table");
        assert!(
            made.contains("    (\"apple\", [1, 2, 3]),\n    (\"mid\", [255, 255, 255]),\n    (\"zebra\", [0, 0, 0]),\n"),
            "{made}"
        );
        assert_eq!(
            colour_names("1 2 3\t\tok\n256 0 0\t\twrong\n"),
            Err(Error::Row {
                row: 2,
                what: "a component that is no number up to 255".to_owned()
            })
        );
        assert_eq!(
            colour_names("1 2 3\t\tgr\u{fc}n\n"),
            Err(Error::Row {
                row: 1,
                what: "a name that is not ASCII".to_owned()
            })
        );
    }

    /// Verifies: REQ-TERMINAL-5. Technique: error guessing (a source that
    /// is no UTF-8, which no breaker's text can hold; a source that does
    /// not read; a table of other sources). Oracle: specification (the
    /// finding names the file).
    #[test]
    fn a_source_that_is_no_text_or_does_not_read_is_found_at_its_path() {
        let mut tree = Tree::new();
        tree.insert(RGB, SMALL_RGB);
        tree.insert(NAMES, SMALL_NAMES);
        assert!(check(&tree).is_empty(), "the small names pass");
        tree.insert(RGB, &b"255 250 250\t\tsn\xffow\n"[..]);
        let found = |tree: &Tree| -> Vec<(String, String)> {
            check(tree)
                .into_iter()
                .map(|finding| (finding.path, finding.message))
                .collect()
        };
        assert_eq!(
            found(&tree),
            [(RGB.to_owned(), "the source is not UTF-8".to_owned())]
        );
        let mut tree = Tree::new();
        tree.insert(NAMES, SMALL_NAMES);
        assert_eq!(
            found(&tree),
            [(RGB.to_owned(), format!("the source of {NAMES} is missing"))]
        );
        let mut tree = Tree::new();
        tree.insert(SEQUENCES, "sequences = [");
        tree.insert(ADDED_SEQUENCES, "");
        tree.insert(COMMANDS, "");
        tree.insert(MODES, "modes = []");
        tree.insert(ADDED_MODES, "");
        tree.insert(MODES_TABLE, "// another table\n");
        assert_eq!(
            found(&tree),
            [
                (
                    SEQUENCES.to_owned(),
                    "line 1: the text ends inside the list".to_owned()
                ),
                (
                    MODES_TABLE.to_owned(),
                    "the table is not what its sources make: run cargo xtask format, and \
                     change the sources or the generator, never the table"
                        .to_owned()
                ),
            ]
        );
    }
}
