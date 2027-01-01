// SPDX-License-Identifier: Apache-2.0

//! The text of a schema read into its rules: CDDL's syntax (RFC 8610
//! section 3 and appendix B), the part of it [`crate`]'s page names, each
//! refusal at its line and column.
//!
//! The reader is a scanner of tokens and a descent over them, one function
//! a production of appendix B's grammar. Comments (`;` to the line's end)
//! directly above a rule or a member, with no blank line between, are kept
//! as its documentation; every other comment is passed over. What the
//! grammar has and this reader does not take -- maps, generics, sockets,
//! group choices, `/=` and `//=`, a control operator other than `.size`
//! and `.le`, floating-point and hexadecimal literals, byte-string
//! literals -- is refused where it stands, by name.

use atomos_text_location::{Lines, Location};

/// The most bytes a schema may be: the browser's protocol is about thirty
/// kilobytes, and a reader of a text a person writes needs no more than a
/// thousand times what one holds.
pub const MOST_TEXT: usize = 1 << 20;

/// The most a schema's types may nest in one another, the outermost
/// counted: each level is one frame of the descent.
pub const MOST_NESTING: usize = 32;

atomos_error::error! {
    /// Why a schema was refused: what, and where.
    #[error("{what} at {at}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Refused {
        /// Where, in the schema's text.
        pub at: Location,
        /// What.
        pub what: Fault,
    }
}

atomos_error::error! {
    /// What is wrong with a schema.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Fault {
        /// The text is longer than [`MOST_TEXT`].
        #[error("a schema longer than {MOST_TEXT} bytes")]
        TooLong,
        /// A character no token begins with.
        #[error("the character {0:?}, which begins no token of CDDL")]
        Character(char),
        /// A character a comment may not hold: one that is no printable ASCII
        /// nor a tab, a carriage return before the line's end, or a backslash.
        #[error("the character {0:?} in a comment, which holds printable ASCII without a backslash")]
        Commented(char),
        /// A text literal with no closing quotation mark on its line.
        #[error("a text literal not closed on its line")]
        OpenText,
        /// A text literal with an escape, which no literal of a schema here
        /// needs.
        #[error("an escape in a text literal, which this reader does not take")]
        Escape,
        /// A number past what a 64-bit integer holds, or one written in a form
        /// this reader does not take (a fraction, an exponent, a base).
        #[error("the number {0}, which is no integer of 64 bits in decimal")]
        Number(String),
        /// Something else where the grammar wants a token.
        #[error("{found}, where {wanted} belongs")]
        Unexpected {
            /// What the grammar wants there.
            wanted: &'static str,
            /// What stands there.
            found: String,
        },
        /// A construct of CDDL this reader does not take, by its name.
        #[error("{0}, which this reader does not take (see atomos-cddl's page)")]
        Unsupported(&'static str),
        /// Types nested deeper than [`MOST_NESTING`].
        #[error("types nested deeper than {MOST_NESTING}")]
        TooDeep,
        /// A range whose low end is above its high one.
        #[error("a range from {low} down to {high}")]
        EmptyRange {
            /// Its low end.
            low: i128,
            /// Its high end.
            high: i128,
        },
    }
}

/// A schema's rules, in the order the text has them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schema {
    /// The rules.
    pub rules: Vec<Rule>,
}

/// One rule: `name = type`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// Its name.
    pub name: String,
    /// Where its name stands.
    pub at: Location,
    /// The comment lines directly above it, without their `;`.
    pub documentation: Vec<String>,
    /// Its type.
    pub definition: Type,
}

/// A type as the text writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Type {
    /// A rule's name, or a type of the standard prelude (RFC 8610
    /// appendix D): `uint`, `int`, `bool`, `tstr`, `bstr`, `null`.
    Name {
        /// The name.
        name: String,
        /// Where it stands.
        at: Location,
    },
    /// An integer literal: the one value.
    Integer(i128),
    /// The integers from `low` to `high`, both included (`low..high`).
    Range {
        /// The lowest.
        low: i128,
        /// The highest.
        high: i128,
    },
    /// A type with a control operator (RFC 8610 section 3.8).
    Controlled {
        /// The type controlled.
        target: Box<Self>,
        /// The operator.
        control: Control,
        /// Its argument.
        argument: Box<Self>,
        /// Where the operator stands.
        at: Location,
    },
    /// An array of members (`[ ... ]`).
    Array {
        /// Its members, in order.
        members: Vec<Member>,
        /// Where it opens.
        at: Location,
    },
    /// A choice of named integer values, `&( name: value, ... )` (RFC 8610
    /// section 2.2.2.2).
    Enumeration {
        /// Each value's name, documentation and value.
        values: Vec<Named>,
        /// Where it opens.
        at: Location,
    },
    /// A choice of types, `a / b` (RFC 8610 section 2.2.2).
    Choice(Vec<Self>),
}

/// A control operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    /// `.size`: a string's length in bytes (RFC 8610 section 3.8.1).
    Size,
    /// `.le`: an integer at most the argument (section 3.8.6).
    AtMost,
}

/// A member of an array.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// How often it stands.
    pub occurrence: Occurrence,
    /// Its name, where the text gives one (`name: type`).
    pub name: Option<String>,
    /// The comment lines directly above it.
    pub documentation: Vec<String>,
    /// Its type.
    pub definition: Type,
    /// Where it begins.
    pub at: Location,
}

/// How often a member stands (RFC 8610 section 3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Occurrence {
    /// Once.
    Once,
    /// From `least` to `most` times, `least*most`; none for `most` where
    /// the text gives no upper bound (`*`, `+`, `n*`), which the model
    /// refuses.
    Repeated {
        /// The fewest.
        least: u64,
        /// The most.
        most: Option<u64>,
    },
    /// `?`: none or once.
    Optional,
}

/// A named value of an enumeration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    /// The name.
    pub name: String,
    /// The comment lines directly above it.
    pub documentation: Vec<String>,
    /// The value.
    pub value: i128,
    /// Where its name stands.
    pub at: Location,
}

/// A token of the text.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    /// A name (RFC 8610's `id`).
    Name(String),
    /// An integer literal.
    Integer(i128),
    /// A text literal.
    Text(String),
    /// A control operator's name, without its dot.
    Control(String),
    /// Punctuation: one of `= / ( ) [ ] { } < > , : ? * + & ~ ^ #`, or `..`,
    /// `...`, `=>`, `//`, `/=`, `//=`.
    Punctuation(&'static str),
    /// The text's end.
    End,
}

impl Token {
    /// The token as a refusal says it.
    fn said(&self) -> String {
        match self {
            Self::Name(name) => format!("the name {name}"),
            Self::Integer(value) => format!("the integer {value}"),
            Self::Text(text) => format!("the text {text:?}"),
            Self::Control(name) => format!("the control .{name}"),
            Self::Punctuation(mark) => format!("{mark:?}"),
            Self::End => "the end of the schema".to_owned(),
        }
    }
}

/// A token, where it stands, and the comment lines directly above it.
#[derive(Debug, Clone)]
struct Scanned {
    /// The token.
    token: Token,
    /// Where it begins, in bytes.
    offset: usize,
    /// The comment lines directly above it, a blank line ending them.
    documentation: Vec<String>,
}

/// `text` read as a schema.
///
/// # Errors
///
/// A text longer than [`MOST_TEXT`], or one that is no schema of the CDDL
/// this reader takes: the fault and its place.
pub fn read(text: &str) -> Result<Schema, Refused> {
    let lines = Lines::of(text);
    let place = |offset: usize| lines.location(offset);
    if text.len() > MOST_TEXT {
        return Err(Refused {
            at: place(MOST_TEXT),
            what: Fault::TooLong,
        });
    }
    let tokens = scanned(text).map_err(|(offset, what)| Refused {
        at: place(offset),
        what,
    })?;
    let mut parser = Parser {
        tokens,
        next: 0,
        depth: 0,
    };
    let mut schema = parser.schema().map_err(|(offset, what)| Refused {
        at: place(offset),
        what,
    })?;
    placed(&mut schema, &lines);
    Ok(schema)
}

/// A refusal at a byte, before its place is known as a line and a column.
type AtByte = (usize, Fault);

/// The tokens of `text`, the last [`Token::End`].
fn scanned(text: &str) -> Result<Vec<Scanned>, AtByte> {
    let mut tokens = Vec::new();
    let mut documentation = Vec::new();
    let mut at = 0;
    // Whether the line just ended held nothing but white space: a blank
    // line ends the comment above a token.
    let mut blank = true;
    while let Some(first) = text[at..].chars().next() {
        match first {
            '\n' => {
                if blank {
                    documentation.clear();
                }
                blank = true;
                at += 1;
            }
            ' ' | '\t' | '\r' => at += 1,
            ';' => {
                let end = text[at..].find('\n').map_or(text.len(), |line| at + line);
                // A comment is documentation each language's code carries:
                // printable ASCII and tabs, and no backslash, which at the
                // end of a line of C++ would continue its comment onto the
                // code below.
                if let Some((offset, character)) =
                    text[at..end].char_indices().find(|(offset, character)| {
                        !(is_commented(*character)
                            || (*character == '\r' && at + offset + 1 == end))
                    })
                {
                    return Err((at + offset, Fault::Commented(character)));
                }
                documentation.push(text[at + 1..end].trim().to_owned());
                blank = false;
                at = end;
            }
            _ => {
                blank = false;
                let (token, length) = token_at(text, at, first)?;
                tokens.push(Scanned {
                    token,
                    offset: at,
                    documentation: std::mem::take(&mut documentation),
                });
                at += length;
            }
        }
    }
    tokens.push(Scanned {
        token: Token::End,
        offset: text.len(),
        documentation: Vec::new(),
    });
    Ok(tokens)
}

/// Whether a comment may hold `character`.
fn is_commented(character: char) -> bool {
    (character == '\t' || character == ' ' || character.is_ascii_graphic()) && character != '\\'
}

/// The punctuation of CDDL, the longest first, so that `//=` is read
/// before `//` and `/`.
const PUNCTUATION: [&str; 25] = [
    "//=", "...", "//", "/=", "..", "=>", "=", "/", "(", ")", "[", "]", "{", "}", "<", ">", ",",
    ":", "?", "*", "+", "&", "~", "^", "#",
];

/// The token that begins at `at` in `text` with the character `first`,
/// and its length in bytes.
fn token_at(text: &str, at: usize, first: char) -> Result<(Token, usize), AtByte> {
    let rest = &text[at..];
    if first.is_ascii_alphabetic() || first == '_' || first == '@' || first == '$' {
        let length = name_length(rest);
        return Ok((Token::Name(rest[..length].to_owned()), length));
    }
    if first.is_ascii_digit()
        || (first == '-' && rest[1..].starts_with(|c: char| c.is_ascii_digit()))
    {
        return integer_at(rest, at);
    }
    if first == '"' {
        return text_at(rest, at);
    }
    if first == '.' && rest[1..].starts_with(|c: char| c.is_ascii_alphabetic()) {
        let length = 1 + name_length(&rest[1..]);
        return Ok((Token::Control(rest[1..length].to_owned()), length));
    }
    for mark in PUNCTUATION {
        if rest.starts_with(mark) {
            return Ok((Token::Punctuation(mark), mark.len()));
        }
    }
    Err((at, Fault::Character(first)))
}

/// The length of the name `text` begins with (RFC 8610's `id`: letters,
/// digits, `_`, `@`, `$`, and `-` or `.` between them).
fn name_length(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut length = 0;
    while length < bytes.len() {
        let byte = bytes[length];
        let inner = matches!(byte, b'-' | b'.')
            && bytes
                .get(length + 1)
                .is_some_and(|next| next.is_ascii_alphanumeric() || *next == b'_');
        if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'@' | b'$') || inner {
            length += 1;
        } else {
            break;
        }
    }
    length
}

/// The integer `text` begins with, in decimal, and its length.
fn integer_at(text: &str, at: usize) -> Result<(Token, usize), AtByte> {
    let digits = usize::from(text.starts_with('-'));
    let length = digits
        + text[digits..]
            .bytes()
            .take_while(u8::is_ascii_digit)
            .count();
    let next = text[length..].chars().next();
    let written = &text[..length];
    // `0x`, `0b`, a fraction (but never a range's `..`) or an exponent.
    let other_form = next.is_some_and(|next| {
        next.is_ascii_alphanumeric() || (next == '.' && !text[length..].starts_with(".."))
    });
    let value = written.parse::<i128>().ok().filter(|value| {
        !other_form && (i128::from(i64::MIN)..=i128::from(u64::MAX)).contains(value)
    });
    if let Some(value) = value {
        return Ok((Token::Integer(value), length));
    }
    let shown = text[length..]
        .find(|c: char| c.is_whitespace() || matches!(c, ',' | ')' | ']'))
        .map_or(text, |end| &text[..length + end]);
    Err((at, Fault::Number(shown.to_owned())))
}

/// The text literal `text` begins with, and its length.
fn text_at(text: &str, at: usize) -> Result<(Token, usize), AtByte> {
    let inner = &text[1..];
    for (index, character) in inner.char_indices() {
        match character {
            '"' => return Ok((Token::Text(inner[..index].to_owned()), index + 2)),
            '\\' => return Err((at + 1 + index, Fault::Escape)),
            '\n' => break,
            _ => {}
        }
    }
    Err((at, Fault::OpenText))
}

/// The descent over the tokens.
#[derive(Debug)]
struct Parser {
    /// The tokens, the last [`Token::End`].
    tokens: Vec<Scanned>,
    /// The next token's index.
    next: usize,
    /// How deep the types being read are nested.
    depth: usize,
}

impl Parser {
    /// The next token, not taken.
    fn peek(&self) -> &Scanned {
        &self.tokens[self.next.min(self.tokens.len() - 1)]
    }

    /// The token after the next, not taken.
    fn peek_second(&self) -> &Token {
        &self.tokens[(self.next + 1).min(self.tokens.len() - 1)].token
    }

    /// `scanned`, just taken, given back: the end, which is never taken
    /// past, stays where it is.
    fn give_back(&mut self, scanned: &Scanned) {
        if scanned.token != Token::End {
            self.next -= 1;
        }
    }

    /// The next token, taken.
    fn take(&mut self) -> Scanned {
        let token = self.peek().clone();
        if self.next < self.tokens.len() - 1 {
            self.next += 1;
        }
        token
    }

    /// A refusal of the next token, where `wanted` belongs.
    fn unexpected(&self, wanted: &'static str) -> AtByte {
        let next = self.peek();
        (
            next.offset,
            Fault::Unexpected {
                wanted,
                found: next.token.said(),
            },
        )
    }

    /// The next token taken where it is the punctuation `mark`.
    fn taken(&mut self, mark: &'static str) -> bool {
        if self.peek().token == Token::Punctuation(mark) {
            self.take();
            true
        } else {
            false
        }
    }

    /// The punctuation `mark`, taken, or the refusal.
    fn expect(&mut self, mark: &'static str, wanted: &'static str) -> Result<(), AtByte> {
        if self.taken(mark) {
            Ok(())
        } else {
            Err(self.unexpected(wanted))
        }
    }

    /// `cddl = S 1*(rule S)`.
    fn schema(&mut self) -> Result<Schema, AtByte> {
        let mut rules = Vec::new();
        while self.peek().token != Token::End {
            rules.push(self.rule()?);
        }
        if rules.is_empty() {
            return Err(self.unexpected("a rule"));
        }
        Ok(Schema { rules })
    }

    /// `rule = typename S assignt S type`.
    fn rule(&mut self) -> Result<Rule, AtByte> {
        let name = self.take();
        let Token::Name(text) = name.token.clone() else {
            self.give_back(&name);
            return Err(self.unexpected("a rule's name"));
        };
        let at = self.peek().offset;
        match self.peek().token {
            Token::Punctuation("=") => {
                self.take();
            }
            Token::Punctuation("<") => return Err((at, Fault::Unsupported("a generic rule"))),
            Token::Punctuation("/=" | "//=") => {
                return Err((at, Fault::Unsupported("a choice added to a rule")));
            }
            _ => return Err(self.unexpected("`=`")),
        }
        if self.peek().token == Token::Punctuation("&") {
            // `&(` begins an enumeration, which `ty` reads.
        } else if matches!(self.peek().token, Token::Punctuation("(" | "{")) {
            return Err((
                self.peek().offset,
                Fault::Unsupported("a group rule or a map"),
            ));
        }
        let definition = self.ty()?;
        Ok(Rule {
            name: text,
            at: Location::new(0, 0, name.offset),
            documentation: name.documentation,
            definition,
        })
    }

    /// `type = type1 *(S "/" S type1)`.
    fn ty(&mut self) -> Result<Type, AtByte> {
        self.depth += 1;
        if self.depth > MOST_NESTING {
            return Err((self.peek().offset, Fault::TooDeep));
        }
        let mut alternatives = vec![self.type1()?];
        while self.taken("/") {
            alternatives.push(self.type1()?);
        }
        if self.peek().token == Token::Punctuation("//") {
            return Err((self.peek().offset, Fault::Unsupported("a group choice")));
        }
        self.depth -= 1;
        Ok(if alternatives.len() == 1 {
            alternatives.remove(0)
        } else {
            Type::Choice(alternatives)
        })
    }

    /// `type1 = type2 [S (rangeop / ctlop) S type2]`.
    fn type1(&mut self) -> Result<Type, AtByte> {
        let target = self.type2()?;
        let at = self.peek().offset;
        if self.taken("..") {
            let high = self.type2()?;
            let (Type::Integer(low), Type::Integer(high)) = (&target, &high) else {
                return Err((at, Fault::Unsupported("a range of other than integers")));
            };
            if low > high {
                return Err((
                    at,
                    Fault::EmptyRange {
                        low: *low,
                        high: *high,
                    },
                ));
            }
            return Ok(Type::Range {
                low: *low,
                high: *high,
            });
        }
        if self.peek().token == Token::Punctuation("...") {
            return Err((at, Fault::Unsupported("a range that excludes its end")));
        }
        if let Token::Control(name) = &self.peek().token {
            let control = match name.as_str() {
                "size" => Control::Size,
                "le" => Control::AtMost,
                _ => return Err((at, Fault::Unsupported("a control other than .size and .le"))),
            };
            self.take();
            let argument = self.type2()?;
            return Ok(Type::Controlled {
                target: Box::new(target),
                control,
                argument: Box::new(argument),
                at: Location::new(0, 0, at),
            });
        }
        Ok(target)
    }

    /// `type2`: a value, a name, an array, an enumeration or a type in
    /// parentheses.
    fn type2(&mut self) -> Result<Type, AtByte> {
        let next = self.take();
        let at = next.offset;
        match next.token.clone() {
            Token::Integer(value) => Ok(Type::Integer(value)),
            Token::Name(name) => {
                if self.peek().token == Token::Punctuation("<") {
                    return Err((self.peek().offset, Fault::Unsupported("a generic argument")));
                }
                Ok(Type::Name {
                    name,
                    at: Location::new(0, 0, at),
                })
            }
            Token::Text(_) => Err((at, Fault::Unsupported("a text literal as a type"))),
            Token::Punctuation("(") => {
                let inner = self.ty()?;
                self.expect(")", "`)`")?;
                Ok(inner)
            }
            Token::Punctuation("[") => self.array(at),
            Token::Punctuation("&") => self.enumeration(at),
            Token::Punctuation("{") => Err((at, Fault::Unsupported("a map"))),
            Token::Punctuation("~" | "^" | "#") => {
                Err((at, Fault::Unsupported("an unwrap, a cut or a major type")))
            }
            _ => {
                self.give_back(&next);
                Err(self.unexpected("a type"))
            }
        }
    }

    /// The members of an array after its `[`, and its `]`.
    fn array(&mut self, at: usize) -> Result<Type, AtByte> {
        let mut members = Vec::new();
        while !self.taken("]") {
            members.push(self.member()?);
            if !self.taken(",") {
                self.expect("]", "`,` or `]`")?;
                break;
            }
        }
        Ok(Type::Array {
            members,
            at: Location::new(0, 0, at),
        })
    }

    /// `grpent = [occur S] [memberkey S] type`, where a member key is
    /// `name:` alone.
    fn member(&mut self) -> Result<Member, AtByte> {
        let first = self.peek().clone();
        let occurrence = self.occurrence()?;
        let name = match (&self.peek().token, self.peek_second()) {
            (Token::Name(name), Token::Punctuation(":")) => {
                let name = name.clone();
                self.take();
                self.take();
                Some(name)
            }
            (_, Token::Punctuation("=>")) => {
                return Err((self.peek().offset, Fault::Unsupported("a key of a map")));
            }
            _ => None,
        };
        let definition = self.ty()?;
        Ok(Member {
            occurrence,
            name,
            documentation: first.documentation,
            definition,
            at: Location::new(0, 0, first.offset),
        })
    }

    /// `occur`: `?`, `*`, `+`, or `n*m` with either end left out.
    fn occurrence(&mut self) -> Result<Occurrence, AtByte> {
        let at = self.peek().offset;
        if self.taken("?") {
            return Ok(Occurrence::Optional);
        }
        if self.taken("+") {
            return Ok(Occurrence::Repeated {
                least: 1,
                most: None,
            });
        }
        let least = match (&self.peek().token, self.peek_second()) {
            (Token::Integer(value), Token::Punctuation("*")) => {
                let value =
                    u64::try_from(*value).map_err(|_| (at, Fault::Number(value.to_string())))?;
                self.take();
                Some(value)
            }
            _ => None,
        };
        if !self.taken("*") {
            return Ok(Occurrence::Once);
        }
        let most = match self.peek().token {
            Token::Integer(value) => {
                let value = u64::try_from(value)
                    .map_err(|_| (self.peek().offset, Fault::Number(value.to_string())))?;
                self.take();
                Some(value)
            }
            _ => None,
        };
        let least = least.unwrap_or(0);
        if let Some(most) = most
            && least > most
        {
            return Err((
                at,
                Fault::EmptyRange {
                    low: i128::from(least),
                    high: i128::from(most),
                },
            ));
        }
        Ok(Occurrence::Repeated { least, most })
    }

    /// The named values of an enumeration after its `&`: `( name: value,
    /// ... )`.
    fn enumeration(&mut self, at: usize) -> Result<Type, AtByte> {
        if !matches!(self.peek().token, Token::Punctuation("(")) {
            return Err((at, Fault::Unsupported("a choice made of a group's rule")));
        }
        self.take();
        let mut values = Vec::new();
        while !self.taken(")") {
            let name = self.take();
            let Token::Name(text) = name.token.clone() else {
                self.give_back(&name);
                return Err(self.unexpected("a value's name"));
            };
            self.expect(":", "`:`")?;
            let value = self.take();
            let Token::Integer(number) = value.token else {
                self.give_back(&value);
                return Err(self.unexpected("an integer"));
            };
            values.push(Named {
                name: text,
                documentation: name.documentation,
                value: number,
                at: Location::new(0, 0, name.offset),
            });
            if !self.taken(",") {
                self.expect(")", "`,` or `)`")?;
                break;
            }
        }
        Ok(Type::Enumeration {
            values,
            at: Location::new(0, 0, at),
        })
    }
}

/// The places of `schema`, which the descent writes as byte offsets alone,
/// said as lines and columns by `lines`.
fn placed(schema: &mut Schema, lines: &Lines<'_>) {
    let place = |at: &mut Location| *at = lines.location(at.offset());
    for rule in &mut schema.rules {
        place(&mut rule.at);
        placed_type(&mut rule.definition, &place);
    }
}

/// The places inside `definition` said as lines and columns by `place`.
fn placed_type(definition: &mut Type, place: &impl Fn(&mut Location)) {
    match definition {
        Type::Name { at, .. } => place(at),
        Type::Controlled {
            target,
            argument,
            at,
            ..
        } => {
            place(at);
            placed_type(target, place);
            placed_type(argument, place);
        }
        Type::Array { members, at } => {
            place(at);
            for member in members {
                place(&mut member.at);
                placed_type(&mut member.definition, place);
            }
        }
        Type::Enumeration { values, at } => {
            place(at);
            for value in values {
                place(&mut value.at);
            }
        }
        Type::Choice(alternatives) => {
            for alternative in alternatives {
                placed_type(alternative, place);
            }
        }
        Type::Integer(_) | Type::Range { .. } => {}
    }
}
