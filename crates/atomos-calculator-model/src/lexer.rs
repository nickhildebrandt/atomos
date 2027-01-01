// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/equation-lexer.vala`; ported to Rust, names classified by
//! the names handed in.
//!
//! Tokens of an expression: lib/equation-lexer.vala, GNOME Calculator's
//! `PreLexer` and `Lexer`.
//!
//! The pre-lexer sorts each character into a class -- a digit of any script,
//! a hexadecimal letter, a superscript or subscript digit, a fraction, the
//! fraction slash and the thin space of a fraction as Unicode writes one
//! and the overline of a recurring decimal's period ([`crate::form`]), a
//! sign of degrees, minutes or seconds, a letter, white
//! space, or an operator of its own -- and the lexer joins classes into tokens by
//! maximal munch, rolling back where the longest run is no token: of `2e`,
//! in base ten, the number is `2` and `e` a name. A name is a keyword, a
//! function, a unit or a variable, as the [`Names`] it is handed say; and a
//! unit that stands beside no conversion keyword, and does not begin with a
//! degree sign, is a variable after all (`m` is a variable, `1 m in cm` a
//! conversion).
//!
//! The lexer does not stop at a malformed character: it makes an unknown
//! token, notes the failure and goes on, as upstream does, and the parser
//! decides whether the note is what the expression fails with.

use std::ops::Range;

use atomos_gettext::Message;

use crate::budget::Budget;
use crate::error::{Error, Kind};
use crate::form::{FRACTION_SLASH, OVERLINE, WHOLE_SEPARATOR};
use crate::number::literal;
use crate::text::{self, Text};

/// What a token is (upstream's `LexerTokenType`, without the pre-lexer's
/// classes and the currencies' `CURRENCY`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TokenKind {
    /// `+`.
    Add,
    /// `-`, `\u{2212}` or `\u{2013}`.
    Subtract,
    /// `*`, `\u{d7}` or `\cdot`.
    Multiply,
    /// `/`, `\u{2215}` or `\u{f7}`.
    Divide,
    /// `mod`.
    Modulus,
    /// `\u{230a}`.
    LeftFloor,
    /// `\u{230b}`.
    RightFloor,
    /// `\u{2308}`.
    LeftCeiling,
    /// `\u{2309}`.
    RightCeiling,
    /// `\u{221a}`.
    SquareRoot,
    /// `\u{221b}`.
    CubeRoot,
    /// `\u{221c}`.
    FourthRoot,
    /// `\u{ac}`, `~` or `not`.
    Not,
    /// `\u{2227}` or `and`.
    And,
    /// `\u{22bc}` or `nand`.
    Nand,
    /// `\u{2228}` or `or`.
    Or,
    /// `\u{22bd}` or `nor`.
    Nor,
    /// `\u{22bb}`, `\u{2295}` or `xor`.
    Xor,
    /// `\u{2299}`, `xnor` or `nxor`.
    Xnor,
    /// The conversion keyword, `in` or `to` or their translations.
    In,
    /// A number literal.
    Number,
    /// Superscript digits: an integer power.
    Superscript,
    /// A superscript minus and digits: a negative integer power.
    NegativeSuperscript,
    /// Subscript digits.
    Subscript,
    /// The name of a function.
    Function,
    /// The symbol of a unit, beside a conversion keyword.
    Unit,
    /// The name of a variable.
    Variable,
    /// `\u{ab}` or `\u{226a}`.
    ShiftLeft,
    /// `\u{bb}` or `\u{226b}`.
    ShiftRight,
    /// `\u{22d9}`.
    ShiftRightUnsigned,
    /// `=`.
    Assign,
    /// `(`.
    LeftRound,
    /// `)`.
    RightRound,
    /// `[`.
    LeftSquare,
    /// `]`.
    RightSquare,
    /// `{`.
    LeftCurly,
    /// `}`.
    RightCurly,
    /// `|`.
    Absolute,
    /// `^`.
    Power,
    /// `!`.
    Factorial,
    /// `%`.
    Percentage,
    /// `;`, between a function's arguments.
    ArgumentSeparator,
    /// `@`, before a function definition's description.
    DescriptionSeparator,
    /// The end of the expression.
    End,
    /// What no rule takes: a failure the lexer noted.
    Unknown,
}

/// One token: its kind, its text and where it stands.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Token {
    /// What it is.
    pub kind: TokenKind,
    /// Its characters, as written.
    pub text: String,
    /// Where it stands, in characters from the start.
    pub span: Range<usize>,
}

/// What the lexer asks of the names an expression may use.
pub trait Names {
    /// Whether a function of this name is defined.
    fn is_function(&self, name: &str) -> bool;
    /// Whether a unit, or a base of a base conversion, has this symbol.
    fn is_unit(&self, name: &str) -> bool;
    /// Whether a variable or constant of this name is defined.
    fn is_variable(&self, name: &str) -> bool;
    /// Whether a lower-cased name is a conversion keyword.
    fn is_conversion_keyword(&self, lowered: &str) -> bool;
}

/// What the lexer made of an expression: its tokens, the last an end, and
/// for each token the failure the lexer noted making it, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lexed {
    /// The tokens, ending in [`TokenKind::End`].
    pub tokens: Vec<Token>,
    /// The failure noted making each token, by the token's index.
    pub failures: Vec<Option<Error>>,
}

/// The class of one character (upstream's `PL_*` types and the operators
/// the pre-lexer returns directly).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    Decimal,
    Digit,
    Hex,
    SuperDigit,
    SuperMinus,
    SubDigit,
    Fraction,
    FractionSlash,
    WholeSeparator,
    Overline,
    Degree,
    Minute,
    Second,
    Letter,
    End,
    Skip,
    Token(TokenKind),
}

/// The class of a character (`PreLexer.get_next_token`).
fn classify(character: char) -> Class {
    match character {
        ',' | '.' => Class::Decimal,
        'a'..='f' | 'A'..='F' => Class::Hex,
        _ if literal::is_decimal_digit(character) => Class::Digit,
        _ if literal::superscript_digit(character).is_some() => Class::SuperDigit,
        '\u{207b}' => Class::SuperMinus,
        _ if literal::subscript_digit(character).is_some() => Class::SubDigit,
        _ if literal::is_fraction(character) => Class::Fraction,
        FRACTION_SLASH => Class::FractionSlash,
        WHOLE_SEPARATOR => Class::WholeSeparator,
        OVERLINE => Class::Overline,
        '\u{2da}' | '\u{b0}' => Class::Degree,
        '\'' | '\u{2032}' | '\u{2019}' => Class::Minute,
        '"' | '\u{2033}' | '\u{201d}' => Class::Second,
        '_' | '\\' => Class::Letter,
        _ if character.is_alphabetic() && !character.is_numeric() => Class::Letter,
        ' ' | '\r' | '\t' | '\n' => Class::Skip,
        _ => operator(character).map_or(Class::Token(TokenKind::Unknown), Class::Token),
    }
}

/// The token an operator character is on its own.
fn operator(character: char) -> Option<TokenKind> {
    let kind = match character {
        '\u{2227}' => TokenKind::And,
        '\u{22bc}' => TokenKind::Nand,
        '\u{2228}' => TokenKind::Or,
        '\u{22bd}' => TokenKind::Nor,
        '\u{22bb}' | '\u{2295}' => TokenKind::Xor,
        '\u{2299}' => TokenKind::Xnor,
        '\u{ac}' | '~' => TokenKind::Not,
        '+' => TokenKind::Add,
        '-' | '\u{2212}' | '\u{2013}' => TokenKind::Subtract,
        '*' | '\u{d7}' => TokenKind::Multiply,
        '/' | '\u{2215}' | '\u{f7}' => TokenKind::Divide,
        '\u{230a}' => TokenKind::LeftFloor,
        '\u{230b}' => TokenKind::RightFloor,
        '\u{2308}' => TokenKind::LeftCeiling,
        '\u{2309}' => TokenKind::RightCeiling,
        '\u{221a}' => TokenKind::SquareRoot,
        '\u{221b}' => TokenKind::CubeRoot,
        '\u{221c}' => TokenKind::FourthRoot,
        '=' => TokenKind::Assign,
        '(' => TokenKind::LeftRound,
        ')' => TokenKind::RightRound,
        '[' => TokenKind::LeftSquare,
        ']' => TokenKind::RightSquare,
        '{' => TokenKind::LeftCurly,
        '}' => TokenKind::RightCurly,
        '|' => TokenKind::Absolute,
        '^' => TokenKind::Power,
        '!' => TokenKind::Factorial,
        '%' => TokenKind::Percentage,
        ';' => TokenKind::ArgumentSeparator,
        '\u{22d9}' => TokenKind::ShiftRightUnsigned,
        '\u{bb}' | '\u{226b}' => TokenKind::ShiftRight,
        '\u{ab}' | '\u{226a}' => TokenKind::ShiftLeft,
        '@' => TokenKind::DescriptionSeparator,
        _ => return None,
    };
    Some(kind)
}

/// The words that are operators (`insert_letter`), lower-cased.
fn keyword(lowered: &str) -> Option<TokenKind> {
    match lowered {
        "mod" => Some(TokenKind::Modulus),
        "and" => Some(TokenKind::And),
        "nand" => Some(TokenKind::Nand),
        "\\cdot" => Some(TokenKind::Multiply),
        "or" => Some(TokenKind::Or),
        "nor" => Some(TokenKind::Nor),
        "xor" => Some(TokenKind::Xor),
        "xnor" | "nxor" => Some(TokenKind::Xnor),
        "not" => Some(TokenKind::Not),
        _ => None,
    }
}

/// Splits an expression into tokens.
///
/// # Errors
///
/// The budget ran out while a long run of digits was taken apart.
pub fn lex(input: &str, base: u32, names: &dyn Names, budget: &mut Budget) -> Result<Lexed, Error> {
    let mut lexer = Lexer {
        characters: input.chars().collect(),
        index: 0,
        mark: 0,
        at_end: false,
        base,
        names,
        failure: None,
    };
    let mut tokens = Vec::new();
    let mut failures = Vec::new();
    loop {
        let token = lexer.next_token(budget)?;
        let end = token.kind == TokenKind::End;
        tokens.push(token);
        failures.push(lexer.failure.take());
        if end {
            break;
        }
    }
    for position in 0..tokens.len() {
        let beside_in = |other: Option<usize>| {
            other
                .and_then(|other| tokens.get(other))
                .is_some_and(|token| token.kind == TokenKind::In)
        };
        let token = &tokens[position];
        if token.kind == TokenKind::Unit
            && !beside_in(position.checked_sub(1))
            && !beside_in(Some(position + 1))
            && !token.text.starts_with(['\u{b0}', '\u{2da}'])
        {
            tokens[position].kind = TokenKind::Variable;
        }
    }
    Ok(Lexed { tokens, failures })
}

/// The state of one run of the lexer: the characters, the read position,
/// the start of the token being read, and the failure noted making it.
struct Lexer<'a> {
    characters: Vec<char>,
    index: usize,
    mark: usize,
    at_end: bool,
    base: u32,
    names: &'a dyn Names,
    failure: Option<Error>,
}

impl Lexer<'_> {
    /// The class of the next character, which is read.
    fn next_class(&mut self) -> Class {
        match self.characters.get(self.index) {
            None => {
                self.at_end = true;
                Class::End
            }
            Some(character) => {
                self.at_end = false;
                self.index += 1;
                classify(*character)
            }
        }
    }

    /// Unreads the character read last; after the end, only the end.
    fn roll_back(&mut self) {
        if self.at_end {
            self.at_end = false;
        } else {
            self.index = self.index.saturating_sub(1);
        }
    }

    /// The characters from the mark to the read position.
    fn marked(&self) -> String {
        self.characters[self.mark..self.index].iter().collect()
    }

    /// A token of the marked characters.
    fn token(&self, kind: TokenKind) -> Token {
        Token {
            kind,
            text: self.marked(),
            span: self.mark..self.index,
        }
    }

    /// Notes a failure about the marked characters, and makes them an
    /// unknown token.
    fn fail(&mut self, error: Error) -> Token {
        self.failure = Some(error.at(self.mark..self.index));
        self.token(TokenKind::Unknown)
    }

    /// Rolls back the character read last, then notes a failure of the
    /// message.
    fn fail_back(&mut self, message: Message) -> Token {
        self.roll_back();
        self.fail(Error::mathematical(message))
    }

    /// Reads past further characters of one class; the first of another is
    /// read too, and returned.
    fn skip_while(&mut self, class: Class) -> Class {
        loop {
            let next = self.next_class();
            if next != class {
                return next;
            }
        }
    }

    /// Reads past further characters of one class, leaving the first of
    /// another unread.
    fn take_while(&mut self, class: Class) {
        self.skip_while(class);
        self.roll_back();
    }

    /// The next token (`insert_next_token`).
    fn next_token(&mut self, budget: &mut Budget) -> Result<Token, Error> {
        self.mark = self.index;
        let mut class = self.next_class();
        while class == Class::Skip {
            self.mark = self.index;
            class = self.next_class();
        }
        match class {
            Class::Token(TokenKind::Unknown)
            | Class::Minute
            | Class::Second
            | Class::Skip
            | Class::FractionSlash
            | Class::WholeSeparator
            | Class::Overline => Ok(self.fail(Error::new(
                Kind::Invalid,
                Text::of(text::MALFORMED_EXPRESSION),
            ))),
            Class::Token(kind) => Ok(self.token(kind)),
            Class::SuperMinus => {
                if self.next_class() != Class::SuperDigit {
                    return Ok(self.fail_back(text::MISSING_MINUS_DIGITS));
                }
                self.take_while(Class::SuperDigit);
                Ok(self.token(TokenKind::NegativeSuperscript))
            }
            Class::SuperDigit => {
                self.take_while(Class::SuperDigit);
                Ok(self.token(TokenKind::Superscript))
            }
            Class::SubDigit => {
                self.take_while(Class::SubDigit);
                Ok(self.token(TokenKind::Subscript))
            }
            Class::Fraction => Ok(self.token(TokenKind::Number)),
            Class::Digit => self.digit(budget),
            Class::Decimal => Ok(self.decimal()),
            Class::Hex => self.hex(budget),
            Class::Letter => Ok(self.letter()),
            Class::Degree => {
                let next = self.next_class();
                if matches!(next, Class::Hex | Class::Letter) && self.is_unit() {
                    return Ok(self.token(TokenKind::Unit));
                }
                if next == Class::End {
                    return Ok(self.token(TokenKind::End));
                }
                Ok(self.fail(Error::new(
                    Kind::Invalid,
                    Text::of(text::MALFORMED_EXPRESSION),
                )))
            }
            Class::End => Ok(self.token(TokenKind::End)),
        }
    }

    /// A token that starts with a digit (`insert_digit`).
    fn digit(&mut self, budget: &mut Budget) -> Result<Token, Error> {
        let class = self.skip_while(Class::Digit);
        match class {
            Class::Fraction => Ok(self.token(TokenKind::Number)),
            Class::FractionSlash | Class::WholeSeparator => Ok(self.written_fraction(class)),
            Class::SubDigit => {
                self.take_while(Class::SubDigit);
                Ok(self.token(TokenKind::Number))
            }
            Class::Degree => Ok(self.degrees()),
            Class::Decimal => Ok(self.decimal()),
            _ if self.is_literal_base() => self.hex(budget),
            Class::Hex => self.hex_decimal(budget),
            _ => {
                self.roll_back();
                Ok(self.token(TokenKind::Number))
            }
        }
    }

    /// A fraction as Unicode writes one, after its first digits and the
    /// fraction slash or the thin space read after them: the denominator's
    /// digits, or a mixed number's numerator, slash and denominator. Where
    /// they do not follow, the digits alone are the number, and the slash
    /// or the space is read again as the next token, which is malformed.
    fn written_fraction(&mut self, class: Class) -> Token {
        let mark = self.index - 1;
        let complete = match class {
            Class::WholeSeparator => {
                self.next_class() == Class::Digit
                    && self.skip_while(Class::Digit) == Class::FractionSlash
                    && self.denominator()
            }
            _ => self.denominator(),
        };
        if !complete {
            self.index = mark;
            self.at_end = false;
        }
        self.token(TokenKind::Number)
    }

    /// Reads a denominator's digits after a fraction slash, the character
    /// after them left unread; whether there was one.
    fn denominator(&mut self) -> bool {
        if self.next_class() != Class::Digit {
            return false;
        }
        self.take_while(Class::Digit);
        true
    }

    /// Degrees, minutes and seconds after the degree sign.
    fn degrees(&mut self) -> Token {
        match self.next_class() {
            Class::Digit => match self.skip_while(Class::Digit) {
                Class::Decimal => self.angle_minutes_fraction(),
                Class::Minute => self.minutes(),
                _ => self.fail_back(text::MISSING_MINUTE_SYMBOL),
            },
            Class::Decimal => self.angle_minutes_fraction(),
            _ => self.token(TokenKind::Number),
        }
    }

    /// Seconds after the minute sign.
    fn minutes(&mut self) -> Token {
        match self.next_class() {
            Class::Digit => match self.skip_while(Class::Digit) {
                Class::Decimal => self.angle_seconds_fraction(),
                Class::Second => self.token(TokenKind::Number),
                _ => self.fail_back(text::MISSING_SECOND_SYMBOL),
            },
            Class::Decimal => self.angle_seconds_fraction(),
            _ => {
                self.roll_back();
                self.token(TokenKind::Number)
            }
        }
    }

    /// The fraction of minutes, and the minute sign (`insert_angle_num_dm`).
    fn angle_minutes_fraction(&mut self) -> Token {
        if self.next_class() != Class::Digit {
            return self.fail_back(text::MISSING_DECIMAL_DIGITS);
        }
        if self.skip_while(Class::Digit) == Class::Minute {
            return self.token(TokenKind::Number);
        }
        self.fail_back(text::MISSING_MINUTE_SYMBOL)
    }

    /// The fraction of seconds, and the second sign
    /// (`insert_angle_num_dms`).
    fn angle_seconds_fraction(&mut self) -> Token {
        if self.next_class() != Class::Digit {
            return self.fail_back(text::MISSING_DECIMAL_DIGITS);
        }
        if self.skip_while(Class::Digit) == Class::Second {
            return self.token(TokenKind::Number);
        }
        self.fail_back(text::MISSING_SECOND_SYMBOL)
    }

    /// A token from a radix point on (`insert_decimal`): its digits, a
    /// recurring decimal's overlines among them, which the literal reader
    /// judges.
    fn decimal(&mut self) -> Token {
        match self.next_class() {
            Class::Digit => match self.skip_fraction_digits() {
                Class::Degree => self.token(TokenKind::Number),
                Class::Hex => self.decimal_hex(true),
                Class::SubDigit => {
                    self.take_while(Class::SubDigit);
                    self.token(TokenKind::Number)
                }
                _ => {
                    self.roll_back();
                    self.token(TokenKind::Number)
                }
            },
            Class::Hex => self.decimal_hex(true),
            _ => self.fail_back(text::MISSING_DECIMAL_DIGITS),
        }
    }

    /// Reads past the digits of a fraction and the overlines of a recurring
    /// one; the first character of another class is read too, and
    /// returned.
    fn skip_fraction_digits(&mut self) -> Class {
        loop {
            let next = self.next_class();
            if !matches!(next, Class::Digit | Class::Overline) {
                return next;
            }
        }
    }

    /// A token that starts with a hexadecimal letter, or a prefixed literal
    /// (`insert_hex`).
    fn hex(&mut self, budget: &mut Budget) -> Result<Token, Error> {
        match self.skip_while(Class::Hex) {
            Class::Digit => self.hex_decimal(budget),
            Class::Decimal => Ok(self.decimal_hex(false)),
            Class::SubDigit => {
                self.take_while(Class::SubDigit);
                self.number_or_name(budget)
            }
            Class::Letter => Ok(self.letter()),
            _ => {
                self.roll_back();
                self.number_or_name(budget)
            }
        }
    }

    /// The marked characters as a number where a prefix of them is one, else
    /// as a name.
    fn number_or_name(&mut self, budget: &mut Budget) -> Result<Token, Error> {
        if self.longest_number(budget)? {
            return Ok(self.token(TokenKind::Number));
        }
        Ok(self.name_token())
    }

    /// Digits and hexadecimal letters (`insert_hex_dec`).
    fn hex_decimal(&mut self, budget: &mut Budget) -> Result<Token, Error> {
        let mut class = self.next_class();
        while matches!(class, Class::Digit | Class::Hex) {
            class = self.next_class();
        }
        match class {
            Class::Decimal => Ok(self.decimal_hex(false)),
            Class::SubDigit => {
                self.take_while(Class::SubDigit);
                Ok(self.token(TokenKind::Number))
            }
            _ => {
                if self.longest_number(budget)? {
                    return Ok(self.token(TokenKind::Number));
                }
                let number = self.marked();
                Ok(self.fail(Error::new(
                    Kind::Mathematical,
                    Text::with(text::MALFORMED_NUMBER, &[&number]),
                )))
            }
        }
    }

    /// Digits and hexadecimal letters after a radix point, and a subscript
    /// base (`insert_decimal_hex`). Where a hexadecimal letter after the
    /// radix has been read already, no further digit is asked for: upstream
    /// asked for one, and so refused `0.8A` and `.A` in hexadecimal (the
    /// porting specification, 13 #10).
    fn decimal_hex(&mut self, letter_read: bool) -> Token {
        let mut class = self.next_class();
        if !letter_read && !matches!(class, Class::Digit | Class::Hex) {
            return self.fail_back(text::MISSING_DECIMAL_DIGITS);
        }
        // A period's digits carry their line here as in decimal, so that
        // the literal reader is given every digit it reads.
        while matches!(class, Class::Digit | Class::Hex | Class::Overline) {
            class = self.next_class();
        }
        while class == Class::SubDigit {
            class = self.next_class();
        }
        self.roll_back();
        self.token(TokenKind::Number)
    }

    /// A name: a keyword, a function, a unit or a variable
    /// (`insert_letter`).
    fn letter(&mut self) -> Token {
        let mut class = self.next_class();
        while matches!(class, Class::Letter | Class::Hex) {
            class = self.next_class();
        }
        while class == Class::SubDigit {
            class = self.next_class();
        }
        self.roll_back();
        let lowered = self.marked().to_lowercase();
        if let Some(kind) = keyword(&lowered) {
            return self.token(kind);
        }
        if self.names.is_conversion_keyword(&lowered) {
            return self.token(TokenKind::In);
        }
        self.name_token()
    }

    /// The marked name as a function, a unit or a variable.
    fn name_token(&mut self) -> Token {
        if self.names.is_function(&self.marked()) {
            return self.token(TokenKind::Function);
        }
        if self.is_unit() {
            return self.token(TokenKind::Unit);
        }
        self.token(TokenKind::Variable)
    }

    /// Whether the marked name, extended by superscript digits that follow,
    /// or else as it is, is a unit (`check_if_unit`).
    fn is_unit(&mut self) -> bool {
        let mut superscripts = 0;
        while self.next_class() == Class::SuperDigit {
            superscripts += 1;
        }
        self.roll_back();
        if self.names.is_unit(&self.marked()) {
            return true;
        }
        for _ in 0..superscripts {
            self.roll_back();
        }
        self.names.is_unit(&self.marked())
    }

    /// Whether the marked characters are a literal prefix
    /// (`check_if_literal_base`).
    fn is_literal_base(&self) -> bool {
        matches!(self.marked().to_lowercase().as_str(), "0x" | "0b" | "0o")
    }

    /// Whether the marked characters, or the longest of their prefixes that
    /// is one, are a number of the base; the read position is left after
    /// it (`check_if_number`).
    fn longest_number(&mut self, budget: &mut Budget) -> Result<bool, Error> {
        let start = self.index;
        while self.index > self.mark {
            budget.charge(1)?;
            if literal::read(&self.marked(), self.base, 64).is_ok() {
                return Ok(true);
            }
            self.roll_back();
        }
        self.index = start;
        Ok(false)
    }
}
