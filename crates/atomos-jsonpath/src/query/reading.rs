// SPDX-License-Identifier: Apache-2.0

//! The reader of a query: RFC 9535's grammar (Appendix A, Figure 2), read
//! by recursive descent, and its type system (section 2.4.3), held as each
//! expression is given its place.
//!
//! An expression of a filter is read first for what it is -- a literal, a
//! query, a function, or a logical expression made of `!`, `&&`, `||`,
//! parentheses and comparisons -- and given its type by the place it
//! stands in: a test takes a query or a function of a logical result, a
//! comparison a value, a function's parameter what the function declares.
//! What does not fit its place is refused there.

use super::tree::{
    Comparable, Comparison, FilterQuery, Function, Literal, Logical, Operator, Pattern, Segment,
    Selector, SingularQuery, Slice, Start, Step, Test,
};
use crate::cursor::Cursor;
use crate::equality::Number;
use crate::iregexp::Regexp;
use crate::refusal::Refusal;
use crate::{LONGEST_QUERY, MOST_DEPTH};

/// The largest magnitude of an index and a slice's parameters: I-JSON's
/// exact integers, 2^53 - 1 (RFC 9535, section 2.1).
const LARGEST_INTEGER: i64 = (1 << 53) - 1;

/// A query read: its segments, and whether it is a singular query.
#[derive(Debug)]
pub(super) struct Read {
    /// Its segments, in order.
    pub(super) segments: Vec<Segment>,
    /// Whether it is a singular query (section 2.3.5.1).
    pub(super) singular: bool,
    /// Its first literal pattern no text matches, said as a refusal at it.
    pub(super) unmatchable: Option<Refusal>,
}

/// `text` read as a query.
pub(super) fn read(text: &str) -> Result<Read, Refusal> {
    let mut reader = Reader {
        cursor: Cursor::new(text),
        depth: 0,
        unmatchable: None,
    };
    if text.len() > LONGEST_QUERY {
        let beyond = text
            .char_indices()
            .find(|(offset, character)| offset + character.len_utf8() > LONGEST_QUERY)
            .map_or(LONGEST_QUERY, |(offset, _)| offset);
        return Err(reader.cursor.refusal_at(
            beyond,
            "a query of at most 4096 bytes",
            "a longer one",
        ));
    }
    if !reader.cursor.eat('$') {
        return Err(reader.cursor.refusal("'$', which a query begins with"));
    }
    let (segments, steps) = reader.segments()?;
    if reader.cursor.peek().is_some() {
        return Err(reader
            .cursor
            .refusal("a segment, '.' or '[', or the end of the query"));
    }
    Ok(Read {
        segments,
        singular: steps.is_some(),
        unmatchable: reader.unmatchable,
    })
}

/// An expression read, before its place gives it its type.
#[derive(Debug)]
enum Expression {
    /// A literal.
    Literal(Literal),
    /// A query, and its steps where it is a singular query.
    Query(FilterQuery, Option<Vec<Step>>),
    /// A function of a value result.
    Value(Function),
    /// A function of a logical result.
    Test(Test),
    /// A logical expression: a comparison, a negation, a conjunction, a
    /// disjunction, or one in parentheses.
    Logical(Logical),
}

/// An expression, and the byte it begins at.
#[derive(Debug)]
struct Placed {
    /// The byte it begins at.
    at: usize,
    /// The expression.
    expression: Expression,
}

/// What a function's name names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Name {
    /// `length`.
    Length,
    /// `count`.
    Count,
    /// `match`.
    Match,
    /// `search`.
    Search,
    /// `value`.
    Value,
}

/// A query being read.
#[derive(Debug)]
struct Reader<'t> {
    /// Where reading stands.
    cursor: Cursor<'t>,
    /// How deeply reading has nested: filters, parentheses, functions.
    depth: usize,
    /// The first literal pattern of `match()` or `search()` read that no
    /// text matches -- no I-Regexp, or no string -- said where it begins.
    unmatchable: Option<Refusal>,
}

impl Reader<'_> {
    /// Blank space (`S`): spaces, tabs, line feeds and carriage returns,
    /// read; whether there was any.
    fn blank(&mut self) -> bool {
        let start = self.cursor.offset();
        while matches!(self.cursor.peek(), Some(' ' | '\t' | '\n' | '\r')) {
            self.cursor.advance();
        }
        self.cursor.offset() != start
    }

    /// One level deeper, which began at the byte `at`; refused past
    /// [`MOST_DEPTH`].
    fn deeper(&mut self, at: usize) -> Result<(), Refusal> {
        self.depth += 1;
        if self.depth > MOST_DEPTH {
            return Err(self.cursor.refusal_at(
                at,
                "a query nested at most 64 deep, in filters, parentheses and functions",
                "a level deeper",
            ));
        }
        Ok(())
    }

    /// The segments that follow a root or a current node, each after its
    /// blank space; and their steps, where they make a singular query.
    fn segments(&mut self) -> Result<(Vec<Segment>, Option<Vec<Step>>), Refusal> {
        let mut segments = Vec::new();
        let mut steps = Some(Vec::new());
        loop {
            let before = self.cursor.offset();
            self.blank();
            let (segment, step) = if self.cursor.eat('[') {
                self.bracketed_segment()?
            } else if self.cursor.eat('.') {
                self.dotted_segment()?
            } else {
                self.cursor.rewind(before);
                return Ok((segments, steps));
            };
            segments.push(segment);
            match (steps.as_mut(), step) {
                (Some(steps), Some(step)) => steps.push(step),
                _ => steps = None,
            }
        }
    }

    /// A segment in brackets, after its `[`; and its step, where it is
    /// a singular query's: one name or index, with no blank inside.
    fn bracketed_segment(&mut self) -> Result<(Segment, Option<Step>), Refusal> {
        let (selectors, tight) = self.bracketed()?;
        let step = match selectors.as_slice() {
            [Selector::Name(name)] if tight => Some(Step::Name(name.clone())),
            [Selector::Index(index)] if tight => Some(Step::Index(*index)),
            _ => None,
        };
        let segment = Segment {
            descendant: false,
            selectors,
        };
        Ok((segment, step))
    }

    /// A segment after its `.`: a name, a wildcard, or a descendant
    /// segment; and its step, where it is a name.
    fn dotted_segment(&mut self) -> Result<(Segment, Option<Step>), Refusal> {
        if self.cursor.eat('.') {
            let selectors = if self.cursor.eat('[') {
                self.bracketed()?.0
            } else if self.cursor.eat('*') {
                vec![Selector::Wildcard]
            } else if self.cursor.peek().is_some_and(name_first) {
                vec![Selector::Name(self.shorthand())]
            } else {
                return Err(self.cursor.refusal("a name, '*' or '[' after '..'"));
            };
            return Ok((
                Segment {
                    descendant: true,
                    selectors,
                },
                None,
            ));
        }
        let (selector, step) = if self.cursor.eat('*') {
            (Selector::Wildcard, None)
        } else if self.cursor.peek().is_some_and(name_first) {
            let name = self.shorthand();
            (Selector::Name(name.clone()), Some(Step::Name(name)))
        } else {
            return Err(self.cursor.refusal("a name or a wildcard after a dot"));
        };
        let segment = Segment {
            descendant: false,
            selectors: vec![selector],
        };
        Ok((segment, step))
    }

    /// A member's name written as a shorthand (`member-name-shorthand`).
    fn shorthand(&mut self) -> String {
        let start = self.cursor.offset();
        while self.cursor.peek().is_some_and(name_character) {
            self.cursor.advance();
        }
        self.cursor.since(start).to_owned()
    }

    /// The selectors of a bracketed selection, after its `[`, through its
    /// `]`; and whether no blank stood inside it.
    fn bracketed(&mut self) -> Result<(Vec<Selector>, bool), Refusal> {
        let mut tight = !self.blank();
        let mut selectors = vec![self.selector()?];
        loop {
            tight &= !self.blank();
            if !self.cursor.eat(',') {
                break;
            }
            self.blank();
            selectors.push(self.selector()?);
        }
        if self.cursor.eat(']') {
            Ok((selectors, tight))
        } else {
            Err(self.cursor.refusal("',' or ']' after a selector"))
        }
    }

    /// A selector inside brackets.
    fn selector(&mut self) -> Result<Selector, Refusal> {
        match self.cursor.peek() {
            Some(quote @ ('\'' | '"')) => Ok(Selector::Name(self.string(quote)?)),
            Some('*') => {
                self.cursor.advance();
                Ok(Selector::Wildcard)
            }
            Some('?') => {
                let at = self.cursor.offset();
                self.cursor.advance();
                self.deeper(at)?;
                self.blank();
                let expression = self.or_expression()?;
                let logical = self.logical(expression)?;
                self.depth -= 1;
                Ok(Selector::Filter(Box::new(logical)))
            }
            Some('-' | '0'..='9' | ':') => self.index_or_slice(),
            _ => Err(self.cursor.refusal(
                "a selector: a name in quotes, '*', an index, a slice, or '?' and a filter",
            )),
        }
    }

    /// An index selector, or a slice selector.
    fn index_or_slice(&mut self) -> Result<Selector, Refusal> {
        let start = if self.cursor.peek() == Some(':') {
            None
        } else {
            let index = self.integer()?;
            let before = self.cursor.offset();
            self.blank();
            if self.cursor.peek() != Some(':') {
                self.cursor.rewind(before);
                return Ok(Selector::Index(index));
            }
            Some(index)
        };
        self.cursor.advance();
        self.blank();
        let end = if self.integer_begins() {
            let end = self.integer()?;
            self.blank();
            Some(end)
        } else {
            None
        };
        let step = if self.cursor.eat(':') {
            self.blank();
            if self.integer_begins() {
                Some(self.integer()?)
            } else {
                None
            }
        } else {
            None
        };
        Ok(Selector::Slice(Slice { start, end, step }))
    }

    /// Whether an integer begins next.
    fn integer_begins(&self) -> bool {
        matches!(self.cursor.peek(), Some('-' | '0'..='9'))
    }

    /// An integer (`int`) within I-JSON's exact range.
    fn integer(&mut self) -> Result<i64, Refusal> {
        let start = self.cursor.offset();
        let negative = self.cursor.eat('-');
        match self.cursor.peek() {
            Some('0') if negative => {
                return Err(self.cursor.refusal("a digit from 1 to 9 after '-'"));
            }
            Some('0') => {
                self.cursor.advance();
                if self.cursor.peek().is_some_and(|next| next.is_ascii_digit()) {
                    return Err(self.cursor.refusal("an integer without a leading 0"));
                }
                return Ok(0);
            }
            Some('1'..='9') => {}
            _ => return Err(self.cursor.refusal("a digit")),
        }
        let mut magnitude: i64 = 0;
        while let Some(digit) = self.cursor.peek().and_then(|next| next.to_digit(10)) {
            self.cursor.advance();
            magnitude = magnitude
                .saturating_mul(10)
                .saturating_add(i64::from(digit));
        }
        if magnitude > LARGEST_INTEGER {
            return Err(self.cursor.refusal_at(
                start,
                "an integer from -9007199254740991 to 9007199254740991, I-JSON's exact integers",
                "one beyond them",
            ));
        }
        Ok(if negative { -magnitude } else { magnitude })
    }

    /// A string literal, in `quote`s.
    fn string(&mut self, quote: char) -> Result<String, Refusal> {
        self.cursor.advance();
        let mut string = String::new();
        loop {
            match self.cursor.peek() {
                None => return Err(self.cursor.refusal("the string's closing quote")),
                Some(closing) if closing == quote => {
                    self.cursor.advance();
                    return Ok(string);
                }
                Some('\\') => {
                    self.cursor.advance();
                    string.push(self.escape(quote)?);
                }
                Some('\0'..='\u{1F}') => {
                    return Err(self.cursor.refusal(
                        "a character of a string, a control character written as an escape",
                    ));
                }
                Some(character) => {
                    self.cursor.advance();
                    string.push(character);
                }
            }
        }
    }

    /// The character an escape in a string in `quote`s stands for, after
    /// its backslash.
    fn escape(&mut self, quote: char) -> Result<char, Refusal> {
        let character = match self.cursor.peek() {
            Some('b') => '\u{8}',
            Some('f') => '\u{C}',
            Some('n') => '\n',
            Some('r') => '\r',
            Some('t') => '\t',
            Some('/') => '/',
            Some('\\') => '\\',
            Some(own) if own == quote => own,
            Some('u') => {
                self.cursor.advance();
                return self.unicode_escape();
            }
            _ if quote == '\'' => {
                return Err(self.cursor.refusal(
                    "an escape: \\b, \\f, \\n, \\r, \\t, \\/, \\\\, \\' or \\u and four \
                     hexadecimal digits",
                ));
            }
            _ => {
                return Err(self.cursor.refusal(
                    "an escape: \\b, \\f, \\n, \\r, \\t, \\/, \\\\, \\\" or \\u and four \
                     hexadecimal digits",
                ));
            }
        };
        self.cursor.advance();
        Ok(character)
    }

    /// The character a `\u` escape stands for, after its `u`: a scalar
    /// value, or a high surrogate's escape followed by a low one's.
    fn unicode_escape(&mut self) -> Result<char, Refusal> {
        let start = self.cursor.offset();
        let mut code = self.hexadecimal()?;
        if (0xD800..=0xDBFF).contains(&code) {
            if !self.cursor.eat_word("\\u") {
                return Err(self
                    .cursor
                    .refusal("a low surrogate's escape, \\uDC00 to \\uDFFF, after a high one's"));
            }
            let low_at = self.cursor.offset();
            let low = self.hexadecimal()?;
            if !(0xDC00..=0xDFFF).contains(&low) {
                return Err(self.cursor.refusal_at(
                    low_at,
                    "a low surrogate, DC00 to DFFF, after a high surrogate's escape",
                    "another code point",
                ));
            }
            code = 0x1_0000 + ((code - 0xD800) << 10) + (low - 0xDC00);
        }
        char::from_u32(code).ok_or_else(|| {
            self.cursor.refusal_at(
                start,
                "a Unicode scalar value, or a high surrogate before a low one",
                "a low surrogate alone",
            )
        })
    }

    /// The four hexadecimal digits of a `\u` escape, in either case.
    fn hexadecimal(&mut self) -> Result<u32, Refusal> {
        let mut code = 0;
        for _ in 0..4 {
            let Some(digit) = self.cursor.peek().and_then(|next| next.to_digit(16)) else {
                return Err(self.cursor.refusal("a hexadecimal digit of a \\u escape"));
            };
            self.cursor.advance();
            code = code * 16 + digit;
        }
        Ok(code)
    }

    /// A logical expression of disjunctions (`logical-or-expr`), or the one
    /// operand it is made of, untyped.
    fn or_expression(&mut self) -> Result<Placed, Refusal> {
        let first = self.and_expression()?;
        if !self.operator_follows("||") {
            return Ok(first);
        }
        let at = first.at;
        let mut operands = vec![self.logical(first)?];
        while self.operator_follows("||") {
            self.blank();
            self.cursor.eat_word("||");
            self.blank();
            let operand = self.and_expression()?;
            operands.push(self.logical(operand)?);
        }
        Ok(Placed {
            at,
            expression: Expression::Logical(Logical::Or(operands)),
        })
    }

    /// A logical expression of conjunctions (`logical-and-expr`), or the
    /// one operand it is made of, untyped.
    fn and_expression(&mut self) -> Result<Placed, Refusal> {
        let first = self.basic_expression()?;
        if !self.operator_follows("&&") {
            return Ok(first);
        }
        let at = first.at;
        let mut operands = vec![self.logical(first)?];
        while self.operator_follows("&&") {
            self.blank();
            self.cursor.eat_word("&&");
            self.blank();
            let operand = self.basic_expression()?;
            operands.push(self.logical(operand)?);
        }
        Ok(Placed {
            at,
            expression: Expression::Logical(Logical::And(operands)),
        })
    }

    /// Whether `operator` follows, after blank space; nothing read.
    fn operator_follows(&mut self, operator: &str) -> bool {
        let before = self.cursor.offset();
        self.blank();
        let follows = self.cursor.rest().starts_with(operator);
        self.cursor.rewind(before);
        follows
    }

    /// A basic expression (`basic-expr`): a negation, an expression in
    /// parentheses, a comparison, or the one operand of a test, untyped.
    fn basic_expression(&mut self) -> Result<Placed, Refusal> {
        let at = self.cursor.offset();
        if self.cursor.eat('!') {
            self.blank();
            let negated = if self.cursor.peek() == Some('(') {
                self.parenthesised()?
            } else {
                let operand = self.primary()?;
                self.logical(operand)?
            };
            return Ok(Placed {
                at,
                expression: Expression::Logical(Logical::Not(Box::new(negated))),
            });
        }
        if self.cursor.peek() == Some('(') {
            let inner = self.parenthesised()?;
            return Ok(Placed {
                at,
                expression: Expression::Logical(inner),
            });
        }
        let left = self.primary()?;
        let before = self.cursor.offset();
        self.blank();
        let Some(operator) = self.operator() else {
            self.cursor.rewind(before);
            return Ok(left);
        };
        self.blank();
        let right = self.primary()?;
        let comparison = Comparison {
            left: self.comparable(left)?,
            operator,
            right: self.comparable(right)?,
        };
        Ok(Placed {
            at,
            expression: Expression::Logical(Logical::Comparison(Box::new(comparison))),
        })
    }

    /// A comparison's operator, read, where one follows.
    fn operator(&mut self) -> Option<Operator> {
        let operators = [
            ("==", Operator::Equal),
            ("!=", Operator::NotEqual),
            ("<=", Operator::LessOrEqual),
            (">=", Operator::GreaterOrEqual),
            ("<", Operator::Less),
            (">", Operator::Greater),
        ];
        operators
            .into_iter()
            .find(|(word, _)| self.cursor.eat_word(word))
            .map(|(_, operator)| operator)
    }

    /// A logical expression in parentheses, from its `(`.
    fn parenthesised(&mut self) -> Result<Logical, Refusal> {
        let at = self.cursor.offset();
        self.cursor.advance();
        self.deeper(at)?;
        self.blank();
        let inner = self.or_expression()?;
        let logical = self.logical(inner)?;
        self.blank();
        if !self.cursor.eat(')') {
            return Err(self.cursor.refusal("'&&', '||' or ')'"));
        }
        self.depth -= 1;
        Ok(logical)
    }

    /// An operand: a literal, a query, or a function.
    fn primary(&mut self) -> Result<Placed, Refusal> {
        let at = self.cursor.offset();
        let expression = match self.cursor.peek() {
            Some('@') => {
                self.cursor.advance();
                self.query(Start::Current)?
            }
            Some('$') => {
                self.cursor.advance();
                self.query(Start::Root)?
            }
            Some(quote @ ('\'' | '"')) => Expression::Literal(Literal::String(self.string(quote)?)),
            Some('-' | '0'..='9') => Expression::Literal(Literal::Number(self.number()?)),
            Some('a'..='z') => self.word()?,
            _ => return Err(self.cursor.refusal("a literal, a query, or a function")),
        };
        Ok(Placed { at, expression })
    }

    /// A query inside a filter, after its `$` or `@`.
    fn query(&mut self, start: Start) -> Result<Expression, Refusal> {
        let (segments, steps) = self.segments()?;
        Ok(Expression::Query(FilterQuery { start, segments }, steps))
    }

    /// A number literal (`number`).
    fn number(&mut self) -> Result<Number, Refusal> {
        let start = self.cursor.offset();
        self.cursor.eat('-');
        match self.cursor.peek() {
            Some('0') => {
                self.cursor.advance();
                if self.cursor.peek().is_some_and(|next| next.is_ascii_digit()) {
                    return Err(self.cursor.refusal("a number without a leading 0"));
                }
            }
            Some('1'..='9') => self.digits("a digit")?,
            _ => return Err(self.cursor.refusal("a digit")),
        }
        let mut integral = true;
        if self.cursor.eat('.') {
            integral = false;
            self.digits("a digit after the decimal point")?;
        }
        if self.cursor.eat('e') || self.cursor.eat('E') {
            integral = false;
            if !self.cursor.eat('+') {
                self.cursor.eat('-');
            }
            self.digits("a digit of the exponent")?;
        }
        let text = self.cursor.since(start);
        if integral && let Ok(integer) = text.parse::<i128>() {
            return Ok(Number::Integer(integer));
        }
        // What was read is a part of the grammar `f64::from_str` reads, so
        // the reading cannot fail; a number beyond the doubles is an
        // infinity.
        Ok(Number::Float(text.parse().unwrap_or_default()))
    }

    /// One digit or more.
    fn digits(&mut self, expected: &'static str) -> Result<(), Refusal> {
        if !self.cursor.peek().is_some_and(|next| next.is_ascii_digit()) {
            return Err(self.cursor.refusal(expected));
        }
        while self.cursor.peek().is_some_and(|next| next.is_ascii_digit()) {
            self.cursor.advance();
        }
        Ok(())
    }

    /// A word: `true`, `false`, `null`, or a function's name and its
    /// arguments.
    fn word(&mut self) -> Result<Expression, Refusal> {
        let at = self.cursor.offset();
        while matches!(self.cursor.peek(), Some('a'..='z' | '0'..='9' | '_')) {
            self.cursor.advance();
        }
        let word = self.cursor.since(at);
        if self.cursor.peek() == Some('(') {
            return self.function(word, at);
        }
        match word {
            "true" => Ok(Expression::Literal(Literal::Boolean(true))),
            "false" => Ok(Expression::Literal(Literal::Boolean(false))),
            "null" => Ok(Expression::Literal(Literal::Null)),
            _ => Err(self.cursor.refusal_at(
                at,
                "a literal, a query, or a function",
                &format!("the word '{word}'"),
            )),
        }
    }

    /// A function expression, from its `(`, whose name `word` began at the
    /// byte `at`.
    fn function(&mut self, word: &str, at: usize) -> Result<Expression, Refusal> {
        let name = match word {
            "length" => Name::Length,
            "count" => Name::Count,
            "match" => Name::Match,
            "search" => Name::Search,
            "value" => Name::Value,
            _ => {
                return Err(self.cursor.refusal_at(
                    at,
                    "a function of RFC 9535: length, count, match, search or value",
                    &format!("the function '{word}'"),
                ));
            }
        };
        self.cursor.advance();
        self.deeper(at)?;
        self.blank();
        let mut arguments = Vec::new();
        if !self.cursor.eat(')') {
            loop {
                arguments.push(self.or_expression()?);
                self.blank();
                if self.cursor.eat(')') {
                    break;
                }
                if !self.cursor.eat(',') {
                    return Err(self
                        .cursor
                        .refusal("',' or ')' after a function's argument"));
                }
                self.blank();
            }
        }
        self.depth -= 1;
        match name {
            Name::Length => {
                let [text] = self.exactly(arguments, at, "one argument to length()")?;
                Ok(Expression::Value(Function::Length(self.comparable(text)?)))
            }
            Name::Count => {
                let [nodes] = self.exactly(arguments, at, "one argument to count()")?;
                Ok(Expression::Value(Function::Count(self.nodes(nodes)?)))
            }
            Name::Value => {
                let [nodes] = self.exactly(arguments, at, "one argument to value()")?;
                Ok(Expression::Value(Function::Value(self.nodes(nodes)?)))
            }
            Name::Match | Name::Search => {
                let [text, pattern] = self.exactly(
                    arguments,
                    at,
                    "two arguments to match() and search(): a text and an I-Regexp",
                )?;
                let text = self.comparable(text)?;
                let place = pattern.at;
                let pattern = match self.comparable(pattern)? {
                    // An I-Regexp past a bound of this crate's would be
                    // false wherever it is tested, and silently so: it is
                    // refused, where the query can still be mended.
                    Comparable::Literal(Literal::String(source)) => match Regexp::read(&source) {
                        Ok(regexp) => Pattern::Literal(Some(regexp)),
                        Err(refusal) if Regexp::beyond_bound(&refusal) => {
                            return Err(self.cursor.refusal_at(
                                place,
                                refusal.expected(),
                                &format!(
                                    "{} at character {} of the pattern",
                                    refusal.found(),
                                    refusal.at()
                                ),
                            ));
                        }
                        Err(refusal) => self.unmatched(
                            place,
                            refusal.expected(),
                            &format!(
                                "{} at character {} of the pattern",
                                refusal.found(),
                                refusal.at()
                            ),
                        ),
                    },
                    Comparable::Literal(Literal::Number(_)) => {
                        self.unmatched(place, "a string, an I-Regexp", "a number")
                    }
                    Comparable::Literal(Literal::Boolean(_)) => {
                        self.unmatched(place, "a string, an I-Regexp", "a truth value")
                    }
                    Comparable::Literal(Literal::Null) => {
                        self.unmatched(place, "a string, an I-Regexp", "null")
                    }
                    found => Pattern::Found(found),
                };
                Ok(Expression::Test(Test {
                    whole: name == Name::Match,
                    text,
                    pattern,
                }))
            }
        }
    }

    /// The pattern of a literal at the byte `at` that no text matches
    /// (RFC 9535, section 2.4.6: the function is false), which is kept,
    /// the first such one, as a refusal there: the query is well formed and
    /// read, and a caller that would rather refuse it says so by
    /// [`Query::unmatchable`](super::Query::unmatchable).
    fn unmatched(&mut self, at: usize, expected: &'static str, found: &str) -> Pattern {
        if self.unmatchable.is_none() {
            self.unmatchable = Some(self.cursor.refusal_at(at, expected, found));
        }
        Pattern::Literal(None)
    }

    /// `arguments`, of a function whose name began at the byte `at`, which
    /// takes `N` of them.
    fn exactly<const N: usize>(
        &self,
        arguments: Vec<Placed>,
        at: usize,
        expected: &'static str,
    ) -> Result<[Placed; N], Refusal> {
        <[Placed; N]>::try_from(arguments).map_err(|arguments| {
            let found = if arguments.len() == 1 {
                "1 argument".to_owned()
            } else {
                format!("{} arguments", arguments.len())
            };
            self.cursor.refusal_at(at, expected, &found)
        })
    }

    /// `placed` where a logical expression stands: a filter's, a test's, an
    /// operand of `!`, `&&` or `||`.
    fn logical(&self, placed: Placed) -> Result<Logical, Refusal> {
        match placed.expression {
            Expression::Logical(logical) => Ok(logical),
            Expression::Query(query, _) => Ok(Logical::Exists(query)),
            Expression::Test(test) => Ok(Logical::Test(Box::new(test))),
            Expression::Literal(_) | Expression::Value(_) => Err(self.cursor.refusal_at(
                placed.at,
                "a test -- a query, match() or search() -- or a comparison",
                kind(&placed.expression),
            )),
        }
    }

    /// `placed` where a value stands: a side of a comparison, an argument
    /// of `ValueType`.
    fn comparable(&self, placed: Placed) -> Result<Comparable, Refusal> {
        match placed.expression {
            Expression::Literal(literal) => Ok(Comparable::Literal(literal)),
            Expression::Query(query, Some(steps)) => Ok(Comparable::Singular(SingularQuery {
                start: query.start,
                steps,
            })),
            Expression::Value(function) => Ok(Comparable::Function(Box::new(function))),
            Expression::Query(_, None) | Expression::Test(_) | Expression::Logical(_) => {
                Err(self.cursor.refusal_at(
                    placed.at,
                    "a value: a literal, a singular query, or length(), count() or value()",
                    kind(&placed.expression),
                ))
            }
        }
    }

    /// `placed` where a nodelist stands: an argument of `NodesType`.
    fn nodes(&self, placed: Placed) -> Result<FilterQuery, Refusal> {
        match placed.expression {
            Expression::Query(query, _) => Ok(query),
            Expression::Literal(_)
            | Expression::Value(_)
            | Expression::Test(_)
            | Expression::Logical(_) => Err(self.cursor.refusal_at(
                placed.at,
                "a query, whose nodes count() and value() take",
                kind(&placed.expression),
            )),
        }
    }
}

/// What `expression` is, said where it stands in the wrong place.
fn kind(expression: &Expression) -> &'static str {
    match expression {
        Expression::Literal(_) => "a literal",
        Expression::Query(..) => "a query that may select more than one node",
        Expression::Value(_) => "a function of a value result",
        Expression::Test(_) => "a function of a logical result",
        Expression::Logical(_) => "a logical expression",
    }
}

/// Whether a member name's shorthand may begin with `character`
/// (`name-first`).
fn name_first(character: char) -> bool {
    character.is_ascii_alphabetic() || character == '_' || !character.is_ascii()
}

/// Whether a member name's shorthand may go on with `character`
/// (`name-char`).
fn name_character(character: char) -> bool {
    name_first(character) || character.is_ascii_digit()
}
