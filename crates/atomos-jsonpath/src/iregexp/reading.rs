// SPDX-License-Identifier: Apache-2.0

//! The reader of an I-Regexp: RFC 9485's grammar (section 3, Figure 1),
//! read by recursive descent, with the two restrictions the grammar alone
//! does not say -- `[^]` is no class (section 3), and, as XML Schema Part 2
//! (appendix F) requires, a range runs upwards and a quantifier's least
//! count is no larger than its most -- and the size of the program the
//! regexp compiles to counted as it is read.

use super::LARGEST_PROGRAM;
use super::category;
use super::class::{Class, Item};
use crate::MOST_DEPTH;
use crate::cursor::Cursor;
use crate::refusal::Refusal;

/// What a regexp is refused as expecting where its program would be
/// larger than [`LARGEST_PROGRAM`].
pub(crate) const LARGER: &str =
    "a regexp whose program, and each part of it, holds at most 10000 instructions";

/// What a regexp is refused as expecting where its groups would nest
/// deeper than [`MOST_DEPTH`].
pub(crate) const DEEPER: &str = "a regexp whose groups nest at most 64 deep";

/// A regexp, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Node {
    /// A character, itself.
    Character(char),
    /// One character of the class of this index among the regexp's
    /// classes: each held once, however often a repetition copies it.
    Class(usize),
    /// These, one after another; nothing, where there are none.
    Concatenation(Vec<Node>),
    /// One of these.
    Alternation(Vec<Node>),
    /// This, repeated.
    Repetition {
        /// What is repeated.
        node: Box<Node>,
        /// How often at least.
        least: u32,
        /// How often at most; without bound where none.
        most: Option<u32>,
    },
}

/// A node, and the instructions it compiles to, counted as
/// `program::emit` writes them -- a repetition's every copy counted as
/// one instruction at least, so that writing it out is bounded too.
#[derive(Debug)]
struct Sized {
    /// The node.
    node: Node,
    /// Its instructions.
    size: usize,
}

/// `text` read as an I-Regexp: what it says, and the classes it reads.
pub(super) fn read(text: &str) -> Result<(Node, Vec<Class>), Refusal> {
    let mut reader = Reader {
        cursor: Cursor::new(text),
        depth: 0,
        classes: Vec::new(),
    };
    let regexp = reader.alternation()?;
    if reader.cursor.peek().is_some() {
        return Err(reader
            .cursor
            .refusal("'|' or the end of the regexp, a ')' without its '('"));
    }
    Ok((regexp.node, reader.classes))
}

/// A regexp being read.
#[derive(Debug)]
struct Reader<'t> {
    /// Where reading stands.
    cursor: Cursor<'t>,
    /// How deeply groups have nested.
    depth: usize,
    /// The classes read so far.
    classes: Vec<Class>,
}

impl Reader<'_> {
    /// `size` instructions, made at the byte `at`; refused past
    /// [`LARGEST_PROGRAM`].
    fn bounded(&self, size: usize, at: usize) -> Result<usize, Refusal> {
        if size > LARGEST_PROGRAM {
            return Err(self.cursor.refusal_at(at, LARGER, "what makes it larger"));
        }
        Ok(size)
    }

    /// Branches apart by `|` (`i-regexp`).
    fn alternation(&mut self) -> Result<Sized, Refusal> {
        let first = self.branch()?;
        if self.cursor.peek() != Some('|') {
            return Ok(first);
        }
        let mut size = first.size;
        let mut branches = vec![first.node];
        while self.cursor.peek() == Some('|') {
            let at = self.cursor.offset();
            self.cursor.advance();
            let branch = self.branch()?;
            size = self.bounded(size.saturating_add(branch.size).saturating_add(2), at)?;
            branches.push(branch.node);
        }
        Ok(Sized {
            node: Node::Alternation(branches),
            size,
        })
    }

    /// Pieces one after another, up to a `|`, a `)` or the end (`branch`).
    fn branch(&mut self) -> Result<Sized, Refusal> {
        let mut pieces = Vec::new();
        let mut size: usize = 0;
        while let Some(next) = self.cursor.peek()
            && next != '|'
            && next != ')'
        {
            let at = self.cursor.offset();
            let piece = self.piece()?;
            size = self.bounded(size.saturating_add(piece.size), at)?;
            pieces.push(piece.node);
        }
        Ok(Sized {
            node: Node::Concatenation(pieces),
            size,
        })
    }

    /// An atom and its quantifier, if it has one (`piece`).
    fn piece(&mut self) -> Result<Sized, Refusal> {
        let atom = self.atom()?;
        let at = self.cursor.offset();
        let (least, most) = if self.cursor.eat('*') {
            (0, None)
        } else if self.cursor.eat('+') {
            (1, None)
        } else if self.cursor.eat('?') {
            (0, Some(1))
        } else if self.cursor.peek() == Some('{') {
            self.range_quantifier()?
        } else {
            return Ok(atom);
        };
        // Each copy is one instruction at least; a copy that may be left
        // out adds a split, and a repetition without bound a split and a
        // jump.
        let copy = atom.size.max(1);
        let required = copy.saturating_mul(usize::try_from(least).unwrap_or(usize::MAX));
        let optional = match most {
            None => atom.size.saturating_add(2),
            Some(most) => usize::try_from(most - least)
                .unwrap_or(usize::MAX)
                .saturating_mul(atom.size.saturating_add(1)),
        };
        let size = self.bounded(required.saturating_add(optional), at)?;
        Ok(Sized {
            node: Node::Repetition {
                node: Box::new(atom.node),
                least,
                most,
            },
            size,
        })
    }

    /// A quantifier in braces (`range-quantifier`): its least and its most
    /// count, none for no bound.
    fn range_quantifier(&mut self) -> Result<(u32, Option<u32>), Refusal> {
        let at = self.cursor.offset();
        self.cursor.advance();
        let least = self.count()?;
        let most = if self.cursor.eat(',') {
            if self.cursor.peek().is_some_and(|next| next.is_ascii_digit()) {
                Some(self.count()?)
            } else {
                None
            }
        } else {
            Some(least)
        };
        if !self.cursor.eat('}') {
            return Err(self.cursor.refusal("'}' to close the quantifier"));
        }
        if most.is_some_and(|most| least > most) {
            return Err(self.cursor.refusal_at(
                at,
                "a quantifier whose least count is no larger than its most",
                "a larger least count",
            ));
        }
        Ok((least, most))
    }

    /// A quantifier's count (`QuantExact`), at most `u32::MAX`.
    fn count(&mut self) -> Result<u32, Refusal> {
        if !self.cursor.peek().is_some_and(|next| next.is_ascii_digit()) {
            return Err(self.cursor.refusal("a digit of the quantifier's count"));
        }
        let mut count: u32 = 0;
        while let Some(digit) = self.cursor.peek().and_then(|next| next.to_digit(10)) {
            self.cursor.advance();
            count = count.saturating_mul(10).saturating_add(digit);
        }
        Ok(count)
    }

    /// An atom: a character, a class, or a group (`atom`).
    fn atom(&mut self) -> Result<Sized, Refusal> {
        let at = self.cursor.offset();
        let node = match self.cursor.peek() {
            Some('(') => {
                self.cursor.advance();
                self.depth += 1;
                if self.depth > MOST_DEPTH {
                    return Err(self.cursor.refusal_at(at, DEEPER, "a group deeper"));
                }
                let inner = self.alternation()?;
                if !self.cursor.eat(')') {
                    return Err(self.cursor.refusal("')' to close the group"));
                }
                self.depth -= 1;
                return Ok(inner);
            }
            Some('[') => {
                self.cursor.advance();
                let class = self.class_expression()?;
                self.class(class)
            }
            Some('.') => {
                self.cursor.advance();
                self.class(Class::dot())
            }
            Some('\\') => {
                self.cursor.advance();
                self.escape()?
            }
            Some(character) if normal(character) => {
                self.cursor.advance();
                Node::Character(character)
            }
            _ => {
                return Err(self.cursor.refusal(
                    "a character, '.', an escape, a class in brackets, or a group, before \
                     any quantifier",
                ));
            }
        };
        Ok(Sized { node, size: 1 })
    }

    /// A step that reads one character of `class`, the class kept among
    /// the regexp's.
    fn class(&mut self, class: Class) -> Node {
        let index = self.classes.len();
        self.classes.push(class);
        Node::Class(index)
    }

    /// An escape outside brackets, after its backslash: a character
    /// (`SingleCharEsc`) or a category (`charClassEsc`).
    fn escape(&mut self) -> Result<Node, Refusal> {
        if let Some(item) = self.category_escape()? {
            return Ok(self.class(Class::of(false, &[item])));
        }
        Ok(Node::Character(self.single_escape()?))
    }

    /// A category escape, `p{..}` or `P{..}` after its backslash, where one
    /// follows.
    fn category_escape(&mut self) -> Result<Option<Item>, Refusal> {
        let negated = match self.cursor.peek() {
            Some('p') => false,
            Some('P') => true,
            _ => return Ok(None),
        };
        self.cursor.advance();
        if !self.cursor.eat('{') {
            return Err(self.cursor.refusal("'{' and a General Category"));
        }
        let Some(major @ ('L' | 'M' | 'N' | 'P' | 'Z' | 'S' | 'C')) = self.cursor.peek() else {
            return Err(self
                .cursor
                .refusal("a General Category: L, M, N, P, Z, S or C, and its second letter"));
        };
        self.cursor.advance();
        let minor = if self.cursor.peek() == Some('}') {
            None
        } else {
            self.cursor.peek()
        };
        let Some(name) = category::property(major, minor) else {
            return Err(self.cursor.refusal(second_letters(major)));
        };
        if minor.is_some() {
            self.cursor.advance();
        }
        if !self.cursor.eat('}') {
            return Err(self.cursor.refusal("'}' after the General Category"));
        }
        Ok(Some(Item::Property { name, negated }))
    }

    /// The character a single-character escape stands for, after its
    /// backslash (`SingleCharEsc`).
    fn single_escape(&mut self) -> Result<char, Refusal> {
        let character = match self.cursor.peek() {
            Some('n') => '\n',
            Some('r') => '\r',
            Some('t') => '\t',
            Some(
                character @ ('(' | ')' | '*' | '+' | '-' | '.' | '?' | '[' | '\\' | ']' | '^' | '{'
                | '|' | '}'),
            ) => character,
            _ => {
                return Err(self.cursor.refusal(
                    "an escape: \\n, \\r, \\t, \\p{..}, \\P{..}, or a backslash before one of \
                     ( ) * + - . ? [ \\ ] ^ { | }",
                ));
            }
        };
        self.cursor.advance();
        Ok(character)
    }

    /// A class in brackets, after its `[`, through its `]`
    /// (`charClassExpr`).
    fn class_expression(&mut self) -> Result<Class, Refusal> {
        let negated = self.cursor.eat('^');
        if negated && self.cursor.peek() == Some(']') {
            return Err(self
                .cursor
                .refusal("a class of one character at least, which [^] is not"));
        }
        let mut items = Vec::new();
        if self.cursor.eat('-') {
            items.push(Item::Range('-', '-'));
        }
        loop {
            match self.cursor.peek() {
                Some(']') if !items.is_empty() => {
                    self.cursor.advance();
                    return Ok(Class::of(negated, &items));
                }
                Some('-') if !items.is_empty() => {
                    self.cursor.advance();
                    if !self.cursor.eat(']') {
                        return Err(self.cursor.refusal("']' after a '-' that ends a class"));
                    }
                    items.push(Item::Range('-', '-'));
                    return Ok(Class::of(negated, &items));
                }
                _ => items.push(self.class_element()?),
            }
        }
    }

    /// An element of a class in brackets: a category escape, a character,
    /// or a range of characters (`CCE1`).
    fn class_element(&mut self) -> Result<Item, Refusal> {
        let at = self.cursor.offset();
        if self.cursor.peek() == Some('\\') {
            self.cursor.advance();
            if let Some(item) = self.category_escape()? {
                return Ok(item);
            }
            self.cursor.rewind(at);
        }
        let first = self.class_character()?;
        if self.cursor.peek() != Some('-') || matches!(self.cursor.peek_second(), Some(']') | None)
        {
            return Ok(Item::Range(first, first));
        }
        self.cursor.advance();
        let last = self.class_character()?;
        if first > last {
            return Err(self.cursor.refusal_at(
                at,
                "a range whose first character is no later than its last",
                "a range downwards",
            ));
        }
        Ok(Item::Range(first, last))
    }

    /// A character of a class in brackets, itself or escaped (`CCchar`).
    fn class_character(&mut self) -> Result<char, Refusal> {
        match self.cursor.peek() {
            Some('\\') => {
                self.cursor.advance();
                self.single_escape()
            }
            Some(character) if !matches!(character, '-' | '[' | ']') => {
                self.cursor.advance();
                Ok(character)
            }
            _ => Err(self.cursor.refusal(
                "a character of a class, with '-', '[', ']' and '\\' escaped, or a category",
            )),
        }
    }
}

/// Whether `character` stands for itself outside brackets (`NormalChar`).
fn normal(character: char) -> bool {
    !matches!(
        character,
        '(' | ')' | '*' | '+' | '.' | '?' | '[' | '\\' | ']' | '{' | '|' | '}'
    )
}

/// What may follow the first letter `major` of a General Category.
fn second_letters(major: char) -> &'static str {
    match major {
        'L' => "'}' or a second letter of L: l, m, o, t or u",
        'M' => "'}' or a second letter of M: c, e or n",
        'N' => "'}' or a second letter of N: d, l or o",
        'P' => "'}' or a second letter of P: c, d, e, f, i, o or s",
        'Z' => "'}' or a second letter of Z: l, p or s",
        'S' => "'}' or a second letter of S: c, k, m or o",
        _ => "'}' or a second letter of C: c, f, n or o",
    }
}
