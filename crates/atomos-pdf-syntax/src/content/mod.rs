// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `content` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// each operation's bytes, the operands bounded by keeping the nearest, the
// tokens that are no operand said as operators of their own instead of
// skipped, the operands' bytes held to the document's budget and the stop
// said with its place are atomos's own.

//! The operations of a content stream (ISO 32000-2 section 7.8.2).
//!
//! A content stream is a sequence of operations in postfix notation: the
//! operands -- objects of section 7.3, which hold no references here --
//! and then the operator, a keyword of Annex A that uses them:
//!
//! ```text
//! operation = (trivia | operand)* operator
//! operand   = number | string | name | array | dictionary | "true" | "false" | "null"
//! operator  = keyword            ; a run of regular characters, Annex A
//!           | "BI" dictionary "ID" white-space data "EI"
//! ```
//!
//! [`Operations`] reads them one at a time, each with the [`Operation::bytes`]
//! it was read from -- its first operand's first byte to its operator's
//! last --, which the interpreter makes the provenance of whatever the
//! operation draws, so that an item of a page's display list is found
//! again in the stream that made it.
//!
//! # Leniencies
//!
//! - *A token that is no operand* -- a stray `)`, `]`, `}`, `>` or `>>`,
//!   `{`, a number glued to letters (`12abc`) -- reads as an operator
//!   Annex A does not define ([`Operator::Unknown`]) with that token as
//!   its keyword: the interpreter meets it as any unknown operator, and
//!   says it.
//! - *Operands beyond the most any operator takes* ([`MOST_OPERANDS`]):
//!   the earliest are let go, so that a stream of numbers without an
//!   operator holds no more than that; an operator reads the operands
//!   nearest it, which are kept.
//! - *An inline image's end*: `EI` may occur in an image's data, so the
//!   end is the first `EI` after white space that content follows, and
//!   once no later `EI` is followed by content, the first `EI` itself:
//!   every search reads each byte of the stream a bounded number of
//!   times, so that the images of a stream are found in time linear in
//!   its length (upstream #1979).
//!
//! # Stops
//!
//! Where a token can be read neither as an operand nor as an operator --
//! an array or dictionary nested past the document's bound, an unclosed
//! string, an inline image without its `EI` -- the reading stops there,
//! and [`Operations::stop`] says where and why: what follows is not
//! interpreted, and the interpreter says so.

mod inline;
mod operator;

use core::ops::Range;

use crate::context::Context;
use crate::object::{Dictionary, Null, Number, Object, Origin, Stream};
use crate::reader::Reader;
use crate::trivia::is_regular_character;

pub use operator::Operator;

/// The most operands any operator takes: `scn` with the 32 components of
/// the largest `DeviceN` space and a pattern's name (Annex C, table C.1's
/// limit on a `DeviceN` space's colourants).
pub const MOST_OPERANDS: usize = 33;

/// Why the reading of a content stream stopped before its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// The token at `offset` is neither an operand nor an operator: an
    /// array or dictionary nested past the document's bound, or a string
    /// without its end.
    Unreadable {
        /// Where the token starts.
        offset: usize,
    },
    /// The inline image `BI` begins at `offset` has no dictionary ended
    /// by `ID`, or no `EI` after its data.
    ImageUnterminated {
        /// Where its `BI` starts.
        offset: usize,
    },
}

impl Stop {
    /// Where the reading stopped.
    #[must_use]
    pub fn offset(self) -> usize {
        match self {
            Self::Unreadable { offset } | Self::ImageUnterminated { offset } => offset,
        }
    }
}

/// An operation of a content stream: its operator, its operands and the
/// bytes it was read from. For [`Operator::InlineImage`], the one operand
/// is the image, a [`Stream`] of its dictionary and its data up to `EI`,
/// the white space before `EI` included: a decode reads the rows the
/// dictionary states, and no byte past them.
#[derive(Debug)]
pub struct Operation<'o, 'a> {
    operator: Operator,
    keyword: &'a [u8],
    operands: &'o [Object<'a>],
    bytes: Range<usize>,
}

impl<'o, 'a> Operation<'o, 'a> {
    /// The operator.
    #[must_use]
    pub fn operator(&self) -> Operator {
        self.operator
    }

    /// The operator's keyword as the stream spells it.
    #[must_use]
    pub fn keyword(&self) -> &'a [u8] {
        self.keyword
    }

    /// The operands, in the stream's order, at most [`MOST_OPERANDS`].
    #[must_use]
    pub fn operands(&self) -> &'o [Object<'a>] {
        self.operands
    }

    /// The `count` operands nearest the operator, or none where fewer were
    /// given: an operator reads its operands from those nearest it, so
    /// that an earlier stray operand does not shift them (upstream's
    /// rule, kept).
    #[must_use]
    pub fn last(&self, count: usize) -> Option<&'o [Object<'a>]> {
        let start = self.operands.len().checked_sub(count)?;
        self.operands.get(start..)
    }

    /// The `N` numbers nearest the operator, each as an `f64`, or none
    /// where fewer were given or one of them is no number.
    #[must_use]
    pub fn numbers<const N: usize>(&self) -> Option<[f64; N]> {
        let operands = self.last(N)?;
        let mut numbers = [0.0; N];
        for (number, operand) in numbers.iter_mut().zip(operands) {
            let Object::Number(value) = operand else {
                return None;
            };
            *number = value.as_f64();
        }
        Some(numbers)
    }

    /// The bytes of the stream the operation was read from: from its first
    /// operand's first byte -- its operator's where it has none -- to its
    /// operator's last, an inline image's `EI` included.
    #[must_use]
    pub fn bytes(&self) -> Range<usize> {
        self.bytes.clone()
    }
}

/// The operations of a content stream, read one at a time.
#[derive(Debug, Clone)]
pub struct Operations<'a> {
    reader: Reader<'a>,
    context: &'a Context,
    operands: Vec<Object<'a>>,
    images: inline::Images,
    stop: Option<Stop>,
}

impl<'a> Operations<'a> {
    /// The operations of the decoded content stream `bytes` of `context`'s
    /// document: its operands' decoded strings and names and its inline
    /// images' dictionaries are held of the document's budget, as its
    /// other objects are (REQ-PDF-5).
    #[must_use]
    pub fn new(bytes: &'a [u8], context: &'a Context) -> Self {
        Self {
            reader: Reader::new(bytes),
            context,
            operands: Vec::new(),
            images: inline::Images::default(),
            stop: None,
        }
    }

    /// Where and why the reading stopped before the stream's end; none
    /// while it reads or after it read to the end.
    #[must_use]
    pub fn stop(&self) -> Option<Stop> {
        self.stop
    }

    /// The next operation; none at the stream's end or where it stopped
    /// ([`Operations::stop`]). Operands after the last operator are no
    /// operation, and are let go.
    #[expect(
        clippy::should_implement_trait,
        reason = "an operation borrows its operands from the reading, which an Iterator's item cannot"
    )]
    pub fn next(&mut self) -> Option<Operation<'_, 'a>> {
        if self.stop.is_some() {
            return None;
        }
        self.operands.clear();
        let mut start = None;
        let origin = Origin::Content {
            context: self.context,
        };
        loop {
            self.reader.skip_white_spaces_and_comments();
            let offset = self.reader.offset();
            let first = self.reader.peek_byte()?;
            let operand = match first {
                b'.' | b'+' | b'-' | b'0'..=b'9' => {
                    Number::read(&mut self.reader).map(Object::Number)
                }
                b'/' | b'[' | b'(' | b'<' => Some(self.read_operand(origin, offset)?),
                _ => None,
            };
            if let Some(operand) = operand {
                self.push(operand);
                start.get_or_insert(offset);
                continue;
            }
            let keyword = self.read_keyword();
            match keyword {
                b"true" | b"false" | b"null" => {
                    self.push(match keyword {
                        b"true" => Object::Boolean(true),
                        b"false" => Object::Boolean(false),
                        _ => Object::Null(Null),
                    });
                    start.get_or_insert(offset);
                    continue;
                }
                _ => {}
            }
            let operator = Operator::from_keyword(keyword);
            if operator == Operator::InlineImage {
                // The image is the operation's one operand; what came
                // before `BI` is no operand of it.
                self.operands.clear();
                start = Some(offset);
                if self.read_image().is_none() {
                    self.stop = Some(Stop::ImageUnterminated { offset });
                    return None;
                }
            }
            return Some(Operation {
                operator,
                keyword,
                operands: &self.operands,
                bytes: start.unwrap_or(offset)..self.reader.offset(),
            });
        }
    }

    /// The operand at `offset`, a string, a name, an array or a
    /// dictionary; `None` -- the reading stopped -- where none can be
    /// read there.
    fn read_operand(&mut self, origin: Origin<'a>, offset: usize) -> Option<Object<'a>> {
        let object = Object::read(&mut self.reader, origin);
        if object.is_none() {
            self.stop = Some(Stop::Unreadable { offset });
        }
        object
    }

    /// Keeps `operand`, letting the earliest go past [`MOST_OPERANDS`].
    fn push(&mut self, operand: Object<'a>) {
        if self.operands.len() == MOST_OPERANDS {
            self.operands.remove(0);
        }
        self.operands.push(operand);
    }

    /// The keyword at the reader: a run of regular characters, or a
    /// delimiter that begins no operand -- `>>` whole, any other one
    /// byte.
    fn read_keyword(&mut self) -> &'a [u8] {
        let start = self.reader.offset();
        if self.reader.forward_while_1(is_regular_character).is_none()
            && self.reader.forward_tag(b">>").is_none()
        {
            self.reader.forward();
        }
        self.reader
            .range(start..self.reader.offset())
            .unwrap_or_default()
    }

    /// Reads an inline image, the reader past its `BI`, and keeps it as
    /// the one operand; `None` where it has no dictionary ended by `ID`
    /// or no end.
    fn read_image(&mut self) -> Option<()> {
        let tail = self.reader.tail()?;
        let (dictionary, read) = Dictionary::read_inline(tail, self.context)?;
        self.reader.skip_bytes(read)?;
        // One white space after `ID` (section 8.9.7), which the ASCII
        // filters do without.
        let _ = self
            .reader
            .forward_if(crate::trivia::is_white_space_character);
        let data = self.reader.tail()?;
        let end = self.images.end(data)?;
        self.operands
            .push(Object::Stream(Stream::new(data.get(..end)?, dictionary)));
        self.reader.skip_bytes(end + 2)
    }
}
