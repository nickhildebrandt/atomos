// SPDX-License-Identifier: Apache-2.0

//! A `JSONPath` query (RFC 9535): read, and asked of a JSON value.

mod evaluation;
mod reading;
mod tree;

use std::fmt;

use atomos_json::Value;

use self::tree::Segment;
use crate::MOST_WORK;
use crate::path::NormalizedPath;
use crate::refusal::Refusal;
use crate::work::Exceeded;

/// A `JSONPath` query as RFC 9535 defines it, well formed and well typed.
///
/// Two queries are equal where their texts are: `$.a` and `$['a']` select
/// the same nodes, and are two queries.
#[derive(Debug, Clone)]
pub struct Query {
    /// The text it was read from.
    text: String,
    /// Its segments, in order.
    segments: Vec<Segment>,
    /// Whether it is a singular query.
    singular: bool,
    /// Its first literal pattern no text matches, said where it is.
    unmatchable: Option<Refusal>,
}

impl Query {
    /// Read a query (CONTRIBUTING §5d: every parser is named `read`).
    ///
    /// # Errors
    ///
    /// [`Refusal`], at the character the text stops being a query at: one
    /// that is not RFC 9535's grammar (Appendix A), an index or a slice's
    /// parameter beyond I-JSON's exact integers, a function the RFC does
    /// not define, an expression where its place takes another type
    /// (section 2.4.3), a text longer than
    /// [`LONGEST_QUERY`](crate::LONGEST_QUERY) bytes, or one nested deeper
    /// than [`MOST_DEPTH`](crate::MOST_DEPTH).
    pub fn read(text: &str) -> Result<Self, Refusal> {
        let read = reading::read(text)?;
        Ok(Self {
            text: text.to_owned(),
            segments: read.segments,
            singular: read.singular,
            unmatchable: read.unmatchable,
        })
    }

    /// The nodes it selects, in RFC 9535's order, within a bounded amount
    /// of work: at most [`MOST_WORK`](crate::MOST_WORK) units.
    ///
    /// # Errors
    ///
    /// [`Exceeded`], where selecting would take more work than that.
    pub fn select<'a>(&self, document: &'a Value) -> Result<Vec<Node<'a>>, Exceeded> {
        self.select_within(document, MOST_WORK)
    }

    /// The nodes it selects, in RFC 9535's order, within at most `most`
    /// units of work ([`MOST_WORK`](crate::MOST_WORK) says what a unit is).
    ///
    /// # Errors
    ///
    /// [`Exceeded`], where selecting would take more work than `most`.
    pub fn select_within<'a>(
        &self,
        document: &'a Value,
        most: u64,
    ) -> Result<Vec<Node<'a>>, Exceeded> {
        evaluation::select(&self.segments, document, most)
    }

    /// Whether it is a singular query (RFC 9535, section 2.3.5.1): one of
    /// names and indexes alone, each in a child segment of its own and
    /// written without a blank inside its brackets, so that it selects
    /// at most one node.
    #[must_use]
    pub fn is_singular(&self) -> bool {
        self.singular
    }

    /// The first literal pattern of a `match()` or `search()` in it that no
    /// text matches, said as a refusal where it begins: one that is no
    /// I-Regexp (RFC 9485), or no string at all. RFC 9535 reads such a
    /// query and makes the function false wherever it is asked (section
    /// 2.4.6), so that the query is the RFC's; a caller that would sooner
    /// refuse a test that can only answer one way refuses it by this.
    #[must_use]
    pub fn unmatchable(&self) -> Option<&Refusal> {
        self.unmatchable.as_ref()
    }
}

impl PartialEq for Query {
    fn eq(&self, other: &Self) -> bool {
        self.text == other.text
    }
}

impl Eq for Query {}

/// The text the query was read from.
impl fmt::Display for Query {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.text)
    }
}

/// A node a query selected: where it is, and its value.
#[derive(Debug, Clone, PartialEq)]
pub struct Node<'a> {
    /// Where it is in the document.
    pub path: NormalizedPath,
    /// Its value.
    pub value: &'a Value,
}
