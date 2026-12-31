// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/parse_tree.rs`; its node references held by the
//! node's place in its tree in place of a pointer, its places saturated, its
//! items documented and its tests added.
//!
//! A parsed script as the executor holds it: the source text with its syntax
//! tree ([`ParsedSource`]), a reference to one node of it held together with
//! the script ([`NodeRef`]), the line of a node, and the token the parser
//! reads ([`ParseToken`]). A module of its own between the parser (`ast`),
//! which makes the tree, and the executor (`parse_execution`, `parser`),
//! which keeps parts of it alive while jobs, functions and blocks run.

use std::cmp::Ordering;
use std::fmt;
use std::marker::PhantomData;
use std::num::NonZeroU32;
use std::ops::Deref;
use std::ptr::NonNull;
use std::sync::Arc;

use atomos_aosh_common::{assert_send, assert_sync};
use atomos_aosh_wcstringutil::count_newlines;

use crate::ast::{self, Ast, Castable, Cursor, JobList, Node, Place};
use crate::parse_constants::{
    ParseErrorCode, ParseErrorList, ParseKeyword, ParseTokenType, ParseTreeFlags, SourceOffset,
    SourceRange, token_type_user_presentable_description,
};
use crate::prelude::*;
use crate::tokenizer;

/// A token as the parser reads it: its type, its keyword, what the parser
/// asks of its text, and its place in the source.
#[derive(Debug, Clone, Copy)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is one independent question the parser asks of a token's text, as fish keeps them"
)]
pub struct ParseToken {
    /// The type of the token as represented by the parser.
    pub typ: ParseTokenType,
    /// Any keyword represented by this token.
    pub keyword: ParseKeyword,
    /// Whether the source begins with a dash.
    pub has_dash_prefix: bool,
    /// Whether the source looks like `-h` or `--help`.
    pub is_help_argument: bool,
    /// Whether the source is exactly `--`.
    pub is_double_dash: bool,
    /// For a [`ParseTokenType::End`], whether the source is a newline.
    pub is_newline: bool,
    /// Whether this token is a string like `FOO=bar`.
    pub may_be_variable_assignment: bool,
    /// If this is a tokenizer error, that error.
    pub tok_error: tokenizer::Error,
    /// The offset of the token in the source, [`SourceOffset::MAX`] where
    /// unknown.
    pub source_start: SourceOffset,
    /// The length of the token in the source.
    pub source_length: SourceOffset,
}

impl ParseToken {
    /// A token of the type `typ`, of no keyword, no flag, no error and an
    /// unknown place.
    #[must_use]
    pub fn new(typ: ParseTokenType) -> Self {
        ParseToken {
            typ,
            keyword: ParseKeyword::None,
            has_dash_prefix: false,
            is_help_argument: false,
            is_double_dash: false,
            is_newline: false,
            may_be_variable_assignment: false,
            tok_error: tokenizer::Error::None,
            source_start: SourceOffset::MAX,
            source_length: 0,
        }
    }

    /// Sets the token's offset in the source; an offset beyond what a
    /// [`SourceOffset`] holds is kept as unknown ([`SourceOffset::MAX`]).
    pub fn set_source_start(&mut self, value: usize) {
        self.source_start = saturated(value);
    }

    /// The token's offset in the source.
    #[must_use]
    pub fn source_start(&self) -> usize {
        self.source_start as usize
    }

    /// Sets the token's length; a length beyond what a [`SourceOffset`]
    /// holds is kept as [`SourceOffset::MAX`].
    pub fn set_source_length(&mut self, value: usize) {
        self.source_length = saturated(value);
    }

    /// The token's length in the source.
    #[must_use]
    pub fn source_length(&self) -> usize {
        self.source_length as usize
    }

    /// The token's range in the source; its start may be unknown.
    #[must_use]
    pub fn range(&self) -> SourceRange {
        SourceRange {
            start: self.source_start,
            length: self.source_length,
        }
    }

    /// Whether the token is a string that begins with a dash.
    #[must_use]
    pub fn is_dash_prefix_string(&self) -> bool {
        self.typ == ParseTokenType::String && self.has_dash_prefix
    }

    /// Whether the token is a string that is exactly `--`.
    #[must_use]
    pub fn is_double_dash_string(&self) -> bool {
        self.typ == ParseTokenType::String && self.is_double_dash
    }

    /// The token's description for a person, as an error message names it.
    #[must_use]
    pub fn user_presentable_description(&self) -> WString {
        token_type_user_presentable_description(self.typ, self.keyword)
    }
}

/// `value` as a [`SourceOffset`], or [`SourceOffset::MAX`] where it holds
/// no more.
fn saturated(value: usize) -> SourceOffset {
    SourceOffset::try_from(value).unwrap_or(SourceOffset::MAX)
}

impl From<tokenizer::Error> for ParseErrorCode {
    fn from(error: tokenizer::Error) -> Self {
        match error {
            tokenizer::Error::None => ParseErrorCode::None,
            tokenizer::Error::UnterminatedQuote => ParseErrorCode::TokenizerUnterminatedQuote,
            tokenizer::Error::UnterminatedSubshell => ParseErrorCode::TokenizerUnterminatedSubshell,
            tokenizer::Error::UnterminatedSlice => ParseErrorCode::TokenizerUnterminatedSlice,
            tokenizer::Error::UnterminatedEscape => ParseErrorCode::TokenizerUnterminatedEscape,
            tokenizer::Error::InvalidPipe
            | tokenizer::Error::ClosingUnopenedSubshell
            | tokenizer::Error::IllegalSlice
            | tokenizer::Error::ClosingUnopenedBrace
            | tokenizer::Error::UnterminatedBrace
            | tokenizer::Error::UnexpectedPcloseWantedBclose
            | tokenizer::Error::UnexpectedPcloseWantedSclose
            | tokenizer::Error::UnexpectedBcloseWantedPclose
            | tokenizer::Error::UnexpectedBcloseWantedSclose => ParseErrorCode::TokenizerOther,
        }
    }
}

/// A parse tree and the source text it was read from.
pub struct ParsedSource {
    /// The source text.
    pub src: WString,
    /// The syntax tree of `src`.
    pub ast: Ast,
}

const _: () = assert_send::<ParsedSource>();
const _: () = assert_sync::<ParsedSource>();

impl fmt::Debug for ParsedSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ParsedSource")
            .field("src", &self.src)
            .finish_non_exhaustive()
    }
}

/// What [`ParsedSource::lineno_for_offset`] remembers between two calls,
/// so that the lines of many nodes of one source, asked in order, are
/// counted once: the source last asked of, an offset in it and the number
/// of newlines before it.
#[derive(Debug, Default)]
pub struct SourceLineCache {
    /// The source last asked of, by its address alone (never read through).
    last_source: Option<NonNull<ParsedSource>>,
    /// The offset up to which newlines were counted, exclusive.
    offset: usize,
    /// The number of newlines before `offset`.
    count: usize,
}

impl ParsedSource {
    /// A parsed source of the text `src` and its tree `ast`.
    #[must_use]
    pub fn new(src: WString, ast: Ast) -> Self {
        ParsedSource { src, ast }
    }

    /// The 1-based line of `offset` in the source, counted from where
    /// `cache` last counted when it last counted in this source; a line
    /// beyond `u32::MAX` is answered as `u32::MAX`.
    ///
    /// # Panics
    ///
    /// Where `offset` lies beyond the end of the source.
    pub fn lineno_for_offset(&self, offset: usize, cache: &mut SourceLineCache) -> NonZeroU32 {
        let address = NonNull::from(self);
        if cache.last_source != Some(address) {
            cache.last_source = Some(address);
            cache.offset = 0;
            cache.count = 0;
        }

        match offset.cmp(&cache.offset) {
            Ordering::Greater => cache.count += count_newlines(&self.src[cache.offset..offset]),
            Ordering::Less => cache.count -= count_newlines(&self.src[offset..cache.offset]),
            Ordering::Equal => {}
        }
        cache.offset = offset;

        NonZeroU32::MIN.saturating_add(u32::try_from(cache.count).unwrap_or(u32::MAX))
    }

    /// The reference to the tree's top node, the script's job list.
    #[must_use]
    pub fn top_job_list(self: &Arc<Self>) -> NodeRef<JobList> {
        NodeRef::at(self, Place::top())
    }
}

/// A parsed source, shared.
pub type ParsedSourceRef = Arc<ParsedSource>;

/// A reference to a node within a parse tree, held together with the parse
/// tree, so that the node lives as long as the reference: the tree, shared,
/// and the node's place in it, its index and its path from the top, down
/// which each access reaches the node again.
pub struct NodeRef<NodeType: Node> {
    /// The parsed source whose tree holds the node.
    source: ParsedSourceRef,
    /// The node's place in the tree.
    place: Place,
    /// The node's type, which the place names in the tree.
    node_type: PhantomData<fn() -> NodeType>,
}

const _: () = assert_send::<NodeRef<JobList>>();
const _: () = assert_sync::<NodeRef<JobList>>();

impl<NodeType: Node + Castable> NodeRef<NodeType> {
    /// The reference to `node` in the tree of `source`, or `None` where
    /// `node` is no node of that tree.
    #[must_use]
    pub fn new(source: &ParsedSourceRef, node: &NodeType) -> Option<Self> {
        let place = Cursor::new(&source.ast).find(node)?;
        Some(NodeRef::at(source, place))
    }

    /// The reference to the node of `source`'s tree at `place`, which is a
    /// node of the reference's type, as the caller found it.
    #[must_use]
    pub(crate) fn at(source: &ParsedSourceRef, place: Place) -> Self {
        NodeRef {
            source: Arc::clone(source),
            place,
            node_type: PhantomData,
        }
    }

    /// The reference to the child of this node that `func` borrows from it.
    ///
    /// # Panics
    ///
    /// If `func` answers a node that is not in this node's tree, which is the
    /// caller's error: it is to select a child of the node it is handed.
    #[must_use]
    pub fn child_ref<ChildType: Node + Castable>(
        &self,
        func: impl for<'a> FnOnce(&'a NodeType) -> &'a ChildType,
    ) -> NodeRef<ChildType> {
        let node: &NodeType = self;
        let mut cursor = Cursor::at(&self.source.ast, node, &self.place);
        match cursor.find(func(node)) {
            Some(place) => NodeRef::at(&self.source, place),
            None => panic!("child_ref's selection answers a node of the tree it is handed"),
        }
    }
}

impl<NodeType: Node> NodeRef<NodeType> {
    /// The node's place in its tree.
    #[must_use]
    pub(crate) fn place(&self) -> &Place {
        &self.place
    }

    /// The whole source text of the tree this node is in.
    #[must_use]
    pub fn source_str(&self) -> &wstr {
        &self.source.src
    }

    /// The parsed source this node is in.
    #[must_use]
    pub fn parsed_source(&self) -> &ParsedSource {
        &self.source
    }

    /// The parsed source this node is in, shared.
    #[must_use]
    pub fn parsed_source_ref(&self) -> &ParsedSourceRef {
        &self.source
    }
}

impl<NodeType: Node + Castable> NodeRef<NodeType> {
    /// The offset of this node in the source, if it has a range there.
    #[must_use]
    pub fn source_offset(&self) -> Option<usize> {
        self.try_source_range().map(SourceRange::start)
    }

    /// The 1-based line of this node, or `None` where it has no range.
    #[must_use]
    pub fn lineno(&self) -> Option<NonZeroU32> {
        self.lineno_with_cache(&mut SourceLineCache::default())
    }

    /// The 1-based line of this node counted through `cache`, or `None`
    /// where it has no range.
    pub fn lineno_with_cache(&self, cache: &mut SourceLineCache) -> Option<NonZeroU32> {
        let range = self.try_source_range()?;
        Some(self.parsed_source().lineno_for_offset(range.start(), cache))
    }
}

impl<NodeType: Node> Clone for NodeRef<NodeType> {
    fn clone(&self) -> Self {
        NodeRef {
            source: Arc::clone(&self.source),
            place: self.place.clone(),
            node_type: PhantomData,
        }
    }
}

impl<NodeType: Node + Castable> Deref for NodeRef<NodeType> {
    type Target = NodeType;

    /// The node, reached through its tree down its path. The place names a
    /// node of the reference's type: a reference is made only of a node of
    /// its type found in its tree ([`NodeRef::new`],
    /// [`ParsedSource::top_job_list`]), and the tree, shared, does not change
    /// while the reference holds it.
    fn deref(&self) -> &NodeType {
        match self.place.reach(&self.source.ast).and_then(NodeType::cast) {
            Some(node) => node,
            None => unreachable!(
                "a NodeRef's place names a node of its type in its tree, which does not change"
            ),
        }
    }
}

impl<NodeType: Node + Castable> fmt::Debug for NodeRef<NodeType> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("NodeRef").field(&**self).finish()
    }
}

/// The parsed source of `src`, or `None` where it has an error and `flags`
/// do not ask to continue after one; the errors are appended to `errors`
/// where it is given.
#[must_use]
pub fn parse_source(
    src: WString,
    flags: ParseTreeFlags,
    errors: Option<&mut ParseErrorList>,
) -> Option<ParsedSourceRef> {
    let ast = ast::parse(&src, flags, errors);
    if ast.errored() && !flags.continue_after_error {
        None
    } else {
        Some(Arc::new(ParsedSource::new(src, ast)))
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;
    use std::sync::Arc;

    use super::{NodeRef, ParseToken, ParsedSource, SourceLineCache, parse_source};
    use crate::ast::{self, Statement};
    use crate::parse_constants::{
        ParseErrorCode, ParseErrorList, ParseKeyword, ParseTokenType, ParseTreeFlags, SourceOffset,
        SourceRange,
    };
    use crate::prelude::*;
    use crate::tokenizer;

    fn parsed(text: &wstr) -> Arc<ParsedSource> {
        parse_source(text.to_owned(), ParseTreeFlags::default(), None)
            .expect("the test's script parses")
    }

    mod tokens {
        use super::{
            ParseErrorCode, ParseKeyword, ParseToken, ParseTokenType, SourceOffset, SourceRange,
            tokenizer,
        };
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-6. Technique: partition. Oracle: specification.
        #[test]
        fn a_new_token_has_no_keyword_no_flag_and_an_unknown_place() {
            let token = ParseToken::new(ParseTokenType::String);
            assert_eq!(token.keyword, ParseKeyword::None);
            assert!(!token.has_dash_prefix && !token.is_help_argument && !token.is_newline);
            assert!(!token.is_double_dash && !token.may_be_variable_assignment);
            assert_eq!(token.tok_error, tokenizer::Error::None);
            assert_eq!(token.source_start(), SourceOffset::MAX as usize);
            assert_eq!(token.source_length(), 0);
        }

        /// Verifies: REQ-SHELL-6. Technique: boundary. Oracle: specification.
        #[test]
        fn a_place_beyond_a_source_offset_is_kept_as_unknown() {
            let mut token = ParseToken::new(ParseTokenType::String);
            token.set_source_start(SourceOffset::MAX as usize - 1);
            token.set_source_length(7);
            assert_eq!(token.source_start(), SourceOffset::MAX as usize - 1);
            assert_eq!(
                token.range(),
                SourceRange {
                    start: SourceOffset::MAX - 1,
                    length: 7
                }
            );
            token.set_source_start(SourceOffset::MAX as usize + 1);
            token.set_source_length(usize::MAX);
            assert_eq!(token.source_start(), SourceOffset::MAX as usize);
            assert_eq!(token.source_length(), SourceOffset::MAX as usize);
        }

        /// Verifies: REQ-SHELL-6. Technique: decision-table. Oracle: specification.
        #[test]
        fn a_dash_flag_counts_only_for_a_string_token() {
            let mut string = ParseToken::new(ParseTokenType::String);
            let mut pipe = ParseToken::new(ParseTokenType::Pipe);
            for token in [&mut string, &mut pipe] {
                token.has_dash_prefix = true;
                token.is_double_dash = true;
            }
            assert!(string.is_dash_prefix_string() && string.is_double_dash_string());
            assert!(!pipe.is_dash_prefix_string() && !pipe.is_double_dash_string());
            string.has_dash_prefix = false;
            string.is_double_dash = false;
            assert!(!string.is_dash_prefix_string() && !string.is_double_dash_string());
        }

        /// Verifies: REQ-SHELL-7. Technique: partition. Oracle: specification.
        #[test]
        fn a_token_is_described_by_its_keyword_or_else_its_type() {
            let mut token = ParseToken::new(ParseTokenType::Pipe);
            assert_eq!(
                token.user_presentable_description(),
                L!("a pipe").to_owned()
            );
            token.typ = ParseTokenType::String;
            token.keyword = ParseKeyword::End;
            assert_eq!(
                token.user_presentable_description(),
                L!("keyword: 'end'").to_owned()
            );
        }

        /// Verifies: REQ-SHELL-5. Technique: exhaustive. Oracle: specification.
        #[test]
        fn each_tokenizer_error_maps_to_its_parse_error_code() {
            use tokenizer::Error;
            let expected = [
                (Error::None, ParseErrorCode::None),
                (
                    Error::UnterminatedQuote,
                    ParseErrorCode::TokenizerUnterminatedQuote,
                ),
                (
                    Error::UnterminatedSubshell,
                    ParseErrorCode::TokenizerUnterminatedSubshell,
                ),
                (
                    Error::UnterminatedSlice,
                    ParseErrorCode::TokenizerUnterminatedSlice,
                ),
                (
                    Error::UnterminatedEscape,
                    ParseErrorCode::TokenizerUnterminatedEscape,
                ),
                (Error::InvalidPipe, ParseErrorCode::TokenizerOther),
                (
                    Error::ClosingUnopenedSubshell,
                    ParseErrorCode::TokenizerOther,
                ),
                (Error::IllegalSlice, ParseErrorCode::TokenizerOther),
                (Error::ClosingUnopenedBrace, ParseErrorCode::TokenizerOther),
                (Error::UnterminatedBrace, ParseErrorCode::TokenizerOther),
                (
                    Error::UnexpectedPcloseWantedBclose,
                    ParseErrorCode::TokenizerOther,
                ),
                (
                    Error::UnexpectedPcloseWantedSclose,
                    ParseErrorCode::TokenizerOther,
                ),
                (
                    Error::UnexpectedBcloseWantedPclose,
                    ParseErrorCode::TokenizerOther,
                ),
                (
                    Error::UnexpectedBcloseWantedSclose,
                    ParseErrorCode::TokenizerOther,
                ),
            ];
            for (fault, code) in expected {
                assert_eq!(ParseErrorCode::from(fault), code, "{fault:?}");
            }
        }
    }

    mod lines {
        use super::{NonZeroU32, ParsedSource, SourceLineCache, ast, parsed};
        use crate::parse_constants::ParseTreeFlags;
        use crate::prelude::*;

        fn line(number: u32) -> NonZeroU32 {
            NonZeroU32::new(number).expect("a line number is never zero")
        }

        /// Verifies: REQ-SHELL-7. Technique: state-transition. Oracle: specification.
        #[test]
        fn a_line_is_counted_forwards_and_backwards_through_the_cache() {
            let source = ParsedSource::new(
                L!("a\nb\nc\nd").to_owned(),
                ast::parse(L!(""), ParseTreeFlags::default(), None),
            );
            let mut cache = SourceLineCache::default();
            assert_eq!(source.lineno_for_offset(0, &mut cache), line(1));
            assert_eq!(source.lineno_for_offset(4, &mut cache), line(3));
            assert_eq!(source.lineno_for_offset(6, &mut cache), line(4));
            assert_eq!(source.lineno_for_offset(6, &mut cache), line(4));
            assert_eq!(source.lineno_for_offset(2, &mut cache), line(2));
            assert_eq!(source.lineno_for_offset(0, &mut cache), line(1));
        }

        /// Verifies: REQ-SHELL-7. Technique: state-transition. Oracle: specification.
        #[test]
        fn a_cache_of_one_source_starts_anew_for_another() {
            let first = parsed(L!("echo a\necho b\necho c"));
            let second = parsed(L!("echo d"));
            let mut cache = SourceLineCache::default();
            assert_eq!(first.lineno_for_offset(14, &mut cache), line(3));
            assert_eq!(second.lineno_for_offset(0, &mut cache), line(1));
            assert_eq!(first.lineno_for_offset(7, &mut cache), line(2));
            assert!(format!("{cache:?}").starts_with("SourceLineCache"));
        }
    }

    mod nodes {
        use std::marker::PhantomData;
        use std::sync::LazyLock;

        use super::{
            Arc, NodeRef, ParseErrorList, ParseTreeFlags, Statement, parse_source, parsed,
        };
        use crate::ast::{BlockStatement, JobList, Node as _, Place};
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-3. Technique: scenario. Oracle: specification.
        #[test]
        fn a_child_reference_outlives_every_other_hold_on_its_source() {
            let source = parsed(L!("echo a\necho b"));
            let jobs = source.top_job_list();
            let second = jobs.child_ref(|jobs| &jobs[1].job);
            drop(jobs);
            drop(source);
            assert_eq!(second.source_offset(), Some(7));
            assert_eq!(second.lineno().map(u32::from), Some(2));
            assert_eq!(second.source_str(), L!("echo a\necho b"));
            assert_eq!(Arc::strong_count(second.parsed_source_ref()), 1);
            assert_eq!(second.parsed_source().src, L!("echo a\necho b"));
        }

        /// Verifies: REQ-SHELL-3. Technique: scenario. Oracle: specification.
        #[test]
        fn a_reference_holds_a_node_found_below_the_top() {
            let source = parsed(L!("begin\n  echo a\nend"));
            let statement = NodeRef::new(&source, &source.ast.top()[0].job.statement)
                .expect("the statement is a node of the tree");
            drop(source);
            assert!(matches!(&*statement, Statement::Block(_)));
            assert_eq!(statement.lineno().map(u32::from), Some(1));
            let copy = statement.clone();
            assert_eq!(copy.place(), statement.place());
            assert!(format!("{copy:?}").starts_with("NodeRef(Block("));
        }

        /// Verifies: REQ-SHELL-3. Technique: boundary. Oracle: specification.
        ///
        /// A parsed source is its text and its tree alone: a tree that a
        /// function holds for the rest of a session carries no table of its
        /// nodes beside it (the coordinator's ruling of 2026-12-31, item 3),
        /// and a reference to a node holds the node's place, read down its
        /// path.
        #[test]
        fn a_parsed_source_is_its_text_and_its_tree_alone() {
            assert_eq!(
                size_of::<super::ParsedSource>(),
                size_of::<WString>() + size_of::<crate::ast::Ast>()
            );
            let source = parsed(L!("function f\n  echo a\nend"));
            let block: &BlockStatement = source
                .ast
                .walk()
                .find_map(|node| node.cast())
                .expect("the script defines a function");
            let definition = NodeRef::new(&source, block).expect("a node of the tree");
            let body = definition.child_ref(|block| &block.jobs);
            assert_eq!(body.source_offset(), Some(13));
            let found = NodeRef::new(&source, &definition.jobs).expect("a node of the tree");
            assert_eq!(found.place(), body.place());
        }

        /// Verifies: REQ-SHELL-3. Technique: partition. Oracle: specification.
        ///
        /// A node is referred to only together with the tree it was borrowed
        /// from: one of another tree, though of the same text, is refused.
        #[test]
        fn a_node_of_another_tree_is_no_node_of_this_one() {
            let source = parsed(L!("echo a"));
            let other = parsed(L!("echo a"));
            let statement = &other.ast.top()[0].job.statement;
            assert!(NodeRef::new(&source, statement).is_none());
            assert!(NodeRef::new(&other, statement).is_some());
        }

        /// Verifies: REQ-SHELL-3. Technique: boundary. Oracle: specification.
        ///
        /// A selection that answers a node outside the tree it is handed is
        /// the caller's error, and stops the program.
        #[test]
        #[should_panic(expected = "child_ref's selection answers a node of the tree it is handed")]
        fn a_child_selected_outside_the_tree_panics() {
            static ELSEWHERE: LazyLock<JobList> = LazyLock::new(JobList::default);
            let source = parsed(L!("echo a"));
            let _ = source.top_job_list().child_ref(|_| &*ELSEWHERE);
        }

        /// Verifies: REQ-SHELL-3. Technique: boundary. Oracle: invariant.
        ///
        /// A place that names a node of another type than its reference's is
        /// what no reference is made with; were one, reading it would stop the
        /// program rather than answer another node.
        #[test]
        #[should_panic(expected = "a NodeRef's place names a node of its type in its tree")]
        fn a_reference_whose_place_names_another_type_panics() {
            let forged: NodeRef<BlockStatement> = NodeRef {
                source: parsed(L!("begin; end")),
                place: Place::top(),
                node_type: PhantomData,
            };
            let _ = forged.end.try_source_range();
        }

        /// Verifies: REQ-SHELL-3. Technique: partition. Oracle: specification.
        #[test]
        fn a_node_without_a_range_has_no_offset_and_no_line() {
            // A lone `time` of an unfinished line leaves its statement unread.
            let flags = ParseTreeFlags {
                leave_unterminated: true,
                ..ParseTreeFlags::default()
            };
            let source = parse_source(L!("time").to_owned(), flags, None)
                .expect("an unfinished line is kept when asked to leave it unterminated");
            let jobs = source.top_job_list();
            let unsourced = jobs.child_ref(|jobs| &jobs[0].job);
            assert!(unsourced.try_source_range().is_none());
            assert_eq!(unsourced.source_offset(), None);
            assert_eq!(unsourced.lineno(), None);
        }

        /// Verifies: REQ-SHELL-6. Technique: decision-table. Oracle: specification.
        #[test]
        fn an_erroneous_script_is_kept_only_where_the_flags_ask_to_continue() {
            let mut errors = ParseErrorList::new();
            assert!(
                parse_source(
                    L!("end").to_owned(),
                    ParseTreeFlags::default(),
                    Some(&mut errors)
                )
                .is_none()
            );
            assert_eq!(errors.len(), 1);
            let flags = ParseTreeFlags {
                continue_after_error: true,
                ..ParseTreeFlags::default()
            };
            let kept = parse_source(L!("end").to_owned(), flags, None)
                .expect("the flags ask to continue after the error");
            assert!(kept.ast.errored());
            assert!(format!("{:?}", *kept).starts_with("ParsedSource { src: "));
        }
    }
}
