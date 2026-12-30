// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/ast.rs`; the error macros made methods, the
//! message catalogue's look-up cut; English only.
//!
//! The parser that builds the syntax tree: a token stream with a lookahead of three
//! tokens, and the `Populator`, which fills each node's fields from it, recovers from
//! errors and reports them. A module of its own because the tree's types in the parent
//! module are read by every caller, and how they are filled is read by none of them.

use std::ops::Deref;

use super::{
    AcceptorMut, Argument, ArgumentOrRedirection, Ast, BeginHeader, BlockStatement,
    BlockStatementHeader, BraceStatement, CheckParse, DecoratedStatement, Extras, ForHeader,
    FunctionHeader, IfStatement, JobContinuation, Keyword, Kind, KindMut, MaybeNewlines,
    MissingEnd, Node, NodeMut, NodeVisitorMut, NotStatement, Redirection, SourceRangeList,
    Statement, SwitchStatement, Token, VariableAssignment, VisitResult, WhileHeader,
    ast_kind_to_string, unescape_keyword,
};
use crate::flog::{flog, flogf};
use crate::parse_constants::{
    BAD_COMMAND_ASSIGNMENT_MESSAGE, INVALID_PIPELINE_CMD_MESSAGE, ParseError, ParseErrorCode,
    ParseErrorList, ParseKeyword, ParseTokenType, ParseTreeFlags, SOURCE_OFFSET_INVALID,
    SourceRange, token_type_user_presentable_description,
};
use crate::parse_tree::ParseToken;
use crate::prelude::*;
use crate::tokenizer::{self, TokFlags, TokenType, Tokenizer, variable_assignment_equals_pos};

/// A token stream generates a sequence of parser tokens, permitting arbitrary lookahead.
struct TokenStream<'a> {
    // We implement a queue with a simple circular buffer.
    // Note that peek() returns an address, so we must not move elements which are peek'd.
    // This prevents using vector (which may reallocate).
    // Deque would work but is too heavyweight for just 2 items.
    lookahead: [ParseToken; TokenStream::MAX_LOOKAHEAD],

    // Starting index in our lookahead.
    // The "first" token is at this index.
    start: usize,

    // Number of items in our lookahead.
    count: usize,

    // A reference to the original source.
    src: &'a wstr,

    // The tokenizer to generate new tokens.
    tok: Tokenizer<'a>,

    /// Any comment nodes are collected here.
    /// These are only collected if `include_comments` is set in the parse flags.
    comment_ranges: SourceRangeList,
}

impl<'a> TokenStream<'a> {
    // The maximum number of lookahead supported.
    const MAX_LOOKAHEAD: usize = 3;

    fn new(src: &'a wstr, flags: ParseTreeFlags, freestanding_arguments: bool) -> Self {
        let mut flags = TokFlags::from(flags);
        if freestanding_arguments {
            flags.argument_list = true;
        }
        Self {
            lookahead: [ParseToken::new(ParseTokenType::Invalid); Self::MAX_LOOKAHEAD],
            start: 0,
            count: 0,
            src,
            tok: Tokenizer::new(src, flags),
            comment_ranges: vec![],
        }
    }

    /// Return the token at the given index, without popping it. If the token stream is exhausted,
    /// it will have `ParseTokenType::Terminate`. `index` 0 means the next token, 1 means the
    /// next-next token, and so forth.
    /// We must have that `index < MAX_LOOKAHEAD`.
    fn peek(&mut self, index: usize) -> &ParseToken {
        assert!(index < Self::MAX_LOOKAHEAD, "Trying to look too far ahead");
        while index >= self.count {
            self.lookahead[Self::mask(self.start + self.count)] = self.next_from_tok();
            self.count += 1;
        }
        &self.lookahead[Self::mask(self.start + index)]
    }

    /// Pop the next token.
    fn pop(&mut self) -> ParseToken {
        if self.count == 0 {
            return self.next_from_tok();
        }
        let result = self.lookahead[self.start];
        self.start = Self::mask(self.start + 1);
        self.count -= 1;
        result
    }

    // Helper to mask our circular buffer.
    fn mask(index: usize) -> usize {
        index % Self::MAX_LOOKAHEAD
    }

    /// Return the next parse token from the tokenizer.
    /// This consumes and stores comments.
    fn next_from_tok(&mut self) -> ParseToken {
        loop {
            let res = self.advance_1();
            if res.typ == ParseTokenType::Comment {
                self.comment_ranges.push(res.range());
                continue;
            }
            return res;
        }
    }

    /// Return a new parse token, advancing the tokenizer.
    /// This returns comments.
    fn advance_1(&mut self) -> ParseToken {
        let Some(token) = self.tok.next() else {
            return ParseToken::new(ParseTokenType::Terminate);
        };
        // Set the type, keyword, and whether there's a dash prefix. Note that this is quite
        // sketchy, because it ignores quotes. This is the historical behaviour. For example,
        // `builtin --names` lists builtins, but `builtin "--names"` attempts to run --names as a
        // command. Amazingly as of this writing (10/12/13) nobody seems to have noticed this.
        // Squint at it really hard and it even starts to look like a feature.
        let mut result = ParseToken::new(ParseTokenType::from(token.type_));
        let text = self.tok.text_of(&token);
        result.keyword = keyword_for_token(token.type_, text);
        result.has_dash_prefix = text.starts_with('-');
        result.is_help_argument = [L!("-h"), L!("--help")].contains(&text);
        result.is_double_dash = text == "--";
        result.is_newline = result.typ == ParseTokenType::End && text == "\n";
        result.may_be_variable_assignment = variable_assignment_equals_pos(text).is_some();
        result.tok_error = token.error;

        assert!(token.offset() < SOURCE_OFFSET_INVALID);
        result.set_source_start(token.offset());
        result.set_source_length(token.length());

        if token.error != tokenizer::Error::None {
            let subtoken_offset = token.error_offset_within_token();
            // Skip invalid tokens that have a zero length, especially if they are at EOF.
            if subtoken_offset < result.source_length() {
                result.set_source_start(result.source_start() + subtoken_offset);
                result.set_source_length(token.error_length());
            }
        }

        result
    }
}

/// The parser: it fills the nodes of a tree from a token stream, recovering from errors.
pub(super) struct Populator<'a> {
    /// Flags controlling parsing.
    flags: ParseTreeFlags,

    /// Set of semicolons, sorted by offset.
    semis: SourceRangeList,

    /// Set of error ranges, sorted by offset.
    errors: SourceRangeList,

    /// Stream of tokens which we consume.
    tokens: TokenStream<'a>,

    /// If set, marks that we are parsing a freestanding argument list, e.g.
    /// as used in `complete --arguments`.
    /// This affects whether argument lists can have semicolons.
    freestanding_arguments: bool,

    /// If set, we are unwinding due to error recovery.
    unwinding: bool,

    /// If set, we have encountered an error.
    any_error: bool,

    /// The number of parent links of the node we are visiting
    depth: usize,

    /// If set, populate with errors.
    out_errors: Option<&'a mut ParseErrorList>,
}

impl NodeVisitorMut for Populator<'_> {
    fn visit_mut<N: NodeMut>(&mut self, node: &mut N) -> VisitResult {
        use KindMut as KM;
        match node.kind_mut() {
            // Leaves
            KM::Argument(node) => self.visit_argument(node),
            KM::VariableAssignment(node) => self.visit_variable_assignment(node),
            KM::JobContinuation(node) => self.visit_job_continuation(node),
            KM::Token(node) => self.visit_token(node),
            KM::Keyword(node) => return self.visit_keyword(node),

            KM::MaybeNewlines(node) => self.visit_maybe_newlines(node),

            // Branches
            KM::ArgumentOrRedirection(node) => self.visit_argument_or_redirection(node),
            KM::BlockStatementHeader(node) => self.visit_block_statement_header(node),
            KM::Statement(node) => self.visit_statement(node),
            KM::Redirection(node) => node.accept_mut(self),
            KM::JobPipeline(node) => node.accept_mut(self),
            KM::JobConjunction(node) => node.accept_mut(self),
            KM::ForHeader(node) => node.accept_mut(self),
            KM::WhileHeader(node) => node.accept_mut(self),
            KM::FunctionHeader(node) => node.accept_mut(self),
            KM::BeginHeader(node) => node.accept_mut(self),
            KM::BlockStatement(node) => node.accept_mut(self),
            KM::BraceStatement(node) => node.accept_mut(self),
            KM::IfClause(node) => node.accept_mut(self),
            KM::ElseifClause(node) => node.accept_mut(self),
            KM::ElseClause(node) => node.accept_mut(self),
            KM::IfStatement(node) => node.accept_mut(self),
            KM::CaseItem(node) => node.accept_mut(self),
            KM::SwitchStatement(node) => node.accept_mut(self),
            KM::DecoratedStatement(node) => node.accept_mut(self),
            KM::DecoratedStatementDecorator(node) => node.accept_mut(self),
            KM::TimeDecorator(node) => node.accept_mut(self),
            KM::NotStatement(node) => node.accept_mut(self),
            KM::JobConjunctionContinuation(node) => node.accept_mut(self),
            KM::AndorJob(node) => node.accept_mut(self),

            // Lists
            KM::VariableAssignmentList(node) => self.populate_list(node, false),
            KM::ArgumentOrRedirectionList(node) => self.populate_list(node, false),
            KM::ElseifClauseList(node) => self.populate_list(node, false),
            KM::JobContinuationList(node) => self.populate_list(node, false),
            KM::AndorJobList(node) => self.populate_list(node, false),
            KM::JobConjunctionContinuationList(node) => self.populate_list(node, false),
            KM::CaseItemList(node) => self.populate_list(node, false),
            KM::ArgumentList(node) => self.populate_list(node, false),
            KM::JobList(node) => self.populate_list(node, false),

            // Weird top-level case, not actually a list.
            KM::FreestandingArgumentList(node) => node.accept_mut(self),
        }
        VisitResult::Continue(())
    }

    fn will_visit_fields_of<N: NodeMut>(&mut self, node: &mut N) {
        flogf!(
            ast_construction,
            "%*swill_visit %s",
            self.spaces(),
            "",
            node.describe()
        );
        self.depth += 1;
    }

    fn did_visit_fields_of<'a, N: NodeMut>(&'a mut self, node: &'a mut N, flow: VisitResult) {
        self.depth -= 1;

        if self.unwinding {
            return;
        }
        let VisitResult::Break(error) = flow else {
            return;
        };

        let token = &error.token;
        // To-do: maybe extend this to other tokenizer errors?
        if token.typ == ParseTokenType::TokenizerError
            && token.tok_error == tokenizer::Error::ClosingUnopenedBrace
        {
            self.report_error(token.range(), ParseErrorCode::UnbalancingBrace, |_| {
                sprintf!("%s", WString::from(token.tok_error))
            });
        }

        // We believe the node is some sort of block statement. Attempt to find a source range
        // for the block's keyword (for, if, etc) and a user-presentable description. This
        // is used to provide better error messages. Note at this point the parse tree is
        // incomplete.
        let mut cursor = node.as_node();
        let header = loop {
            match cursor.kind() {
                Kind::BlockStatement(node) => cursor = &node.header,
                Kind::BlockStatementHeader(node) => cursor = node.embedded_node(),
                Kind::ForHeader(node) => break Some((node.kw_for.range, L!("for loop"))),
                Kind::WhileHeader(node) => break Some((node.kw_while.range, L!("while loop"))),
                Kind::FunctionHeader(node) => {
                    break Some((node.kw_function.range, L!("function definition")));
                }
                Kind::BeginHeader(node) => break Some((node.kw_begin.range, L!("begin"))),
                Kind::IfStatement(node) => {
                    break Some((node.if_clause.kw_if.range, L!("if statement")));
                }
                Kind::SwitchStatement(node) => {
                    break Some((node.kw_switch.range, L!("switch statement")));
                }
                _ => break None,
            }
        };

        if let Some((header_kw_range, enclosing_stmt)) = header {
            let header_kw_range = header_kw_range.unwrap_or_else(|| {
                unreachable!(
                    "a block whose end is missing was entered by its keyword, which has a source range"
                )
            });
            let next_token = self.peek_token(0);
            if next_token.typ == ParseTokenType::String
                && matches!(
                    next_token.keyword,
                    ParseKeyword::Case | ParseKeyword::Else | ParseKeyword::End
                )
            {
                self.consume_excess_token_generating_error();
            }
            self.report_error(header_kw_range, ParseErrorCode::Generic, |_| {
                sprintf!("Missing end to balance this %s", enclosing_stmt)
            });
        } else {
            self.report_error(token.range(), ParseErrorCode::Generic, |_| {
                sprintf!(
                    "Expected %s, but found %s",
                    keywords_user_presentable_description(error.allowed_keywords),
                    error.token.user_presentable_description(),
                )
            });
        }
    }

    fn visit_optional_mut<N: NodeMut + CheckParse>(&mut self, node: &mut Option<N>) -> VisitResult {
        *node = self.try_parse::<N>();
        VisitResult::Continue(())
    }
}

/// Helper to describe a list of keywords.
fn keywords_user_presentable_description(kws: &'static [ParseKeyword]) -> WString {
    assert!(!kws.is_empty(), "Should not be empty list");
    if kws.len() == 1 {
        return sprintf!("keyword '%s'", kws[0]);
    }
    let mut res = L!("keywords ").to_owned();
    for (i, kw) in kws.iter().enumerate() {
        if i != 0 {
            res += L!(" or ");
        }
        res += &sprintf!("'%s'", *kw)[..];
    }
    res
}

/// Helper to describe a list of token types.
fn token_types_user_presentable_description(types: &'static [ParseTokenType]) -> WString {
    assert!(!types.is_empty(), "Should not be empty list");
    let mut res = WString::new();
    for typ in types {
        if !res.is_empty() {
            res += L!(" or ");
        }
        res += &token_type_user_presentable_description(*typ, ParseKeyword::None)[..];
    }
    res
}

impl<'s> Populator<'s> {
    /// Construct a new `Populator`, parsing source with the given flags.
    /// If `freestanding_arguments` is true, then we are parsing a freestanding argument list
    /// as used in `complete --arguments`; this affects whether argument lists can have semicolons.
    pub(super) fn new(
        src: &'s wstr,
        flags: ParseTreeFlags,
        freestanding_arguments: bool,
        out_errors: Option<&'s mut ParseErrorList>,
    ) -> Self {
        Self {
            flags,
            semis: vec![],
            errors: vec![],
            tokens: TokenStream::new(src, flags, freestanding_arguments),
            freestanding_arguments,
            unwinding: false,
            any_error: false,
            depth: 0,
            out_errors,
        }
    }

    /// Given that we have populated some top node, add all the extras that we want and produce
    /// an `Ast`.
    pub(super) fn finish<N: Node>(mut self, top: N) -> Ast<N> {
        // Chomp trailing extras, etc.
        self.chomp_extras(top.kind());

        let any_error = self.any_error;
        let extras = Extras {
            comments: self.tokens.comment_ranges,
            semis: self.semis,
            errors: self.errors,
        };

        Ast {
            top,
            any_error,
            extras,
        }
    }

    /// Helper for `flogf`. This returns a number of spaces appropriate for a '%*c' format.
    fn spaces(&self) -> usize {
        self.depth * 2
    }

    /// Report an error, its text made by `text`, for the source range `range`, and begin
    /// unwinding. Ignore additional errors while unwinding: these may come about e.g. from
    /// `true | and`. The text is made only when the caller asked for the errors.
    fn report_error(
        &mut self,
        range: SourceRange,
        code: ParseErrorCode,
        text: impl FnOnce(&mut Self) -> WString,
    ) {
        let text = if self.out_errors.is_some() && !self.unwinding {
            Some(text(self))
        } else {
            None
        };
        self.any_error = true;

        if self.unwinding {
            return;
        }
        self.unwinding = true;

        flogf!(
            ast_construction,
            "%*sparse error - begin unwinding",
            self.spaces(),
            ""
        );
        // TODO: can store this conditionally dependent on flags.
        if range.start() != SOURCE_OFFSET_INVALID {
            self.errors.push(range);
        }

        if let (Some(errors), Some(text)) = (&mut self.out_errors, text) {
            errors.push(ParseError {
                text,
                code,
                source_start: range.start(),
                source_length: range.length(),
            });
        }
    }

    /// Log an error that indicates a bug in the parser, with the source being parsed, and stop.
    fn internal_error(&self, function: &str, message: &wstr) -> ! {
        flog!(
            debug,
            "Internal parse error from",
            function,
            "- this indicates a bug in aosh.",
            message
        );
        flogf!(
            debug,
            "Encountered while parsing:<<<<\n%s\n>>>",
            self.tokens.src
        );
        panic!("internal parse error from {function}: {message}");
    }

    /// Return the parser's status.
    fn status(&mut self) -> ParserStatus {
        if self.unwinding {
            ParserStatus::Unwinding
        } else if self.flags.leave_unterminated && self.peek_type(0) == ParseTokenType::Terminate {
            ParserStatus::Unsourcing
        } else {
            ParserStatus::Ok
        }
    }

    /// Return whether any leaf nodes we visit should be marked as unsourced.
    fn unsource_leaves(&mut self) -> bool {
        matches!(
            self.status(),
            ParserStatus::Unsourcing | ParserStatus::Unwinding
        )
    }

    /// Return whether we permit an incomplete parse tree.
    pub(super) fn allow_incomplete(&self) -> bool {
        self.flags.leave_unterminated
    }

    /// Return whether a list kind allows arbitrary newlines in it.
    fn list_kind_chomps_newlines(&self, kind: Kind) -> bool {
        match kind {
            Kind::ArgumentList(_) | Kind::FreestandingArgumentList(_) => {
                self.freestanding_arguments
            }

            // No newlines inside arguments.
            Kind::ArgumentOrRedirectionList(_)
            // No newlines inside variable assignment lists.
            | Kind::VariableAssignmentList(_)
            // This would be like echo a && echo b \n && echo c
            // We could conceivably support this but do not now.
            | Kind::JobConjunctionContinuationList(_)
            // This would be like echo a \n | echo b
            // We could conceivably support this but do not now.
            | Kind::JobContinuationList(_) => false,

            // Like echo a \n \n echo b
            Kind::JobList(_)
            // Like switch foo \n \n \n case a \n end
            | Kind::CaseItemList(_)
            // Like while true ; \n \n and true ; end
            | Kind::AndorJobList(_)
            // Like if true ; \n \n else if false; end
            | Kind::ElseifClauseList(_) => true,

            _ => self.internal_error(
                "list_kind_chomps_newlines",
                &sprintf!("Type %s not handled", ast_kind_to_string(kind)),
            ),
        }
    }

    /// Return whether a list kind allows arbitrary semicolons in it.
    fn list_kind_chomps_semis(&self, kind: Kind) -> bool {
        match kind {
            Kind::ArgumentList(_) | Kind::FreestandingArgumentList(_) => {
                // Hackish. If we are producing a freestanding argument list, then it allows
                // semicolons, for hysterical raisins.
                // That is, this is OK: complete -c foo -a 'x ; y ; z'
                // But this is not: foo x ; y ; z
                self.freestanding_arguments
            }

            Kind::ArgumentOrRedirectionList(_)
            | Kind::VariableAssignmentList(_)
            // Like if true ; ; ;  else if false; end
            | Kind::ElseifClauseList(_)
            // Like echo a ; ; && echo b. Not supported.
            | Kind::JobConjunctionContinuationList(_)
            // This would be like echo a ; | echo b
            // Not supported.
            // We could conceivably support this but do not now.
            | Kind::JobContinuationList(_) => false,

            // Like echo a ; ;  echo b
            Kind::JobList(_)
            // Like switch foo ; ; ;  case a \n end
            // This is historically allowed.
            | Kind::CaseItemList(_)
            // Like while true ; ; ;  and true ; end
            | Kind::AndorJobList(_) => true,

            _ => self.internal_error(
                "list_kind_chomps_semis",
                &sprintf!("Type %s not handled", ast_kind_to_string(kind)),
            ),
        }
    }

    /// Chomp extra comments, semicolons, etc. for a given list kind.
    fn chomp_extras(&mut self, kind: Kind) {
        let chomp_semis = self.list_kind_chomps_semis(kind);
        let chomp_newlines = self.list_kind_chomps_newlines(kind);
        loop {
            let peek = self.tokens.peek(0);
            if chomp_newlines && peek.typ == ParseTokenType::End && peek.is_newline {
                // Just skip this newline, no need to save it.
                self.tokens.pop();
            } else if chomp_semis && peek.typ == ParseTokenType::End && !peek.is_newline {
                let tok = self.tokens.pop();
                // Perhaps save this extra semi.
                if self.flags.show_extra_semis {
                    self.semis.push(tok.range());
                }
            } else {
                break;
            }
        }
    }

    /// Return whether a list kind should recover from errors.
    /// That is, whether we should stop unwinding when we encounter this type.
    fn list_kind_stops_unwind(&self, kind: Kind) -> bool {
        matches!(kind, Kind::JobList(_)) && self.flags.continue_after_error
    }

    /// Return a reference to a non-comment token at index `index`.
    pub(super) fn peek_token(&mut self, index: usize) -> &ParseToken {
        self.tokens.peek(index)
    }

    /// Return the type of a non-comment token.
    pub(super) fn peek_type(&mut self, index: usize) -> ParseTokenType {
        self.peek_token(index).typ
    }

    /// Consume the next token, chomping any comments.
    /// It is an error to call this unless we know there is a non-terminate token available.
    /// Return the token.
    fn consume_any_token(&mut self) -> ParseToken {
        let tok = self.tokens.pop();
        assert_ne!(tok.typ, ParseTokenType::Comment, "Should not be a comment");
        assert_ne!(
            tok.typ,
            ParseTokenType::Terminate,
            "Cannot consume terminate token, caller should check status first"
        );
        tok
    }

    /// Consume the next token which is expected to be of the given type.
    fn consume_token_type(&mut self, typ: ParseTokenType) -> SourceRange {
        assert_ne!(
            typ,
            ParseTokenType::Terminate,
            "Should not attempt to consume terminate token"
        );
        let tok = self.consume_any_token();
        if tok.typ != typ {
            self.report_error(tok.range(), ParseErrorCode::Generic, |_| {
                sprintf!(
                    "Expected %s, but found %s",
                    token_type_user_presentable_description(typ, ParseKeyword::None),
                    tok.user_presentable_description()
                )
            });
            return SourceRange::new(0, 0);
        }
        tok.range()
    }

    /// The next token could not be parsed at the top level.
    /// For example a trailing end like `begin ; end ; end`
    /// Or an unexpected redirection like `>`
    /// Consume it and add an error.
    fn consume_excess_token_generating_error(&mut self) {
        let tok = self.consume_any_token();

        // In the rare case that we are parsing a freestanding argument list and not a job list,
        // generate a generic error.
        // TODO: this is a crummy message if we get a tokenizer error, for example:
        //   complete -c foo -a "'abc"
        if self.freestanding_arguments {
            self.report_error(tok.range(), ParseErrorCode::Generic, |_| {
                sprintf!(
                    "Expected %s, but found %s",
                    token_type_user_presentable_description(
                        ParseTokenType::String,
                        ParseKeyword::None
                    ),
                    tok.user_presentable_description()
                )
            });
            return;
        }

        match tok.typ {
            ParseTokenType::String => self.report_excess_keyword(&tok),
            ParseTokenType::Redirection if self.peek_type(0) == ParseTokenType::String => {
                let next = self.tokens.pop();
                self.report_error(
                    next.range().combine(tok.range()),
                    ParseErrorCode::Generic,
                    |_| sprintf!("Expected a string, but found a redirection"),
                );
            }
            ParseTokenType::Pipe
            | ParseTokenType::Redirection
            | ParseTokenType::RightBrace
            | ParseTokenType::Background
            | ParseTokenType::AndAnd
            | ParseTokenType::OrOr => {
                self.report_error(tok.range(), ParseErrorCode::Generic, |_| {
                    sprintf!(
                        "Expected a string, but found %s",
                        tok.user_presentable_description()
                    )
                });
            }
            ParseTokenType::TokenizerError => {
                self.report_error(tok.range(), ParseErrorCode::from(tok.tok_error), |_| {
                    sprintf!("%s", tok.tok_error)
                });
            }
            ParseTokenType::End => self.internal_error(
                "consume_excess_token_generating_error",
                L!("End token should never be excess"),
            ),
            ParseTokenType::Terminate => self.internal_error(
                "consume_excess_token_generating_error",
                L!("Terminate token should never be excess"),
            ),
            _ => self.internal_error(
                "consume_excess_token_generating_error",
                &sprintf!(
                    "Unexpected excess token type: %s",
                    tok.user_presentable_description()
                ),
            ),
        }
    }

    /// Report the excess string token `tok`, one of the three keywords which end a job list.
    fn report_excess_keyword(&mut self, tok: &ParseToken) {
        match tok.keyword {
            ParseKeyword::Case => {
                self.report_error(tok.range(), ParseErrorCode::UnbalancingCase, |_| {
                    sprintf!("'case' builtin not inside of switch block")
                });
            }
            ParseKeyword::End => {
                self.report_error(tok.range(), ParseErrorCode::UnbalancingEnd, |_| {
                    sprintf!("'end' outside of a block")
                });
            }
            ParseKeyword::Else => {
                self.report_error(tok.range(), ParseErrorCode::UnbalancingElse, |_| {
                    sprintf!("'else' builtin not inside of if block")
                });
            }
            _ => self.internal_error(
                "consume_excess_token_generating_error",
                &sprintf!(
                    "Token %s should not have prevented parsing a job list",
                    tok.user_presentable_description()
                ),
            ),
        }
    }

    /// Given that we are a list of type `List`, whose contents type is `Contents`,
    /// populate as many elements as we can.
    /// If `exhaust_stream` is set, then keep going until we get `ParseTokenType::Terminate`.
    pub(super) fn populate_list<Contents, List>(&mut self, list: &mut List, exhaust_stream: bool)
    where
        Contents: NodeMut + CheckParse + Default,
        List: Node + Deref<Target = Box<[Contents]>> + AsMut<Box<[Contents]>>,
    {
        assert!(list.is_empty(), "List is not initially empty");

        // Do not attempt to parse a list if we are unwinding.
        if self.unwinding {
            assert!(
                !exhaust_stream,
                "exhaust_stream should only be set at top level, and so we should not be unwinding"
            );
            // Mark in the list that it was unwound.
            flogf!(
                ast_construction,
                "%*sunwinding %s",
                self.spaces(),
                "",
                ast_kind_to_string(list.kind())
            );
            assert!(list.is_empty(), "Should be an empty list");
            return;
        }

        // We're going to populate a vector with our nodes.
        let mut contents = vec![];

        loop {
            // If we are unwinding, then either we recover or we break the loop, dependent on the
            // loop type.
            if self.unwinding {
                if !self.list_kind_stops_unwind(list.kind()) {
                    break;
                }
                // We are going to stop unwinding.
                // Rather hackish. Just chomp until we get to a string or end node.
                loop {
                    let typ = self.peek_type(0);
                    if matches!(
                        typ,
                        ParseTokenType::String | ParseTokenType::Terminate | ParseTokenType::End
                    ) {
                        break;
                    }
                    let tok = self.tokens.pop();
                    self.errors.push(tok.range());
                    flogf!(
                        ast_construction,
                        "%*schomping range %u-%u",
                        self.spaces(),
                        "",
                        tok.source_start(),
                        tok.source_length()
                    );
                }
                flogf!(ast_construction, "%*sdone unwinding", self.spaces(), "");
                self.unwinding = false;
            }

            // Chomp semis and newlines.
            self.chomp_extras(list.kind());

            // Now try parsing a node.
            if let Some(node) = self.try_parse::<Contents>() {
                // fish-shell issue 7201: Minimise reallocations of contents vector
                // Empirically, 99.97% of cases are 16 elements or fewer,
                // with 75% being empty, so this works out best.
                if contents.is_empty() {
                    contents.reserve(16);
                }
                contents.push(node);
            } else if exhaust_stream && self.peek_type(0) != ParseTokenType::Terminate {
                // We aren't allowed to stop. Produce an error and keep going.
                self.consume_excess_token_generating_error();
            } else {
                // We either stop once we can't parse any more of this contents node, or we
                // exhausted the stream as requested.
                break;
            }
        }

        // Populate our list from our contents.
        if !contents.is_empty() {
            assert!(
                u32::try_from(contents.len()).is_ok(),
                "Contents size out of bounds"
            );
            assert!(list.is_empty(), "List should still be empty");
            *list.as_mut() = contents.into_boxed_slice();
        }

        flogf!(
            ast_construction,
            "%*s%s size: %u",
            self.spaces(),
            "",
            ast_kind_to_string(list.kind()),
            list.len()
        );
    }

    /// Report that a command was expected where the next token stands.
    fn report_expected_command(&mut self) {
        let range = self.peek_token(0).range();
        self.report_error(range, ParseErrorCode::Generic, |this| {
            sprintf!(
                "Expected a command, but found %s",
                this.peek_token(0).user_presentable_description()
            )
        });
    }

    /// In case we get a parse error, we still need to return something non-null. Use a
    /// decorated statement; all of its leaf nodes will end up unsourced.
    fn statement_after_error(&mut self) -> Statement {
        assert!(self.unwinding, "Should have produced an error");
        self.new_decorated_statement()
    }

    /// Allocate and populate a decorated statement.
    fn new_decorated_statement(&mut self) -> Statement {
        let embedded = self.allocate_visit::<DecoratedStatement>();
        if !self.unwinding && self.peek_token(0).typ == ParseTokenType::LeftBrace {
            let range = self.peek_token(0).range();
            self.report_error(range, ParseErrorCode::Generic, |this| {
                sprintf!(
                    "Expected %s, but found %s",
                    token_type_user_presentable_description(
                        ParseTokenType::End,
                        ParseKeyword::None
                    ),
                    this.peek_token(0).user_presentable_description()
                )
            });
        }
        Statement::Decorated(embedded)
    }

    /// Return whether a block starter at the next token is a decorated statement instead,
    /// mostly if invoked with "--help".
    fn block_starter_is_command(&mut self) -> bool {
        // The logic here is subtle:
        //
        // If we are 'begin', it's only really a block if it has no arguments.
        // If we are 'function' or another block starter, then we are a non-block if we are invoked with -h or --help
        // If we are anything else, we require an argument, so do the same thing if the subsequent
        // token is a statement terminator.
        if self.peek_token(0).typ != ParseTokenType::String {
            return false;
        }
        // If we are one of these, then look for specifically help arguments. Otherwise, if the next token
        // looks like an option (starts with a dash), then parse it as a decorated statement.
        let help_only_kws = [
            ParseKeyword::Begin,
            ParseKeyword::Function,
            ParseKeyword::If,
            ParseKeyword::Switch,
            ParseKeyword::While,
        ];
        if if help_only_kws.contains(&self.peek_token(0).keyword) {
            self.peek_token(1).is_help_argument
        } else {
            self.peek_token(1).is_dash_prefix_string()
        } {
            return true;
        }

        // Likewise if the next token doesn't look like an argument at all. This corresponds to
        // e.g. a "naked if".
        let naked_invocation_invokes_help =
            ![ParseKeyword::Begin, ParseKeyword::End].contains(&self.peek_token(0).keyword);
        naked_invocation_invokes_help && self.peek_token(1).typ == ParseTokenType::Terminate
    }

    /// Allocate and populate a statement.
    fn allocate_populate_statement(&mut self) -> Statement {
        if self.peek_token(0).typ == ParseTokenType::Terminate && self.allow_incomplete() {
            // This may happen if we just have a 'time' prefix.
            // Construct a decorated statement, which will be unsourced.
            self.allocate_visit::<DecoratedStatement>();
        } else if self.peek_token(0).typ == ParseTokenType::LeftBrace {
            let embedded = self.allocate_boxed_visit::<BraceStatement>();
            return Statement::Brace(embedded);
        } else if self.peek_token(0).typ != ParseTokenType::String {
            // We may be unwinding already; do not produce another error.
            // For example in `true | and`.
            self.report_expected_command();
            return self.statement_after_error();
        } else if self.peek_token(0).may_be_variable_assignment {
            // Here we have a variable assignment which we chose to not parse as a variable
            // assignment because there was no string after it.
            // Ensure we consume the token, so we don't get back here again at the same place.
            let token = &self.consume_any_token();
            let source = self.tokens.src;
            let text = &source[token.source_start()..token.source_start() + token.source_length()];
            let equals_pos = variable_assignment_equals_pos(text).unwrap_or_else(|| {
                unreachable!("a token marked as a possible variable assignment has its equals sign")
            });
            let variable = &text[..equals_pos];
            let value = &text[equals_pos + 1..];
            self.report_error(
                token.range(),
                ParseErrorCode::BareVariableAssignment,
                |_| sprintf!(BAD_COMMAND_ASSIGNMENT_MESSAGE, variable, value),
            );
            return self.statement_after_error();
        }

        // In some cases a block starter is a decorated statement instead.
        if self.block_starter_is_command() {
            return self.new_decorated_statement();
        }

        match self.peek_token(0).keyword {
            ParseKeyword::Not | ParseKeyword::Exclam => {
                let embedded = self.allocate_boxed_visit::<NotStatement>();
                Statement::Not(embedded)
            }
            ParseKeyword::For
            | ParseKeyword::While
            | ParseKeyword::Function
            | ParseKeyword::Begin => {
                let embedded = self.allocate_boxed_visit::<BlockStatement>();
                Statement::Block(embedded)
            }
            ParseKeyword::If => {
                let embedded = self.allocate_boxed_visit::<IfStatement>();
                Statement::If(embedded)
            }
            ParseKeyword::Switch => {
                let embedded = self.allocate_boxed_visit::<SwitchStatement>();
                Statement::Switch(embedded)
            }
            ParseKeyword::End => {
                // 'end' is forbidden as a command.
                // For example, `if end` or `while end` will produce this error.
                // We still have to descend into the decorated statement because
                // we can't leave our pointer as null.
                self.report_expected_command();
                self.statement_after_error()
            }
            _ => self.new_decorated_statement(),
        }
    }

    /// Allocate and populate a block statement header.
    /// This must never return null.
    fn allocate_populate_block_header(&mut self) -> BlockStatementHeader {
        match self.peek_token(0).keyword {
            ParseKeyword::For => {
                let embedded = self.allocate_visit::<ForHeader>();
                BlockStatementHeader::For(embedded)
            }
            ParseKeyword::While => {
                let embedded = self.allocate_visit::<WhileHeader>();
                BlockStatementHeader::While(embedded)
            }
            ParseKeyword::Function => {
                let embedded = self.allocate_visit::<FunctionHeader>();
                BlockStatementHeader::Function(embedded)
            }
            ParseKeyword::Begin => {
                let embedded = self.allocate_visit::<BeginHeader>();
                BlockStatementHeader::Begin(embedded)
            }
            _ => self.internal_error(
                "allocate_populate_block_header",
                L!("should not have descended into block_header"),
            ),
        }
    }

    /// Parse a node of type `T` if the next tokens can start one.
    fn try_parse<T: NodeMut + Default + CheckParse>(&mut self) -> Option<T> {
        if !T::can_be_parsed(self) {
            return None;
        }
        Some(self.allocate_visit())
    }

    /// Given a node type, allocate it, invoking its default constructor,
    /// and then visit it as a field.
    /// Return the resulting node.
    fn allocate_visit<T: NodeMut + Default>(&mut self) -> T {
        let mut result = T::default();
        _ = self.visit_mut(&mut result);
        result
    }

    /// Like `allocate_visit`, but returns the value as a Box.
    fn allocate_boxed_visit<T: NodeMut + Default>(&mut self) -> Box<T> {
        let mut result = Box::<T>::default();
        _ = self.visit_mut(&mut *result);
        result
    }

    fn visit_argument_or_redirection(&mut self, node: &mut ArgumentOrRedirection) {
        if let Some(arg) = self.try_parse::<Argument>() {
            *node = ArgumentOrRedirection::Argument(arg);
        } else if let Some(redir) = self.try_parse::<Redirection>() {
            *node = ArgumentOrRedirection::Redirection(Box::new(redir));
        } else {
            self.internal_error(
                "visit_argument_or_redirection",
                L!("Unable to parse argument or redirection"),
            );
        }
    }
    fn visit_block_statement_header(&mut self, node: &mut BlockStatementHeader) {
        *node = self.allocate_populate_block_header();
    }
    fn visit_statement(&mut self, node: &mut Statement) {
        *node = self.allocate_populate_statement();
    }

    fn visit_argument(&mut self, arg: &mut Argument) {
        if self.unsource_leaves() {
            arg.range = None;
            return;
        }
        arg.range = Some(self.consume_token_type(ParseTokenType::String));
    }

    fn visit_variable_assignment(&mut self, varas: &mut VariableAssignment) {
        if self.unsource_leaves() {
            varas.range = None;
            return;
        }
        if !self.peek_token(0).may_be_variable_assignment {
            self.internal_error(
                "visit_variable_assignment",
                L!("Should not have created variable_assignment_t from this token"),
            );
        }
        varas.range = Some(self.consume_token_type(ParseTokenType::String));
    }

    fn visit_job_continuation(&mut self, node: &mut JobContinuation) {
        // Special error handling to catch 'and' and 'or' in pipelines, like `true | and false`.
        let kw = self.peek_token(1).keyword;
        if matches!(kw, ParseKeyword::And | ParseKeyword::Or) {
            let range = self.peek_token(1).range();
            self.report_error(range, ParseErrorCode::AndOrInPipeline, |_| {
                sprintf!(INVALID_PIPELINE_CMD_MESSAGE, kw)
            });
        }
        node.accept_mut(self);
    }

    /// Overload for token fields.
    fn visit_token(&mut self, token: &mut dyn Token) {
        if self.unsource_leaves() {
            *token.range_mut() = None;
            return;
        }

        if !token.allows_token(self.peek_token(0).typ) {
            if self.flags.leave_unterminated
                && matches!(
                    self.peek_token(0).tok_error,
                    tokenizer::Error::UnterminatedQuote | tokenizer::Error::UnterminatedSubshell
                )
            {
                return;
            }

            let range = self.peek_token(0).range();
            self.report_error(range, ParseErrorCode::Generic, |this| {
                sprintf!(
                    "Expected %s, but found %s",
                    token_types_user_presentable_description(token.allowed_tokens()),
                    this.peek_token(0).user_presentable_description()
                )
            });
            *token.range_mut() = None;
            return;
        }
        let tok = self.consume_any_token();
        *token.token_type_mut() = tok.typ;
        *token.range_mut() = Some(tok.range());
    }

    /// Overload for keyword fields.
    fn visit_keyword(&mut self, keyword: &mut dyn Keyword) -> VisitResult {
        if self.unsource_leaves() {
            *keyword.range_mut() = None;
            return VisitResult::Continue(());
        }

        if !keyword.allows_keyword(self.peek_token(0).keyword) {
            *keyword.range_mut() = None;

            if self.flags.leave_unterminated
                && matches!(
                    self.peek_token(0).tok_error,
                    tokenizer::Error::UnterminatedQuote | tokenizer::Error::UnterminatedSubshell
                )
            {
                return VisitResult::Continue(());
            }

            // Special error reporting for keyword_t<kw_end>.
            let allowed_keywords = keyword.allowed_keywords();
            if keyword.allowed_keywords() == [ParseKeyword::End] {
                return VisitResult::Break(MissingEnd {
                    allowed_keywords,
                    token: *self.peek_token(0),
                });
            }
            let range = self.peek_token(0).range();
            self.report_error(range, ParseErrorCode::Generic, |this| {
                sprintf!(
                    "Expected %s, but found %s",
                    keywords_user_presentable_description(allowed_keywords),
                    this.peek_token(0).user_presentable_description(),
                )
            });
            return VisitResult::Continue(());
        }
        let tok = self.consume_any_token();
        *keyword.keyword_mut() = tok.keyword;
        *keyword.range_mut() = Some(tok.range());
        VisitResult::Continue(())
    }

    fn visit_maybe_newlines(&mut self, nls: &mut MaybeNewlines) {
        if self.unsource_leaves() {
            nls.range = None;
            return;
        }
        let mut range = SourceRange::new(0, 0);
        // TODO: it would be nice to have the start offset be the current position in the token
        // stream, even if there are no newlines.
        while self.peek_token(0).is_newline {
            let r = self.consume_token_type(ParseTokenType::End);
            if range.length == 0 {
                range = r;
            } else {
                range.length = r.start + r.length - range.start;
            }
        }
        nls.range = Some(range);
    }
}

/// The status of our parser.
enum ParserStatus {
    /// Parsing is going just fine, thanks for asking.
    Ok,

    /// We have exhausted the token stream, but the caller was OK with an incomplete parse tree.
    /// All further leaf nodes should have the unsourced flag set.
    Unsourcing,

    /// We encountered an parse error and are "unwinding."
    /// Do not consume any tokens until we get back to a list type which stops unwinding.
    Unwinding,
}

/// Return tokenizer flags corresponding to parse tree flags.
impl From<ParseTreeFlags> for TokFlags {
    fn from(flags: ParseTreeFlags) -> Self {
        let mut tok_flags = TokFlags::default();
        // Note we do not need to respect show_blank_lines, no clients are interested
        // in them.
        if flags.include_comments {
            tok_flags.show_comments = true;
        }
        if flags.accept_incomplete_tokens {
            tok_flags.accept_unfinished = true;
        }
        if flags.continue_after_error {
            tok_flags.continue_after_error = true;
        }
        tok_flags
    }
}

/// Convert from the tokenizer's token type to a `ParseTokenType`.
impl From<TokenType> for ParseTokenType {
    fn from(token_type: TokenType) -> Self {
        match token_type {
            TokenType::String => ParseTokenType::String,
            TokenType::Pipe => ParseTokenType::Pipe,
            TokenType::AndAnd => ParseTokenType::AndAnd,
            TokenType::OrOr => ParseTokenType::OrOr,
            TokenType::End => ParseTokenType::End,
            TokenType::Background => ParseTokenType::Background,
            TokenType::LeftBrace => ParseTokenType::LeftBrace,
            TokenType::RightBrace => ParseTokenType::RightBrace,
            TokenType::Redirect => ParseTokenType::Redirection,
            TokenType::Error => ParseTokenType::TokenizerError,
            TokenType::Comment => ParseTokenType::Comment,
        }
    }
}

/// Given a token, returns the keyword it matches, or `ParseKeyword::None`.
fn keyword_for_token(tok: TokenType, token: &wstr) -> ParseKeyword {
    ParseKeyword::from(&unescape_keyword(tok, token)[..])
}

#[cfg(test)]
mod tests {
    use crate::ast;
    use crate::parse_constants::{ParseError, ParseErrorCode, ParseErrorList, ParseTreeFlags};
    use crate::prelude::*;

    /// The errors `ast::parse` reports for `src` read with `flags`, which must be some.
    fn errors_of(src: &wstr, flags: ParseTreeFlags) -> ParseErrorList {
        let mut errors = ParseErrorList::new();
        let ast = ast::parse(src, flags, Some(&mut errors));
        assert!(ast.errored(), "{src:?} parses without an error");
        errors
    }

    /// A parse error of `text` and `code` about `length` characters at `start`.
    fn error(text: &str, code: ParseErrorCode, start: usize, length: usize) -> ParseError {
        ParseError {
            text: WString::from(text),
            code,
            source_start: start,
            source_length: length,
        }
    }

    /// A block left open, and the words that stand where a grammar rule wants another.
    mod unexpected_tokens {
        use super::{error, errors_of};
        use crate::ast;
        use crate::parse_constants::{
            ParseErrorCode, ParseErrorList, ParseTreeFlags, SOURCE_OFFSET_INVALID,
        };
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-7. Technique: decision-table. Oracle: reference.
        ///
        /// Each block left without its `end` is reported at its keyword with what it is
        /// (`tests/checks/basic.fish`, "Test support for unbalanced blocks", whose `echo`
        /// ends each script with a newline).
        #[test]
        fn a_block_without_its_end_is_reported_at_its_keyword() {
            let cases = [
                ("begin\n", "begin", 5),
                ("while true\n", "while loop", 5),
                ("for x in 1 2 3\n", "for loop", 3),
                ("switch abc\n", "switch statement", 6),
                ("function anything\n", "function definition", 8),
                ("if false\n", "if statement", 2),
            ];
            for (src, block, keyword_length) in cases {
                let text = format!("Missing end to balance this {block}");
                assert_eq!(
                    errors_of(&WString::from(src), ParseTreeFlags::default()),
                    [error(&text, ParseErrorCode::Generic, 0, keyword_length)],
                    "{src:?}"
                );
            }
        }

        /// Verifies: REQ-SHELL-7. Technique: partition. Oracle: reference.
        ///
        /// The messages and carets fish 4.10.0's checks expect for a brace left open
        /// (`braces.fish`: no place, the end of the input), a brace after a decoration
        /// (`braces.fish`), a `switch` without its value (`switch.fish`) and a redirection
        /// without its target (`redirect.fish`).
        #[test]
        fn a_wrong_token_is_reported_as_fish_reports_it() {
            let cases = [
                (
                    "{",
                    "Expected a '}', but found end of the input",
                    SOURCE_OFFSET_INVALID,
                    0,
                ),
                (
                    "builtin {",
                    "Expected end of the statement, but found a '{'",
                    8,
                    1,
                ),
                (
                    "exec {",
                    "Expected end of the statement, but found a '{'",
                    5,
                    1,
                ),
                (
                    "switch\ncase a\nend",
                    "Expected a string, but found end of the statement",
                    6,
                    1,
                ),
                ("true <?&fail", "Expected a string, but found a '&'", 7, 1),
            ];
            for (src, text, start, length) in cases {
                assert_eq!(
                    errors_of(&WString::from(src), ParseTreeFlags::default()),
                    [error(text, ParseErrorCode::Generic, start, length)],
                    "{src:?}"
                );
            }
        }

        /// Verifies: REQ-SHELL-7. Technique: partition. Oracle: observation.
        ///
        /// A word that is not the `in` of a `for` loop is reported at the word, and a
        /// redirection that stands where a command would is reported with its target.
        #[test]
        fn a_missing_in_and_a_leading_redirection_are_reported_at_their_words() {
            assert_eq!(
                errors_of(L!("for i x; end"), ParseTreeFlags::default()),
                [error(
                    "Expected keyword 'in', but found a string",
                    ParseErrorCode::Generic,
                    6,
                    1
                )]
            );
            assert_eq!(
                errors_of(L!("> foo"), ParseTreeFlags::default()),
                [error(
                    "Expected a string, but found a redirection",
                    ParseErrorCode::Generic,
                    0,
                    5
                )]
            );
        }

        /// Verifies: REQ-SHELL-7. Technique: partition. Oracle: reference.
        ///
        /// A variable assignment followed by a redirection instead of a command is a bare
        /// assignment (`tests/checks/variable-assignment.fish`, with the Shell's name).
        #[test]
        fn an_assignment_before_a_redirection_is_a_bare_assignment() {
            assert_eq!(
                errors_of(L!("a=b >out"), ParseTreeFlags::default()),
                [error(
                    "Unsupported use of '='. In aosh, please use 'set a b'.",
                    ParseErrorCode::BareVariableAssignment,
                    0,
                    3
                )]
            );
        }

        /// Verifies: REQ-SHELL-5. Technique: boundary. Oracle: reference.
        ///
        /// A freestanding argument list that ends in a lone backslash is refused at the
        /// backslash, an error of no length (`tests/checks/complete.fish`, `complete -a`).
        #[test]
        fn a_trailing_backslash_in_an_argument_list_is_an_incomplete_token() {
            let mut errors = ParseErrorList::new();
            let ast =
                ast::parse_argument_list(L!("foo\\"), ParseTreeFlags::default(), Some(&mut errors));
            assert!(ast.errored());
            assert!(ast.top().arguments.is_empty());
            assert_eq!(
                errors,
                [error(
                    "Expected a string, but found an incomplete token",
                    ParseErrorCode::Generic,
                    3,
                    0
                )]
            );
        }
    }

    /// What the parser keeps beside the tree: extra semicolons, the ranges of errors it
    /// recovered from, and the newlines after a pipe.
    mod extras {
        use super::{error, errors_of};
        use crate::ast::{self, Leaf as _, Node as _};
        use crate::parse_constants::{ParseErrorCode, ParseErrorList, ParseTreeFlags, SourceRange};
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-451. Technique: decision-table. Oracle: specification.
        ///
        /// A second semicolon after a job is kept as an extra only where it is asked for
        /// (`ParseTreeFlags::show_extra_semis`, which `fish_indent` sets).
        #[test]
        fn an_extra_semicolon_is_kept_only_when_asked_for() {
            let src = L!("echo a;; echo b");
            let shown = ParseTreeFlags {
                show_extra_semis: true,
                ..ParseTreeFlags::default()
            };
            let ast = ast::parse(src, shown, None);
            assert!(!ast.errored());
            assert_eq!(ast.top().len(), 2);
            assert_eq!(ast.extras.semis, [SourceRange::new(7, 1)]);
            let ast = ast::parse(src, ParseTreeFlags::default(), None);
            assert_eq!(ast.extras.semis, Vec::<SourceRange>::new());
        }

        /// Verifies: REQ-SHELL-7. Technique: state-transition. Oracle: observation.
        ///
        /// With `continue_after_error` the parser reports a pipe where a command belongs,
        /// skips the tokens up to the next word, keeping their ranges as errors, and parses
        /// the job after them; without it, it stops at the error.
        #[test]
        fn parsing_after_an_error_skips_to_the_next_word() {
            let src = L!("echo a | | echo b");
            let recovering = ParseTreeFlags {
                continue_after_error: true,
                ..ParseTreeFlags::default()
            };
            let mut errors = ParseErrorList::new();
            let ast = ast::parse(src, recovering, Some(&mut errors));
            assert_eq!(
                errors,
                [error(
                    "Expected a command, but found a pipe",
                    ParseErrorCode::Generic,
                    9,
                    1
                )]
            );
            assert_eq!(
                ast.extras.errors,
                [SourceRange::new(9, 1), SourceRange::new(9, 1)]
            );
            assert_eq!(ast.top().len(), 2);
            assert_eq!(ast.top()[1].source(src), "echo b");
            assert_eq!(errors_of(src, ParseTreeFlags::default()).len(), 1);
            assert_eq!(
                ast::parse(src, ParseTreeFlags::default(), None).top().len(),
                1
            );
        }

        /// Verifies: REQ-SHELL-6. Technique: boundary. Oracle: observation.
        ///
        /// The newlines after a pipe, two with a comment between them, are one node from
        /// the first to the last.
        #[test]
        fn the_newlines_after_a_pipe_span_the_comment_between_them() {
            let src = L!("echo a |\n# c\ncat");
            let ast = ast::parse(src, ParseTreeFlags::default(), None);
            assert!(!ast.errored());
            let continuation = &ast.top()[0].job.continuation[0];
            assert_eq!(continuation.newlines.range(), Some(SourceRange::new(8, 5)));
            assert_eq!(continuation.statement.source(src), "cat");
        }
    }

    /// The `ast-construction` debug category: the parser's log of its own work.
    mod logging {
        use std::os::fd::AsRawFd as _;

        use nix::sys::memfd::{MFdFlags, memfd_create};

        use crate::ast;
        use crate::flog::{activate_flog_categories_by_pattern, set_flog_file_fd};
        use crate::parse_constants::ParseTreeFlags;
        use crate::prelude::*;
        use crate::tests::prelude::serial;

        /// Turns `ast-construction` off and puts the log back on standard error when
        /// dropped, so that a failing test leaves neither changed.
        struct Restore;

        impl Drop for Restore {
            fn drop(&mut self) {
                activate_flog_categories_by_pattern(L!("-ast-construction"));
                set_flog_file_fd(libc::STDERR_FILENO);
            }
        }

        /// Verifies: REQ-SHELL-450. Technique: scenario. Oracle: observation.
        ///
        /// With `ast-construction` on (`fish --debug=ast-construction`), a parse that
        /// recovers from an error logs the nodes it enters, the error it unwinds from, the
        /// list it leaves empty while unwinding, the token it skips and the size of the job
        /// list it ends with.
        #[test]
        fn the_ast_construction_log_tells_the_parse_and_its_recovery() {
            let _serial = serial();
            let log = memfd_create(c"aosh-ast-construction-log", MFdFlags::MFD_CLOEXEC)
                .expect("a memory file for the log");
            let restore = Restore;
            set_flog_file_fd(log.as_raw_fd());
            activate_flog_categories_by_pattern(L!("ast-construction"));
            let recovering = ParseTreeFlags {
                continue_after_error: true,
                ..ParseTreeFlags::default()
            };
            let ast = ast::parse(L!("echo a | | echo b"), recovering, None);
            drop(restore);
            assert_eq!(ast.top().len(), 2);
            let text = std::fs::read_to_string(format!("/proc/self/fd/{}", log.as_raw_fd()))
                .expect("the log reads back");
            let lines: Vec<&str> = text
                .lines()
                .filter_map(|line| line.strip_prefix("ast-construction: "))
                .map(str::trim_start)
                .collect();
            for expected in [
                "will_visit job_conjunction",
                "parse error - begin unwinding",
                "unwinding argument_or_redirection_list",
                "chomping range 9-1",
                "done unwinding",
                "job_list size: 2",
            ] {
                assert!(
                    lines.contains(&expected),
                    "{expected:?} is not in {lines:?}"
                );
            }
        }
    }

    /// The parser's parts on their own: its token stream, its leaves at the end of an
    /// unfinished script, its descriptions, and the checks that stop it where a caller
    /// breaks its rules -- states no script reaches through `ast::parse`.
    mod parts {
        use super::error;
        use crate::ast::populator::{
            Populator, TokenStream, keywords_user_presentable_description,
            token_types_user_presentable_description,
        };
        use crate::ast::{
            Argument, BlockStatement, FreestandingArgumentList, Leaf as _, MissingEnd, Node as _,
            NodeVisitorMut as _, VariableAssignment, VisitResult,
        };
        use crate::parse_constants::{
            ParseErrorCode, ParseErrorList, ParseKeyword, ParseTokenType, ParseTreeFlags,
            SOURCE_OFFSET_INVALID, SourceRange,
        };
        use crate::parse_tree::ParseToken;
        use crate::prelude::*;

        /// The flags of a parse that may leave the tree unfinished.
        fn unterminated() -> ParseTreeFlags {
            ParseTreeFlags {
                leave_unterminated: true,
                ..ParseTreeFlags::default()
            }
        }

        /// A missing `end` where the end of the input stands.
        fn missing_end() -> VisitResult {
            VisitResult::Break(MissingEnd {
                allowed_keywords: &[ParseKeyword::End],
                token: ParseToken::new(ParseTokenType::Terminate),
            })
        }

        /// Verifies: REQ-SHELL-4. Technique: state-transition. Oracle: specification.
        ///
        /// A token popped before any is peeked at is the source's first, and the next peek
        /// is the one after it.
        #[test]
        fn a_token_popped_before_a_peek_is_the_first() {
            let mut tokens = TokenStream::new(L!("echo a"), ParseTreeFlags::default(), false);
            let first = tokens.pop();
            assert_eq!(first.typ, ParseTokenType::String);
            assert_eq!(first.range(), SourceRange::new(0, 4));
            assert_eq!(tokens.peek(0).range(), SourceRange::new(5, 1));
        }

        /// Verifies: REQ-SHELL-6. Technique: boundary. Oracle: specification.
        ///
        /// At the end of a script that may be unfinished, an argument and a variable
        /// assignment are left without a source range (`leave_unterminated`).
        #[test]
        fn leaves_at_the_end_of_an_unfinished_script_have_no_source() {
            let mut populator = Populator::new(L!(""), unterminated(), false, None);
            let mut argument = Argument::default();
            *argument.range_mut() = Some(SourceRange::new(0, 1));
            _ = populator.visit_mut(&mut argument);
            assert_eq!(argument.range(), None);
            let mut assignment = VariableAssignment::default();
            *assignment.range_mut() = Some(SourceRange::new(0, 1));
            _ = populator.visit_mut(&mut assignment);
            assert_eq!(assignment.range(), None);
        }

        /// Verifies: REQ-SHELL-6. Technique: partition. Oracle: specification.
        ///
        /// A freestanding argument list visited as a node holds the words of its source.
        #[test]
        fn a_freestanding_argument_list_visited_as_a_node_holds_its_words() {
            let src = L!("a b");
            let mut populator = Populator::new(src, ParseTreeFlags::default(), true, None);
            let mut list = FreestandingArgumentList::default();
            _ = populator.visit_mut(&mut list);
            let words: Vec<&wstr> = list.arguments.iter().map(|word| word.source(src)).collect();
            assert_eq!(words, [L!("a"), L!("b")]);
        }

        /// Verifies: REQ-SHELL-7. Technique: partition. Oracle: specification.
        ///
        /// A missing `end` met by a node that is no block is reported as the keyword that
        /// was expected and the token found.
        #[test]
        fn a_missing_end_outside_a_block_names_what_was_expected() {
            let mut errors = ParseErrorList::new();
            let mut populator =
                Populator::new(L!(""), ParseTreeFlags::default(), false, Some(&mut errors));
            let mut argument = Argument::default();
            populator.will_visit_fields_of(&mut argument);
            populator.did_visit_fields_of(&mut argument, missing_end());
            drop(populator);
            assert_eq!(
                errors,
                [error(
                    "Expected keyword 'end', but found end of the input",
                    ParseErrorCode::Generic,
                    SOURCE_OFFSET_INVALID,
                    0
                )]
            );
        }

        /// Verifies: REQ-SHELL-6. Technique: partition. Oracle: invariant.
        ///
        /// A block whose `end` is missing was entered by its keyword; one without the
        /// keyword's range breaks the parser's rule.
        #[test]
        #[should_panic(expected = "a block whose end is missing was entered by its keyword")]
        fn a_missing_end_of_a_block_without_its_keyword_stops_the_parser() {
            let mut populator = Populator::new(L!(""), ParseTreeFlags::default(), false, None);
            let mut block = BlockStatement::default();
            populator.will_visit_fields_of(&mut block);
            populator.did_visit_fields_of(&mut block, missing_end());
        }

        /// Verifies: REQ-SHELL-7. Technique: partition. Oracle: specification.
        ///
        /// One keyword or token type is named alone, several are joined by `or`.
        #[test]
        fn expected_keywords_and_tokens_are_joined_by_or() {
            assert_eq!(
                keywords_user_presentable_description(&[ParseKeyword::End]),
                "keyword 'end'"
            );
            assert_eq!(
                keywords_user_presentable_description(&[ParseKeyword::And, ParseKeyword::Or]),
                "keywords 'and' or 'or'"
            );
            assert_eq!(
                token_types_user_presentable_description(&[ParseTokenType::Pipe]),
                "a pipe"
            );
            assert_eq!(
                token_types_user_presentable_description(&[
                    ParseTokenType::AndAnd,
                    ParseTokenType::OrOr
                ]),
                "'&&' or '||'"
            );
        }
    }

    /// The parser's checks of its own rules: each stops it with the function that found
    /// the fault, where a caller hands it what its grammar never does.
    mod internal_errors {
        use crate::ast::populator::Populator;
        use crate::ast::{
            ArgumentOrRedirection, Node as _, NodeVisitorMut as _, String_, VariableAssignment,
        };
        use crate::parse_constants::{ParseTokenType, ParseTreeFlags};
        use crate::parse_tree::ParseToken;
        use crate::prelude::*;

        /// A populator of `src`, read as a script.
        fn populator(src: &wstr) -> Populator<'_> {
            Populator::new(src, ParseTreeFlags::default(), false, None)
        }

        /// Verifies: REQ-SHELL-6. Technique: partition. Oracle: invariant.
        #[test]
        #[should_panic(expected = "internal parse error from list_kind_chomps_newlines")]
        fn a_token_has_no_rule_for_newlines_in_a_list() {
            let token = String_::default();
            _ = populator(L!("")).list_kind_chomps_newlines(token.kind());
        }

        /// Verifies: REQ-SHELL-6. Technique: partition. Oracle: invariant.
        #[test]
        #[should_panic(expected = "internal parse error from list_kind_chomps_semis")]
        fn a_token_has_no_rule_for_semicolons_in_a_list() {
            let token = String_::default();
            _ = populator(L!("")).list_kind_chomps_semis(token.kind());
        }

        /// Verifies: REQ-SHELL-6. Technique: partition. Oracle: invariant.
        #[test]
        #[should_panic(expected = "End token should never be excess")]
        fn a_semicolon_is_never_an_excess_token() {
            populator(L!(";")).consume_excess_token_generating_error();
        }

        /// Verifies: REQ-SHELL-6. Technique: partition. Oracle: invariant.
        #[test]
        #[should_panic(expected = "Unexpected excess token type: a '{'")]
        fn an_opening_brace_is_never_an_excess_token() {
            populator(L!("{")).consume_excess_token_generating_error();
        }

        /// Verifies: REQ-SHELL-6. Technique: partition. Oracle: invariant.
        #[test]
        #[should_panic(expected = "should not have prevented parsing a job list")]
        fn only_case_end_and_else_end_a_job_list() {
            populator(L!("")).report_excess_keyword(&ParseToken::new(ParseTokenType::String));
        }

        /// Verifies: REQ-SHELL-6. Technique: partition. Oracle: invariant.
        #[test]
        #[should_panic(expected = "should not have descended into block_header")]
        fn a_command_has_no_block_header() {
            _ = populator(L!("echo")).allocate_populate_block_header();
        }

        /// Verifies: REQ-SHELL-6. Technique: partition. Oracle: invariant.
        #[test]
        #[should_panic(expected = "Unable to parse argument or redirection")]
        fn a_pipe_is_neither_an_argument_nor_a_redirection() {
            _ = populator(L!("|")).visit_mut(&mut ArgumentOrRedirection::default());
        }

        /// Verifies: REQ-SHELL-6. Technique: partition. Oracle: invariant.
        #[test]
        #[should_panic(expected = "Should not have created variable_assignment_t")]
        fn a_word_without_an_equals_sign_is_no_variable_assignment() {
            _ = populator(L!("echo")).visit_mut(&mut VariableAssignment::default());
        }
    }
}
