// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/fish_indent.rs`; a builtin alone without
//! the separate program's start, its layout a fixed point for continued braces,
//! split by concern without `unwrap`, write and read failures said, the message
//! catalogue's look-up cut and its tests added.
//!
//! `fish_indent`, the builtin that indents and prettifies the language's
//! code: it reads code from its standard input or from files, and writes
//! it again with one job a line and each block's body indented, or only
//! indents or unindents it, checks that it is so, highlights it for a
//! terminal or as HTML, or lists its tokens' highlighting roles. A module
//! of its own, since its pretty printer walks the syntax tree with state
//! no other builtin shares.

use std::ffi::{OsStr, c_int};
use std::fs;
use std::io::Read as _;
use std::os::unix::ffi::OsStrExt as _;

use atomos_aosh_common::{ReadExt as _, UnescapeFlags, UnescapeStringStyle, unescape_string};
use atomos_aosh_wcstringutil::count_preceding_backslashes;
use atomos_aosh_wgetopt::{ArgType, WGetopter, WOption, wopt};
use atomos_aosh_widestring::{INTERNAL_SEPARATOR, bytes2wcstring, wcs2bytes};

use super::prelude::*;
use crate::{
    ast::{self, AsNode as _, Ast, Kind, Leaf as _, Node, NodeVisitor, SourceRangeList, Traversal},
    builtins::Error,
    common::get_program_name,
    env::EnvStack,
    error_format, error_text,
    highlight::{HighlightRole, HighlightSpec, colourise, highlight_shell},
    operation_context::OperationContext,
    parse_constants::{ParseTokenType, ParseTreeFlags, SourceRange},
    parse_util::{SPACES_PER_INDENT, apply_indents, compute_indents},
    prelude::*,
    tokenizer::{TokFlags, TokenType, Tokenizer},
    wutil::fish_iswalnum,
};

/// Note: this got somewhat more complicated after introducing the new AST, because that AST no
/// longer encodes detailed lexical information (e.g. every newline). This feels more complex
/// than necessary and would probably benefit from a more layered approach where we identify
/// certain runs, weight line breaks, have a cost model, etc.
struct PrettyPrinter<'source, 'ast> {
    /// The parsed ast.
    ast: &'ast Ast,

    state: PrettyPrinterState<'source, 'ast>,
}

struct PrettyPrinterState<'source, 'ast> {
    // Original source.
    source: &'source wstr,

    // The traversal of the ast.
    traversal: Traversal<'ast>,

    // The indents of our string.
    // This has the same length as 'source' and describes the indentation level.
    indents: Vec<i32>,

    /// The prettifier output.
    output: WString,

    // The indent of the source range which we are currently emitting.
    current_indent: usize,

    // Whether the next gap text should hide the first newline.
    gap_text_mask_newline: bool,

    // The "gaps": a sorted set of ranges between tokens.
    // These contain whitespace, comments, semicolons, and other lexical elements which are not
    // present in the ast.
    gaps: Vec<SourceRange>,

    // Sorted set of source offsets of brace statements that span multiple lines.
    multi_line_brace_statement_locations: Vec<usize>,

    // The sorted set of source offsets of nl_semi_t which should be set as semis, not newlines.
    // This is computed ahead of time for convenience.
    preferred_semi_locations: Vec<usize>,

    /// The ranges of the syntax errors the parse found, which the printer
    /// writes as they stand.
    errors: &'ast SourceRangeList,
}

/// The sizes of a syntax tree, which `--dump-parse-tree` says.
#[derive(Debug, Clone, Copy, Default)]
struct AstSizeMetrics {
    /// The total number of nodes.
    node_count: usize,
    /// The number of branches, leaves, and lists, tokens, and keywords.
    /// Note tokens and keywords are also counted as leaves.
    branch_count: usize,
    leaf_count: usize,
    token_count: usize,
    keyword_count: usize,
    // An estimate of the total allocated size of the ast in bytes.
    memory_size: usize,
}

impl std::fmt::Display for AstSizeMetrics {
    #[expect(
        clippy::cast_precision_loss,
        reason = "a tree's size in bytes shown to two decimals in a debugging dump: every \
                  size below 2^52 bytes, far above any tree's, converts exactly"
    )]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "AstSizeMetrics:")?;
        writeln!(f, "  nodes: {}", self.node_count)?;
        writeln!(f, "  branches: {}", self.branch_count)?;
        writeln!(f, "  leaves: {}", self.leaf_count)?;
        writeln!(f, "  tokens: {}", self.token_count)?;
        writeln!(f, "  keywords: {}", self.keyword_count)?;

        let memsize = self.memory_size;
        let (value, unit) = if memsize >= 1024 * 1024 {
            (memsize as f64 / (1024.0 * 1024.0), "MB")
        } else {
            (memsize as f64 / 1024.0, "KB")
        };
        writeln!(f, "  memory: {memsize} bytes ({value:.2} {unit})")
    }
}

impl<'a> NodeVisitor<'a> for AstSizeMetrics {
    fn visit(&mut self, node: &'a dyn Node) {
        self.node_count += 1;
        self.memory_size += node.self_memory_size();
        if node.as_leaf().is_some() {
            self.leaf_count += 1;
        } else {
            self.branch_count += 1; // treating lists as branches
        }
        if node.as_token().is_some() {
            self.token_count += 1;
        }
        if node.as_keyword().is_some() {
            self.keyword_count += 1;
        }
        node.accept(self);
    }
}

/// Flags we support.
#[derive(Debug, Clone, Copy, Default)]
struct GapFlags {
    /// Whether to allow line splitting via escaped newlines.
    /// For example, in argument lists:
    ///
    ///   echo a \
    ///   b
    ///
    /// If this is not set, then split-lines will be joined.
    allow_escaped_newlines: bool,

    /// Whether to require a space before this token.
    /// This is used when emitting semis:
    ///    echo a; echo b;
    /// No space required between 'a' and ';', or 'b' and ';'.
    skip_space: bool,
}

impl<'source, 'ast> PrettyPrinter<'source, 'ast> {
    fn new(source: &'source wstr, ast: &'ast Ast, do_indent: bool) -> Self {
        let traversal = Traversal::new(ast.top());
        let mut zelf = Self {
            ast,
            state: PrettyPrinterState {
                source,
                traversal,
                indents: if do_indent
                /* Whether to indent, or just insert spaces. */
                {
                    compute_indents(source)
                } else {
                    vec![0; source.len()]
                },
                output: WString::default(),
                current_indent: 0,
                // Start with true to ignore leading empty lines.
                gap_text_mask_newline: true,
                gaps: vec![],
                multi_line_brace_statement_locations: vec![],
                preferred_semi_locations: vec![],
                errors: &ast.extras.errors,
            },
        };
        zelf.state.gaps = zelf.compute_gaps();
        zelf.state.multi_line_brace_statement_locations =
            zelf.compute_multi_line_brace_statement_locations();
        zelf.state.preferred_semi_locations = zelf.compute_preferred_semi_locations();
        zelf
    }

    // Entry point. Prettify our source code and return it.
    fn prettify(&mut self) -> WString {
        self.state.output.clear();
        self.state.prettify_traversal();

        // Trailing gap text.
        self.state.emit_gap_text_before(
            SourceRange::new(self.state.source.len(), 0),
            GapFlags::default(),
        );

        // Replace all trailing newlines with just a single one.
        while !self.state.output.is_empty() && self.state.at_line_start() {
            self.state.output.pop();
        }
        self.state.emit_newline();

        std::mem::take(&mut self.state.output)
    }

    // Return the gap ranges from our ast.
    fn compute_gaps(&self) -> Vec<SourceRange> {
        let range_compare = |r1: SourceRange, r2: SourceRange| {
            (r1.start(), r1.length()) <= (r2.start(), r2.length())
        };
        // Collect the token ranges into a list.
        let mut tok_ranges = vec![];
        for node in Traversal::new(self.ast.top()) {
            if let Some(node) = node.as_leaf() {
                let r = node.source_range();
                if r.length() > 0 {
                    tok_ranges.push(r);
                }
            }
        }
        // Place a zero length range at end to aid in our inverting.
        tok_ranges.push(SourceRange::new(self.state.source.len(), 0));

        // Our tokens should be sorted.
        assert!(tok_ranges.is_sorted_by(|x, y| range_compare(*x, *y)));

        // For each range, add a gap range between the previous range and this range.
        let mut gaps = vec![];
        let mut prev_end = 0;
        for tok_range in tok_ranges {
            assert!(
                tok_range.start() >= prev_end,
                "Token range should not overlap or be out of order"
            );
            gaps.push(SourceRange::new(prev_end, tok_range.start() - prev_end));
            prev_end = tok_range.start() + tok_range.length();
        }
        gaps
    }

    // Return sorted list of semi-preferring semi_nl nodes.
    fn compute_preferred_semi_locations(&self) -> Vec<usize> {
        let mut result = vec![];
        let mut mark_semi_from_input = |n: &ast::SemiNl| {
            if let Some(range) = n.range()
                && self.state.substr(range) == ";"
            {
                result.push(range.start());
            }
        };

        // andor_job_lists get semis if the input uses semis.
        for node in Traversal::new(self.ast.top()) {
            // See if we have a condition and an andor_job_list.
            let condition;
            let andors;
            if let Kind::IfClause(ifc) = node.kind() {
                condition = ifc.condition.semi_nl.as_ref();
                andors = &ifc.andor_tail;
            } else if let Kind::WhileHeader(wc) = node.kind() {
                condition = wc.condition.semi_nl.as_ref();
                andors = &wc.andor_tail;
            } else {
                continue;
            }

            // If there is no and-or tail then we always use a newline.
            if !andors.is_empty() {
                // The condition, and all but last of the andor list: each of
                // them ends in its semicolon or newline.
                let andor_ends = andors
                    .iter()
                    .take(andors.len() - 1)
                    .filter_map(|andor| andor.job.semi_nl.as_ref());
                for semi_nl in condition.into_iter().chain(andor_ends) {
                    mark_semi_from_input(semi_nl);
                }
            }
        }

        // `{ x; y; }` gets semis if the input uses semis and it spans only one line.
        for node in Traversal::new(self.ast.top()) {
            let Kind::BraceStatement(brace_statement) = node.kind() else {
                continue;
            };
            if self
                .state
                .multi_line_brace_statement_locations
                .binary_search(&brace_statement.source_range().start())
                .is_err()
            {
                for semi_nl in brace_statement
                    .jobs
                    .iter()
                    .filter_map(|job| job.semi_nl.as_ref())
                {
                    mark_semi_from_input(semi_nl);
                }
            }
        }

        // `x ; and y` gets semis if it has them already, and they are on the same line.
        for node in Traversal::new(self.ast.top()) {
            let Kind::JobList(job_list) = node.kind() else {
                continue;
            };
            let mut prev_job_semi_nl = None;
            for job in job_list {
                // Set up prev_job_semi_nl for the next iteration to make control flow easier.
                let prev = prev_job_semi_nl;
                prev_job_semi_nl = job.semi_nl.as_ref();

                // Is this an 'and' or 'or' job?
                let Some(decorator) = job.decorator.as_ref() else {
                    continue;
                };

                // Now see if we want to mark 'prev' as allowing a semi.
                // Did we have a previous semi_nl which was a newline?
                // Both are tokens of the source, so each has its range.
                let (Some(prev_range), Some(decorator_range)) =
                    (prev.and_then(ast::Leaf::range), decorator.range())
                else {
                    continue;
                };
                if self.state.substr(prev_range) != ";" {
                    continue;
                }

                // Is there a newline between them?
                let prev_start = prev_range.start();
                assert!(prev_start <= decorator_range.start(), "Ranges out of order");
                if !self.state.source[prev_start..decorator_range.end()].contains('\n') {
                    // We're going to allow the previous semi_nl to be a semi.
                    result.push(prev_start);
                }
            }
        }

        result.sort_unstable();
        result
    }

    fn compute_multi_line_brace_statement_locations(&self) -> Vec<usize> {
        let mut result = vec![];
        let newline_offsets: Vec<usize> = self
            .state
            .source
            .char_indices()
            .filter_map(|(i, c)| (c == '\n').then_some(i))
            .collect();
        let mut next_newline = 0;
        for node in Traversal::new(self.ast.top()) {
            let Kind::BraceStatement(brace_statement) = node.kind() else {
                continue;
            };
            while next_newline != newline_offsets.len()
                && newline_offsets[next_newline] < brace_statement.source_range().start()
            {
                next_newline += 1;
            }
            let contains_newline = next_newline != newline_offsets.len() && {
                let newline_offset = newline_offsets[next_newline];
                assert!(newline_offset >= brace_statement.source_range().start());
                newline_offset < brace_statement.source_range().end()
            };
            if contains_newline {
                result.push(brace_statement.source_range().start());
            }
        }
        assert!(result.is_sorted_by(|l, r| l <= r));
        result
    }
}

impl PrettyPrinterState<'_, '_> {
    fn indent(&self, index: usize) -> usize {
        indent_levels(self.indents[index])
    }

    // Return gap text flags for the gap text that comes *before* a given node type.
    fn gap_text_flags_before_node(&self, node: &dyn Node) -> GapFlags {
        let mut result = GapFlags::default();
        match node.kind() {
            // Allow escaped newlines before leaf nodes that can be part of a long command.
            Kind::Argument(_) | Kind::Redirection(_) | Kind::VariableAssignment(_) => {
                result.allow_escaped_newlines = true;
            }
            Kind::Token(token) => {
                // Allow escaped newlines before && and ||, and also pipes.
                match token.token_type() {
                    ParseTokenType::AndAnd | ParseTokenType::OrOr | ParseTokenType::Pipe => {
                        result.allow_escaped_newlines = true;
                    }
                    ParseTokenType::String => {
                        // Allow escaped newlines before commands that follow a variable assignment
                        // since both can be long (fish-shell issue 7955).
                        let p = self.traversal.parent(node);
                        if !matches!(p.kind(), Kind::DecoratedStatement(_)) {
                            return result;
                        }
                        let p = self.traversal.parent(p);
                        assert!(matches!(p.kind(), Kind::Statement(_)));
                        let p = self.traversal.parent(p);
                        if let Kind::JobPipeline(job) = p.kind() {
                            if !job.variables.is_empty() {
                                result.allow_escaped_newlines = true;
                            }
                        } else if let Kind::JobContinuation(job_cnt) = p.kind() {
                            if !job_cnt.variables.is_empty() {
                                result.allow_escaped_newlines = true;
                            }
                        } else if let Kind::NotStatement(not_stmt) = p.kind()
                            && !not_stmt.variables.is_empty()
                        {
                            result.allow_escaped_newlines = true;
                        }
                    }
                    _ => (),
                }
            }
            _ => (),
        }
        result
    }

    // Return whether we are at the start of a new line.
    fn at_line_start(&self) -> bool {
        self.output.chars().next_back().is_none_or(|c| c == '\n')
    }

    /// Drops the blanks a line of the output holds alone at its end: the
    /// indentation gap text kept as written brought (code with an error),
    /// which the indent written next replaces. Kept, a brace put on a line
    /// of its own after it would leave a blank line, a new one each time
    /// the code is laid out again.
    fn drop_a_blank_line_s_indentation(&mut self) {
        let blanks = self
            .output
            .chars()
            .rev()
            .take_while(|&c| c == ' ' || c == '\t')
            .count();
        let before = self.output.chars().rev().nth(blanks);
        if blanks > 0 && before.is_none_or(|c| c == '\n') {
            self.output.truncate(self.output.len() - blanks);
        }
    }

    // Return whether the output ends in a space that is not escaped. Its
    // callers ask only where the output does not end a line, so an escaped
    // newline before the space is never looked through (fish 4.10.0's loop
    // over such newlines never ran, and is gone).
    fn has_preceding_space(&self) -> bool {
        self.output.as_char_slice().last() == Some(&' ')
            && !char_is_escaped(&self.output, self.output.len() - 1)
    }

    // Return a substring of source.
    fn substr(&self, r: SourceRange) -> &wstr {
        &self.source[r.start()..r.end()]
    }

    // Emit a space or indent as necessary, depending on the previous output.
    fn emit_space_or_indent(&mut self, flags: GapFlags) {
        if self.at_line_start() {
            self.output.extend(std::iter::repeat_n(
                ' ',
                SPACES_PER_INDENT * self.current_indent,
            ));
        } else if !flags.skip_space && !self.has_preceding_space() {
            self.output.push(' ');
        }
    }

    // Emit "gap text:" newlines and comments from the original source.
    // Gap text may be a few things:
    //
    // 1. Just a space is common. We will trim the spaces to be empty.
    //
    // Here the gap text is the comment, followed by the newline:
    //
    //    echo abc # arg
    //    echo def
    //
    // 2. It may also be an escaped newline:
    // Here the gap text is a space, backslash, newline, space.
    //
    //     echo \
    //       hi
    //
    // 3. Lastly it may be an error, if there was an error token. Here the gap text is the pipe:
    //
    //   begin | stuff
    //
    //  We do not handle errors here - instead our caller does.
    fn emit_gap_text(&mut self, range: SourceRange, flags: GapFlags) -> bool {
        let gap_text = &self.source[range.start()..range.end()];
        // Common case: if we are only spaces, do nothing.
        if !gap_text.chars().any(|c| c != ' ') {
            return false;
        }

        // Look to see if there is an escaped newline.
        // Emit it if it comes before the first comment, or if there is no comment and we allow it.
        // Note we do not have to be concerned with escaped backslashes or escaped #s. This is gap
        // text - we already know it has no semantic significance.
        if let Some(escaped_nl) = gap_text.find(L!("\\\n")) {
            let should_emit_escaped_newline = match gap_text.find(L!("#")) {
                Some(comment_index) => escaped_nl < comment_index,
                None => flags.allow_escaped_newlines,
            };
            if should_emit_escaped_newline {
                // Emit a space before the escaped newline.
                if !self.at_line_start() && !self.has_preceding_space() {
                    self.output.push_str(" ");
                }
                self.output.push_str("\\\n");
                // Indent the continuation line and any leading comments
                // (fish-shell issue 7252).
                // Use the indentation level of the next newline.
                self.current_indent = self.indent(range.start() + escaped_nl + 1);
                self.emit_space_or_indent(GapFlags::default());
            }
        }

        // It seems somewhat ambiguous whether we always get a newline after a comment. Ensure we
        // always emit one.
        let mut needs_nl = false;

        let mut tokenizer = Tokenizer::new(
            gap_text,
            TokFlags {
                show_comments: true,
                show_blank_lines: true,
                ..Default::default()
            },
        );
        while let Some(tok) = tokenizer.next() {
            let tok_text = tokenizer.text_of(&tok);

            if needs_nl {
                self.emit_newline();
                needs_nl = false;
                self.gap_text_mask_newline = false;
                if tok_text == "\n" {
                    continue;
                }
            } else if self.gap_text_mask_newline {
                // When told to mask newlines, we do it as long as we get semicolon or newline.
                if tok.type_ == TokenType::End {
                    continue;
                }
                self.gap_text_mask_newline = false;
            }

            if tok.type_ == TokenType::Comment {
                self.emit_space_or_indent(GapFlags::default());
                self.output.push_utfstr(tok_text);
                needs_nl = true;
            } else if tok.type_ == TokenType::End {
                // This may be either a newline or semicolon.
                // Semicolons found here are not part of the ast and can simply be removed.
                // Newlines are preserved unless mask_newline is set.
                if tok_text == "\n" {
                    self.emit_newline();
                    // Ignore successive ends.
                    self.gap_text_mask_newline = true;
                }
            } else {
                // Anything else we write a space.
                self.emit_space_or_indent(GapFlags::default());
                self.output.push_utfstr(tok_text);
            }
        }
        if needs_nl {
            self.emit_newline();
        }
        needs_nl
    }

    /// Return the gap text ending at a given index into the string, or empty if none.
    fn gap_text_to(&self, end: usize) -> SourceRange {
        match self.gaps.binary_search_by(|r| r.end().cmp(&end)) {
            Ok(pos) => self.gaps[pos],
            Err(_) => {
                // Not found.
                SourceRange::new(0, 0)
            }
        }
    }

    /// Return whether a range `r` overlaps an error range from our ast.
    fn range_contained_error(&self, r: SourceRange) -> bool {
        let errors = self.errors;
        let range_is_before = |x: SourceRange, y: SourceRange| x.end().cmp(&y.start());
        // FIXME: We want to have the errors sorted, but in some cases they aren't.
        // I suspect this is when the ast is unwinding because the source is fudged up.
        errors.is_sorted_by(|&x, &y| range_is_before(x, y).is_le())
            && errors.partition_point(|&range| range_is_before(range, r).is_lt()) != errors.len()
    }

    // Emit the gap text before a source range.
    fn emit_gap_text_before(&mut self, r: SourceRange, flags: GapFlags) -> bool {
        assert!(r.start() <= self.source.len(), "source out of bounds");
        let mut added_newline = false;

        // Find the gap text which ends at start.
        let range = self.gap_text_to(r.start());
        if range.length() > 0 {
            // Set the indent from the beginning of this gap text.
            // For example:
            // begin
            //    cmd
            //    # comment
            // end
            // Here the comment is the gap text before the end, but we want the indent from the
            // command. A gap that is not empty starts inside the source,
            // which has an indent for each character.
            self.current_indent = self.indent(range.start());

            // If this range contained an error, append the gap text without modification.
            // For example in: echo foo "
            // We don't want to mess with the quote.
            if self.range_contained_error(range) {
                self.output
                    .push_utfstr(&self.source[range.start()..range.end()]);
            } else {
                added_newline = self.emit_gap_text(range, flags);
            }
        }
        // Always clear gap_text_mask_newline after emitting even empty gap text.
        self.gap_text_mask_newline = false;
        added_newline
    }

    /// Given a string `input`, remove unnecessary quotes, etc.
    fn clean_text(input: &wstr) -> WString {
        // Unescape the string - this leaves special markers around if there are any
        // expansions or anything. We specifically tell it to not compute backslash-escapes
        // like \U or \x, because we want to leave them intact.
        let Some(mut unescaped) = unescape_string(
            input,
            UnescapeStringStyle::Script(UnescapeFlags {
                special: true,
                no_backslashes: true,
                ..Default::default()
            }),
            // A word that does not unescape -- a NUL in the source -- is
            // kept as written.
        ) else {
            return input.into();
        };

        // Remove INTERNAL_SEPARATOR because that's a quote.
        let quote = |ch| ch == INTERNAL_SEPARATOR;
        unescaped.retain(|c| !quote(c));

        // If only "good" chars are left, use the unescaped version.
        // This can be extended to other characters, but giving the precise list is tough,
        // can change over time (see "^", "%" and "?", in some cases "{}") and it just makes
        // people feel more at ease.
        let goodchars = |ch| fish_iswalnum(ch) || matches!(ch, '_' | '-' | '/');
        if unescaped.chars().all(goodchars) && !unescaped.is_empty() {
            unescaped
        } else {
            input.to_owned()
        }
    }

    // Emit a range of original text. This indents as needed, and also inserts preceding gap text.
    // If `tolerate_line_splitting` is set, then permit escaped newlines; otherwise collapse such
    // lines.
    fn emit_text(&mut self, r: SourceRange, flags: GapFlags) {
        self.emit_gap_text_before(r, flags);
        self.current_indent = self.indent(r.start());
        if r.length() > 0 {
            self.emit_space_or_indent(flags);
            self.output.push_utfstr(&Self::clean_text(self.substr(r)));
        }
    }

    fn emit_node_text(&mut self, node: &dyn Node) {
        // Weird special-case: a token may end in an escaped newline. Notably, the newline is
        // not part of the following gap text, handle indentation here (fish-shell issue 8197).
        let mut range = node.source_range();
        let ends_with_escaped_nl = self.substr(range).ends_with("\\\n");
        if ends_with_escaped_nl {
            range.length -= 2;
        }

        self.emit_text(range, self.gap_text_flags_before_node(node));

        if ends_with_escaped_nl {
            // By convention, escaped newlines are preceded with a space.
            self.output.push_str(" \\\n");
            // TODO Maybe check "allow_escaped_newlines" and use the precomputed indents.
            // The cases where this matters are probably very rare.
            self.current_indent += 1;
            self.emit_space_or_indent(GapFlags::default());
            self.current_indent -= 1;
        }
    }

    // Emit one newline.
    fn emit_newline(&mut self) {
        self.output.push('\n');
    }

    // Emit a semicolon.
    fn emit_semi(&mut self) {
        self.output.push(';');
    }

    fn visit_semi_nl(&mut self, node: &dyn ast::Token) {
        // These are semicolons or newlines which are part of the ast. That means it includes e.g.
        // ones terminating a job or 'if' header, but not random semis in job lists. We respect
        // preferred_semi_locations to decide whether or not these should stay as newlines or
        // become semicolons.
        let range = node.source_range();

        // Check if we should prefer a semicolon.
        let prefer_semi = range.length() > 0
            && self
                .preferred_semi_locations
                .binary_search(&range.start())
                .is_ok();

        self.emit_gap_text_before(range, self.gap_text_flags_before_node(node.as_node()));

        // Don't emit anything if the gap text put us on a newline (because it had a comment).
        if !self.at_line_start() {
            if prefer_semi {
                self.emit_semi();
            } else {
                self.emit_newline();
            }
        }
    }

    /// Whether the brace token `node` belongs to a brace statement that
    /// spans lines.
    fn is_multi_line_brace(&self, node: &dyn ast::Token) -> bool {
        self.traversal
            .parent(node.as_node())
            .cast::<ast::BraceStatement>()
            .is_some_and(|brace| {
                self.multi_line_brace_statement_locations
                    .binary_search(&brace.source_range().start())
                    .is_ok()
            })
    }

    /// Whether the brace statement of the brace token `node` continues a
    /// line: after `not` or `time`, after a pipe, after `&&` or `||` or a
    /// conjunction's decorator, or as an `if`'s or `while`'s condition. A
    /// brace that continues a line stays on it: put on a line of its own,
    /// it would be indented as the continuation it is only when laid out
    /// again, and the layout would be no fixed point.
    fn brace_is_continuation(&self, node: &dyn ast::Token) -> bool {
        // A brace token's parent is its brace statement, whose parent is
        // the statement it is (the grammar has braces nowhere else).
        let brace = self.traversal.parent(node.as_node());
        let statement = self.traversal.parent(brace);
        let parent = self.traversal.parent(statement);

        if matches!(
            parent.kind(),
            Kind::NotStatement(_) | Kind::JobContinuation(_)
        ) {
            return true;
        }

        let Kind::JobPipeline(pipeline) = parent.kind() else {
            return false;
        };

        if pipeline.time.is_some() {
            return true;
        }

        let conj = match self.traversal.parent(pipeline.as_node()).kind() {
            Kind::JobConjunction(conj) => conj,
            Kind::JobConjunctionContinuation(_) => return true,
            _ => return false,
        };

        conj.decorator.is_some()
            || matches!(
                self.traversal.parent(conj.as_node()).kind(),
                Kind::IfClause(_) | Kind::WhileHeader(_)
            )
    }

    fn visit_left_brace(&mut self, node: &dyn ast::Token) {
        let range = node.source_range();
        let flags = self.gap_text_flags_before_node(node.as_node());
        self.emit_gap_text_before(range, flags);

        if self.is_multi_line_brace(node) {
            self.drop_a_blank_line_s_indentation();
        }
        if self.is_multi_line_brace(node)
            && !self.at_line_start()
            && !self.brace_is_continuation(node)
        {
            self.emit_newline();
        }
        self.current_indent = self.indent(range.start());
        self.emit_space_or_indent(flags);
        self.output.push('{');
    }
    fn visit_right_brace(&mut self, node: &dyn ast::Token) {
        let range = node.source_range();
        let flags = self.gap_text_flags_before_node(node.as_node());
        self.emit_gap_text_before(range, flags);
        if self.is_multi_line_brace(node) {
            self.current_indent = self.indent(range.start());
            self.drop_a_blank_line_s_indentation();
            if !self.at_line_start() {
                self.emit_newline();
            }
            self.emit_space_or_indent(flags);
            self.output.push('}');
        } else {
            self.emit_node_text(node.as_node());
        }
    }

    fn visit_redirection(&mut self, node: &ast::Redirection) {
        // No space between a redirection operator and its target (fish-shell issue 2899).
        let Some(orange) = node.oper.range() else {
            return;
        };
        self.emit_text(orange, GapFlags::default());

        // (target is None if the source ends in a `<` or `>`
        let Some(trange) = node.target.range() else {
            return;
        };
        self.emit_text(
            trange,
            GapFlags {
                skip_space: true,
                ..Default::default()
            },
        );
    }

    fn visit_maybe_newlines(&mut self, node: &ast::MaybeNewlines) {
        // Our newlines may have comments embedded in them, example:
        //    cmd |
        //    # something
        //    cmd2
        // Treat it as gap text.
        let Some(range) = node.range() else {
            return;
        };
        if range.length() == 0 {
            return;
        }
        let flags = self.gap_text_flags_before_node(node);
        self.current_indent = self.indent(range.start());
        let added_newline = self.emit_gap_text_before(range, flags);
        let mut gap_range = range;
        if added_newline && gap_range.length() > 0 && self.source.char_at(gap_range.start()) == '\n'
        {
            gap_range.start += 1;
        }
        self.emit_gap_text(gap_range, flags);
    }

    fn visit_begin_header(&mut self, node: &ast::BeginHeader) {
        self.emit_node_text(&node.kw_begin);
        if let Some(semi_nl) = &node.semi_nl {
            self.visit_semi_nl(semi_nl);
        }
        // 'begin' does not require a newline after it, but we insert one.
        if !self.at_line_start() {
            self.emit_newline();
        }
    }

    // Prettify our ast traversal, populating the output.
    fn prettify_traversal(&mut self) {
        while let Some(node) = self.traversal.next() {
            // Leaf nodes we just visit their text.
            if node.as_keyword().is_some() {
                self.emit_node_text(node);
                continue;
            }
            if let Some(token) = node.as_token() {
                match token.token_type() {
                    ParseTokenType::End => self.visit_semi_nl(token),
                    ParseTokenType::LeftBrace => self.visit_left_brace(token),
                    ParseTokenType::RightBrace => self.visit_right_brace(token),
                    _ => self.emit_node_text(node),
                }
                continue;
            }

            match node.kind() {
                Kind::Argument(_) | Kind::VariableAssignment(_) => {
                    self.emit_node_text(node);
                    self.traversal.skip_children(node);
                }
                Kind::Redirection(node) => {
                    self.visit_redirection(node);
                    self.traversal.skip_children(node);
                }
                Kind::MaybeNewlines(node) => {
                    self.visit_maybe_newlines(node);
                    self.traversal.skip_children(node);
                }
                Kind::BeginHeader(node) => {
                    self.visit_begin_header(node);
                    self.traversal.skip_children(node);
                }
                _ => {
                    // Default is to visit children. We expect all leaves to have been handled above.
                    assert!(
                        node.as_leaf().is_none(),
                        "Should have handled all leaf nodes"
                    );
                }
            }
        }
    }
}

// The flags we use to parse.
fn parse_flags() -> ParseTreeFlags {
    ParseTreeFlags {
        continue_after_error: true,
        include_comments: true,
        leave_unterminated: true,
        show_blank_lines: true,
        ..Default::default()
    }
}

/// Return whether a character at a given index is escaped.
/// A character is escaped if it has an odd number of backslashes.
fn char_is_escaped(text: &wstr, index: usize) -> bool {
    count_preceding_backslashes(text, index) % 2 == 1
}

/// The number of indentation steps of an indent `compute_indents` gives:
/// it counts levels from nought upwards, and an indent below nought, which
/// it never gives, would indent nothing.
fn indent_levels(indent: i32) -> usize {
    usize::try_from(indent).unwrap_or_default()
}

/// What `fish_indent` writes, by its options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Output {
    /// The code as text, on standard output (the default).
    PlainText,
    /// The code written back to the file it was read from (`--write`).
    File,
    /// The code highlighted with the terminal's escape sequences (`--ansi`).
    Ansi,
    /// Each run of characters of one highlighting role as a line
    /// `start,end,role` (`--pygments`).
    PygmentsCsv,
    /// Nothing but whether the code is indented as it would be (`--check`).
    Check,
    /// The code highlighted as HTML (`--html`).
    Html,
}

/// Which layout `fish_indent` gives the code, by its options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layout {
    /// The code written again, one job a line; each block's body indented
    /// where `indent` holds (the default), or not (`--no-indent`).
    Reformat { indent: bool },
    /// Every line indented as its block asks, nothing else changed
    /// (`--only-indent`, which wins over `--only-unindent`).
    OnlyIndent,
    /// Every line's indentation removed where each line is indented as its
    /// block asks, nothing else changed (`--only-unindent`).
    OnlyUnindent,
}

/// What `fish_indent`'s options ask of it.
#[derive(Debug, Clone, Copy)]
struct Options {
    /// What it writes.
    output: Output,
    /// The layout it gives the code.
    layout: Layout,
    /// Whether it dumps the syntax tree and its sizes to standard error
    /// (`--dump-parse-tree`), for this run alone.
    dump_parse_tree: bool,
}

/// What reading `fish_indent`'s options came to.
enum Asked {
    /// The code is to be indented as the options say, from the files whose
    /// names start at the index.
    Indent(Options, usize),
    /// The builtin is done, with this result: it printed its help or its
    /// version, or refused an option.
    Done(BuiltinResult),
}

/// The builtin `fish_indent`: the code read from standard input or from
/// each file named, indented, prettified, checked or highlighted as its
/// options say (fish's `doc_src/cmds/fish_indent.rst`). The table of
/// builtins calls it by its name.
///
/// # Errors
///
/// The status `fish_indent` ends with where it does not succeed: 1 for
/// options it refuses and for code or files it cannot read or write, 130
/// for a read a signal interrupted, and with `--check` the number of
/// inputs not laid out as it would lay them out.
pub fn fish_indent(
    parser: &mut Parser,
    streams: &mut IoStreams,
    argv: &mut [&wstr],
) -> BuiltinResult {
    let (options, first) = match read_options(parser, streams, argv) {
        Asked::Indent(options, first) => (options, first),
        Asked::Done(result) => return result,
    };
    let files = &argv[first..];
    let mut unindented: c_int = 0;
    if files.is_empty() {
        if options.output == Output::File {
            error_text!("Expected file path to read/write for -w:")
                .append_to_message(&sprintf!("\n\n $ %s -w foo.fish\n", get_program_name()))
                .finish(streams);
            return Err(STATUS_CMD_ERROR);
        }
        let source = read_standard_input(streams)?;
        if indent_one(streams, options, &source, None)? {
            unindented += 1;
        }
    }
    for &file in files {
        let source = read_file(streams, file)?;
        if indent_one(streams, options, &source, Some(file))? {
            unindented = unindented.saturating_add(1);
        }
    }
    if unindented == 0 {
        Ok(SUCCESS)
    } else {
        Err(unindented)
    }
}

/// `fish_indent`'s options read from `argv`, or the result it ends with
/// where an option asks for its help or its version or is refused.
fn read_options(parser: &mut Parser, streams: &mut IoStreams, argv: &mut [&wstr]) -> Asked {
    let short_options: &wstr = L!("+hvwic");
    let long_options: &[WOption] = &[
        wopt(L!("dump-parse-tree"), ArgType::NoArgument, 'P'),
        wopt(L!("no-indent"), ArgType::NoArgument, 'i'),
        wopt(L!("only-indent"), ArgType::NoArgument, '\x04'),
        wopt(L!("only-unindent"), ArgType::NoArgument, '\x05'),
        wopt(L!("help"), ArgType::NoArgument, 'h'),
        wopt(L!("version"), ArgType::NoArgument, 'v'),
        wopt(L!("write"), ArgType::NoArgument, 'w'),
        wopt(L!("html"), ArgType::NoArgument, '\x01'),
        wopt(L!("ansi"), ArgType::NoArgument, '\x02'),
        wopt(L!("pygments"), ArgType::NoArgument, '\x03'),
        wopt(L!("check"), ArgType::NoArgument, 'c'),
    ];

    let mut output = Output::PlainText;
    let mut indent = true;
    let mut only = None;
    let mut dump_parse_tree = false;
    let mut w = WGetopter::new(short_options, long_options, argv);
    while let Some(option) = w.next_opt() {
        match option {
            'P' => dump_parse_tree = true,
            'h' => {
                builtin_print_help(parser, streams, L!("fish_indent"));
                return Asked::Done(Ok(SUCCESS));
            }
            'v' => {
                streams.out.appendln(&version_string(get_program_name()));
                return Asked::Done(Ok(SUCCESS));
            }
            'w' => output = Output::File,
            'i' => indent = false,
            '\x04' => only = Some(Layout::OnlyIndent),
            '\x05' => {
                if only.is_none() {
                    only = Some(Layout::OnlyUnindent);
                }
            }
            '\x01' => output = Output::Html,
            '\x02' => output = Output::Ansi,
            '\x03' => output = Output::PygmentsCsv,
            'c' => output = Output::Check,
            ';' => {
                error_format!(Error::UNEXP_OPT_ARG, w.argv[w.wopt_index - 1])
                    .cmd(L!("fish_indent"))
                    .finish(streams);
                return Asked::Done(Err(STATUS_CMD_ERROR));
            }
            '?' => {
                error_format!(Error::UNKNOWN_OPT, w.argv[w.wopt_index - 1])
                    .cmd(L!("fish_indent"))
                    .finish(streams);
                return Asked::Done(Err(STATUS_CMD_ERROR));
            }
            _ => {
                unreachable!(
                    "wgetopt returns only the options fish_indent declares, and ';' and '?'"
                )
            }
        }
    }
    let layout = only.unwrap_or(Layout::Reformat { indent });
    Asked::Indent(
        Options {
            output,
            layout,
            dump_parse_tree,
        },
        w.wopt_index,
    )
}

/// The code on `fish_indent`'s standard input; the status it ends with
/// where there is none or it cannot be read.
fn read_standard_input(streams: &mut IoStreams) -> Result<WString, ErrorCode> {
    let Some(stdin_file) = streams.stdin_file.as_mut() else {
        error_text!(Error::STDIN_CLOSED)
            .cmd(L!("fish_indent"))
            .finish(streams);
        return Err(STATUS_CMD_ERROR);
    };
    let mut bytes = vec![];
    match stdin_file.read_to_end_interruptible(&mut bytes) {
        Ok(()) => Ok(bytes2wcstring(&bytes)),
        Err(error) => Err(read_failure(streams, &error)),
    }
}

/// The status `fish_indent` ends with where reading its standard input
/// failed with `error`: an interrupted read is the interrupt's, 128 and
/// `SIGINT`, as a command a person stops with Control-C ends, quietly,
/// since the person asked for it; every other failure is a failed
/// command's, and said.
fn read_failure(streams: &mut IoStreams, error: &std::io::Error) -> c_int {
    if error.kind() == std::io::ErrorKind::Interrupted {
        return 128 + libc::SIGINT;
    }
    error_format!("Reading standard input failed: %s", error.to_string())
        .cmd(L!("fish_indent"))
        .finish(streams);
    STATUS_CMD_ERROR
}

/// The code in the file `file`, or the status `fish_indent` ends with,
/// having said why, where it cannot be opened or read.
fn read_file(streams: &mut IoStreams, file: &wstr) -> Result<WString, ErrorCode> {
    let mut opened = match fs::File::open(OsStr::from_bytes(&wcs2bytes(file))) {
        Ok(opened) => opened,
        Err(error) => {
            error_format!("Opening \"%s\" failed: %s", file, error.to_string()).finish(streams);
            return Err(STATUS_CMD_ERROR);
        }
    };
    let mut bytes = vec![];
    if let Err(error) = opened.read_to_end(&mut bytes) {
        error_format!("Reading \"%s\" failed: %s", file, error.to_string()).finish(streams);
        return Err(STATUS_CMD_ERROR);
    }
    Ok(bytes2wcstring(&bytes))
}

/// `source`, read from `file` or from standard input where `None`, laid
/// out and written as `options` ask; with `--check`, whether it was not
/// already laid out so, which the builtin's status counts.
fn indent_one(
    streams: &mut IoStreams,
    options: Options,
    source: &wstr,
    file: Option<&wstr>,
) -> Result<bool, ErrorCode> {
    let written = match options.output {
        Output::PygmentsCsv => make_pygments_csv(source),
        Output::PlainText => wcs2bytes(&lay_out(streams, options, source)),
        Output::Ansi => {
            let laid_out = lay_out(streams, options, source);
            colourise(&laid_out, &highlighted(&laid_out), EnvStack::globals())
        }
        Output::Html => {
            let laid_out = lay_out(streams, options, source);
            html_colourise(&laid_out, &highlighted(&laid_out))
        }
        Output::File => {
            let laid_out = lay_out(streams, options, source);
            // `--write` is refused before any code is read where it names
            // no file, so code it is given always has its file.
            if let Some(file) = file
                && laid_out != source
            {
                write_file(streams, file, &laid_out)?;
            }
            return Ok(false);
        }
        Output::Check => {
            let differs = lay_out(streams, options, source) != source;
            if differs && let Some(file) = file {
                streams.error.appendln(file);
            }
            return Ok(differs);
        }
    };
    streams.out.append(&bytes2wcstring(&written));
    Ok(false)
}

/// `source` laid out as `options` ask.
fn lay_out(streams: &mut IoStreams, options: Options, source: &wstr) -> WString {
    match options.layout {
        Layout::OnlyIndent => apply_indents(source, &compute_indents(source)),
        Layout::OnlyUnindent => unindent(source),
        Layout::Reformat { indent } => prettify(streams, source, indent, options.dump_parse_tree),
    }
}

/// `source` with the indentation of every line removed, where every line
/// is indented as its block asks; else `source` as it is, since removing
/// what is not there would cut into the line.
fn unindent(source: &wstr) -> WString {
    let indents = compute_indents(source);
    let characters = source.as_char_slice();
    let indented_everywhere = characters.iter().enumerate().all(|(index, &c)| {
        if c != '\n' || index + 1 == source.len() {
            return true;
        }
        let spaces = SPACES_PER_INDENT * indent_levels(indents[index + 1]);
        source.len() >= index + 1 + spaces
            && characters[index + 1..index + 1 + spaces]
                .iter()
                .all(|&c| c == ' ')
    });
    if !indented_everywhere {
        return source.to_owned();
    }
    let mut unindented = WString::new();
    let mut index = 0;
    while index < source.len() {
        let c = characters[index];
        unindented.push(c);
        index += 1;
        if c != '\n' || index == source.len() {
            continue;
        }
        index += SPACES_PER_INDENT * indent_levels(indents[index]);
    }
    unindented
}

/// The highlighting of every character of `text`, as the line editor
/// highlights it.
fn highlighted(text: &wstr) -> Vec<HighlightSpec> {
    let mut colours = vec![];
    highlight_shell(
        text,
        &mut colours,
        &mut OperationContext::globals(),
        false,
        None,
    );
    colours
}

/// `text` written over the file `file`, or the status `fish_indent` ends
/// with, having said why, where it cannot be.
fn write_file(streams: &mut IoStreams, file: &wstr, text: &wstr) -> Result<(), ErrorCode> {
    let mut created = match fs::File::create(OsStr::from_bytes(&wcs2bytes(file))) {
        Ok(created) => created,
        Err(error) => {
            error_format!("Opening \"%s\" failed: %s", file, error.to_string()).finish(streams);
            return Err(STATUS_CMD_ERROR);
        }
    };
    write_to(streams, file, &mut created, text)
}

/// `text` written to `writer`, the file named `file`, or the status
/// `fish_indent` ends with, having said why, where it cannot be.
fn write_to(
    streams: &mut IoStreams,
    file: &wstr,
    writer: &mut impl std::io::Write,
    text: &wstr,
) -> Result<(), ErrorCode> {
    if let Err(error) = writer.write_all(&wcs2bytes(text)) {
        error_format!("Writing \"%s\" failed: %s", file, error.to_string()).finish(streams);
        return Err(STATUS_CMD_ERROR);
    }
    Ok(())
}

/// A run of characters of one highlighting role, for the pygments output.
struct TokenRange {
    /// Where the run starts, in characters.
    start: usize,
    /// Where it ends, one past its last character.
    end: usize,
    /// Its role.
    role: HighlightRole,
}

// Entry point for Pygments CSV output.
// Our output is a newline-separated string.
// Each line is of the form `start,end,role`
// start and end is the half-open token range, value is a string from highlight_role_t.
// Example:
// 3,7,command
fn make_pygments_csv(source: &wstr) -> Vec<u8> {
    let colours = highlighted(source);
    assert_eq!(
        colours.len(),
        source.len(),
        "the highlighting has one entry for each character of the source"
    );

    let mut token_ranges: Vec<TokenRange> = vec![];
    for (index, colour) in colours.iter().copied().enumerate() {
        let role = colour.foreground;
        // See if we can extend the last range.
        if let Some(last) = token_ranges.last_mut()
            && last.role == role
            && last.end == index
        {
            last.end = index + 1;
            continue;
        }
        // We need a new range.
        token_ranges.push(TokenRange {
            start: index,
            end: index + 1,
            role,
        });
    }

    // Now render these to a string.
    token_ranges
        .iter()
        .map(|range| format!("{},{},{}\n", range.start, range.end, range.role))
        .collect::<Vec<String>>()
        .concat()
        .into_bytes()
}

// Entry point for prettification.
fn prettify(
    streams: &mut IoStreams,
    source: &wstr,
    do_indent: bool,
    dump_parse_tree: bool,
) -> WString {
    if dump_parse_tree {
        let flags = ParseTreeFlags {
            leave_unterminated: true,
            include_comments: true,
            show_extra_semis: true,
            ..Default::default()
        };
        let ast = ast::parse(source, flags, None);
        let ast_dump = ast.dump(source);
        streams.error.appendln(&ast_dump);

        // Output metrics too.
        let mut metrics = AstSizeMetrics::default();
        metrics.visit(ast.top());
        streams.error.appendln(&format!("{metrics}"));
    }
    let ast = ast::parse(source, parse_flags(), None);
    let mut printer = PrettyPrinter::new(source, &ast, do_indent);
    printer.prettify()
}

/// The HTML class of a highlighting: the name of the variable that sets
/// its colour, as `--html`'s documentation says.
fn html_class_name_for_colour(spec: HighlightSpec) -> &'static wstr {
    match spec.foreground {
        HighlightRole::Normal => L!("fish_color_normal"),
        HighlightRole::Error => L!("fish_color_error"),
        HighlightRole::Command => L!("fish_color_command"),
        HighlightRole::Builtin => L!("fish_color_builtin"),
        HighlightRole::Function => L!("fish_color_function"),
        HighlightRole::StatementTerminator => L!("fish_color_statement_terminator"),
        HighlightRole::Param => L!("fish_color_param"),
        HighlightRole::Option => L!("fish_color_option"),
        HighlightRole::Comment => L!("fish_color_comment"),
        HighlightRole::SearchMatch => L!("fish_color_search_match"),
        HighlightRole::Operat => L!("fish_color_operator"),
        HighlightRole::Escape => L!("fish_color_escape"),
        HighlightRole::Quote => L!("fish_color_quote"),
        HighlightRole::Redirection => L!("fish_color_redirection"),
        HighlightRole::Autosuggestion => L!("fish_color_autosuggestion"),
        HighlightRole::Selection => L!("fish_color_selection"),
        _ => L!("fish_color_other"),
    }
}

/// `text` as HTML, each run of one highlighting in a span of its class
/// (`colours` holding one highlighting a character), the characters HTML
/// gives a meaning written as their references.
fn html_colourise(text: &wstr, colours: &[HighlightSpec]) -> Vec<u8> {
    if text.is_empty() {
        return vec![];
    }

    assert_eq!(colours.len(), text.len());
    let mut html = L!("<pre><code>").to_owned();
    let mut last_colour = HighlightSpec::new();
    for (index, (wc, &colour)) in text.chars().zip(colours).enumerate() {
        // Handle colours.
        if index > 0 && colour != last_colour {
            html.push_str("</span>");
        }
        if index == 0 || colour != last_colour {
            sprintf!(=> &mut html, "<span class=\"%s\">", html_class_name_for_colour(colour));
        }
        last_colour = colour;

        // Handle text.
        match wc {
            '&' => html.push_str("&amp;"),
            '\'' => html.push_str("&apos;"),
            '"' => html.push_str("&quot;"),
            '<' => html.push_str("&lt;"),
            '>' => html.push_str("&gt;"),
            _ => html.push(wc),
        }
    }
    html.push_str("</span></code></pre>");
    wcs2bytes(&html)
}

#[cfg(test)]
mod tests {
    use std::ffi::c_int;
    use std::io::{Error as IoError, ErrorKind};

    use rand::RngExt as _;
    use rand::rngs::SmallRng;

    use super::{
        AstSizeMetrics, highlighted, html_class_name_for_colour, indent_levels, prettify,
        read_failure, write_to,
    };
    use crate::builtins::SUCCESS;
    use crate::builtins::shared::tests::{Answer, run, script};
    use crate::env::{EnvMode, EnvSetMode, EnvStack};
    use crate::highlight::{HighlightRole, HighlightSpec};
    use crate::io::{IoChain, IoStreams, OutputStream, StringOutputStream};
    use crate::prelude::*;
    use crate::tests::prelude::*;

    /// `input` given to `fish_indent` with `options` on its standard input.
    fn indent(input: &str, options: &str) -> Answer {
        script(&format!("fish_indent {options} < $input"), Some(input))
    }

    /// `input` laid out by `fish_indent` with its default options, and
    /// whether it said nothing else.
    fn laid_out(input: &str) -> String {
        let answer = indent(input, "");
        assert_eq!(
            (answer.status, answer.error.as_str()),
            (0, ""),
            "for {input:?}"
        );
        answer.output
    }

    /// `text` without the terminal's escape sequences `--ansi` writes.
    fn without_escapes(text: &str) -> String {
        let mut plain = String::new();
        let mut characters = text.chars();
        while let Some(c) = characters.next() {
            if c == '\x1b' {
                // A control sequence: `[`, then parameters, then one final
                // letter or `@` to `~`.
                for c in characters.by_ref() {
                    if ('@'..='~').contains(&c) && c != '[' {
                        break;
                    }
                }
            } else {
                plain.push(c);
            }
        }
        plain
    }

    /// The program's name set, as the program sets it at its start; the
    /// lines `fish_indent` writes that name the program read it.
    fn named_program() {
        // Another test may have set it already, to the same name.
        let _ = crate::common::PROGRAM_NAME.set(L!("aosh"));
    }

    /// fish 4.10.0's checks of `fish_indent` (`tests/checks/indent.fish`):
    /// each code and its layout.
    const INDENT_CHECKS: &[(&str, &str)] = &[
        // The check does not anchor the second line: a continuation is
        // indented, as the anchored ones below have it.
        ("echo foo \\\n| cat\n", "echo foo \\\n    | cat\n"),
        ("echo foo | \\\ncat\n", "echo foo | cat\n"),
        // Unanchored there too: the continued line is a continuation.
        ("\\\necho wurst\n", "    echo wurst\n"),
        ("echo foo \\\n;\n", "echo foo\n"),
        ("echo foo \\\n\n", "echo foo\n"),
        (
            "\nbegin\necho hi\n\n\nend | cat | cat | begin ; echo hi ; end | begin ; begin ; echo hi ; end ; end arg\n",
            "begin\n    echo hi\n\nend | cat | cat | begin\n    echo hi\nend | begin\n    begin\n        echo hi\n    end\nend arg\n",
        ),
        (
            "\nswitch aloha\n\n   case alpha\n      echo sup\n\n   case beta gamma\n      echo hi\n\nend\n",
            "switch aloha\n\n    case alpha\n        echo sup\n\n    case beta gamma\n        echo hi\n\nend\n",
        ),
        (
            "\nfunction hello_world\n\n  'begin'\n     echo hi\n                     end | cat\n\n   echo sup; echo sup\n   echo hello;\n\n   echo hello\n                  end\n",
            "function hello_world\n\n    begin\n        echo hi\n    end | cat\n\n    echo sup\n    echo sup\n    echo hello\n\n    echo hello\nend\n",
        ),
        (
            "\necho alpha         #comment1\n#comment2\n\n#comment3\nfor i in abc #comment1\n   #comment2\n  echo hi\nend\n\nswitch foo #abc\n   # bar\n   case bar\n       echo baz\\\nqqq\n   case \"*\"\n       echo sup\nend",
            "echo alpha #comment1\n#comment2\n\n#comment3\nfor i in abc #comment1\n    #comment2\n    echo hi\nend\n\nswitch foo #abc\n    # bar\n    case bar\n        echo baz\\\nqqq\n    case \"*\"\n        echo sup\nend\n",
        ),
        (
            "\nbegin\necho hi\nelse\necho bye\nend; echo alpha \"\n",
            "\nbegin\n    echo hi\nelse\necho bye\nend; echo alpha \"\n",
        ),
        (
            "\nif begin ; false; end; echo hi ; end\nwhile begin ; false; end; echo hi ; end\n",
            "if begin\n        false\n    end\n    echo hi\nend\nwhile begin\n        false\n    end\n    echo hi\nend\n",
        ),
        (
            "\necho < stdin >>appended yes 2>&1 no > stdout maybe 2>&    4 | cat 2>| cat\n",
            "echo <stdin >>appended yes 2>&1 no >stdout maybe 2>&4 | cat 2>| cat\n",
        ),
        ("\nbegin\n# comment\nend\n", "begin\n    # comment\nend\n"),
        (
            "\nbegin\ncmd\n# comment\nend\n",
            "begin\n    cmd\n    # comment\nend\n",
        ),
        ("\ncmd \\\ncontinuation\n", "cmd \\\n    continuation\n"),
        (
            "\nbegin\ncmd \\\ncontinuation\nend\n",
            "begin\n    cmd \\\n        continuation\nend\n",
        ),
        (
            "\ni\\\nf true\n    echo yes\nen\\\nd\n\n\"whil\\\ne\" true\n    \"builtin\" yes\nen\"d\"\n\nalpha | \\\n  beta\n\ngamma | \\\n# comment3\ndelta\n\nif true\necho abc\nend\n\nif false # comment4\nand true && false\necho abc;end\n\necho hi |\n\necho bye\n",
            "i\\\nf true\n    echo yes\nen\\\nd\n\nwhile true\n    builtin yes\nend\n\nalpha | beta\n\ngamma | \\\n    # comment3\n    delta\n\nif true\n    echo abc\nend\n\nif false # comment4\n    and true && false\n    echo abc\nend\n\necho hi |\n    echo bye\n",
        ),
        ("a;;;;;;\n", "a\n"),
        ("echo; echo\n", "echo\necho\n"),
        ("a; and b\n", "a; and b\n"),
        ("a;\nand b\n", "a\n\nand b\n"),
        ("a\n; and b\n", "a\nand b\n"),
        ("a; b\n", "a\nb\n"),
        ("foo &&\n  #\nbar\n", "foo &&\n    #\n    bar\n"),
        (
            "command 1 |\ncommand 1 cont ||\ncommand 2\n",
            "command 1 |\n    command 1 cont ||\n    command 2\n",
        ),
        ("if true;\nend\n", "if true\n\nend\n"),
        (
            "\nfunction hello_continuations\n   echo cmd \\\n   echo --opt1 \\\n   echo --opt2 \\\n   echo --opt3\n                  end\n",
            "function hello_continuations\n    echo cmd \\\n        echo --opt1 \\\n        echo --opt2 \\\n        echo --opt3\nend\n",
        ),
        (
            "first-word\\\n second-word\n",
            "first-word \\\n    second-word\n",
        ),
        (
            "begin\n    first-indented-word\\\n        second-indented-word\n",
            "begin\n    first-indented-word \\\n        second-indented-word\n",
        ),
        ("{ no semi }\n", "{ no semi }\n"),
        ("{ semi; }\n", "{ semi; }\n"),
        ("{ multi; no semi }\n", "{ multi; no semi }\n"),
        ("{ multi; semi; }\n", "{ multi; semi; }\n"),
        ("{ conj && no semi }\n", "{ conj && no semi }\n"),
        ("{ conj && semi; }\n", "{ conj && semi; }\n"),
        ("{ }\n", "{ }\n"),
        ("{ ; }\n", "{ }\n"),
        ("#foo\n{ }\n", "#foo\n{ }\n"),
        ("{  {  }  }\n", "{ { } }\n"),
        ("{{}}\n", "{ { } }\n"),
        ("\n{\n\n{\n}\n\n}\n\n", "{\n    {\n    }\n\n}\n"),
        (
            "\n{ level 1; {\nlevel 2 } }\n\n",
            "{ level 1\n    {\n        level 2\n    }\n}\n",
        ),
        (
            "test 1 -eq 1; or {\n    echo a\n    echo b\n}\n",
            "test 1 -eq 1; or {\n    echo a\n    echo b\n}\n",
        ),
        ("not {\n    echo hi\n}\n", "not {\n    echo hi\n}\n"),
        ("time {\n    echo hi\n}\n", "time {\n    echo hi\n}\n"),
        (
            "if {\n    true\n}\n    echo ok\nend\n",
            "if {\n        true\n    }\n    echo ok\nend\n",
        ),
        (
            "while {\n    true\n}\n    echo ok\nend\n",
            "while {\n        true\n    }\n    echo ok\nend\n",
        ),
        ("echo x{a,\n  b}y\n", "echo x{a,\n  b}y\n"),
        ("a>\n", "a >\n"),
        ("a<)\n", "a < )\n"),
        ("b|{\n", "b | {\n"),
        ("a\n\n\n;\n\n\nb\n\n", "a\n\nb\n"),
        (
            "\n\n\n\necho this file starts late\n\n",
            "echo this file starts late\n",
        ),
        (
            "# comment \\\nFOO= echo hi\n",
            "# comment \\\nFOO= echo hi\n",
        ),
        // fish 4.10.0's check of a NUL in a quoted token: unescaping
        // fails, and the token is written as it stands.
        ("'\\\u{0}'\n", "'\\\u{0}'\n"),
        // A job list that starts with a decorated job.
        ("and echo x\n", "and echo x\n"),
    ];

    /// Verifies: REQ-SHELL-192. Technique: syntax. Oracle: specification.
    /// The expected layouts are fish 4.10.0's checks of `fish_indent`
    /// (`tests/checks/indent.fish`), for `doc_src/cmds/fish_indent.rst`'s
    /// "indent". Their runner, littlecheck, skips output lines of white
    /// space alone and reads a line's indentation only where a check
    /// anchors it (`{{^}}`); where it does neither, the blank lines and
    /// the indentation here are fish 4.10.0's own, kept by the adoption.
    #[test]
    fn code_is_written_again_one_job_a_line_with_its_blocks_indented() {
        let cases = INDENT_CHECKS;
        let wanted: Vec<(&str, &str)> = cases.to_vec();
        let got: Vec<(&str, String)> = cases
            .iter()
            .map(|&(input, _)| (input, laid_out(input)))
            .collect();
        let got: Vec<(&str, &str)> = got
            .iter()
            .map(|(input, output)| (*input, output.as_str()))
            .collect();
        assert_eq!(got, wanted);
    }

    /// Verifies: REQ-SHELL-192. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/fish_indent.rst`: the code read from each file named,
    /// in their order, written to standard output.
    #[test]
    fn each_file_named_is_laid_out_in_turn() {
        let directory = atomos_aosh_tempfile::new_dir().unwrap();
        let first = directory.path().join("first.fish");
        let second = directory.path().join("second.fish");
        std::fs::write(&first, "begin\necho a\nend\n").unwrap();
        std::fs::write(&second, "echo   b\n").unwrap();
        let answer = script(
            &format!("fish_indent {} {}", first.display(), second.display()),
            None,
        );
        assert_eq!(
            (answer.status, answer.output.as_str(), answer.error.as_str()),
            (0, "begin\n    echo a\nend\necho b\n", "")
        );
    }

    /// Verifies: REQ-SHELL-193. Technique: partition. Oracle: specification.
    /// The expected layout is fish 4.10.0's check of `fish_indent -i`
    /// (`tests/checks/indent.fish`), for `doc_src/cmds/fish_indent.rst`'s
    /// `--no-indent`.
    #[test]
    fn no_indent_writes_one_job_a_line_and_indents_nothing() {
        let input = "\nif true\nelse if false\n    echo alpha\nswitch beta\n   case gamma\n       echo delta\nend\nend\n";
        let expected =
            "if true\nelse if false\necho alpha\nswitch beta\ncase gamma\necho delta\nend\nend\n";
        assert_eq!(indent(input, "-i").output, expected);
        assert_eq!(indent(input, "--no-indent").output, expected);
    }

    /// Verifies: REQ-SHELL-194. Technique: partition. Oracle: specification.
    /// The expected texts are fish 4.10.0's checks of `--only-indent` and
    /// `--only-unindent` (`tests/checks/indent.fish`), for
    /// `doc_src/cmds/fish_indent.rst`: only each line's indentation changes.
    #[test]
    fn only_indent_and_only_unindent_change_nothing_but_the_indentation() {
        let cases: &[(&str, &str, &str)] = &[
            (
                "--only-indent",
                "foo|bar; begin\necho\n",
                "foo|bar; begin\n    echo\n",
            ),
            (
                "--only-indent",
                "echo (\nif true\necho\nend\n)\n",
                "echo (\n    if true\n        echo\n    end\n)\n",
            ),
            (
                "--only-indent",
                "echo (\nif true\necho \"\nmulti\nline\n\"\nend\n)\n",
                "echo (\n    if true\n        echo \"\nmulti\nline\n\"\n    end\n)\n",
            ),
            (
                "--only-unindent",
                "begin\n    echo\nend\n",
                "begin\necho\nend\n",
            ),
            (
                "--only-unindent",
                "if true\n    begin\n        echo\n    end\nend\n",
                "if true\nbegin\necho\nend\nend\n",
            ),
            (
                "--only-unindent",
                "begin\n    echo\n  not indented properly\nend\n",
                "begin\n    echo\n  not indented properly\nend\n",
            ),
            // A last line shorter than its indentation is not indented.
            ("--only-unindent", "begin\n  ", "begin\n  "),
            // Both asked: indenting wins, in either order.
            (
                "--only-unindent --only-indent",
                "begin\necho\nend\n",
                "begin\n    echo\nend\n",
            ),
            (
                "--only-indent --only-unindent",
                "begin\necho\nend\n",
                "begin\n    echo\nend\n",
            ),
        ];
        for &(options, input, expected) in cases {
            let answer = indent(input, options);
            assert_eq!(
                (answer.status, answer.output.as_str()),
                (0, expected),
                "for {options} {input:?}"
            );
        }
    }

    /// Verifies: REQ-SHELL-195. Technique: partition. Oracle: specification.
    /// The statuses are fish 4.10.0's checks of `--check`
    /// (`tests/checks/indent.fish`), for `doc_src/cmds/fish_indent.rst`: 0
    /// where the code is laid out as `fish_indent` lays it out, else 1,
    /// and nothing written.
    #[test]
    fn check_says_by_its_status_whether_standard_input_is_laid_out() {
        let cases: &[(&str, c_int)] = &[
            (" foo\n", 1),
            ("foo\n", 0),
            ("thing | # comment\n    thing\n", 0),
            (
                "echo \\\n    # first indented comment\n    # second indented comment\n    indented argument\necho\n",
                0,
            ),
            ("if true; and false; or true\nend\n", 0),
            ("a=1 \\\n    a=2 \\\n    echo\n", 0),
            ("a=1 \\\n    a=2 echo\n", 0),
            ("multiline-\\\n-word\n", 0),
        ];
        for &(input, status) in cases {
            for option in ["-c", "--check"] {
                let answer = indent(input, option);
                assert_eq!(
                    (answer.status, answer.output.as_str(), answer.error.as_str()),
                    (status, "", ""),
                    "for {option} {input:?}"
                );
            }
        }
    }

    /// Verifies: REQ-SHELL-195. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/fish_indent.rst`: `--check` ends with the number of
    /// files not laid out, and prints their names.
    #[test]
    fn check_counts_and_names_each_file_not_laid_out() {
        let directory = atomos_aosh_tempfile::new_dir().unwrap();
        let names: Vec<String> = ["good", "bad", "worse"]
            .iter()
            .map(|name| directory.path().join(name).display().to_string())
            .collect();
        std::fs::write(&names[0], "echo good\n").unwrap();
        std::fs::write(&names[1], " echo bad\n").unwrap();
        std::fs::write(&names[2], "begin\necho worse\nend\n").unwrap();
        let answer = script(&format!("fish_indent --check {}", names.join(" ")), None);
        assert_eq!(
            (answer.status, answer.output.as_str()),
            (2, ""),
            "{answer:?}"
        );
        assert_eq!(answer.error, format!("{}\n{}\n", names[1], names[2]));
        // The files are left as they were.
        assert_eq!(std::fs::read_to_string(&names[1]).unwrap(), " echo bad\n");
    }

    /// Verifies: REQ-SHELL-196. Technique: partition. Oracle: specification.
    /// The expected file is fish 4.10.0's check of `--write`
    /// (`tests/checks/indent.fish`), for `doc_src/cmds/fish_indent.rst`: the
    /// file is laid out in place and nothing is written elsewhere.
    #[test]
    fn write_lays_out_each_file_in_place() {
        let directory = atomos_aosh_tempfile::new_dir().unwrap();
        let file = directory.path().join("indent_test.fish");
        std::fs::write(&file, "echo \"foo\" \"bar\"\n").unwrap();
        for option in ["-w", "--write"] {
            let answer = script(&format!("fish_indent {option} {}", file.display()), None);
            assert_eq!(
                (answer.status, answer.output.as_str(), answer.error.as_str()),
                (0, "", "")
            );
            assert_eq!(std::fs::read_to_string(&file).unwrap(), "echo foo bar\n");
        }
    }

    /// Verifies: REQ-SHELL-196. Technique: partition. Oracle: specification.
    /// fish 4.10.0's check of `--write` over a file it may not write
    /// (`tests/checks/indent.fish`): the opening is refused and said; a file
    /// already laid out is not written at all, so the same file passes.
    #[test]
    fn write_says_where_a_file_cannot_be_written_and_leaves_a_laid_out_file_alone() {
        let directory = atomos_aosh_tempfile::new_dir().unwrap();
        let file = directory.path().join("read_only.fish");
        let name = file.display().to_string();
        std::fs::write(&file, "echo \"foo\" \"bar\"\n").unwrap();
        let mut permissions = std::fs::metadata(&file).unwrap().permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o400);
        std::fs::set_permissions(&file, permissions).unwrap();

        let answer = script(&format!("fish_indent --write {name}"), None);
        assert_eq!(answer.status, 1);
        assert!(
            answer
                .error
                .starts_with(&format!("Opening \"{name}\" failed: Permission denied")),
            "{answer:?}"
        );

        let laid_out = directory.path().join("laid_out.fish");
        std::fs::write(&laid_out, "echo foo bar\n").unwrap();
        let mut permissions = std::fs::metadata(&laid_out).unwrap().permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o400);
        std::fs::set_permissions(&laid_out, permissions).unwrap();
        let answer = script(&format!("fish_indent --write {}", laid_out.display()), None);
        assert_eq!((answer.status, answer.error.as_str()), (0, ""));
    }

    /// Verifies: REQ-SHELL-196. Technique: partition. Oracle: specification.
    /// fish 4.10.0's check of `-w` without a file (`tests/checks/indent.fish`):
    /// refused with the form to use, with the program's own name.
    #[test]
    fn write_without_a_file_is_refused_with_the_form_to_use() {
        named_program();
        let answer = run(super::fish_indent, &["fish_indent", "-w"]);
        assert_eq!(answer.status, 1);
        assert!(
            answer
                .error
                .starts_with("Expected file path to read/write for -w:\n\n $ aosh -w foo.fish\n"),
            "{answer:?}"
        );
    }

    /// Verifies: REQ-SHELL-196. Technique: fault-injection. Oracle: specification.
    /// A writer that fails: the failure is said with the file's name and
    /// the status is a failed command's (CONTRIBUTING §6a: nothing is lost
    /// silently).
    #[test]
    fn a_failed_write_is_said_with_its_file() {
        // A writer with no room: every write of something fails.
        let mut full: &mut [u8] = &mut [];
        let _serial = serial();
        test_init();
        let mut output = OutputStream::String(StringOutputStream::new());
        let mut error = OutputStream::String(StringOutputStream::new());
        let chain = IoChain::new();
        let mut streams = IoStreams::new(&mut output, &mut error, &chain);
        let refused = write_to(&mut streams, L!("full.fish"), &mut full, L!("echo\n"));
        let mut written = Vec::new();
        let accepted = write_to(&mut streams, L!("x"), &mut written, L!("echo\n"));
        drop(streams);
        assert_eq!((refused, accepted), (Err(1), Ok(())));
        assert_eq!(written, b"echo\n");
        let said = error.contents().to_string();
        assert!(
            said.starts_with("Writing \"full.fish\" failed: "),
            "{said:?}"
        );
    }

    /// Verifies: REQ-SHELL-197. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/fish_indent.rst`: `--html` writes the code in HTML,
    /// each highlighted run in a span whose class is the name of the
    /// variable that sets its colour; HTML's own characters as references.
    #[test]
    fn html_writes_each_highlighted_run_in_a_span_of_its_variable_s_name() {
        let answer = indent("# a<b&c\"d'e>f\n", "--html");
        assert_eq!(answer.status, 0);
        assert!(
            answer.output.starts_with(
                "<pre><code><span class=\"fish_color_comment\"># a&lt;b&amp;c&quot;d&apos;e&gt;f</span>"
            ),
            "{answer:?}"
        );
        assert!(
            answer.output.ends_with("\n</span></code></pre>"),
            "{answer:?}"
        );
        // Nothing laid out is nothing written.
        assert_eq!(indent("", "--only-indent --html").output, "");
    }

    /// Verifies: REQ-SHELL-197. Technique: decision-table. Oracle: specification.
    /// `doc_src/cmds/fish_indent.rst` names `--html`'s classes after the
    /// colour variables (`doc_src/interactive.rst`'s table of
    /// `fish_color_*`): every role has its variable's name, the pager's
    /// and the keyword's, which have none of their own there, `other`.
    #[test]
    fn every_highlighting_role_has_the_class_of_its_colour_variable() {
        let table = [
            (HighlightRole::Normal, "fish_color_normal"),
            (HighlightRole::Error, "fish_color_error"),
            (HighlightRole::Command, "fish_color_command"),
            (HighlightRole::Builtin, "fish_color_builtin"),
            (HighlightRole::Function, "fish_color_function"),
            (HighlightRole::Keyword, "fish_color_other"),
            (
                HighlightRole::StatementTerminator,
                "fish_color_statement_terminator",
            ),
            (HighlightRole::Param, "fish_color_param"),
            (HighlightRole::Option, "fish_color_option"),
            (HighlightRole::Comment, "fish_color_comment"),
            (HighlightRole::SearchMatch, "fish_color_search_match"),
            (HighlightRole::Operat, "fish_color_operator"),
            (HighlightRole::Escape, "fish_color_escape"),
            (HighlightRole::Quote, "fish_color_quote"),
            (HighlightRole::Redirection, "fish_color_redirection"),
            (HighlightRole::Autosuggestion, "fish_color_autosuggestion"),
            (HighlightRole::Selection, "fish_color_selection"),
            (HighlightRole::PagerProgress, "fish_color_other"),
        ];
        for (role, class) in table {
            assert_eq!(
                html_class_name_for_colour(HighlightSpec::with_fg(role)),
                class,
                "for {role:?}"
            );
        }
    }

    /// Verifies: REQ-SHELL-197. Technique: partition. Oracle: invariant.
    /// `doc_src/cmds/fish_indent.rst`: `--ansi` colours the code with escape
    /// sequences by the colour variables (`fish_color_command` set here);
    /// without them it is the code laid out, as fish 4.10.0's check of a
    /// broken expansion (`tests/checks/indent.fish`) has it.
    #[test]
    fn ansi_writes_the_laid_out_code_between_escape_sequences() {
        let _serial = serial();
        test_init();
        let globals = EnvStack::globals();
        let mode = EnvSetMode::new(EnvMode::GLOBAL, false);
        globals.set_one(L!("fish_color_command"), mode, L!("red").to_owned());
        let directory = atomos_aosh_tempfile::new_dir().unwrap();
        for (input, expected) in [
            ("echo   hello", "echo hello\n"),
            ("PATH={$PATH[echo \" \"\n", "PATH={$PATH[echo \" \"\n"),
        ] {
            let file = directory.path().join("code.fish");
            std::fs::write(&file, input).unwrap();
            let name = WString::from_str(&file.display().to_string());
            let parser = &mut TestParser::new();
            let mut output = OutputStream::String(StringOutputStream::new());
            let mut error = OutputStream::String(StringOutputStream::new());
            let chain = IoChain::new();
            let mut streams = IoStreams::new(&mut output, &mut error, &chain);
            let mut argv = [L!("fish_indent"), L!("--ansi"), name.as_utfstr()];
            let result = super::fish_indent(parser, &mut streams, &mut argv);
            drop(streams);
            let written = output.contents().to_string();
            assert_eq!(result, Ok(SUCCESS), "{written:?}");
            // The command, where there is one, is coloured.
            assert_eq!(
                written.contains("\x1b["),
                input.starts_with("echo"),
                "{written:?}"
            );
            assert_eq!(without_escapes(&written), expected, "{written:?}");
        }
        globals.remove(L!("fish_color_command"), mode);
    }

    /// Verifies: REQ-SHELL-197. Technique: partition. Oracle: invariant.
    /// `--pygments` lists the code's runs of one highlighting role as
    /// lines `start,end,role`: the runs are half open, follow each other
    /// without gap from the first character to the last, two neighbours
    /// differ in role, and the roles are those `highlight_shell` gives.
    #[test]
    fn pygments_lists_the_runs_of_one_role_from_first_to_last_character() {
        let input = "echo hi # there\nfalse | cat >out\n";
        let answer = indent(input, "--pygments");
        assert_eq!((answer.status, answer.error.as_str()), (0, ""));
        let mut next = 0;
        let mut previous_role = String::new();
        let mut roles = Vec::new();
        for line in answer.output.lines() {
            let fields: Vec<&str> = line.split(',').collect();
            assert_eq!(fields.len(), 3, "{line}");
            let (start, end): (usize, usize) =
                (fields[0].parse().unwrap(), fields[1].parse().unwrap());
            assert_eq!(start, next, "{line}");
            assert!(end > start, "{line}");
            assert_ne!(fields[2], previous_role, "{line}");
            next = end;
            previous_role = fields[2].to_owned();
            roles.push(fields[2].to_owned());
        }
        assert_eq!(next, input.chars().count());
        let expected: Vec<String> = {
            let colours = highlighted(&WString::from_str(input));
            let mut runs: Vec<String> = Vec::new();
            for colour in colours {
                let name = colour.foreground.to_string();
                if runs.last() != Some(&name) {
                    runs.push(name);
                }
            }
            runs
        };
        assert_eq!(roles, expected);
        assert!(roles.contains(&"comment".to_owned()), "{roles:?}");
    }

    /// Verifies: REQ-SHELL-198. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/fish_indent.rst`: `--dump-parse-tree` dumps the parsed
    /// statements to standard error, the code laid out as ever; a later
    /// run without it dumps nothing (the option is the run's own).
    #[test]
    fn dump_parse_tree_dumps_the_tree_for_its_own_run_alone() {
        let answer = indent("begin\necho a\nend\n", "--dump-parse-tree");
        assert_eq!(
            (answer.status, answer.output.as_str()),
            (0, "begin\n    echo a\nend\n")
        );
        assert!(answer.error.contains("keyword: begin"), "{answer:?}");
        assert!(
            answer.error.contains("AstSizeMetrics:\n  nodes: "),
            "{answer:?}"
        );
        let again = indent("begin\necho a\nend\n", "");
        assert_eq!(again.error, "");
    }

    /// Verifies: REQ-SHELL-198. Technique: boundary. Oracle: specification.
    /// A size is said in kibibytes below one mebibyte and in mebibytes from
    /// it, to two decimals (1024 bytes a kibibyte).
    #[test]
    fn a_tree_s_size_is_said_in_the_unit_of_its_magnitude() {
        let metrics = |memory_size| AstSizeMetrics {
            node_count: 3,
            branch_count: 2,
            leaf_count: 1,
            token_count: 1,
            keyword_count: 0,
            memory_size,
        };
        let header =
            "AstSizeMetrics:\n  nodes: 3\n  branches: 2\n  leaves: 1\n  tokens: 1\n  keywords: 0\n";
        assert_eq!(
            metrics(1024 * 1024 - 1).to_string(),
            format!("{header}  memory: 1048575 bytes (1024.00 KB)\n")
        );
        assert_eq!(
            metrics(3 * 1024 * 1024).to_string(),
            format!("{header}  memory: 3145728 bytes (3.00 MB)\n")
        );
        assert_eq!(
            metrics(1536).to_string(),
            format!("{header}  memory: 1536 bytes (1.50 KB)\n")
        );
    }

    /// Verifies: REQ-SHELL-199. Technique: partition. Oracle: specification.
    /// fish 4.10.0's checks of an unknown option and of an argument given
    /// to `--check` (`tests/checks/indent.fish`): refused, each said.
    #[test]
    fn unknown_options_and_arguments_to_flags_are_refused() {
        let answer = run(super::fish_indent, &["fish_indent", "--no-such-option"]);
        assert_eq!(
            (answer.status, answer.error.as_str()),
            (1, "fish_indent: --no-such-option: unknown option\n")
        );
        let answer = run(super::fish_indent, &["fish_indent", "--check=foo"]);
        assert_eq!(
            (answer.status, answer.error.as_str()),
            (
                1,
                "fish_indent: --check=foo: option does not take an argument\n"
            )
        );
    }

    /// Verifies: REQ-SHELL-199. Technique: partition. Oracle: specification.
    /// fish 4.10.0's checks of a file that does not exist and of a closed
    /// standard input (`tests/checks/indent.fish`); a file and a standard
    /// input that are directories cannot be read, and that is said too.
    #[test]
    fn what_cannot_be_opened_or_read_is_refused_and_said() {
        let answer = script("fish_indent -w nonexistent", None);
        assert_eq!(answer.status, 1);
        assert!(
            answer
                .error
                .starts_with("Opening \"nonexistent\" failed: No such file or directory"),
            "{answer:?}"
        );

        let answer = run(super::fish_indent, &["fish_indent"]);
        assert_eq!(
            (answer.status, answer.error.as_str()),
            (1, "fish_indent: stdin is closed\n")
        );

        let answer = script("fish_indent /", None);
        assert_eq!(answer.status, 1);
        assert!(
            answer
                .error
                .starts_with("Reading \"/\" failed: Is a directory"),
            "{answer:?}"
        );

        let answer = script("fish_indent < /", None);
        assert_eq!(answer.status, 1);
        assert!(
            answer
                .error
                .starts_with("fish_indent: Reading standard input failed: Is a directory"),
            "{answer:?}"
        );
    }

    /// Verifies: REQ-SHELL-199. Technique: partition. Oracle: specification.
    /// A read a signal interrupted ends as the interrupt's status, 128 and
    /// `SIGINT` (2), as POSIX's shells give a command a signal ended, and
    /// says nothing; every other failure is a failed command's, 1, said.
    #[test]
    fn an_interrupted_read_ends_quietly_as_the_interrupt_s_status() {
        let _serial = serial();
        test_init();
        let mut output = OutputStream::Null;
        let mut error = OutputStream::String(StringOutputStream::new());
        let chain = IoChain::new();
        let mut streams = IoStreams::new(&mut output, &mut error, &chain);
        let interrupted = read_failure(&mut streams, &IoError::from(ErrorKind::Interrupted));
        let failed = read_failure(&mut streams, &IoError::from(ErrorKind::IsADirectory));
        drop(streams);
        assert_eq!((interrupted, failed), (130, 1));
        assert_eq!(
            error.contents().to_string(),
            "fish_indent: Reading standard input failed: is a directory\n"
        );
    }

    /// Verifies: REQ-SHELL-192. Technique: boundary. Oracle: specification.
    /// An indent counts levels from nought; one below it indents nothing.
    #[test]
    fn an_indent_below_nought_indents_nothing() {
        assert_eq!([-1, 0, 1, 7].map(indent_levels), [0, 0, 1, 7]);
    }

    /// Verifies: REQ-SHELL-200. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/fish_indent.rst`: `-v` says the version, the Shell's
    /// line (ruling 4 of 2026-12-29: `aosh <version> ...` and the fish
    /// release it follows), and ends.
    #[test]
    fn version_says_the_shell_s_version_line() {
        named_program();
        for option in ["-v", "--version"] {
            let answer = run(super::fish_indent, &["fish_indent", option, "ignored"]);
            assert_eq!(answer.status, 0);
            assert!(answer.output.starts_with("aosh "), "{answer:?}");
            assert!(answer.output.contains("from fish 4.10.0"), "{answer:?}");
            assert!(answer.output.ends_with('\n'), "{answer:?}");
        }
    }

    /// Verifies: REQ-SHELL-200. Technique: partition. Oracle: specification.
    /// fish 4.10.0's check of `--help` (`tests/checks/indent.fish`): the help
    /// is the function `__fish_print_help`'s, given the builtin's name.
    #[test]
    fn help_shows_the_builtin_s_help_and_reads_no_code() {
        for option in ["-h", "--help"] {
            let answer = script(
                &format!(
                    "function __fish_print_help\n echo help for $argv\nend\nfish_indent {option}\necho $status\n\
                     functions -e __fish_print_help"
                ),
                None,
            );
            assert_eq!(
                (answer.status, answer.output.as_str()),
                (0, "help for fish_indent\n0\n")
            );
        }
    }

    /// Verifies: REQ-SHELL-201. Technique: metamorphic. Oracle: relation.
    /// The fixed point over code at the edges of the language that the
    /// generator below does not draw: braces in every place a brace may
    /// stand or be refused, escaped newlines before comments and after
    /// assignments in a pipe's or a `not`'s process, unfinished
    /// redirections and blocks, and a `begin` whose body shares its line.
    #[test]
    fn code_at_the_language_s_edges_laid_out_again_is_unchanged() {
        let edges = [
            "}\n",
            "{\n",
            "echo }\n",
            "echo a; {\necho b\n}\n",
            "and {\necho\n}\n",
            "begin; {\necho\n}\nend\n",
            "{ echo; } | cat\n",
            "echo a | X=1 \\\n    cat\n",
            "not X=1 \\\n    true\n",
            "not true\n",
            "echo a\n\\\n# comment\necho b\n",
            "echo >\n",
            "echo 2>\n",
            "echo a |\n",
            "echo a |\n# comment\n\necho b\n",
            "begin echo hi; end\n",
            "begin\n",
            "if true; and false\n",
            "while true\nor false\nend\n",
            "switch\n",
            "echo (\n",
            "echo \"unclosed\n",
        ];
        let mut changed = Vec::new();
        for edge in edges {
            let once = laid_out(edge);
            let twice = laid_out(&once);
            changed.push((edge, once != twice, twice));
        }
        let unchanged: Vec<(&str, bool, String)> = changed
            .iter()
            .map(|(edge, _, twice)| (*edge, false, twice.clone()))
            .collect();
        assert_eq!(changed, unchanged);
    }

    /// Verifies: REQ-SHELL-201. Technique: metamorphic. Oracle: relation.
    /// A multi-line brace block as a pipe's process or after `&&` or
    /// `||`, and a pipe the code ends in: the first layout is the fixed
    /// point, the brace kept on the line it continues. fish 4.10.0 put
    /// such a brace on a line of its own, which a second layout indented
    /// as a continuation.
    #[test]
    fn braces_after_a_pipe_or_conjunction_stay_on_the_line_they_continue() {
        let edges = [
            ("echo a | {\necho b\n}\n", "echo a | {\n    echo b\n}\n"),
            ("true && {\necho\n}\n", "true && {\n    echo\n}\n"),
            ("false || {\necho\n}\n", "false || {\n    echo\n}\n"),
        ];
        for (edge, expected) in edges {
            let once = laid_out(edge);
            assert_eq!(once, expected, "for {edge:?}");
            assert_eq!(laid_out(&once), once, "for {edge:?}");
        }
        let open = laid_out("echo a |");
        assert_eq!(laid_out(&open), open);
    }

    /// A simple command, drawn from a few of each kind.
    fn simple(rng: &mut SmallRng) -> String {
        const SIMPLE: [&str; 10] = [
            "echo a",
            "set -l x 1 2",
            "false",
            "echo \"quoted $x\"",
            "cat <in >out",
            "echo a | cat",
            "true; and echo yes",
            "false || echo no",
            "a=1 echo b",
            "echo (echo inner)",
        ];
        SIMPLE[rng.random_range(0..SIMPLE.len())].to_owned()
    }

    /// The body of a block: up to two statements drawn to `depth`, each
    /// indented anyhow, ended by newlines or semicolons.
    fn body(rng: &mut SmallRng, depth: u32) -> String {
        let separator = if rng.random_bool(0.5) { "\n" } else { "; " };
        let mut text = String::new();
        for _ in 0..rng.random_range(0..3) {
            text.push_str(&" ".repeat(rng.random_range(0..6)));
            text.push_str(&statement(rng, depth));
            text.push_str(separator);
        }
        text
    }

    /// One statement of well-formed code, drawn with its blocks to `depth`.
    fn statement(rng: &mut SmallRng, depth: u32) -> String {
        if depth == 0 {
            return simple(rng);
        }
        let inner = depth - 1;
        match rng.random_range(0..8) {
            0 => format!("begin\n{}end", body(rng, inner)),
            6 => {
                let lead = ["", "echo a | ", "true && ", "false || ", "not ", "and "]
                    [rng.random_range(0..6)];
                format!("{lead}{{\n{}}}", body(rng, inner))
            }
            1 => {
                let then = body(rng, inner);
                format!("if true\n{then}else\n{}end", body(rng, inner))
            }
            2 => format!("while false\n{}end", body(rng, inner)),
            3 => format!("for i in a b\n{}end", body(rng, inner)),
            4 => format!("function f\n{}end", body(rng, inner)),
            5 => format!("switch $x\ncase a\n{}end", body(rng, inner)),
            _ => format!("{} # a comment", simple(rng)),
        }
    }

    /// Verifies: REQ-SHELL-201. Technique: metamorphic. Oracle: relation.
    /// Code with an error -- a comment that swallows the rest of its line
    /// leaves an `end` too many -- whose multi-line braces stand indented
    /// on lines of their own: laid out again, it is unchanged. The case
    /// the property below drew (seed 3792518450361566858), where each
    /// layout put a blank line more before each `}`.
    #[test]
    fn code_with_an_error_and_indented_braces_laid_out_again_is_unchanged() {
        let _serial = serial();
        test_init();
        let mut output = OutputStream::Null;
        let mut error = OutputStream::Null;
        let chain = IoChain::new();
        let mut streams = IoStreams::new(&mut output, &mut error, &chain);
        let source = WString::from_str(
            "  begin\nend\n  begin\n     switch $x\n        case a\n    end\n  if true\n echo (echo inner)\n    else\n echo a | cat\n    end\n end\n  if true\n   and {\n  true; and echo yes\n  false\n    };   and {\n     false\n        true; and echo yes\n    }\n else\n    echo \"quoted $x\" # a comment;   while false\n false\n   a=1 echo b\nend\n end\nfunction f\n    function f\n    end\nend\n",
        );
        let once = prettify(&mut streams, &source, true, false);
        let twice = prettify(&mut streams, &once, true, false);
        assert_eq!(twice, once);
    }

    /// Verifies: REQ-SHELL-201. Technique: property. Oracle: relation.
    /// Code `fish_indent` laid out, laid out again, comes back unchanged:
    /// its layout is a fixed point, so `--check` passes what it wrote.
    #[test]
    fn laid_out_code_laid_out_again_is_unchanged() {
        let _serial = serial();
        test_init();
        let mut output = OutputStream::Null;
        let mut error = OutputStream::Null;
        let chain = IoChain::new();
        let mut streams = IoStreams::new(&mut output, &mut error, &chain);
        property(
            "laid_out_code_laid_out_again_is_unchanged",
            |rng| {
                let count = rng.random_range(1..5);
                let mut source = String::new();
                for _ in 0..count {
                    source.push_str(&" ".repeat(rng.random_range(0..4)));
                    source.push_str(&statement(rng, 2));
                    source.push_str(if rng.random_bool(0.3) { "\n\n" } else { "\n" });
                }
                source
            },
            |source| {
                let once = prettify(&mut streams, &WString::from_str(source), true, false);
                let twice = prettify(&mut streams, &once, true, false);
                (once == twice)
                    .then_some(())
                    .ok_or(format!("once: {once:?}\ntwice: {twice:?}"))
            },
        );
    }
}
