// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/parse_util.rs`; the indenter moved here from
//! `parse_util`, its items documented and its test split by concern.
//!
//! The indenter `fish_indent`, `functions` and `type` print scripts by, and the
//! command line is drawn with: the level of each character of a script, read
//! from its syntax tree and its command substitutions ([`compute_indents`]),
//! and the script with each line moved in by its level ([`apply_indents`]). A
//! module of its own because it is one visitor of the tree with its own state,
//! which the rest of `parse_util` -- the locators under a cursor and the
//! detectors of errors -- neither reads nor shares.

use std::ops::Range;

use super::{NESTING_DEPTH_LIMIT, locate_cmdsubst_range};
use crate::{
    ast::{self, Kind, Leaf as _, Node, NodeVisitor},
    parse_constants::{ParseTokenType, ParseTreeFlags, SourceRange},
    prelude::*,
    tokenizer::{TokFlags, Tokenizer, quote_end},
};

/// Given a string, parse it as fish code and then return the indents. The return value has the same
/// size as the string.
#[must_use]
pub fn compute_indents(src: &wstr) -> Vec<i32> {
    compute_indents_from(src, 0)
}

/// Compute the indents for the given source, starting with the specified initial indent.
fn compute_indents_from(src: &wstr, initial_indent: i32) -> Vec<i32> {
    // Make a vector the same size as the input string, which contains the indents. Initialise them
    // to 0.
    let mut indents = vec![0; src.len()];

    // Simple trick: if our source does not contain a newline, then all indents are 0.
    if !src.chars().any(|c| c == '\n') {
        return indents;
    }

    // Parse the string. We pass continue_after_error to produce a forest; the trailing indent of
    // the last node we visited becomes the input indent of the next. I.e. in the case of 'switch
    // foo ; cas', we get an invalid parse tree (since 'cas' is not valid) but we indent it as if it
    // were a case item list.
    let flags = ParseTreeFlags {
        continue_after_error: true,
        include_comments: true,
        accept_incomplete_tokens: true,
        leave_unterminated: true,
        ..Default::default()
    };
    let ast = ast::parse(src, flags, None);
    {
        let mut iv = IndentVisitor::new(src, &mut indents, initial_indent);
        iv.visit(ast.top());
        iv.record_line_continuations_until(iv.indents.len());
        iv.indents[iv.last_leaf_end..].fill(iv.last_indent);

        // All newlines now get the *next* indent.
        // For example, in this code:
        //    if true
        //       stuff
        // the newline "belongs" to the if statement as it ends its job.
        // But when rendered, it visually belongs to the job list.

        let mut index = src.len();
        let mut next_indent = iv.last_indent;
        let src = src.as_char_slice();
        while index != 0 {
            index -= 1;
            if src[index] == '\n' {
                let empty_middle_line = src.get(index + 1) == Some(&'\n');
                let is_trailing_unclosed = index == src.len() - 1 && iv.unclosed;
                if !empty_middle_line && !is_trailing_unclosed {
                    iv.indents[index] = next_indent;
                }
            } else {
                next_indent = iv.indents[index];
            }
        }
        // Add an extra level of indentation to continuation lines.
        for mut index in iv.line_continuations {
            loop {
                indents[index] = indents[index].wrapping_add(1);
                index += 1;
                if index == src.len() || src[index] == '\n' {
                    break;
                }
            }
        }
    }

    indents
}

/// The number of spaces one level of indentation is, in `fish_indent`'s output, a function's
/// definition shown and the command line.
// The number of spaces per indent isn't supposed to be configurable.
// See discussion at fish-shell issue 6790.
pub const SPACES_PER_INDENT: usize = 4;

/// Return `src` with each line after the first indented by [`SPACES_PER_INDENT`] spaces per level
/// of `indents`, which [`compute_indents`] gives: the level of each newline, which is the next
/// line's.
///
/// # Panics
///
/// On a negative level, which `compute_indents` never gives (fish panicked alike).
#[must_use]
pub fn apply_indents(src: &wstr, indents: &[i32]) -> WString {
    let mut indented = WString::new();
    for (i, c) in src.chars().enumerate() {
        indented.push(c);
        if c != '\n' || i + 1 == src.len() {
            continue;
        }
        assert!(indents[i] >= 0, "compute_indents gives no negative level");
        indented.extend(std::iter::repeat_n(
            ' ',
            SPACES_PER_INDENT * usize::try_from(indents[i]).unwrap_or(0),
        ));
    }
    indented
}

// Visit all of our nodes. When we get a job_list or case_item_list, increment indent while
// visiting its children.
struct IndentVisitor<'a> {
    // The parent node of the node we are currently visiting, or None if we are the root.
    parent: Option<&'a dyn ast::Node>,

    // companion: Pin<&'a mut IndentVisitor>,
    // The one-past-the-last index of the most recently encountered leaf node.
    // We use this to populate the indents even if there's no tokens in the range.
    last_leaf_end: usize,

    // The last indent which we assigned.
    last_indent: i32,

    // Whether we have an unfinished quote or command substitution.
    unclosed: bool,

    // The source we are indenting.
    src: &'a wstr,

    // List of indents, which we populate.
    indents: &'a mut Vec<i32>,

    // Initialise our starting indent to -1, as our top-level node is a job list which
    // will immediately increment it.
    indent: i32,

    // List of locations of escaped newline characters.
    line_continuations: Vec<usize>,
}

impl<'a> IndentVisitor<'a> {
    fn new(src: &'a wstr, indents: &'a mut Vec<i32>, initial_indent: i32) -> Self {
        Self {
            parent: None,
            last_leaf_end: 0,
            last_indent: initial_indent - 1,
            unclosed: false,
            src,
            indents,
            indent: initial_indent - 1,
            line_continuations: vec![],
        }
    }
    /// The kind of the parent of the node being visited.
    fn parent_kind(&self) -> Kind<'a> {
        let Some(parent) = self.parent else {
            unreachable!(
                "only the top node has no parent, and it is a job list, not a job conjunction, \
                 a case item list or a token"
            );
        };
        parent.kind()
    }

    /// Return whether a `maybe_newlines` node contains at least one newline.
    fn has_newline(&self, nls: &ast::MaybeNewlines) -> bool {
        nls.source(self.src).chars().any(|c| c == '\n')
    }
    fn record_line_continuations_until(&mut self, offset: usize) {
        let gap_text = &self.src[self.last_leaf_end..offset];
        let gap_text = gap_text.as_char_slice();
        let Some(escaped_nl) = gap_text.windows(2).position(|w| *w == ['\\', '\n']) else {
            return;
        };
        if gap_text[..escaped_nl].contains(&'#') {
            return;
        }
        let mut newline = escaped_nl + 1;
        // The gap text might contain multiple newlines if there are multiple lines that
        // don't contain an AST node, for example, comment lines, or lines containing only
        // the escaped newline.
        loop {
            self.line_continuations.push(self.last_leaf_end + newline);
            match gap_text[newline + 1..].iter().position(|c| *c == '\n') {
                Some(nextnl) => newline = newline + 1 + nextnl,
                None => break,
            }
        }
    }

    fn indent_leaf(&mut self, range: SourceRange) {
        let node_src = &self.src[range.start()..range.end()];
        // Common case optimisation.
        if node_src.contains('(') /*)*/ && !node_src.contains('\n') {
            self.indents[range.start()..range.end()].fill(self.indent);
            return;
        }

        let mut done = range.start();
        let mut cursor = 0;
        let mut is_double_quoted = false;
        let mut was_double_quoted;
        loop {
            was_double_quoted = is_double_quoted;
            let cmdsub = match locate_cmdsubst_range(
                node_src,
                &mut cursor,
                /*accept_incomplete=*/ true,
                Some(&mut is_double_quoted),
                None,
            ) {
                Err(()) => break,
                Ok(None) => {
                    break;
                }
                Ok(Some(cmdsub)) => cmdsub,
            };

            let command = cmdsub.command_range();
            self.indent_string_part(done..range.start() + command.start, was_double_quoted);
            let cmdsub_contents = &node_src[command.clone()];
            let indented =
                &mut self.indents[range.start() + command.start..range.start() + command.end];
            // Each level is a recursion: past the nesting bound, which the check refuses, a
            // substitution's lines all stand one level in (security review S2's S2-02).
            if usize::try_from(self.indent).is_ok_and(|indent| indent >= NESTING_DEPTH_LIMIT) {
                indented.fill(self.indent + 1);
            } else {
                indented.copy_from_slice(&compute_indents_from(cmdsub_contents, self.indent + 1));
            }

            done = range.start() + command.end;
            if cmdsub.closing_paren_range().is_empty() {
                self.unclosed = true;
            }
        }
        self.indent_string_part(done..range.end(), was_double_quoted);
    }

    fn indent_string_part(&mut self, range: Range<usize>, is_double_quoted: bool) {
        let mut start = range.start;
        let mut quoted = false;
        if is_double_quoted {
            match quote_end(self.src, range.start, '"') {
                Some(q_end) => {
                    // We may be (in) a multi-line string, so don't indent.
                    start = q_end + 1;
                }
                None => quoted = true,
            }
        }
        let mut done = start;
        if quoted {
            self.unclosed = true;
            return;
        }
        let part = &self.src[done..range.end];
        let mut callback = |offset| {
            if quoted {
                // Quote close. Don't indent, in case it's a multiline string.
                // Mark the first line as indented but only to make tests look prettier.
                let first_line_length = self.src[start..start + offset]
                    .chars()
                    .take_while(|&c| c != '\n')
                    .count();
                self.indents[start..start + first_line_length].fill(self.indent);
                done = start + offset;
            } else {
                // Quote open event. Indent unquoted part, including the opening quote.
                self.indents[done..=(start + offset)].fill(self.indent);
                done = start + offset + 1;
            }
            quoted = !quoted;
        };
        for _token in Tokenizer::with_quote_events(
            part,
            TokFlags {
                accept_unfinished: true,
                ..Default::default()
            },
            &mut callback,
        ) {}
        if quoted {
            self.unclosed = true;
        } else {
            self.indents[done..range.end].fill(self.indent);
        }
    }
}

impl<'a> NodeVisitor<'a> for IndentVisitor<'a> {
    // Default implementation is to just visit children.
    fn visit(&mut self, node: &'a dyn Node) {
        let mut inc_dec = (0, 0);
        match node.kind() {
            Kind::JobList(_) | Kind::AndorJobList(_) => {
                // Job lists are never unwound.
                inc_dec = (1, 1);
            }

            // Increment indents for conditions in headers (fish-shell issue 1665).
            Kind::JobConjunction(_node) => {
                let parent_kind = self.parent_kind();
                if matches!(parent_kind, Kind::IfClause(_) | Kind::WhileHeader(_)) {
                    inc_dec = (1, 1);
                }
            }

            // Increment indents for JobContinuation if it contains a newline.
            // This is a bit of a hack - it indents cases like:
            //    cmd1 |
            //    ....cmd2
            // but avoids "double indenting" if there's no newline:
            //   cmd1 | while cmd2
            //   ....cmd3
            //   end
            // See fish-shell issue 7252.
            Kind::JobContinuation(node) if self.has_newline(&node.newlines) => {
                inc_dec = (1, 1);
            }

            // Likewise for && and ||.
            Kind::JobConjunctionContinuation(node) if self.has_newline(&node.newlines) => {
                inc_dec = (1, 1);
            }

            Kind::CaseItemList(_) => {
                // Here's a hack. Consider:
                // switch abc
                //    cas
                //
                // fish will see that 'cas' is not valid inside a switch statement because it is
                // not "case". It will then unwind back to the top level job list, producing a
                // parse tree like:
                //
                //   job_list
                //      switch_job
                //         <err>
                //      normal_job
                //         cas
                //
                // And so we will think that the 'cas' job is at the same level as the switch.
                // To address this, if we see that the switch statement was not closed, do not
                // decrement the indent afterwards.
                let Kind::SwitchStatement(switchs) = self.parent_kind() else {
                    unreachable!("a case item list is a switch statement's child alone");
                };
                let dec = i32::from(switchs.end.has_source());
                inc_dec = (1, dec);
            }

            Kind::Token(node) => {
                let token_type = node.token_type();
                let parent_kind = self.parent_kind();
                if matches!(parent_kind, Kind::BeginHeader(_)) && token_type == ParseTokenType::End
                {
                    // The newline after "begin" is optional, so it is part of the header.
                    // The header is not in the indented block, so indent the newline here.
                    if node.source(self.src) == "\n" {
                        inc_dec = (1, 1);
                    }
                }
            }

            _ => {}
        }
        let range = node.source_range();
        if range.length() > 0 && node.as_leaf().is_some() {
            self.record_line_continuations_until(range.start());
            self.indents[self.last_leaf_end..range.start()].fill(self.last_indent);
        }

        self.indent += inc_dec.0;

        // If we increased the indentation, apply it to the remainder of the string, even if the
        // list is empty. For example (where _ represents the cursor):
        //
        //    if foo
        //       _
        //
        // we want to indent the newline.
        if inc_dec.0 != 0 {
            self.last_indent = self.indent;
        }

        // If this is a leaf node, apply the current indentation.
        if node.as_leaf().is_some() && range.length() != 0 {
            let leading_spaces = self.src[..range.start()]
                .chars()
                .rev()
                .take_while(|&c| c == ' ')
                .count();
            self.indents[range.start() - leading_spaces..range.start()].fill(self.indent);
            self.indent_leaf(range);
            self.last_leaf_end = range.end();
            self.last_indent = self.indent;
        }

        let saved = self.parent.replace(node);
        node.accept(self);
        self.parent = saved;
        self.indent -= inc_dec.1;
    }
}

#[cfg(test)]
mod tests {
    use super::compute_indents;
    use crate::prelude::*;
    use crate::tests::prelude::{serial, test_init};

    /// Assert that the script the `segments` make, each a piece of text and the indent each of
    /// its characters is expected to have, gets those indents.
    fn validate_indents(segments: &[(i32, &str)]) {
        // Compute the indents.
        let mut expected_indents = vec![];
        let mut text = WString::new();
        for &(indent, segment) in segments {
            text.push_str(segment);
            for _ in segment.chars() {
                expected_indents.push(indent);
            }
        }
        let indents = compute_indents(&text);
        assert_eq!(indents, expected_indents);
    }

    /// Verifies: REQ-SHELL-8. Technique: partition. Oracle: reference.
    ///
    /// The bodies of `if`, `begin`, `switch` and `while` are indented one level, `case` items
    /// one level inside their `switch`, and each `end` as its block's opening line.
    #[test]
    #[rustfmt::skip]
    fn block_bodies_are_indented_one_level() {
        let _serial = serial();
        test_init();
        validate_indents(&[
            (0, "if"), (1, " foo"),
            (0, "\nend"),
        ]);
        validate_indents(&[
            (0, "if"), (1, " foo"),
            (1, "\nfoo"),
            (0, "\nend"),
        ]);

        validate_indents(&[
            (0, "if"), (1, " foo"),
            (1, "\nif"), (2, " bar"),
            (1, "\nend"),
            (0, "\nend"),
        ]);

        validate_indents(&[
            (0, "if"), (1, " foo"),
            (1, "\nif"), (2, " bar"),
            (2, "\n"),
            (1, "\nend\n"),
        ]);

        validate_indents(&[
            (0, "if"), (1, " foo"),
            (1, "\nif"), (2, " bar"),
            (2, "\n"),
        ]);

        validate_indents(&[
            (0, "begin"),
            (1, "\nfoo"),
            (1, "\n"),
        ]);

        validate_indents(&[
            (0, "begin"),
            (1, "\n;"),
            (0, "end"),
            (0, "\nfoo"), (0, "\n"),
        ]);

        validate_indents(&[
            (0, "begin"),
            (1, "\n;"),
            (0, "end"),
            (0, "\nfoo"), (0, "\n"),
        ]);

        validate_indents(&[
            (0, "if"), (1, " foo"),
            (1, "\nif"), (2, " bar"),
            (2, "\nbaz"),
            (1, "\nend"), (1, "\n"),
        ]);

        validate_indents(&[
            (0, "switch foo"),
            (1, "\n"),
        ]);

        validate_indents(&[
            (0, "switch foo"),
            (1, "\ncase bar"),
            (1, "\ncase baz"),
            (2, "\nquux"),
            (2, "\nquux"),
        ]);

        validate_indents(&[
            (0, "switch foo"),
            (1, "\ncas"), // parse error indentation handling
        ]);

        validate_indents(&[
            (0, "while"),
            (1, " false"),
            (1, "\n# comment"), // comment indentation handling
            (1, "\ncommand"),
            (1, "\n# comment 2"),
        ]);

        validate_indents(&[
            (0, "begin"),
            (1, "\n"), // "begin" is special because this newline belongs to the block header
            (1, "\n"),
        ]);
    }

    /// Verifies: REQ-SHELL-8. Technique: partition. Oracle: reference.
    ///
    /// A line continued by a backslash is indented one level more than the line it continues,
    /// but after a comment, where the backslash continues nothing.
    #[test]
    #[rustfmt::skip]
    fn continuation_lines_are_indented_one_level_more() {
        let _serial = serial();
        test_init();
        validate_indents(&[
            (0, "echo 'continuation line' \\"),
            (1, "\ncont"),
            (0, "\n"),
        ]);
        validate_indents(&[
            (0, "echo 'empty continuation line' \\"),
            (1, "\n"),
        ]);
        validate_indents(&[
            (0, "begin # continuation line in block"),
            (1, "\necho \\"),
            (2, "\ncont"),
        ]);
        validate_indents(&[
            (0, "begin # empty continuation line in block"),
            (1, "\necho \\"),
            (2, "\n"),
            (0, "\nend"),
        ]);
        validate_indents(&[
            (0, "echo 'multiple continuation lines' \\"),
            (1, "\nline1 \\"),
            (1, "\n# comment"),
            (1, "\n# more comment"),
            (1, "\nline2 \\"),
            (1, "\n"),
        ]);
        validate_indents(&[
            (0, "echo # inline comment ending in \\"),
            (0, "\nline"),
        ]);
        validate_indents(&[
            (0, "# line comment ending in \\"),
            (0, "\nline"),
        ]);
        validate_indents(&[
            (0, "echo 'multiple empty continuation lines' \\"),
            (1, "\n\\"),
            (1, "\n"),
            (0, "\n"),
        ]);
        validate_indents(&[
            (0, "echo 'multiple statements with continuation lines' \\"),
            (1, "\nline 1"),
            (0, "\necho \\"),
            (1, "\n"),
        ]);
        // This is an edge case, probably okay to change the behaviour here.
        validate_indents(&[
            (0, "begin"),
            (1, " \\"),
            (2, "\necho 'continuation line in block header' \\"),
            (2, "\n"),
            (1, "\n"),
            (0, "\nend"),
        ]);
        validate_indents(&[
            (0, "if"), (1, " true"),
            (1, "\n    begin"),
            (2, "\n        echo"),
            (1, "\n    end"),
            (0, "\nend"),
        ]);
    }

    /// Verifies: REQ-SHELL-8. Technique: partition. Oracle: reference.
    ///
    /// A multi-line quoted string keeps its lines' indentation, and the inside of a command
    /// substitution is indented one level more than its line.
    #[test]
    #[rustfmt::skip]
    fn quotes_keep_and_command_substitutions_raise_the_indent() {
        let _serial = serial();
        test_init();
        validate_indents(&[
            (0, "if"), (1, " foo \""),
            (0, "\nquoted"),
        ]);
        validate_indents(&[
            (0, "if"), (1, " foo \""),
            (0, "\n"),
        ]);
        validate_indents(&[
            (0, "echo ("),
            (1, "\n"), // )
        ]);
        validate_indents(&[
            (0, "echo \"$("),
            (1, "\n"), // )
        ]);
        validate_indents(&[
            (0, "echo ("), // )
            (1, "\necho \""),
            (0, "\n"),
        ]);
        validate_indents(&[
            (0, "echo ("), // )
            (1, "\necho ("), // )
            (2, "\necho"),
        ]);
        validate_indents(&[
            (0, "if"), (1, " true"),
            (1, "\n    echo \"line1"),
            (0, "\nline2 "), (1, "$("),
            (2, "\n    echo line3"),
            (0, "\n) line4"),
            (0, "\nline5\""),
        ]);
        validate_indents(&[
            (0, r#"echo "$()"'"#),
            (0, "\n"),
        ]);
        validate_indents(&[
            (0, r#"""#),
            (0, "\n"),
            (0, r#"$()"$() ""#),
        ]);
    }

    mod indenting {
        use crate::parse_util::{apply_indents, compute_indents};
        use crate::prelude::*;
        use crate::tests::prelude::{serial, test_init};

        /// Verifies: REQ-SHELL-8. Technique: partition. Oracle: reference.
        ///
        /// A script indented by the levels `compute_indents` gives has each line after the first
        /// moved in by four spaces a level -- a block's body, and a line continued after `|`,
        /// `&&` or `||`, one level -- and its last newline left as it is, as `fish_indent`
        /// prints it.
        #[test]
        fn indents_apply_four_spaces_a_level_after_each_newline() {
            let _serial = serial();
            test_init();
            for (source, indented) in [
                (
                    "command 1 |\ncommand 1 cont ||\ncommand 2\n",
                    "command 1 |\n    command 1 cont ||\n    command 2\n",
                ),
                ("if true\necho\nend\n", "if true\n    echo\nend\n"),
            ] {
                let source = WString::from(source);
                let applied = apply_indents(&source, &compute_indents(&source));
                assert_eq!(applied.to_string(), indented);
            }
        }
    }

    mod properties {
        use rand::RngExt as _;
        use rand::rngs::SmallRng;
        use rand::seq::IndexedRandom as _;

        use crate::parse_util::{SPACES_PER_INDENT, compute_indents};
        use crate::prelude::*;
        use crate::tests::prelude::{property, serial, test_init};

        /// How deep blocks nest in a generated script, so that every case ends quickly.
        const DEEPEST: usize = 3;
        /// The most statements a generated block's body has.
        const LONGEST_BODY: usize = 3;
        /// The most whitespace generated before a line's text.
        const WIDEST_MARGIN: usize = 6;

        /// The commands a generated statement runs, a pipe and a conjunction among them.
        const COMMANDS: &[&str] = &[
            "echo hello",
            "true",
            "set -l x 1",
            "test -n $x",
            "cat file | grep x",
            "echo a && echo b",
            "not false",
        ];

        /// What a generated line is to the blocks: the opening or the closing line of the
        /// block of that number, or neither.
        #[derive(Debug, Clone, Copy, PartialEq)]
        enum Role {
            Opens(usize),
            Closes(usize),
            Inside,
        }

        /// A generated script: its lines, without their leading whitespace, with each one's
        /// role, and the number of blocks so far.
        #[derive(Debug, Default)]
        struct Script {
            lines: Vec<(String, Role)>,
            blocks: usize,
        }

        impl Script {
            fn line(&mut self, text: &str) {
                self.lines.push((text.to_owned(), Role::Inside));
            }

            /// Open a block with the line `text`, and return its number.
            fn open(&mut self, text: &str) -> usize {
                let block = self.blocks;
                self.blocks += 1;
                self.lines.push((text.to_owned(), Role::Opens(block)));
                block
            }

            fn close(&mut self, block: usize, text: &str) {
                self.lines.push((text.to_owned(), Role::Closes(block)));
            }

            /// The script's text, each line after `margin` whitespace, and a newline after the
            /// last.
            fn text(&self, margin: impl Fn(usize) -> String) -> WString {
                let mut text = String::new();
                for (number, (line, _)) in self.lines.iter().enumerate() {
                    text.push_str(&margin(number));
                    text.push_str(line);
                    text.push('\n');
                }
                WString::from(text.as_str())
            }
        }

        /// Up to `LONGEST_BODY` statements at `depth`.
        fn push_body(rng: &mut SmallRng, depth: usize, script: &mut Script) {
            for _ in 0..rng.random_range(0..=LONGEST_BODY) {
                push_statement(rng, depth, script);
            }
        }

        /// A command, a command continued on the next line by a pipe or a backslash, or, above
        /// `DEEPEST`, a block of each kind the language has.
        fn push_statement(rng: &mut SmallRng, depth: usize, script: &mut Script) {
            let kinds = if depth < DEEPEST { 11 } else { 3 };
            let command = *COMMANDS.choose(rng).expect("the commands are not empty");
            match rng.random_range(0..kinds) {
                0 => script.line(command),
                1 => {
                    script.line(&format!("{command} |"));
                    script.line("grep x");
                }
                2 => {
                    script.line(&format!("{command} \\"));
                    script.line("more arguments");
                }
                3 => {
                    let block = script.open(&format!("if {command}"));
                    push_body(rng, depth + 1, script);
                    if rng.random_bool(0.5) {
                        script.line("else if false");
                        push_body(rng, depth + 1, script);
                    }
                    if rng.random_bool(0.5) {
                        script.line("else");
                        push_body(rng, depth + 1, script);
                    }
                    script.close(block, "end");
                }
                4 => push_block(rng, depth, script, &format!("while {command}"), "end"),
                5 => push_block(rng, depth, script, "for i in a b c", "end"),
                6 => {
                    let block = script.open("switch $x");
                    for case in 0..rng.random_range(1..=3) {
                        script.line(&format!("case {case}"));
                        push_body(rng, depth + 1, script);
                    }
                    script.close(block, "end");
                }
                7 => push_block(rng, depth, script, "begin", "end"),
                8 => push_block(rng, depth, script, "function name", "end"),
                9 => push_block(rng, depth, script, "{", "}"),
                _ => push_block(rng, depth, script, "begin # a comment", "end"),
            }
        }

        /// A block opened by `opening` and closed by `closing`, with a body.
        fn push_block(
            rng: &mut SmallRng,
            depth: usize,
            script: &mut Script,
            opening: &str,
            closing: &str,
        ) {
            let block = script.open(opening);
            push_body(rng, depth + 1, script);
            script.close(block, closing);
        }

        /// Whitespace of up to `WIDEST_MARGIN` spaces and tabs.
        fn margin(rng: &mut SmallRng) -> String {
            (0..rng.random_range(0..=WIDEST_MARGIN))
                .map(|_| if rng.random_bool(0.75) { ' ' } else { '\t' })
                .collect()
        }

        /// The offsets of each line's text in `text`: from its first character that is no
        /// space or tab to its newline.
        fn line_texts(text: &wstr) -> Vec<std::ops::Range<usize>> {
            let chars = text.as_char_slice();
            let mut ranges = vec![];
            let mut start = 0;
            for (offset, &c) in chars.iter().enumerate() {
                if c == '\n' {
                    let first = (start..offset)
                        .find(|&index| chars[index] != ' ' && chars[index] != '\t')
                        .unwrap_or(offset);
                    ranges.push(first..offset);
                    start = offset + 1;
                }
            }
            ranges
        }

        /// The script's lines, each after the number of spaces `SPACES_PER_INDENT` gives the
        /// indent of its first character.
        fn reindented(script: &Script, text: &wstr, indents: &[i32]) -> WString {
            let levels: Vec<usize> = line_texts(text)
                .into_iter()
                .map(|range| usize::try_from(indents[range.start]).unwrap())
                .collect();
            script.text(|number| " ".repeat(SPACES_PER_INDENT * levels[number]))
        }

        /// Check the indents of one generated script: one per character, none negative, the
        /// same again for the script indented by them, and each block's closing line as its
        /// opening line.
        fn check(script: &Script, text: &wstr) -> Result<(), String> {
            let indents = compute_indents(text);
            ensure(
                indents.len() == text.len(),
                format!("{} indents for {} characters", indents.len(), text.len()),
            )?;
            let none_negative = indents.iter().all(|&indent| indent >= 0);
            ensure(
                none_negative,
                format!("a negative indent among {indents:?}"),
            )?;

            let lines = line_texts(text);
            let indent_of_line = |number: usize| indents[lines[number].start];
            for (number, &(_, role)) in script.lines.iter().enumerate() {
                if let Role::Closes(block) = role {
                    let opening = script
                        .lines
                        .iter()
                        .position(|&(_, other)| other == Role::Opens(block))
                        .expect("a closed block was opened");
                    ensure(
                        indent_of_line(number) == indent_of_line(opening),
                        format!(
                            "line {number} closes the block of line {opening} at indent {}, \
                             which opens at {}",
                            indent_of_line(number),
                            indent_of_line(opening)
                        ),
                    )?;
                }
            }

            let again = reindented(script, text, &indents);
            let indents_again = compute_indents(&again);
            let lines_again = line_texts(&again);
            for (number, (range, range_again)) in lines.iter().zip(&lines_again).enumerate() {
                let first = &indents[range.clone()];
                let second = &indents_again[range_again.clone()];
                ensure(
                    first == second,
                    format!(
                        "line {number} has indents {first:?}, and {second:?} indented by them, \
                         in {:?}",
                        again.as_char_slice().iter().collect::<String>()
                    ),
                )?;
            }
            Ok(())
        }

        /// Nothing if `holds`, else the refusal `why`. The refusal is made whether or not it
        /// is given, so that a check that holds runs every line of it.
        fn ensure(holds: bool, why: String) -> Result<(), String> {
            holds.then_some(()).ok_or(why)
        }

        /// Verifies: REQ-SHELL-8. Technique: property. Oracle: invariant.
        ///
        /// For generated scripts of nested `if`/`else if`/`else`, `while`, `for`,
        /// `switch`/`case`, `begin`, `function` and `{ }` blocks, pipes and backslash
        /// continuations, with arbitrary whitespace before each line, the indents are one per
        /// character and never negative, each block's closing line is indented as its opening
        /// line, and the script indented by them is indented the same again.
        #[test]
        fn generated_scripts_indent_stably_with_each_end_at_its_opening() {
            let _serial = serial();
            test_init();
            property(
                "generated_scripts_indent_stably_with_each_end_at_its_opening",
                |rng| {
                    let mut script = Script::default();
                    push_body(rng, 0, &mut script);
                    let margins: Vec<String> =
                        (0..script.lines.len()).map(|_| margin(rng)).collect();
                    let text = script.text(|number| margins[number].clone());
                    (script, text)
                },
                |(script, text)| check(script, text),
            );
        }
    }
}
