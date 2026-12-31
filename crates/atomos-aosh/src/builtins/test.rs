// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/test.rs`; its tokens regrouped, a
//! combination's first expression judged once, its panics cut, the effective
//! IDs read through atomos-syscall and a terminal on standard input asked by
//! std, each in place of nix, its names by atomos's rules and its tests by
//! concern.
//!
//! The `test` builtin, also called as `[`: an expression of primaries on
//! files, strings and numbers, combined by `-a`, `-o`, `!` and
//! parentheses, judged to a status (POSIX's `test` utility, with fish's
//! departures that `doc_src/cmds/test.rst` names). A module of its own,
//! since the expression has a grammar and a parser of its own.

use atomos_aosh_feature_flags::{FeatureFlag, feature_test};

use super::prelude::*;
use crate::{error_text, should_flog};

mod expressions {
    //! The expression `test` judges: its tokens, its parser, which follows
    //! POSIX's rules for three and four arguments, and its evaluation.

    use std::fs::Metadata;
    use std::io::IsTerminal as _;
    use std::ops::Range;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    use atomos_aosh_fallback::fish_wcswidth;
    use atomos_aosh_feature_flags::{FeatureFlag, feature_test};
    use atomos_syscall::process::{getegid, geteuid};
    use nix::unistd::AccessFlags;

    use crate::builtins;
    use crate::builtins::prelude::*;
    use crate::nix::isatty;
    use crate::wutil::{
        self, FileId, file_id_for_path, lwstat, waccess, wcstod::wcstod, wcstoi, wcstoi_opts, wstat,
    };

    /// What one argument of the expression is: a primary's operator, a
    /// combiner, a parenthesis, or any other text.
    #[derive(Clone, Copy, PartialEq)]
    enum Token {
        /// Text that is no operator: a string, a file or a number.
        Unknown,
        /// An operator that takes the argument after it.
        Unary(Unary),
        /// An operator that compares the arguments on either side of it.
        Binary(Binary),
        /// `!`, which inverts the expression after it.
        Bang,
        /// `-a` or `-o`.
        Combining(Combiner),
        /// `(`.
        ParenOpen,
        /// `)`.
        ParenClose,
    }

    /// How two expressions are combined.
    #[derive(Clone, Copy, PartialEq)]
    enum Combiner {
        /// `-a`: true if both are.
        And,
        /// `-o`: true if either is.
        Or,
    }

    /// A primary of one argument.
    #[derive(Clone, Copy, PartialEq)]
    enum Unary {
        /// A question asked of the file's status, following links.
        File(FileTest),
        /// `-r`, `-w`, `-x`: whether access(2) grants the access.
        Access(AccessFlags),
        /// `-h` and `-L`: whether the file is a symbolic link.
        SymbolicLink,
        /// `-t`: whether the descriptor is a terminal.
        Terminal,
        /// `-n`: whether the string is not empty.
        NotEmpty,
        /// `-z`: whether the string is empty.
        Empty,
    }

    /// The questions asked of a file's status.
    #[derive(Clone, Copy, PartialEq)]
    enum FileTest {
        /// `-b`: a block device.
        BlockDevice,
        /// `-c`: a character device.
        CharacterDevice,
        /// `-d`: a directory.
        Directory,
        /// `-e`: any file that exists.
        Exists,
        /// `-f`: a regular file.
        Regular,
        /// `-G`: of the effective group.
        EffectiveGroup,
        /// `-g`: with the set-group-ID bit.
        SetGroupId,
        /// `-k`: with the sticky bit.
        Sticky,
        /// `-O`: owned by the effective user.
        EffectiveOwner,
        /// `-p`: a named pipe.
        Fifo,
        /// `-S`: a socket.
        Socket,
        /// `-s`: larger than nothing.
        NotEmpty,
        /// `-u`: with the set-user-ID bit.
        SetUserId,
    }

    /// A primary of two arguments, written between them.
    #[derive(Clone, Copy, PartialEq)]
    enum Binary {
        /// `-nt`, `-ot`, `-ef`.
        Files(FileComparison),
        /// `=` (true) and `!=` (false).
        Strings { equal: bool },
        /// `-eq`, `-ne`, `-gt`, `-ge`, `-lt`, `-le`.
        Numbers(NumberComparison),
    }

    /// How two files are compared.
    #[derive(Clone, Copy, PartialEq)]
    enum FileComparison {
        /// The first is newer than the second, or only the first exists.
        Newer,
        /// The first is older than the second, or only the second exists.
        Older,
        /// Both name the same file.
        Same,
    }

    /// How two numbers are compared.
    #[derive(Clone, Copy, PartialEq)]
    enum NumberComparison {
        Equal,
        NotEqual,
        Greater,
        GreaterEqual,
        Lesser,
        LesserEqual,
    }

    /// The token `text` is.
    fn token_of(text: &wstr) -> Token {
        let file = |test| Token::Unary(Unary::File(test));
        let numbers = |comparison| Token::Binary(Binary::Numbers(comparison));
        let files = |comparison| Token::Binary(Binary::Files(comparison));
        match text.as_char_slice() {
            ['!'] => Token::Bang,
            ['-', 'b'] => file(FileTest::BlockDevice),
            ['-', 'c'] => file(FileTest::CharacterDevice),
            ['-', 'd'] => file(FileTest::Directory),
            ['-', 'e'] => file(FileTest::Exists),
            ['-', 'f'] => file(FileTest::Regular),
            ['-', 'G'] => file(FileTest::EffectiveGroup),
            ['-', 'g'] => file(FileTest::SetGroupId),
            ['-', 'k'] => file(FileTest::Sticky),
            ['-', 'O'] => file(FileTest::EffectiveOwner),
            ['-', 'p'] => file(FileTest::Fifo),
            ['-', 'S'] => file(FileTest::Socket),
            ['-', 's'] => file(FileTest::NotEmpty),
            ['-', 'u'] => file(FileTest::SetUserId),
            ['-', 'h' | 'L'] => Token::Unary(Unary::SymbolicLink),
            ['-', 't'] => Token::Unary(Unary::Terminal),
            ['-', 'r'] => Token::Unary(Unary::Access(AccessFlags::R_OK)),
            ['-', 'w'] => Token::Unary(Unary::Access(AccessFlags::W_OK)),
            ['-', 'x'] => Token::Unary(Unary::Access(AccessFlags::X_OK)),
            ['-', 'n'] => Token::Unary(Unary::NotEmpty),
            ['-', 'z'] => Token::Unary(Unary::Empty),
            ['='] => Token::Binary(Binary::Strings { equal: true }),
            ['!', '='] => Token::Binary(Binary::Strings { equal: false }),
            ['-', 'n', 't'] => files(FileComparison::Newer),
            ['-', 'o', 't'] => files(FileComparison::Older),
            ['-', 'e', 'f'] => files(FileComparison::Same),
            ['-', 'e', 'q'] => numbers(NumberComparison::Equal),
            ['-', 'n', 'e'] => numbers(NumberComparison::NotEqual),
            ['-', 'g', 't'] => numbers(NumberComparison::Greater),
            ['-', 'g', 'e'] => numbers(NumberComparison::GreaterEqual),
            ['-', 'l', 't'] => numbers(NumberComparison::Lesser),
            ['-', 'l', 'e'] => numbers(NumberComparison::LesserEqual),
            ['-', 'a'] => Token::Combining(Combiner::And),
            ['-', 'o'] => Token::Combining(Combiner::Or),
            ['('] => Token::ParenOpen,
            [')'] => Token::ParenClose,
            _ => Token::Unknown,
        }
    }

    /// A number `test` compares: integers and floating point numbers alike,
    /// since some integers (inodes) are beyond what a double holds exactly.
    /// It is `base + delta`, with `0 <= delta <= 1` -- 1 only where a
    /// negative fraction too small for a double beside 1 rounds up, as
    /// `-1e-20` gives `-1 + 1` -- so that the derived order, the base first,
    /// then the delta, is the numbers' own.
    #[derive(Debug, Clone, Copy, PartialEq, PartialOrd)]
    struct Number {
        /// The integral part, rounded towards negative infinity.
        base: i64,
        /// What lies above the base.
        delta: f64,
    }

    impl Number {
        /// Whether the number names a descriptor that is a terminal: 0 the
        /// builtin's standard input, 1 and 2 its output and error where they
        /// are not redirected, any other the Shell's own descriptor.
        fn is_terminal(self, streams: &IoStreams) -> bool {
            if self.delta > 0.0 {
                return false;
            }
            let Ok(descriptor) = i32::try_from(self.base) else {
                return false;
            };
            match descriptor {
                0 => streams
                    .stdin_file
                    .as_ref()
                    .is_some_and(|file| file.is_terminal()),
                1 => !streams.out_is_redirected && isatty(libc::STDOUT_FILENO),
                2 => !streams.error_is_redirected && isatty(libc::STDERR_FILENO),
                other => isatty(other),
            }
        }
    }

    // The grammar.
    //
    //  <expression> = <combining>
    //
    //  <combining> = <unary> and/or <combining> |
    //                <unary>
    //
    //  <unary> = bang <unary> |
    //            <primary>
    //
    //  <primary> = <unary_primary> argument |
    //              argument <binary_primary> argument |
    //              '(' <expression> ')'

    /// The parser of one expression: its arguments, and what it found wrong
    /// with them.
    pub(super) struct ExpressionParser<'a> {
        /// The expression's arguments.
        arguments: &'a [WString],
        /// Why the arguments are no expression, the first said first.
        errors: Vec<WString>,
        /// The index of the argument the first error is about.
        error_index: usize,
    }

    /// An expression, judged true or false.
    pub(super) trait Expression {
        /// Whether the expression holds; a number it cannot read adds to
        /// `errors`.
        fn evaluate(&self, streams: &IoStreams, errors: &mut Vec<WString>) -> bool;

        /// The arguments it was made of.
        fn range(&self) -> Range<usize>;

        /// The expression, boxed, as the parser hands it on.
        fn into_some_box(self) -> Option<Box<dyn Expression>>
        where
            Self: Sized + 'static,
        {
            Some(Box::new(self))
        }
    }

    /// Text that is no operator, true if it is not empty.
    struct JustAString {
        text: WString,
        range: Range<usize>,
    }

    /// A primary of one argument, like `-n foo`.
    struct UnaryPrimary {
        argument: WString,
        token: Unary,
        range: Range<usize>,
    }

    /// A primary between two arguments, like `foo != bar`.
    struct BinaryPrimary {
        left: WString,
        right: WString,
        token: Binary,
        range: Range<usize>,
    }

    /// `!` and the expression it inverts.
    struct Negation {
        subject: Box<dyn Expression>,
        range: Range<usize>,
    }

    /// Expressions joined by `-a` and `-o`, more than two of them, so that
    /// the parser need not mind precedence: the evaluation does.
    struct CombiningExpression {
        subjects: Vec<Box<dyn Expression>>,
        /// The combiner after each subject but the last.
        combiners: Vec<Combiner>,
        range: Range<usize>,
    }

    /// An expression in parentheses.
    struct ParentheticalExpression {
        contents: Box<dyn Expression>,
        range: Range<usize>,
    }

    impl Expression for JustAString {
        fn evaluate(&self, _streams: &IoStreams, _errors: &mut Vec<WString>) -> bool {
            !self.text.is_empty()
        }

        fn range(&self) -> Range<usize> {
            self.range.clone()
        }
    }

    impl Expression for UnaryPrimary {
        fn evaluate(&self, streams: &IoStreams, errors: &mut Vec<WString>) -> bool {
            unary_primary_evaluate(self.token, &self.argument, streams, errors)
        }

        fn range(&self) -> Range<usize> {
            self.range.clone()
        }
    }

    impl Expression for BinaryPrimary {
        fn evaluate(&self, _streams: &IoStreams, errors: &mut Vec<WString>) -> bool {
            binary_primary_evaluate(self.token, &self.left, &self.right, errors)
        }

        fn range(&self) -> Range<usize> {
            self.range.clone()
        }
    }

    impl Expression for Negation {
        fn evaluate(&self, streams: &IoStreams, errors: &mut Vec<WString>) -> bool {
            !self.subject.evaluate(streams, errors)
        }

        fn range(&self) -> Range<usize> {
            self.range.clone()
        }
    }

    impl Expression for CombiningExpression {
        fn evaluate(&self, streams: &IoStreams, errors: &mut Vec<WString>) -> bool {
            // AND binds tighter than OR: a sequence of ORs of ANDs, each
            // evaluated left to right and cut short once its value is known.
            let mut or_result = false;
            let mut index = 0;
            let count = self.subjects.len();
            while index < count && !or_result {
                let mut and_result = true;
                while index < count {
                    and_result = and_result && self.subjects[index].evaluate(streams, errors);
                    let next_is_or = index + 1 < count && self.combiners[index] != Combiner::And;
                    index += 1;
                    if next_is_or {
                        break;
                    }
                }
                or_result = and_result;
            }
            or_result
        }

        fn range(&self) -> Range<usize> {
            self.range.clone()
        }
    }

    impl Expression for ParentheticalExpression {
        fn evaluate(&self, streams: &IoStreams, errors: &mut Vec<WString>) -> bool {
            self.contents.evaluate(streams, errors)
        }

        fn range(&self) -> Range<usize> {
            self.range.clone()
        }
    }

    impl<'a> ExpressionParser<'a> {
        /// The argument at `index`.
        fn argument(&self, index: usize) -> &'a wstr {
            &self.arguments[index]
        }

        /// `text` recorded as an error about the argument at `index`; the
        /// first error names the argument the caret points at.
        fn add_error(&mut self, index: usize, text: WString) {
            self.errors.push(text);
            if self.errors.len() == 1 {
                self.error_index = index;
            }
        }

        /// No expression, for the error `text` about the argument at `index`.
        fn error(&mut self, index: usize, text: WString) -> Option<Box<dyn Expression>> {
            self.add_error(index, text);
            None
        }

        /// No expression, for the argument at `index` that is missing.
        fn missing(&mut self, index: usize) -> Option<Box<dyn Expression>> {
            self.error(index, sprintf!("Missing argument at index %u", index + 1))
        }

        fn parse_unary_expression(
            &mut self,
            start: usize,
            end: usize,
        ) -> Option<Box<dyn Expression>> {
            if start >= end {
                return self.missing(start);
            }
            if token_of(self.argument(start)) == Token::Bang {
                let subject = self.parse_unary_expression(start + 1, end)?;
                let range = start..subject.range().end;
                return Negation { subject, range }.into_some_box();
            }
            self.parse_primary(start, end)
        }

        /// A combining expression (AND, OR).
        fn parse_combining_expression(
            &mut self,
            start: usize,
            end: usize,
        ) -> Option<Box<dyn Expression>> {
            let mut subjects = Vec::new();
            let mut combiners = Vec::new();
            let mut index = start;
            while index < end {
                if !subjects.is_empty() {
                    // This is not the first expression, so a combiner comes first.
                    let Token::Combining(combiner) = token_of(self.argument(index)) else {
                        self.errors.insert(
                            0,
                            sprintf!(
                                "Expected a combining operator like '-a' at index %u",
                                index + 1
                            ),
                        );
                        self.error_index = index;
                        break;
                    };
                    combiners.push(combiner);
                    index += 1;
                }

                let Some(expression) = self.parse_unary_expression(index, end) else {
                    self.add_error(index, sprintf!("Missing argument at index %u", index + 1));
                    // The dangling combiner never got its right hand expression.
                    if !subjects.is_empty() {
                        combiners.pop();
                    }
                    break;
                };
                index = expression.range().end;
                subjects.push(expression);
            }

            if subjects.is_empty() {
                return None;
            }

            CombiningExpression {
                subjects,
                combiners,
                range: start..index,
            }
            .into_some_box()
        }

        fn parse_unary_primary(&mut self, start: usize, end: usize) -> Option<Box<dyn Expression>> {
            // Two arguments: the operator, at start, and its argument.
            if start + 1 >= end {
                return self.missing(start + 1);
            }
            let Token::Unary(token) = token_of(self.argument(start)) else {
                return None;
            };
            UnaryPrimary {
                argument: self.argument(start + 1).to_owned(),
                token,
                range: start..start + 2,
            }
            .into_some_box()
        }

        /// A string that is no token of another kind, as in `test foo -a
        /// bar`, which is true.
        fn parse_just_a_string(&mut self, start: usize) -> Option<Box<dyn Expression>> {
            if token_of(self.argument(start)) != Token::Unknown {
                return self.error(
                    start,
                    sprintf!("Unexpected argument type at index %u", start + 1),
                );
            }

            if feature_test(FeatureFlag::TestRequireArg) {
                return self.error(start, sprintf!("Unknown option at index %u", start));
            }

            JustAString {
                text: self.argument(start).to_owned(),
                range: start..start + 1,
            }
            .into_some_box()
        }

        fn parse_binary_primary(
            &mut self,
            start: usize,
            end: usize,
        ) -> Option<Box<dyn Expression>> {
            // Three arguments, the operator between the other two.
            if start + 1 >= end {
                return self.missing(start + 1);
            }
            if start + 2 >= end {
                return self.missing(start + 2);
            }
            let Token::Binary(token) = token_of(self.argument(start + 1)) else {
                return None;
            };
            BinaryPrimary {
                left: self.argument(start).to_owned(),
                right: self.argument(start + 2).to_owned(),
                token,
                range: start..start + 3,
            }
            .into_some_box()
        }

        fn parse_parenthetical(&mut self, start: usize, end: usize) -> Option<Box<dyn Expression>> {
            // At least three arguments: open paren, argument, close paren.
            if start + 3 >= end || token_of(self.argument(start)) != Token::ParenOpen {
                return None;
            }

            let contents = self.parse_expression(start + 1, end)?;

            let close_index = contents.range().end;
            if close_index == end {
                return self.error(
                    close_index,
                    sprintf!("Missing close paren at index %u", close_index + 1),
                );
            }
            if token_of(self.argument(close_index)) != Token::ParenClose {
                return self.error(
                    close_index,
                    sprintf!("Expected close paren at index %u", close_index + 1),
                );
            }

            ParentheticalExpression {
                contents,
                range: start..close_index + 1,
            }
            .into_some_box()
        }

        /// A primary at `start`, which is before `end`: a parenthetical,
        /// a unary or a binary primary, or a string.
        fn parse_primary(&mut self, start: usize, end: usize) -> Option<Box<dyn Expression>> {
            // Each kind is tried in turn, whatever errors the one before it
            // recorded: the first error recorded is the one said where no
            // kind fits.
            self.parse_parenthetical(start, end)
                .or_else(|| self.parse_unary_primary(start, end))
                .or_else(|| self.parse_binary_primary(start, end))
                .or_else(|| self.parse_just_a_string(start))
        }

        /// Three arguments, as POSIX reads them: a binary primary if the
        /// middle one is a binary operator, a combination if it is `-a` or
        /// `-o`, else a unary expression.
        fn parse_three_arguments(&mut self, start: usize) -> Option<Box<dyn Expression>> {
            let end = start + 3;
            match token_of(self.argument(start + 1)) {
                Token::Binary(_) => self.parse_binary_primary(start, end),
                Token::Combining(combiner) => {
                    let left = self.parse_unary_expression(start, start + 1)?;
                    let right = self.parse_unary_expression(start + 2, end)?;
                    CombiningExpression {
                        subjects: vec![left, right],
                        combiners: vec![combiner],
                        range: start..end,
                    }
                    .into_some_box()
                }
                _ => self.parse_unary_expression(start, end),
            }
        }

        /// Four arguments, as POSIX reads them: `!` and three, a
        /// parenthesised expression, or a combination.
        fn parse_four_arguments(&mut self, start: usize) -> Option<Box<dyn Expression>> {
            let end = start + 4;
            match token_of(self.argument(start)) {
                Token::Bang => {
                    let subject = self.parse_three_arguments(start + 1)?;
                    let range = start..subject.range().end;
                    Negation { subject, range }.into_some_box()
                }
                Token::ParenOpen => self.parse_parenthetical(start, end),
                _ => self.parse_combining_expression(start, end),
            }
        }

        fn parse_expression(&mut self, start: usize, end: usize) -> Option<Box<dyn Expression>> {
            match end.saturating_sub(start) {
                // An expression needs two arguments at least: the one at
                // `end` is missing.
                0 | 1 => self.missing(end),
                2 => self.parse_unary_expression(start, end),
                3 => self.parse_three_arguments(start),
                4 => self.parse_four_arguments(start),
                _ => self.parse_combining_expression(start, end),
            }
        }

        /// The expression `arguments` are, or the error that says why they
        /// are none: its first reason, the arguments, and a caret under the
        /// one it is about.
        pub(super) fn read(
            arguments: &[WString],
        ) -> Result<Box<dyn Expression>, builtins::Error<'_>> {
            let mut parser = ExpressionParser {
                arguments,
                errors: Vec::new(),
                error_index: 0,
            };
            let parsed = parser.parse_expression(0, arguments.len());

            if let Some(expression) = parsed {
                // The expression is valid only if it took every argument.
                let range_end = expression.range().end;
                if range_end == arguments.len() {
                    return Ok(expression);
                }
                if parser.errors.is_empty() {
                    parser.error_index = range_end;
                    parser.errors.push(sprintf!(
                        "unexpected argument at index %u: '%s'",
                        range_end + 1,
                        arguments[range_end],
                    ));
                }
            }

            // Only the first error is said.
            let mut caret_column = 0;
            let mut said = WString::new();
            for (count, argument) in arguments.iter().enumerate() {
                if count > 0 {
                    said.push(' ');
                }
                said.push_utfstr(argument);
                if count + 1 == parser.error_index {
                    caret_column = fish_wcswidth(&said).unwrap_or_default();
                }
            }
            let mut message = parser.errors.into_iter().next().unwrap_or_default();
            message.push('\n');
            message.push_utfstr(&said);
            message.push('\n');
            message.push_utfstr(&sprintf!("%*s%s\n", caret_column + 1, " ", "^"));
            Err(Error::new(message))
        }
    }

    /// `text` read as a floating point number, white space around it
    /// allowed.
    fn parse_double(text: &wstr) -> Result<f64, wutil::Error> {
        let characters = text.as_char_slice();
        let Some(first) = characters.iter().position(|c| !c.is_whitespace()) else {
            return Err(wutil::Error::Empty);
        };
        let trimmed = wstr::from_char_slice(&characters[first..]);
        let mut consumed = 0;
        let value = wcstod(trimmed, '.', &mut consumed)?;
        if trimmed.as_char_slice()[consumed..]
            .iter()
            .all(|c| c.is_whitespace())
        {
            Ok(value)
        } else {
            Err(wutil::Error::InvalidChar)
        }
    }

    /// `text` read as a number, or `None` with the reason added to
    /// `errors`. POSIX says nothing of what "algebraically equal" means of
    /// two strings (is 0x10 0, 10 or 16?): the base is 10, a sign and white
    /// space around the number are allowed, as other shells allow them.
    fn parse_number(text: &wstr, errors: &mut Vec<WString>) -> Option<Number> {
        let floating = parse_double(text);
        let integral: Result<i64, wutil::Error> = fish_wcstol(text);
        if let Ok(integer) = integral {
            // An integer: the floating point reading may have lost digits.
            return Some(Number {
                base: integer,
                delta: 0.0,
            });
        }
        match floating {
            Ok(value) if value.is_finite() && integral != Err(wutil::Error::Overflow) => {
                // A finite floating point value, no integer: its base is
                // at most the value.
                let whole = value.floor();
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "a whole value beyond i64 saturates, as fish 4.10.0 reads it"
                )]
                let base = whole as i64;
                Some(Number {
                    base,
                    delta: value - whole,
                })
            }
            Ok(value) if value.is_nan() => {
                errors.push(L!("Not a number").to_owned());
                None
            }
            Ok(value) if value.is_infinite() => {
                errors.push(L!("Number is infinite").to_owned());
                None
            }
            Err(_) if integral == Err(wutil::Error::InvalidChar) => {
                // A prefix that is an integer is said, as fish always did.
                let options = wcstoi::Options {
                    mradix: Some(10),
                    ..Default::default()
                };
                let prefix: Result<i64, wutil::Error> = wcstoi_opts(text, options);
                errors.push(if let Ok(prefix) = prefix {
                    sprintf!("Integer %d in '%s' followed by non-digit", prefix, text)
                } else {
                    sprintf!("Argument is not a number: '%s'", text)
                });
                None
            }
            _ if integral == Err(wutil::Error::Overflow) => {
                errors.push(sprintf!("Result too large: %s", text));
                None
            }
            _ => {
                errors.push(sprintf!("Invalid number: %s", text));
                None
            }
        }
    }

    /// Whether the file `left` was modified before `right`, a file that
    /// does not exist older than any that does.
    fn older_than(left: Option<&FileId>, right: Option<&FileId>) -> bool {
        let modified = |file: Option<&FileId>| {
            file.map_or((i64::MIN, i64::MIN), |file| {
                (file.mod_seconds, file.mod_nanoseconds)
            })
        };
        modified(left) < modified(right)
    }

    fn binary_primary_evaluate(
        token: Binary,
        left: &wstr,
        right: &wstr,
        errors: &mut Vec<WString>,
    ) -> bool {
        match token {
            Binary::Strings { equal } => (left == right) == equal,
            Binary::Files(comparison) => {
                let left = file_id_for_path(left).ok();
                let right = file_id_for_path(right).ok();
                match comparison {
                    FileComparison::Newer => older_than(right.as_ref(), left.as_ref()),
                    FileComparison::Older => older_than(left.as_ref(), right.as_ref()),
                    FileComparison::Same => left == right,
                }
            }
            Binary::Numbers(comparison) => {
                let Some(left) = parse_number(left, errors) else {
                    return false;
                };
                let Some(right) = parse_number(right, errors) else {
                    return false;
                };
                match comparison {
                    NumberComparison::Equal => left == right,
                    NumberComparison::NotEqual => left != right,
                    NumberComparison::Greater => left > right,
                    NumberComparison::GreaterEqual => left >= right,
                    NumberComparison::Lesser => left < right,
                    NumberComparison::LesserEqual => left <= right,
                }
            }
        }
    }

    /// Whether the file whose status is `metadata` passes `test`.
    fn file_passes(test: FileTest, metadata: &Metadata) -> bool {
        let mode = metadata.permissions().mode();
        let has = |bit: libc::mode_t| mode & bit != 0;
        let kind = metadata.file_type();
        match test {
            FileTest::BlockDevice => kind.is_block_device(),
            FileTest::CharacterDevice => kind.is_char_device(),
            FileTest::Directory => kind.is_dir(),
            FileTest::Exists => true,
            FileTest::Regular => kind.is_file(),
            FileTest::EffectiveGroup => metadata.gid() == getegid().as_raw(),
            FileTest::SetGroupId => has(libc::S_ISGID),
            FileTest::Sticky => has(libc::S_ISVTX),
            FileTest::EffectiveOwner => metadata.uid() == geteuid().as_raw(),
            FileTest::Fifo => kind.is_fifo(),
            FileTest::Socket => kind.is_socket(),
            FileTest::NotEmpty => metadata.len() > 0,
            FileTest::SetUserId => has(libc::S_ISUID),
        }
    }

    fn unary_primary_evaluate(
        token: Unary,
        argument: &wstr,
        streams: &IoStreams,
        errors: &mut Vec<WString>,
    ) -> bool {
        match token {
            Unary::File(test) => wstat(argument).is_ok_and(|metadata| file_passes(test, &metadata)),
            Unary::Access(access) => waccess(argument, access).is_ok(),
            Unary::SymbolicLink => {
                lwstat(argument).is_ok_and(|metadata| metadata.file_type().is_symlink())
            }
            Unary::Terminal => {
                parse_number(argument, errors).is_some_and(|number| number.is_terminal(streams))
            }
            Unary::NotEmpty => !argument.is_empty(),
            Unary::Empty => argument.is_empty(),
        }
    }
}

/// The `test` builtin, and `[`: evaluate the conditional expression its
/// arguments are.
///
/// # Errors
///
/// `STATUS_CMD_ERROR` where the expression is false or malformed (said with
/// a caret under its place), `STATUS_INVALID_ARGS` where an operand is no
/// number, `[` misses its `]`, or there is no argument.
pub fn test(parser: &mut Parser, streams: &mut IoStreams, argv: &mut [&wstr]) -> BuiltinResult {
    // The first argument is the command's name, `test` or `[`.
    let Some((&program_name, mut arguments)) = argv.split_first() else {
        return Err(STATUS_INVALID_ARGS);
    };

    // `[`'s last argument is `]`, which is no part of the expression.
    if program_name == "[" {
        match arguments.split_last() {
            Some((last, before)) if *last == "]" => arguments = before,
            _ => {
                error_text!("the last argument must be ']'")
                    .cmd(program_name)
                    .full_trailer(parser)
                    .finish(streams);
                return Err(STATUS_INVALID_ARGS);
            }
        }
    }

    let arguments: Vec<WString> = arguments
        .iter()
        .map(|&argument| argument.to_owned())
        .collect();

    if feature_test(FeatureFlag::TestRequireArg) {
        match arguments.as_slice() {
            [] => {
                error_text!("Expected at least one argument")
                    .cmd(program_name)
                    .full_trailer(parser)
                    .finish(streams);
                return Err(STATUS_INVALID_ARGS);
            }
            [only] if only == "-n" => return Err(STATUS_CMD_ERROR),
            [only] if only == "-z" => return Ok(SUCCESS),
            _ => {}
        }
    } else {
        match arguments.as_slice() {
            [] => {
                if should_flog!(deprecated_test) {
                    error_text!("called with no arguments. This will be an error in future.")
                        .cmd(program_name)
                        .stacktrace(parser)
                        .finish(streams);
                }
                // POSIX: false.
                return Err(STATUS_INVALID_ARGS);
            }
            [only] => {
                if should_flog!(deprecated_test) && only != "-z" {
                    error_text!("called with one argument. This will return false in future.")
                        .cmd(program_name)
                        .stacktrace(parser)
                        .finish(streams);
                }
                // POSIX: true if the argument is not empty.
                return if only.is_empty() {
                    Err(STATUS_CMD_ERROR)
                } else {
                    Ok(SUCCESS)
                };
            }
            _ => {}
        }
    }

    let expression = match expressions::ExpressionParser::read(&arguments) {
        Ok(expression) => expression,
        Err(error) => {
            error.cmd(program_name).stacktrace(parser).finish(streams);
            return Err(STATUS_CMD_ERROR);
        }
    };

    let mut evaluation_errors = Vec::new();
    let result = expression.evaluate(streams, &mut evaluation_errors);
    if !evaluation_errors.is_empty() {
        for evaluation_error in evaluation_errors {
            streams.error.appendln(&evaluation_error);
        }
        // The backtrace, but not the "see help" message: this is no wrong
        // use of the options.
        streams.error.append(&parser.current_line());
        return Err(STATUS_INVALID_ARGS);
    }

    if result {
        Ok(SUCCESS)
    } else {
        Err(STATUS_CMD_ERROR)
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::c_int;
    use std::fs::{self, File, Permissions};
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::Ordering;
    use std::time::{Duration, SystemTime};

    use atomos_aosh_feature_flags::{FeatureFlag, with_overridden_feature};
    use atomos_syscall::fs::{CurrentDirectory, FileType, Mode, mknodat};
    use atomos_syscall::process::geteuid;
    use rand::RngExt as _;

    use super::test as builtin_test;
    use crate::builtins::shared::tests::{Answer, run};
    use crate::builtins::tests::{pseudo_terminal, ran};
    use crate::nix::isatty;
    use crate::tests::prelude::property;

    /// `test` run with `arguments`.
    fn tested(arguments: &[&str]) -> Answer {
        run(builtin_test, &[&["test"], arguments].concat())
    }

    /// The status of `test` with `arguments`, the same as `[`'s with them
    /// and a closing `]`, which the test holds.
    fn judged(arguments: &[&str]) -> c_int {
        let plain = tested(arguments).status;
        let bracket = run(builtin_test, &[&["["], arguments, &["]"]].concat()).status;
        assert_eq!(plain, bracket, "test and [ judge {arguments:?} alike");
        plain
    }

    /// A directory of the test's own, removed when it ends.
    struct Place {
        directory: atomos_syscall_process::temporary::TemporaryDirectory,
    }

    impl Place {
        fn new() -> Self {
            Self {
                directory: crate::tests::prelude::scratch_directory(),
            }
        }

        /// The path of `name` in the directory.
        fn path(&self, name: &str) -> PathBuf {
            self.directory.path().join(name)
        }

        /// The path of `name` as text, for an argument.
        fn text(&self, name: &str) -> String {
            self.path(name).display().to_string()
        }

        /// A file `name` holding `contents`, with `mode`.
        fn file(&self, name: &str, contents: &str, mode: u32) -> String {
            let path = self.path(name);
            fs::write(&path, contents).expect("a file is written");
            set_mode(&path, mode);
            self.text(name)
        }
    }

    fn set_mode(path: &Path, mode: u32) {
        fs::set_permissions(path, Permissions::from_mode(mode)).expect("a file gets its mode");
    }

    /// `Ok` where `status` is the one an expression that `holds` ends
    /// with, else the `what` it was and the status it had.
    fn agrees(status: c_int, holds: bool, what: &str) -> Result<(), String> {
        (status == c_int::from(!holds))
            .then_some(())
            .ok_or(format!("{what}: status {status}"))
    }

    /// Verifies: REQ-SHELL-81. Technique: partition. Oracle: specification.
    /// The primaries of `doc_src/cmds/test.rst`, "Operators for files and
    /// directories": each kind of file against each question of its kind.
    #[test]
    fn each_file_primary_answers_for_the_kind_of_file_it_asks_about() {
        let place = Place::new();
        let regular = place.file("regular", "contents", 0o644);
        let empty = place.file("empty", "", 0o644);
        let directory = place.text("");
        let missing = place.text("missing");
        let fifo = place.path("fifo");
        mknodat(
            CurrentDirectory,
            &fifo,
            FileType::Fifo,
            Mode::from_bits_truncate(0o644),
            0,
        )
        .expect("a named pipe is made");
        let fifo = fifo.display().to_string();
        let _listener = UnixListener::bind(place.path("socket")).expect("a socket is bound");
        let socket = place.text("socket");
        std::os::unix::fs::symlink(place.path("regular"), place.path("link"))
            .expect("a link is made");
        let link = place.text("link");
        std::os::unix::fs::symlink(place.path("missing"), place.path("dangling"))
            .expect("a dangling link is made");
        let dangling = place.text("dangling");

        let table: &[(&str, &str, c_int)] = &[
            ("-e", &regular, 0),
            ("-e", &directory, 0),
            ("-e", &missing, 1),
            ("-e", &dangling, 1),
            ("-f", &regular, 0),
            ("-f", &directory, 1),
            ("-f", &link, 0),
            ("-d", &directory, 0),
            ("-d", &regular, 1),
            ("-d", &missing, 1),
            ("-c", "/dev/null", 0),
            ("-c", &regular, 1),
            ("-b", "/dev/null", 1),
            ("-b", &regular, 1),
            ("-p", &fifo, 0),
            ("-p", &regular, 1),
            ("-S", &socket, 0),
            ("-S", &regular, 1),
            ("-s", &regular, 0),
            ("-s", &empty, 1),
            ("-s", &missing, 1),
            ("-h", &link, 0),
            ("-h", &dangling, 0),
            ("-h", &regular, 1),
            ("-h", &missing, 1),
            ("-L", &link, 0),
            ("-L", &regular, 1),
        ];
        for &(primary, file, expected) in table {
            assert_eq!(judged(&[primary, file]), expected, "test {primary} {file}");
        }
    }

    /// Verifies: REQ-SHELL-82. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/test.rst`'s -G, -O, -g, -u, -k, -r, -w and -x, and
    /// POSIX's access(2), which grants the superuser reading and writing
    /// whatever the mode.
    #[test]
    fn the_owner_mode_bit_and_permission_primaries_follow_the_file_s_status() {
        let place = Place::new();
        let plain = place.file("plain", "x", 0o644);
        let executable = place.file("executable", "x", 0o755);
        let closed = place.file("closed", "x", 0o000);
        let set_user = place.file("set-user", "x", 0o4755);
        let set_group = place.file("set-group", "x", 0o2755);
        let sticky = place.path("sticky");
        fs::create_dir(&sticky).expect("a directory is made");
        set_mode(&sticky, 0o1777);
        let sticky = sticky.display().to_string();
        let missing = place.text("missing");
        let root = geteuid().is_root();
        let root_owns_slash = fs::metadata("/").map(|status| status.uid()).ok() == Some(0);
        let not_ours = c_int::from(!(root && root_owns_slash));

        let table: &[(&str, &str, c_int)] = &[
            ("-O", &plain, 0),
            ("-O", &missing, 1),
            ("-O", "/", not_ours),
            ("-G", &plain, 0),
            ("-G", &missing, 1),
            ("-u", &set_user, 0),
            ("-u", &plain, 1),
            ("-g", &set_group, 0),
            ("-g", &plain, 1),
            ("-k", &sticky, 0),
            ("-k", &plain, 1),
            ("-r", &plain, 0),
            ("-r", &closed, c_int::from(!root)),
            ("-r", &missing, 1),
            ("-w", &plain, 0),
            ("-w", &closed, c_int::from(!root)),
            ("-x", &executable, 0),
            ("-x", &plain, 1),
            ("-x", &missing, 1),
            ("-x", &sticky, 0),
        ];
        for &(primary, file, expected) in table {
            assert_eq!(judged(&[primary, file]), expected, "test {primary} {file}");
        }
    }

    /// Verifies: REQ-SHELL-83. Technique: partition. Oracle: observation.
    /// `doc_src/cmds/test.rst`'s -t: a pseudo-terminal's descriptor is one,
    /// what is no whole number of a descriptor is none, and the builtin's
    /// own output is one as the system answers for it.
    #[test]
    fn minus_t_is_true_of_a_terminal_s_descriptor_alone() {
        let (_terminal, side) = pseudo_terminal();
        let follower = side.as_raw_fd().to_string();
        assert_eq!(judged(&["-t", &follower]), 0);

        let file = File::open("/dev/null").expect("/dev/null is opened");
        assert_eq!(judged(&["-t", &file.as_raw_fd().to_string()]), 1);
        assert_eq!(judged(&["-t", "1.5"]), 1, "a fraction names no descriptor");
        assert_eq!(judged(&["-t", "4294967296"]), 1, "beyond any descriptor");
        assert_eq!(judged(&["-t", "-1"]), 1);
        assert_eq!(
            judged(&["-t", "0"]),
            1,
            "the builtin reads no standard input"
        );
        // The oracle: the system's own answer for the test process's
        // standard output and error, which the builtin is given.
        let output = c_int::from(!isatty(libc::STDOUT_FILENO));
        let error = c_int::from(!isatty(libc::STDERR_FILENO));
        assert_eq!(judged(&["-t", "1"]), output);
        assert_eq!(judged(&["-t", "2"]), error);

        let refused = tested(&["-t", "tty"]);
        assert_eq!(refused.status, 2);
        assert_eq!(refused.error, "Argument is not a number: 'tty'\n");
    }

    /// Verifies: REQ-SHELL-83. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/test.rst`'s -t 0: the standard input the builtin is
    /// given is a terminal when it is led from a pseudo-terminal, and none
    /// when it is led from a file.
    #[test]
    fn minus_t_0_asks_the_standard_input_the_builtin_is_given() {
        let (terminal, _side) = pseudo_terminal();
        let outcome = ran(&format!(
            "test -t 0 < {}; echo $status; test -t 0 < /dev/null; echo $status",
            terminal.path().display()
        ));
        assert_eq!(outcome.output, "0\n1\n", "{}", outcome.errors);
    }

    /// Verifies: REQ-SHELL-84. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/test.rst`, "Operators for text strings".
    #[test]
    fn the_string_primaries_compare_and_measure_text() {
        let table: &[(&[&str], c_int)] = &[
            (&["abc", "=", "abc"], 0),
            (&["abc", "=", "def"], 1),
            (&["abc", "!=", "def"], 0),
            (&["abc", "!=", "abc"], 1),
            (&["", "=", ""], 0),
            (&["-S", "=", "-S"], 0),
            (&["-n", "text"], 0),
            (&["-n", ""], 1),
            (&["-z", ""], 0),
            (&["-z", "text"], 1),
        ];
        for &(arguments, expected) in table {
            assert_eq!(judged(arguments), expected, "test {arguments:?}");
        }
    }

    /// Verifies: REQ-SHELL-85. Technique: partition, boundary. Oracle: specification.
    /// `doc_src/cmds/test.rst`, "Operators to compare and examine numbers",
    /// and fish's tests/checks/test.fish for the messages; the integers
    /// beyond a double's precision from fish's own test of the builtin.
    #[test]
    fn numbers_compare_as_integers_or_floating_point_numbers() {
        let table: &[(&[&str], c_int)] = &[
            (&["5", "-ne", "6"], 0),
            (&["5", "-eq", "5"], 0),
            (&["0", "-eq", "0"], 0),
            (&["-1", "-eq", "-1"], 0),
            (&["1", "-ne", "-1"], 0),
            (&["-1", "-ne", "-1"], 1),
            (&[" 2 ", "-ne", "2"], 1),
            (&[" 2", "-eq", "2"], 0),
            (&["2 ", "-eq", "2"], 0),
            (&[" 2 ", "-eq", "2"], 0),
            (&["5", "-le", "10"], 0),
            (&["10", "-le", "10"], 0),
            (&["20", "-le", "10"], 1),
            (&["-1", "-le", "0"], 0),
            (&["0", "-le", "-1"], 1),
            (&["15", "-ge", "10"], 0),
            (&["10", "-ge", "15"], 1),
            (&["15", "-gt", "10"], 0),
            (&["10", "-gt", "10"], 1),
            (&["10", "-lt", "15"], 0),
            (&["15", "-lt", "15"], 1),
            (&["1.5", "-gt", "1"], 0),
            (&["1.5", "-lt", "2"], 0),
            (&["-1e-20", "-lt", "0"], 0),
            (&["0", "-gt", "-1e-20"], 0),
            (&["-1e-20", "-ge", "0"], 1),
            (&["-1.5", "-lt", "-1"], 0),
            (&["2.0", "-eq", "2"], 0),
            (&[" 1.25 ", "-eq", "1.25"], 0),
            (&["1e3", "-eq", "1000"], 0),
            (&["4611686018427387904", "-eq", "4611686018427387904"], 0),
            (
                &["4611686018427387904.0", "-eq", "4611686018427387904.0"],
                0,
            ),
            (
                &[
                    "4611686018427387904.00000000000000001",
                    "-eq",
                    "4611686018427387904.0",
                ],
                0,
            ),
            (&["4611686018427387904", "-eq", "4611686018427387905"], 1),
            (&["-4611686018427387904", "-ne", "4611686018427387904"], 0),
            (&["-4611686018427387904", "-le", "4611686018427387904"], 0),
            (&["-4611686018427387904", "-ge", "4611686018427387904"], 1),
            (&["4611686018427387904", "-gt", "4611686018427387904"], 1),
            (&["4611686018427387904", "-ge", "4611686018427387904"], 0),
        ];
        for &(arguments, expected) in table {
            assert_eq!(judged(arguments), expected, "test {arguments:?}");
        }
    }

    /// Verifies: REQ-SHELL-85. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/test.rst`: "Numerical comparisons will fail if one of
    /// the operands is not a number"; the messages are fish's
    /// tests/checks/test.fish's, the status 2 the builtin's error.
    #[test]
    fn what_is_no_number_is_refused_with_its_reason() {
        let table: &[(&[&str], &str)] = &[
            (&["foo", "-eq", "5"], "Argument is not a number: 'foo'"),
            (
                &["5,2", "-eq", "5"],
                "Integer 5 in '5,2' followed by non-digit",
            ),
            (
                &[" 2x", "-eq", "2"],
                "Integer 2 in ' 2x' followed by non-digit",
            ),
            (&["inf", "-gt", "0"], "Number is infinite"),
            (&["5", "-eq", "nan"], "Not a number"),
            (&["", "-eq", "0"], "Invalid number: "),
            (&["  ", "-ne", "0"], "Invalid number:   "),
            (
                &["99999999999999999999999999", "-ge", "1"],
                "Result too large: 99999999999999999999999999",
            ),
            (
                &["1", "-eq", "-99999999999999999999999999.9"],
                "Result too large: -99999999999999999999999999.9",
            ),
        ];
        for &(arguments, message) in table {
            let answer = tested(arguments);
            assert_eq!(answer.status, 2, "test {arguments:?}");
            assert_eq!(answer.error, format!("{message}\n"), "test {arguments:?}");
            assert_eq!(judged(arguments), 2);
        }
        assert_eq!(judged(&["-z", "nan"]), 1, "nan is fine as a string");
    }

    /// Verifies: REQ-SHELL-85. Technique: property. Oracle: invariant.
    /// Each comparison of two integers agrees with their order
    /// (`doc_src/cmds/test.rst`), over the whole range of 64 bits.
    #[test]
    fn integer_comparisons_agree_with_the_order_of_the_integers() {
        let operators = ["-eq", "-ne", "-gt", "-ge", "-lt", "-le"];
        property(
            "integer_comparisons_agree_with_the_order_of_the_integers",
            |random| {
                let left: i64 = random.random();
                let right: i64 = if random.random_bool(0.25) {
                    left
                } else {
                    random.random()
                };
                (
                    left,
                    operators[random.random_range(0..operators.len())],
                    right,
                )
            },
            |&(left, operator, right)| {
                let holds = match operator {
                    "-eq" => left == right,
                    "-ne" => left != right,
                    "-gt" => left > right,
                    "-ge" => left >= right,
                    "-lt" => left < right,
                    _ => left <= right,
                };
                let status = tested(&[&left.to_string(), operator, &right.to_string()]).status;
                agrees(status, holds, operator)
            },
        );
    }

    /// Verifies: REQ-SHELL-85. Technique: property. Oracle: invariant.
    /// Comparisons of floating point numbers agree with their order
    /// (`doc_src/cmds/test.rst`: "Both integers and floating point numbers
    /// are supported").
    #[test]
    fn floating_point_comparisons_agree_with_the_order_of_the_numbers() {
        property(
            "floating_point_comparisons_agree_with_the_order_of_the_numbers",
            |random| {
                let left: f64 = random.random_range(-1.0e6..1.0e6);
                let right = if random.random_bool(0.25) {
                    left.floor()
                } else {
                    random.random_range(-1.0e6..1.0e6)
                };
                (left, right)
            },
            |&(left, right)| {
                let expected = [
                    ("-lt", left < right),
                    (
                        "-eq",
                        left.partial_cmp(&right)
                            .is_some_and(std::cmp::Ordering::is_eq),
                    ),
                    ("-gt", left > right),
                ];
                for (operator, holds) in expected {
                    let status =
                        tested(&[&format!("{left}"), operator, &format!("{right}")]).status;
                    agrees(status, holds, operator)?;
                }
                Ok(())
            },
        );
    }

    /// Verifies: REQ-SHELL-87. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/test.rst`, "Operators to compare files and
    /// directories", with fish's tests/checks/test.fish's files that do
    /// not exist. `-ef` is shown of one name, of a symbolic link to it and
    /// of two different files. Not covered here: the hard-link case of
    /// `-ef` waits for `atomos_testkit::links::hard`; carried by 03-aoshu1,
    /// which moves the Shell's tests onto the kit after 03-aoshtestkit.
    #[test]
    fn files_compare_by_their_modification_and_their_identity() {
        let place = Place::new();
        let times = [
            ("epoch", 0),
            ("older", 641_000_000),
            ("newest", 2_146_000_000),
        ];
        for (name, seconds) in times {
            place.file(name, name, 0o644);
            File::options()
                .write(true)
                .open(place.path(name))
                .and_then(|file| {
                    file.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(seconds))
                })
                .expect("a file's time is set");
        }
        let (epoch, older, newest) = (
            place.text("epoch"),
            place.text("older"),
            place.text("newest"),
        );
        let missing = place.text("missing");
        std::os::unix::fs::symlink(place.path("epoch"), place.path("soft"))
            .expect("a link is made");
        let soft = place.text("soft");

        let table: &[(&str, &str, &str, c_int)] = &[
            (&newest, "-nt", &older, 0),
            (&older, "-nt", &newest, 1),
            (&epoch, "-nt", &newest, 1),
            (&epoch, "-nt", &missing, 0),
            (&missing, "-nt", &epoch, 1),
            (&older, "-ot", &newest, 0),
            (&newest, "-ot", &older, 1),
            (&missing, "-ot", &epoch, 0),
            (&epoch, "-ot", &missing, 1),
            (&missing, "-ot", &missing, 1),
            (&epoch, "-ef", &soft, 0),
            (&epoch, "-ef", &epoch, 0),
            (&epoch, "-ef", &older, 1),
        ];
        for &(left, operator, right, expected) in table {
            assert_eq!(
                judged(&[left, operator, right]),
                expected,
                "test {left} {operator} {right}"
            );
        }
    }

    /// Verifies: REQ-SHELL-88. Technique: decision-table. Oracle: specification.
    /// `doc_src/cmds/test.rst`, "Operators to combine expressions": -a, -o,
    /// ! and parentheses; AND binds tighter than OR, as POSIX has it.
    #[test]
    fn expressions_combine_with_and_binding_tighter_than_or() {
        let table: &[(&[&str], c_int)] = &[
            (&["!", "15", "-ge", "10"], 1),
            (&["!", "!", "15", "-ge", "10"], 0),
            (&["!", "!", "!", "A"], 1),
            (&["!", "-n", "x"], 1),
            (&["(", "-d", "/", ")", "-o", "(", "!", "-d", "/", ")"], 0),
            (&["(", "-n", "x", ")"], 0),
            (&["(", "-z", "x", ")"], 1),
            (&["0", "-ne", "1", "-a", "0", "-eq", "0"], 0),
            (&["0", "-ne", "1", "-a", "-n", "5"], 0),
            (&["-n", "5", "-a", "10", "-gt", "5"], 0),
            (&["-n", "3", "-a", "-n", "5"], 0),
            (&["-n", "3", "-a", "-z", "5"], 1),
            (&["-z", "3", "-o", "-n", "5"], 0),
            (&["-z", "3", "-o", "-z", "5"], 1),
            (
                &["0", "=", "0", "-o", "0", "=", "1", "-a", "0", "=", "2"],
                0,
            ),
            (&["-n", "5", "-o", "0", "=", "1", "-a", "0", "=", "2"], 0),
            (
                &[
                    "(", "0", "=", "0", "-o", "0", "=", "1", ")", "-a", "0", "=", "2",
                ],
                1,
            ),
            (
                &[
                    "0", "=", "0", "-o", "(", "0", "=", "1", "-a", "0", "=", "2", ")",
                ],
                0,
            ),
            (&["-z", "x", "-o", "-z", "y", "-o", "-n", "z"], 0),
            (&["-z", "x", "-a", "-n", "y", "-o", "-z", "z"], 1),
            (&["-d", "/bin", "-a", "5", "-eq", "3"], 1),
            (&["-d", "/", "-o", "5", "-eq", "3"], 0),
            (&["-d", "/", "-a", "!", "5", "-eq", "3"], 0),
            (&["foo", "-a", "bar"], 0),
            (&["foo", "-o", ""], 0),
            (&["", "-a", "bar"], 1),
        ];
        for &(arguments, expected) in table {
            assert_eq!(judged(arguments), expected, "test {arguments:?}");
        }
    }

    /// Verifies: REQ-SHELL-88. Technique: partition. Oracle: specification.
    /// A number refused in the first of combined expressions is said once
    /// (`doc_src/cmds/test.rst`: the operand's failure; fish 4.10.0 judged
    /// the first expression twice and said it twice).
    #[test]
    fn a_refusal_in_a_combined_expression_is_said_once() {
        let answer = tested(&["x", "-eq", "1", "-o", "1", "=", "1"]);
        assert_eq!(answer.status, 2);
        assert_eq!(answer.error, "Argument is not a number: 'x'\n");
    }

    /// Verifies: REQ-SHELL-88. Technique: property. Oracle: invariant.
    /// `!` inverts what the expression after it is
    /// (`doc_src/cmds/test.rst`: "Returns true if EXPRESSION is false, and
    /// false if EXPRESSION is true").
    #[test]
    fn the_bang_inverts_every_expression_it_precedes() {
        let words = ["", "a", "b"];
        property(
            "the_bang_inverts_every_expression_it_precedes",
            |random| {
                let pick = |random: &mut rand::rngs::SmallRng| words[random.random_range(0..3)];
                let left = pick(random);
                let right = pick(random);
                let operator = ["=", "!="][random.random_range(0..2)];
                let unary = ["-n", "-z"][random.random_range(0..2)];
                (left, operator, right, unary)
            },
            |&(left, operator, right, unary)| {
                for expression in [vec![left, operator, right], vec![unary, left]] {
                    let plain = tested(&expression).status;
                    let negated = tested(&[&["!"], expression.as_slice()].concat()).status;
                    agrees(negated, plain == 1, &format!("! {expression:?}"))?;
                }
                Ok(())
            },
        );
    }

    /// Verifies: REQ-SHELL-89. Technique: decision-table. Oracle: specification.
    /// `doc_src/cmds/test.rst`'s warning on the zero- and one-argument forms,
    /// with and without the test-require-arg feature, and fish's
    /// tests/checks/test.fish for the feature's answers and messages.
    #[test]
    fn the_short_forms_follow_posix_or_the_test_require_arg_feature() {
        assert_eq!(judged(&[]), 2, "POSIX: no argument is false");
        assert_eq!(
            judged(&["foo"]),
            0,
            "POSIX: one argument is true if not empty"
        );
        assert_eq!(judged(&[""]), 1);
        assert_eq!(judged(&["-n"]), 0);
        assert_eq!(judged(&["-d"]), 0);
        assert_eq!(judged(&["-z"]), 0);
        assert_eq!(tested(&["foo"]).error, "");

        with_overridden_feature(FeatureFlag::TestRequireArg, true, || {
            assert_eq!(judged(&["-n"]), 1);
            assert_eq!(judged(&["-z"]), 0);
            let none = tested(&[]);
            assert_eq!(none.status, 2);
            assert_eq!(
                none.error,
                "test: Expected at least one argument\n(Type '__fish_print_help test' for related documentation)\n"
            );
            let directory = tested(&["-d"]);
            assert_eq!(directory.status, 1);
            assert!(
                directory
                    .error
                    .starts_with("test: Missing argument at index 2\n-d\n   ^\n")
            );
            let word = tested(&["foo"]);
            assert_eq!(word.status, 1);
            assert!(
                word.error
                    .starts_with("test: Missing argument at index 2\nfoo\n    ^\n")
            );
            let combined = tested(&["-z", "", "-a", "foo"]);
            assert_eq!(combined.status, 1);
            assert!(
                combined
                    .error
                    .starts_with("test: Missing argument at index 5\n-z  -a foo\n           ^\n"),
                "{}",
                combined.error
            );
            let string = tested(&["foo", "-a", "bar"]);
            assert_eq!(string.status, 1);
        });

        let category = &crate::flog::categories::deprecated_test.enabled;
        let before = category.swap(true, Ordering::Relaxed);
        let none = tested(&[]);
        let one = tested(&["foo"]);
        let empty_test = tested(&["-z"]);
        category.store(before, Ordering::Relaxed);
        assert_eq!(
            none.error,
            "test: called with no arguments. This will be an error in future.\n"
        );
        assert_eq!(
            one.error,
            "test: called with one argument. This will return false in future.\n"
        );
        assert_eq!(empty_test.error, "", "-z alone is no warning");
    }

    /// Verifies: REQ-SHELL-89. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/test.rst`: the second form is "a matching pair of square
    /// brackets"; fish's tests/checks/test.fish for the message.
    #[test]
    fn a_bracket_without_its_closing_bracket_is_refused() {
        let unclosed = run(builtin_test, &["[", "-z"]);
        assert_eq!(unclosed.status, 2);
        assert_eq!(
            unclosed.error,
            "[: the last argument must be ']'\n(Type '__fish_print_help [' for related documentation)\n"
        );
        assert_eq!(run(builtin_test, &["["]).status, 2);
        assert_eq!(run(builtin_test, &["[", "foo"]).status, 2);
        assert_eq!(run(builtin_test, &["[", "foo", "]"]).status, 0);
        assert_eq!(run(builtin_test, &["[", "foo", "]", "bar"]).status, 2);
        assert_eq!(run(builtin_test, &[]).status, 2, "no name, no command");
    }

    /// Verifies: REQ-SHELL-90. Technique: syntax. Oracle: specification.
    /// The messages and carets of fish's tests/checks/test.fish, and one
    /// for each other refusal of the grammar of `doc_src/cmds/test.rst`.
    #[test]
    fn a_malformed_expression_is_refused_with_a_caret_under_its_place() {
        // Each case: the arguments, the first reason, and the text the
        // caret stands after (its column that text's width plus one).
        let table: &[(&[&str], &str, &str)] = &[
            (&["1", "="], "Missing argument at index 3", "1 ="),
            (&["!", "!"], "Missing argument at index 3", "! !"),
            (
                &["1", "=", "2", "and", "echo", "true", "or", "echo", "false"],
                "Expected a combining operator like '-a' at index 4",
                "1 = 2",
            ),
            (
                &["-x", "/usr/bin/go", "/usr/local/bin/go"],
                "unexpected argument at index 3: '/usr/local/bin/go'",
                "-x /usr/bin/go",
            ),
            (&["foo", "bar"], "Missing argument at index 3", "foo bar"),
            (
                &["foo", "bar", "baz"],
                "unexpected argument at index 2: 'bar'",
                "foo",
            ),
            (
                &["1", "=", "1", "-a", "=", "1"],
                "Missing argument at index 7",
                "1 = 1 -a = 1",
            ),
            (
                &["(", "-n", "x", "y", "z"],
                "Expected a combining operator like '-a' at index 4",
                "( -n x",
            ),
            (
                &["(", "-n", "x", "-a", "-z", "y"],
                "Missing close paren at index 7",
                "( -n x -a -z y",
            ),
            (
                &["-a", "x", "y", "z", "w"],
                "Unexpected argument type at index 1",
                "",
            ),
            (
                &["-n", "x", "-a", "("],
                "Missing argument at index 5",
                "-n x -a (",
            ),
            (
                &["-n", "x", "-a"],
                "unexpected argument at index 3: '-a'",
                "-n x",
            ),
        ];
        for &(arguments, reason, before) in table {
            let answer = tested(arguments);
            assert_eq!(answer.status, 1, "{arguments:?}");
            let caret = " ".repeat(before.len() + 1);
            let said = format!("test: {reason}\n{}\n{caret}^\n", arguments.join(" "));
            assert!(
                answer.error.starts_with(&said),
                "test {arguments:?} said {:?}, not {said:?}",
                answer.error
            );
        }
    }
}
