// SPDX-License-Identifier: Apache-2.0

//! Follows `minijinja`: `minijinja/src/compiler/parser.rs`; changed: every
//! node made through `ast::Spanned::new`, which bounds the tree's depth as it
//! is made, before anything walks it, a chain of `if` expressions read
//! without recursion, and methods where it had macros.
//!
//! The parser: tokens to the syntax tree of `ast`, by recursive descent, one
//! function a level of precedence.
//!
//! What a template can nest is bounded here, before anything else walks it,
//! by two bounds, each refused past with a syntax error at the place it was
//! passed rather than a stack that overflows. The parser's own recursion --
//! a frame or more for each bracket, call, sign, `not` and statement it is
//! inside -- stops at [`MAX_RECURSION`]; the tree it makes, statements and
//! expressions alike, at [`ast::MAX_DEPTH`] levels, which every node is held
//! to where it is made ([`ast::Spanned::new`]). A chain -- of operators,
//! filters, tests, lookups, `if` expressions, or of filters in a block's
//! head, or of attributes in what `set` sets -- is read in a loop, the
//! parser's stack flat however long it is, and is as deep in the tree as it
//! is long; a chain of `elif` nests nothing, its branches a list. A call
//! takes at most 2,000 arguments.
//!
//! Each node of operators, lists or tables is handed to the [`Folder`] as it
//! is built, so that what is made of constants alone is worked out once.

use std::borrow::Cow;
use std::fmt;
use std::mem;

use crate::compiler::ast::{self, Folder, Nested, Spanned};
use crate::compiler::lexer::Lexer;
use crate::compiler::tokens::{Span, Token};
use crate::error::{Error, ErrorKind, defect};
use crate::value::Value;

/// How deep the parser may recurse: each bracket, list, table, call, sign,
/// `not` and statement it is inside is one level -- a bracket two, the
/// bracket and the expression in it -- and some fifteen frames of its, one a
/// level of precedence. At the bound the parser needs at most 352 KiB of a
/// release build's stack, the deepest of every construct and every mix of
/// them -- 148 calls nested -- and of the fuzz targets' 512 KiB their
/// replay build 368 KiB and AFL's 460 (measurement 0546); on 2 MiB, a
/// thread's of Rust's, it runs out past 880. Upstream's bound; Jinja2 3.1.6, on Python's default
/// recursion limit, goes less deep -- 69 brackets or calls nested, 244 `if`
/// blocks (measurement 0546).
const MAX_RECURSION: usize = 150;

/// What the parser holds a template to: how deep it may recurse, and how
/// deep a node of the tree it makes may be.
#[derive(Clone, Copy)]
pub(crate) struct Bounds {
    /// How deep the parser may recurse.
    pub(crate) recursion: usize,
    /// How deep a node of the tree may be.
    pub(crate) depth: usize,
}

impl Bounds {
    /// The bounds every template is read within: [`MAX_RECURSION`] and
    /// [`ast::MAX_DEPTH`].
    pub(crate) const TEMPLATE: Bounds = Bounds {
        recursion: MAX_RECURSION,
        depth: ast::MAX_DEPTH,
    };
}

/// The most arguments a call takes, which an instruction's count holds.
const MAX_CALL_ARGS: usize = 2000;
const RESERVED_NAMES: [&str; 8] = [
    "true", "True", "false", "False", "none", "None", "loop", "self",
];

fn unexpected<D: fmt::Display>(unexpected: D, expected: &str) -> Error {
    Error::new(
        ErrorKind::SyntaxError,
        format!("unexpected {unexpected}, expected {expected}"),
    )
}

fn unexpected_eof(expected: &str) -> Error {
    unexpected("end of input", expected)
}

fn make_const(value: Value, span: Span) -> ast::Expr<'static> {
    ast::Expr::Const(Spanned::leaf(ast::Const { value }, span))
}

fn syntax_error(message: impl Into<Cow<'static, str>>) -> Error {
    Error::new(ErrorKind::SyntaxError, message)
}

enum SetParseResult<'a> {
    Set(ast::Set<'a>),
    SetBlock(ast::SetBlock<'a>),
}

struct TokenStream<'a> {
    lexer: Lexer<'a>,
    current: Result<Option<(Token<'a>, Span)>, Error>,
    last_span: Span,
}

impl<'a> TokenStream<'a> {
    /// Tokenize a template
    pub(crate) fn new(source: &'a str, filename: &'a str) -> TokenStream<'a> {
        let mut lexer = Lexer::new(source, filename);
        let current = lexer.next_token();
        TokenStream {
            lexer,
            current,
            last_span: Span::default(),
        }
    }

    /// Advance the stream.
    #[inline]
    pub(crate) fn next(&mut self) -> Result<Option<(Token<'a>, Span)>, Error> {
        let rv = mem::replace(&mut self.current, self.lexer.next_token());
        match rv {
            Ok(Some((token, span))) => {
                self.last_span = span;
                Ok(Some((token, span)))
            }
            Ok(None) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Look at the current token
    #[inline]
    pub(crate) fn current(&mut self) -> Result<Option<(&Token<'a>, Span)>, Error> {
        // An error is handed over once, and the stream ends after it.
        if self.current.is_err() {
            return mem::replace(&mut self.current, Ok(None)).map(|_| None);
        }
        match &self.current {
            Ok(Some((token, span))) => Ok(Some((token, *span))),
            _ => Ok(None),
        }
    }

    /// Expands the span
    #[inline]
    pub(crate) fn expand_span(&self, mut span: Span) -> Span {
        span.end_line = self.last_span.end_line;
        span.end_col = self.last_span.end_col;
        span.end_offset = self.last_span.end_offset;
        span
    }

    /// Returns the current span.
    #[inline]
    pub(crate) fn current_span(&self) -> Span {
        match self.current {
            Ok(Some((_, span))) => span,
            _ => self.last_span,
        }
    }

    /// Returns the last seen span.
    #[inline]
    pub(crate) fn last_span(&self) -> Span {
        self.last_span
    }
}

struct Parser<'a> {
    stream: TokenStream<'a>,
    /// How deep the parser is in its recursion.
    depth: usize,
    /// What it holds the template to.
    bounds: Bounds,
    /// How often the name `loop` has been read: a loop whose body leaves it
    /// unchanged never names its `loop`, and is spared keeping one.
    loop_named: usize,
    /// How many of those reads asked `loop` at once for something other
    /// than `previtem` and `nextitem`: a loop whose every read is one of
    /// these is spared looking an item ahead each turn. Anything else done
    /// with `loop` -- handing it on, asking it by subscript -- might reach
    /// those two, and counts as reaching them.
    loop_asked_plainly: usize,
    /// The folding of the template's constants, as each node is built.
    folder: Folder,
}

impl<'a> Parser<'a> {
    /// A parser at the start of the template `source`, which it holds to
    /// `bounds`.
    pub(crate) fn new(source: &'a str, filename: &'a str, bounds: Bounds) -> Parser<'a> {
        Parser {
            stream: TokenStream::new(source, filename),
            depth: 0,
            bounds,
            loop_named: 0,
            loop_asked_plainly: 0,
            folder: Folder::new(),
        }
    }

    /// The whole template, read to its end: its statements as the children
    /// of one template node.
    pub(crate) fn read(&mut self) -> Result<ast::Stmt<'a>, Error> {
        let span = self.stream.last_span();
        self.subparse(&|_| false)
            .and_then(|children| {
                self.node(ast::Template { children }, self.stream.expand_span(span))
                    .map(ast::Stmt::Template)
            })
            .map_err(|error| self.attach_location_to_error(error))
    }

    /// `node`, read at `span`, made a node of the tree: refused where it is
    /// deeper than the tree may be, at the place of the leaf its deepest
    /// path ends in ([`ast::Spanned::new`]).
    fn node<T: Nested>(&self, node: T, span: Span) -> Result<Spanned<T>, Error> {
        Spanned::new(node, span, self.bounds.depth).map_err(|at| {
            let mut error = syntax_error(format!(
                "the template nests more than {} levels deep, its statements and expressions \
                 together",
                self.bounds.depth
            ));
            error.set_filename_and_span(self.filename(), at);
            error
        })
    }

    /// Returns the current filename.
    pub(crate) fn filename(&self) -> &str {
        self.stream.lexer.filename()
    }

    /// An `if` expression, or what it would test: `a if b else c`, where
    /// the `else` holds another such expression and the whole may be tested
    /// again -- `a if b if c` tests `a if b` again. An `else` ends the chain
    /// it is in, its expression taking every `if` after it, as Jinja2 reads
    /// it; so a chain of `else`s is read in a loop, each `if` that waits for
    /// what its `else` holds kept in a list, and made a node once that is
    /// read, the innermost first: the parser's stack stays flat however many
    /// there are, and the tree they make is as deep as they are many.
    fn parse_if_else(&mut self) -> Result<ast::Expr<'a>, Error> {
        // What each `if` whose `else` is being read is made of: what it
        // gives where its test holds, its test, and where it began.
        let mut waiting = Vec::new();
        let mut expr = loop {
            let mut span = self.stream.last_span();
            let mut expr = self.parse_or()?;
            let mut otherwise_follows = None;
            while self.skip(|token| matches!(token, Token::Ident("if")))? {
                let test = self.parse_or()?;
                if self.skip(|token| matches!(token, Token::Ident("else")))? {
                    otherwise_follows = Some((test, span));
                    break;
                }
                let node = ast::IfElse {
                    test,
                    then: expr,
                    otherwise: None,
                };
                expr = ast::Expr::IfElse(self.node(node, self.stream.expand_span(span))?);
                span = self.stream.last_span();
            }
            match otherwise_follows {
                Some((test, span)) => waiting.push((expr, test, span)),
                None => break expr,
            }
        };
        while let Some((then, test, span)) = waiting.pop() {
            let node = ast::IfElse {
                test,
                then,
                otherwise: Some(expr),
            };
            expr = ast::Expr::IfElse(self.node(node, self.stream.expand_span(span))?);
        }
        Ok(expr)
    }

    /// A chain of one level's binary operators, left to right: `next`'s
    /// expression, then each operator `operator` names followed by `next`'s
    /// expression again. Each operator is a node a level deeper than the
    /// chain before it, held to the tree's bound where it is made
    /// ([`node`](Self::node)).
    #[inline]
    fn binary_chain(
        &mut self,
        next: impl Fn(&mut Self) -> Result<ast::Expr<'a>, Error>,
        operator: impl Fn(&Token<'a>) -> Option<ast::BinOpKind>,
    ) -> Result<ast::Expr<'a>, Error> {
        let span = self.stream.current_span();
        let mut left = next(self)?;
        while let Some(op) = self.peek()?.and_then(&operator) {
            self.stream.next()?;
            let right = next(self)?;
            let node = self.node(
                ast::BinOp { op, left, right },
                self.stream.expand_span(span),
            )?;
            left = self.folder.fold(node);
        }
        Ok(left)
    }

    fn parse_or(&mut self) -> Result<ast::Expr<'a>, Error> {
        self.binary_chain(Self::parse_and, |token| {
            matches!(token, Token::Ident("or")).then_some(ast::BinOpKind::ScOr)
        })
    }

    fn parse_and(&mut self) -> Result<ast::Expr<'a>, Error> {
        self.binary_chain(Self::parse_not, |token| {
            matches!(token, Token::Ident("and")).then_some(ast::BinOpKind::ScAnd)
        })
    }

    /// `not` and what it negates, itself a `not` or a comparison.
    fn parse_not(&mut self) -> Result<ast::Expr<'a>, Error> {
        let span = self.stream.current_span();
        if !matches!(self.peek()?, Some(Token::Ident("not"))) {
            return self.parse_compare();
        }
        self.stream.next()?;
        let expr = self.nested(Self::parse_not)?;
        let node = self.node(
            ast::UnaryOp {
                op: ast::UnaryOpKind::Not,
                expr,
            },
            self.stream.expand_span(span),
        )?;
        Ok(self.folder.fold(node))
    }

    fn parse_compare(&mut self) -> Result<ast::Expr<'a>, Error> {
        let span = self.stream.last_span();
        let expr = self.parse_math1()?;
        let mut ops = Vec::new();
        loop {
            let op = match self.stream.current()? {
                Some((Token::Eq, _)) => ast::CompareOpKind::Eq,
                Some((Token::Ne, _)) => ast::CompareOpKind::Ne,
                Some((Token::Lt, _)) => ast::CompareOpKind::Lt,
                Some((Token::Lte, _)) => ast::CompareOpKind::Lte,
                Some((Token::Gt, _)) => ast::CompareOpKind::Gt,
                Some((Token::Gte, _)) => ast::CompareOpKind::Gte,
                Some((Token::Ident("in"), _)) => ast::CompareOpKind::In,
                Some((Token::Ident("not"), _)) => {
                    self.stream.next()?;
                    self.expect(|token| matches!(token, Token::Ident("in")), "in")?;
                    ast::CompareOpKind::NotIn
                }
                _ => break,
            };
            if !matches!(op, ast::CompareOpKind::NotIn) {
                self.stream.next()?;
            }
            ops.push(ast::CompareOp {
                op,
                expr: self.parse_math1()?,
            });
        }

        if ops.len() > 1 {
            let node = self.node(ast::Compare { expr, ops }, self.stream.expand_span(span))?;
            return Ok(self.folder.fold(node));
        }
        // A single comparison is a binary operation.
        let Some(op) = ops.pop() else {
            return Ok(expr);
        };
        let (binop, negated) = match op.op {
            ast::CompareOpKind::Eq => (ast::BinOpKind::Eq, false),
            ast::CompareOpKind::Ne => (ast::BinOpKind::Ne, false),
            ast::CompareOpKind::Lt => (ast::BinOpKind::Lt, false),
            ast::CompareOpKind::Lte => (ast::BinOpKind::Lte, false),
            ast::CompareOpKind::Gt => (ast::BinOpKind::Gt, false),
            ast::CompareOpKind::Gte => (ast::BinOpKind::Gte, false),
            ast::CompareOpKind::In => (ast::BinOpKind::In, false),
            ast::CompareOpKind::NotIn => (ast::BinOpKind::In, true),
        };
        let node = self.node(
            ast::BinOp {
                op: binop,
                left: expr,
                right: op.expr,
            },
            self.stream.expand_span(span),
        )?;
        let expr = self.folder.fold(node);
        if !negated {
            return Ok(expr);
        }
        let node = self.node(
            ast::UnaryOp {
                op: ast::UnaryOpKind::Not,
                expr,
            },
            self.stream.expand_span(span),
        )?;
        Ok(self.folder.fold(node))
    }

    fn parse_math1(&mut self) -> Result<ast::Expr<'a>, Error> {
        self.binary_chain(Self::parse_concat, |token| match token {
            Token::Plus => Some(ast::BinOpKind::Add),
            Token::Minus => Some(ast::BinOpKind::Sub),
            _ => None,
        })
    }

    fn parse_concat(&mut self) -> Result<ast::Expr<'a>, Error> {
        self.binary_chain(Self::parse_math2, |token| {
            matches!(token, Token::Tilde).then_some(ast::BinOpKind::Concat)
        })
    }

    fn parse_math2(&mut self) -> Result<ast::Expr<'a>, Error> {
        self.binary_chain(Self::parse_pow, |token| match token {
            Token::Mul => Some(ast::BinOpKind::Mul),
            Token::Div => Some(ast::BinOpKind::Div),
            Token::FloorDiv => Some(ast::BinOpKind::FloorDiv),
            Token::Mod => Some(ast::BinOpKind::Rem),
            _ => None,
        })
    }

    fn parse_pow(&mut self) -> Result<ast::Expr<'a>, Error> {
        self.binary_chain(Self::parse_unary, |token| {
            matches!(token, Token::Pow).then_some(ast::BinOpKind::Pow)
        })
    }

    /// A sign and what it applies to, as Jinja2's `parse_unary` reads it:
    /// the sign binds looser than a lookup, a call or a subscript -- `-x.y`
    /// is `-(x.y)` -- and tighter than a filter, a test or any operator --
    /// `-x|abs` is `(-x)|abs`, `-2 ** 2` is `(-2) ** 2`.
    fn parse_unary_only(&mut self) -> Result<ast::Expr<'a>, Error> {
        let span = self.stream.current_span();
        let op = match self.stream.current()? {
            Some((Token::Minus, _)) => ast::UnaryOpKind::Neg,
            Some((Token::Plus, _)) => ast::UnaryOpKind::Pos,
            _ => {
                let primary = self.parse_primary()?;
                return self.parse_postfix(primary, span);
            }
        };
        self.stream.next()?;
        let expr = self.nested(Self::parse_unary_only)?;
        let node = self.node(ast::UnaryOp { op, expr }, self.stream.expand_span(span))?;
        Ok(self.folder.fold(node))
    }

    fn parse_unary(&mut self) -> Result<ast::Expr<'a>, Error> {
        let expr = self.parse_unary_only()?;
        self.parse_filter_expr(expr)
    }

    fn parse_postfix(
        &mut self,
        expr: ast::Expr<'a>,
        mut span: Span,
    ) -> Result<ast::Expr<'a>, Error> {
        let mut expr = expr;
        loop {
            let next_span = self.stream.current_span();
            match self.stream.current()? {
                Some((Token::Dot, _)) => {
                    self.stream.next()?;
                    match self.stream.next()? {
                        Some((Token::Ident(name), _)) => {
                            if matches!(expr, ast::Expr::Var(ref var) if var.id == "loop")
                                && !matches!(name, "previtem" | "nextitem")
                            {
                                self.loop_asked_plainly += 1;
                            }
                            expr = ast::Expr::GetAttr(self.node(
                                ast::GetAttr { expr, name },
                                self.stream.expand_span(span),
                            )?);
                        }
                        Some((Token::Int(index), index_span)) => {
                            expr = ast::Expr::GetItem(self.node(
                                ast::GetItem {
                                    expr,
                                    subscript_expr: make_const(Value::from(index), index_span),
                                },
                                self.stream.expand_span(span),
                            )?);
                        }
                        Some((Token::Int128(index), index_span)) => {
                            expr = ast::Expr::GetItem(self.node(
                                ast::GetItem {
                                    expr,
                                    subscript_expr: make_const(Value::from(*index), index_span),
                                },
                                self.stream.expand_span(span),
                            )?);
                        }
                        Some((token, _)) => return Err(unexpected(token, "identifier or integer")),
                        None => return Err(unexpected_eof("identifier or integer")),
                    }
                }
                Some((Token::BracketOpen, _)) => {
                    self.stream.next()?;

                    // An item where no colon follows the first expression; a
                    // slice, whose every part may be left out, where one does.
                    let start = if matches!(self.peek()?, Some(Token::Colon)) {
                        None
                    } else {
                        Some(self.parse_expr()?)
                    };
                    match start {
                        Some(subscript_expr) if !matches!(self.peek()?, Some(Token::Colon)) => {
                            self.expect(|token| matches!(token, Token::BracketClose), "`]`")?;
                            expr = ast::Expr::GetItem(self.node(
                                ast::GetItem {
                                    expr,
                                    subscript_expr,
                                },
                                self.stream.expand_span(span),
                            )?);
                        }
                        start => {
                            self.stream.next()?;
                            let mut end = None;
                            let mut step = None;
                            if !matches!(self.peek()?, Some(Token::BracketClose | Token::Colon)) {
                                end = Some(self.parse_expr()?);
                            }
                            if self.skip(|token| matches!(token, Token::Colon))?
                                && !matches!(self.peek()?, Some(Token::BracketClose))
                            {
                                step = Some(self.parse_expr()?);
                            }
                            self.expect(|token| matches!(token, Token::BracketClose), "`]`")?;
                            expr = ast::Expr::Slice(self.node(
                                ast::Slice {
                                    expr,
                                    start,
                                    end,
                                    step,
                                },
                                self.stream.expand_span(span),
                            )?);
                        }
                    }
                }
                Some((Token::ParenOpen, _)) => {
                    let args = self.parse_args()?;
                    expr = ast::Expr::Call(
                        self.node(ast::Call { expr, args }, self.stream.expand_span(span))?,
                    );
                }
                _ => break,
            }
            span = next_span;
        }
        Ok(expr)
    }

    fn parse_filter_test_name(&mut self) -> Result<(&'a str, Span), Error> {
        let (first_segment, span) = self.expect_identifier()?;
        let start_offset = span.start_offset as usize;
        let mut end_offset = span.end_offset as usize;
        let mut is_dotted = false;

        while self.skip(|token| matches!(token, Token::Dot))? {
            let (_, segment_span) = self.expect_identifier()?;
            end_offset = segment_span.end_offset as usize;
            is_dotted = true;
        }

        if is_dotted {
            Ok((
                &self.stream.lexer.source()[start_offset..end_offset],
                self.stream.expand_span(span),
            ))
        } else {
            Ok((first_segment, span))
        }
    }

    fn parse_filter_expr(&mut self, expr: ast::Expr<'a>) -> Result<ast::Expr<'a>, Error> {
        let mut expr = expr;
        loop {
            match self.stream.current()? {
                Some((Token::Pipe, _)) => {
                    self.stream.next()?;
                    let (name, span) = self.parse_filter_test_name()?;
                    let args = if matches!(self.peek()?, Some(Token::ParenOpen)) {
                        self.parse_args()?
                    } else {
                        Vec::new()
                    };
                    expr = ast::Expr::Filter(self.node(
                        ast::Filter {
                            name,
                            expr: Some(expr),
                            args,
                        },
                        self.stream.expand_span(span),
                    )?);
                }
                Some((Token::Ident("is"), _)) => {
                    self.stream.next()?;
                    let negated = self.skip(|token| matches!(token, Token::Ident("not")))?;
                    let (name, span) = self.parse_filter_test_name()?;
                    // An argument without brackets is a primary and its
                    // lookups, as Jinja2's `parse_test` takes it: never a
                    // sign, which there is the binary operator after the
                    // test (`x is divisibleby -3` is `(x is divisibleby) -
                    // 3`).
                    let args = if matches!(self.peek()?, Some(Token::ParenOpen)) {
                        self.parse_args()?
                    } else if matches!(
                        self.peek()?,
                        Some(
                            Token::Ident(_)
                                | Token::Str(_)
                                | Token::String(_)
                                | Token::Int(_)
                                | Token::Int128(_)
                                | Token::Float(_)
                                | Token::BracketOpen
                                | Token::BraceOpen
                        )
                    ) && !matches!(
                        self.peek()?,
                        Some(Token::Ident("and" | "or" | "else" | "is"))
                    ) {
                        vec![ast::CallArg::Pos(self.parse_unary_only()?)]
                    } else {
                        Vec::new()
                    };
                    expr = ast::Expr::Test(self.node(
                        ast::Test { name, expr, args },
                        self.stream.expand_span(span),
                    )?);
                    if negated {
                        expr = ast::Expr::UnaryOp(self.node(
                            ast::UnaryOp {
                                op: ast::UnaryOpKind::Not,
                                expr,
                            },
                            self.stream.expand_span(span),
                        )?);
                    }
                }
                _ => break,
            }
        }
        Ok(expr)
    }

    /// The current token, not taken: what the parser decides by.
    #[inline]
    fn peek(&mut self) -> Result<Option<&Token<'a>>, Error> {
        self.stream
            .current()
            .map(|current| current.map(|(token, _)| token))
    }

    /// Whether the current token is one `wanted` admits, taken where it is.
    /// A pattern each caller writes, not a token compared: the comparison
    /// of two tokens is a call, and the parser asks this of nearly every
    /// token (measurement 0517).
    #[inline]
    fn skip(&mut self, wanted: impl FnOnce(&Token<'a>) -> bool) -> Result<bool, Error> {
        if !self.peek()?.is_some_and(wanted) {
            return Ok(false);
        }
        self.stream.next()?;
        Ok(true)
    }

    /// The next token, taken, which must be one `wanted` admits, a pattern
    /// as for [`skip`](Self::skip): `expected` says what was wanted where
    /// it is another or none.
    #[inline]
    fn expect(
        &mut self,
        wanted: impl FnOnce(&Token<'a>) -> bool,
        expected: &str,
    ) -> Result<(), Error> {
        match self.stream.next() {
            Ok(Some((token, _))) if wanted(&token) => Ok(()),
            Ok(Some((token, _))) => Err(unexpected(token, expected)),
            Ok(None) => Err(unexpected_eof(expected)),
            Err(error) => Err(error),
        }
    }

    /// The next token, taken, whichever it is: `expected` says what was
    /// wanted where the template ends.
    #[inline]
    fn expect_any(&mut self, expected: &str) -> Result<(Token<'a>, Span), Error> {
        self.stream
            .next()
            .and_then(|next| next.ok_or_else(|| unexpected_eof(expected)))
    }

    /// The next token, taken, which must be a name: the name and its span.
    #[inline]
    fn expect_identifier(&mut self) -> Result<(&'a str, Span), Error> {
        match self.stream.next() {
            Ok(Some((Token::Ident(name), span))) => Ok((name, span)),
            Ok(Some((token, _))) => Err(unexpected(token, "identifier")),
            Ok(None) => Err(unexpected_eof("identifier")),
            Err(error) => Err(error),
        }
    }

    /// What `read` reads, one level deeper in brackets or statements: held
    /// to the bound of the parser's recursion, before a stack that
    /// overflows.
    #[inline]
    fn nested<T>(&mut self, read: impl FnOnce(&mut Self) -> Result<T, Error>) -> Result<T, Error> {
        self.depth += 1;
        if self.depth > self.bounds.recursion {
            return Err(syntax_error("template exceeds maximum recursion limits"));
        }
        let read = read(self);
        self.depth -= 1;
        read
    }

    fn parse_args(&mut self) -> Result<Vec<ast::CallArg<'a>>, Error> {
        enum ArgType {
            Regular,
            Splat,
            KwargsSplat,
        }

        let mut args = Vec::new();
        let mut first_span = None;
        // Python's order, as Jinja2 holds a call to it: positional arguments,
        // then one `*args`, then keyword arguments, then one `**kwargs`.
        let mut has_kwargs = false;
        let mut has_splat = false;
        let mut has_kwargs_splat = false;
        let out_of_order = || syntax_error("invalid syntax for function call expression");

        self.expect(|token| matches!(token, Token::ParenOpen), "`(`")?;
        loop {
            if self.skip(|token| matches!(token, Token::ParenClose))? {
                break;
            }
            if !args.is_empty() {
                self.expect(|token| matches!(token, Token::Comma), "`,`")?;
                if self.skip(|token| matches!(token, Token::ParenClose))? {
                    break;
                }
            }

            let arg_type = if self.skip(|token| matches!(token, Token::Pow))? {
                ArgType::KwargsSplat
            } else if self.skip(|token| matches!(token, Token::Mul))? {
                ArgType::Splat
            } else {
                ArgType::Regular
            };

            let expr = self.parse_expr()?;

            match arg_type {
                ArgType::Regular => match expr {
                    ast::Expr::Var(ref var)
                        if self.skip(|token| matches!(token, Token::Assign))? =>
                    {
                        if has_kwargs_splat {
                            return Err(out_of_order());
                        }
                        if first_span.is_none() {
                            first_span = Some(var.span());
                        }
                        has_kwargs = true;
                        args.push(ast::CallArg::Kwarg(var.id, self.parse_expr()?));
                    }
                    _ if has_kwargs || has_splat || has_kwargs_splat => {
                        return Err(out_of_order());
                    }
                    _ => args.push(ast::CallArg::Pos(expr)),
                },
                ArgType::Splat if has_splat || has_kwargs_splat => return Err(out_of_order()),
                ArgType::Splat => {
                    has_splat = true;
                    args.push(ast::CallArg::PosSplat(expr));
                }
                ArgType::KwargsSplat if has_kwargs_splat => return Err(out_of_order()),
                ArgType::KwargsSplat => {
                    has_kwargs_splat = true;
                    args.push(ast::CallArg::KwargSplat(expr));
                }
            }

            // Set an arbitrary limit of max function parameters.  This is done
            // in parts because the opcodes can only express 2**16 as argument
            // count.
            if args.len() > MAX_CALL_ARGS {
                return Err(syntax_error("Too many arguments in function call"));
            }
        }

        Ok(args)
    }

    fn parse_primary(&mut self) -> Result<ast::Expr<'a>, Error> {
        self.nested(Self::parse_primary_impl)
    }

    fn parse_primary_impl(&mut self) -> Result<ast::Expr<'a>, Error> {
        let (token, span) = self.expect_any("expression")?;
        let value = match token {
            Token::Ident("true" | "True") => Value::from(true),
            Token::Ident("false" | "False") => Value::from(false),
            Token::Ident("none" | "None") => Value::from(()),
            Token::Ident(name) => {
                if name == "loop" {
                    self.loop_named += 1;
                }
                return Ok(ast::Expr::Var(Spanned::leaf(ast::Var { id: name }, span)));
            }
            Token::Str(val)
                if !matches!(
                    self.stream.current(),
                    Ok(Some((Token::Str(_) | Token::String(_), _)))
                ) =>
            {
                Value::from(val)
            }
            Token::Str(first) => Value::from(self.adjacent_strings(first)?),
            Token::String(first) => Value::from(self.adjacent_strings(&first)?),
            Token::Int(val) => Value::from(val),
            Token::Int128(val) => Value::from(*val),
            Token::Float(val) => Value::from(val),
            Token::ParenOpen => return self.parse_tuple_or_expression(span),
            Token::BracketOpen => return self.parse_list_expr(span),
            Token::BraceOpen => return self.parse_map_expr(span),
            token => return Err(syntax_error(format!("unexpected {token}"))),
        };
        // The constant's span reaches over every string joined to it.
        Ok(make_const(value, self.stream.expand_span(span)))
    }

    fn parse_list_expr(&mut self, span: Span) -> Result<ast::Expr<'a>, Error> {
        let mut items = Vec::with_capacity(4);
        loop {
            if self.skip(|token| matches!(token, Token::BracketClose))? {
                break;
            }
            if !items.is_empty() {
                self.expect(|token| matches!(token, Token::Comma), "`,`")?;
                if self.skip(|token| matches!(token, Token::BracketClose))? {
                    break;
                }
            }
            items.push(self.parse_expr()?);
        }
        let node = self.node(ast::List { items }, self.stream.expand_span(span))?;
        Ok(self.folder.fold(node))
    }

    fn parse_map_expr(&mut self, span: Span) -> Result<ast::Expr<'a>, Error> {
        let mut keys = Vec::with_capacity(4);
        let mut values = Vec::with_capacity(4);
        loop {
            if self.skip(|token| matches!(token, Token::BraceClose))? {
                break;
            }
            if !keys.is_empty() {
                self.expect(|token| matches!(token, Token::Comma), "`,`")?;
                if self.skip(|token| matches!(token, Token::BraceClose))? {
                    break;
                }
            }
            keys.push(self.parse_expr()?);
            self.expect(|token| matches!(token, Token::Colon), "`:`")?;
            values.push(self.parse_expr()?);
        }
        let node = self.node(ast::Map { keys, values }, self.stream.expand_span(span))?;
        Ok(self.folder.fold(node))
    }

    /// `first` and the strings written right after it, as one: as in
    /// Python, strings next to each other are one.
    fn adjacent_strings(&mut self, first: &str) -> Result<String, Error> {
        let mut joined = first.to_owned();
        loop {
            match self.stream.current()? {
                Some((Token::Str(s), _)) => joined.push_str(s),
                Some((Token::String(s), _)) => joined.push_str(s),
                _ => break,
            }
            self.stream.next()?;
        }
        Ok(joined)
    }

    fn parse_tuple_or_expression(&mut self, span: Span) -> Result<ast::Expr<'a>, Error> {
        // There are no tuples: `(a, b)` is a list. Jinja2's tuple prints in
        // parentheses and is never equal to a list; here it is one -- the
        // engine's one known difference in kind, which decision 0030 records.
        if self.skip(|token| matches!(token, Token::ParenClose))? {
            let node = self.node(ast::List { items: vec![] }, self.stream.expand_span(span))?;
            return Ok(self.folder.fold(node));
        }
        let mut expr = self.parse_expr()?;
        if matches!(self.peek()?, Some(Token::Comma)) {
            let mut items = vec![expr];
            loop {
                if self.skip(|token| matches!(token, Token::ParenClose))? {
                    break;
                }
                self.expect(|token| matches!(token, Token::Comma), "`,`")?;
                if self.skip(|token| matches!(token, Token::ParenClose))? {
                    break;
                }
                items.push(self.parse_expr()?);
            }
            let node = self.node(ast::List { items }, self.stream.expand_span(span))?;
            expr = self.folder.fold(node);
        } else {
            self.expect(|token| matches!(token, Token::ParenClose), "`)`")?;
        }
        Ok(expr)
    }

    fn parse_expr(&mut self) -> Result<ast::Expr<'a>, Error> {
        self.nested(Self::parse_if_else)
    }

    fn parse_expr_noif(&mut self) -> Result<ast::Expr<'a>, Error> {
        self.parse_or()
    }

    fn parse_stmt(&mut self) -> Result<ast::Stmt<'a>, Error> {
        self.nested(Self::parse_stmt_unprotected)
    }

    fn parse_stmt_unprotected(&mut self) -> Result<ast::Stmt<'a>, Error> {
        let (token, span) = self.expect_any("block keyword")?;
        let ident = match token {
            Token::Ident(ident) => ident,
            token => return Err(syntax_error(format!("unknown {token}, expected statement"))),
        };
        // Each statement spans from its keyword to the end of what it read.
        Ok(match ident {
            "for" => {
                let read = self.parse_for_stmt()?;
                ast::Stmt::ForLoop(self.node(read, self.stream.expand_span(span))?)
            }
            "if" => {
                let read = self.parse_if_cond()?;
                ast::Stmt::IfCond(self.node(read, self.stream.expand_span(span))?)
            }
            "with" => {
                let read = self.parse_with_block()?;
                ast::Stmt::WithBlock(self.node(read, self.stream.expand_span(span))?)
            }
            "set" => match self.parse_set()? {
                SetParseResult::Set(read) => {
                    ast::Stmt::Set(self.node(read, self.stream.expand_span(span))?)
                }
                SetParseResult::SetBlock(read) => {
                    ast::Stmt::SetBlock(self.node(read, self.stream.expand_span(span))?)
                }
            },
            "autoescape" => {
                let read = self.parse_auto_escape()?;
                ast::Stmt::AutoEscape(self.node(read, self.stream.expand_span(span))?)
            }
            "filter" => {
                let read = self.parse_filter_block()?;
                ast::Stmt::FilterBlock(self.node(read, self.stream.expand_span(span))?)
            }
            "do" => {
                let read = self.parse_do()?;
                ast::Stmt::Do(self.node(read, self.stream.expand_span(span))?)
            }
            name => return Err(syntax_error(format!("unknown statement {name}"))),
        })
    }

    fn parse_assign_name(&mut self, dotted: bool) -> Result<ast::Settable<'a>, Error> {
        let (id, span) = self.expect_identifier()?;
        if RESERVED_NAMES.contains(&id) {
            return Err(syntax_error(format!(
                "cannot assign to reserved variable name {id}"
            )));
        }
        let mut rv = ast::Settable::Name(Spanned::leaf(ast::Var { id }, span));
        if dotted {
            while self.skip(|token| matches!(token, Token::Dot))? {
                let (attr, span) = self.expect_identifier()?;
                rv = ast::Settable::Attribute(self.node(
                    ast::GetAttr {
                        expr: rv.into_expr(),
                        name: attr,
                    },
                    span,
                )?);
            }
        }
        Ok(rv)
    }

    fn parse_assignment(&mut self, dotted: bool) -> Result<ast::Target<'a>, Error> {
        let span = self.stream.current_span();
        let mut items = Vec::with_capacity(2);
        let mut is_tuple = false;

        loop {
            if !items.is_empty() {
                self.expect(|token| matches!(token, Token::Comma), "`,`")?;
            }
            if matches!(
                self.peek()?,
                Some(Token::ParenClose | Token::VariableEnd | Token::BlockEnd | Token::Ident("in"))
            ) {
                break;
            }
            items.push(if self.skip(|token| matches!(token, Token::ParenOpen))? {
                // Bounded as an expression's brackets are: a target in tens of
                // thousands of them ran the parser out of stack (found by
                // fuzzing).
                let rv = self.nested(|parser| parser.parse_assignment(dotted))?;
                self.expect(|token| matches!(token, Token::ParenClose), "`)`")?;
                rv
            } else {
                ast::Target::One(self.parse_assign_name(dotted)?)
            });
            if matches!(self.peek()?, Some(Token::Comma)) {
                is_tuple = true;
            } else {
                break;
            }
        }

        if !is_tuple
            && items.len() == 1
            && let Some(item) = items.pop()
        {
            Ok(item)
        } else {
            self.node(items, self.stream.expand_span(span))
                .map(ast::Target::Unpacked)
        }
    }

    fn parse_for_stmt(&mut self) -> Result<ast::ForLoop<'a>, Error> {
        let target = self.parse_assignment(false)?;
        self.expect(|token| matches!(token, Token::Ident("in")), "in")?;
        let iter = self.parse_expr_noif()?;
        let filter_expr = if self.skip(|token| matches!(token, Token::Ident("if")))? {
            Some(self.parse_expr()?)
        } else {
            None
        };
        let recursive = self.skip(|token| matches!(token, Token::Ident("recursive")))?;
        self.expect(|token| matches!(token, Token::BlockEnd), "end of block")?;
        let (named_before, asked_before) = (self.loop_named, self.loop_asked_plainly);
        let body = self.subparse(&|tok| matches!(tok, Token::Ident("endfor" | "else")))?;
        // A `loop` in a loop nested inside counts for this one too: more
        // kept than needed, never less.
        let named = self.loop_named - named_before;
        let uses_loop = named != 0;
        let uses_adjacent = named != self.loop_asked_plainly - asked_before;
        let else_body = if self.skip(|token| matches!(token, Token::Ident("else")))? {
            self.expect(|token| matches!(token, Token::BlockEnd), "end of block")?;
            self.subparse(&|tok| matches!(tok, Token::Ident("endfor")))?
        } else {
            Vec::new()
        };
        self.stream.next()?;
        Ok(ast::ForLoop {
            target,
            iter,
            filter_expr,
            recursive,
            uses_loop,
            uses_adjacent,
            body,
            else_body,
        })
    }

    /// An `if` statement after its keyword: each branch, the `if`'s and
    /// every `elif`'s, read in turn into one list, then what an `else`
    /// holds -- a loop over the chain, which nests nothing however long it
    /// is.
    fn parse_if_cond(&mut self) -> Result<ast::IfCond<'a>, Error> {
        let mut branches = Vec::new();
        loop {
            let test = self.parse_expr_noif()?;
            self.expect(|token| matches!(token, Token::BlockEnd), "end of block")?;
            let body =
                self.subparse(&|tok| matches!(tok, Token::Ident("endif" | "else" | "elif")))?;
            branches.push((test, body));
            match self.stream.next()? {
                Some((Token::Ident("elif"), _)) => {}
                Some((Token::Ident("else"), _)) => {
                    self.expect(|token| matches!(token, Token::BlockEnd), "end of block")?;
                    let else_body = self.subparse(&|tok| matches!(tok, Token::Ident("endif")))?;
                    self.stream.next()?;
                    return Ok(ast::IfCond {
                        branches,
                        else_body,
                    });
                }
                _ => {
                    return Ok(ast::IfCond {
                        branches,
                        else_body: Vec::new(),
                    });
                }
            }
        }
    }

    fn parse_with_block(&mut self) -> Result<ast::WithBlock<'a>, Error> {
        let mut assignments = Vec::with_capacity(2);

        while !matches!(self.peek()?, Some(Token::BlockEnd)) {
            if !assignments.is_empty() {
                self.expect(|token| matches!(token, Token::Comma), "comma")?;
            }
            // A name, or names to unpack into: `{% with a, b = pair %}`.
            let target = self.parse_assignment(false)?;
            self.expect(
                |token| matches!(token, Token::Assign),
                "assignment operator",
            )?;
            let expr = self.parse_expr()?;
            assignments.push((target, expr));
        }

        self.expect(|token| matches!(token, Token::BlockEnd), "end of block")?;
        let body = self.subparse(&|tok| matches!(tok, Token::Ident("endwith")))?;
        self.stream.next()?;
        Ok(ast::WithBlock { assignments, body })
    }

    fn parse_set(&mut self) -> Result<SetParseResult<'a>, Error> {
        let target = self.parse_assignment(true)?;

        if matches!(self.peek()?, Some(Token::BlockEnd | Token::Pipe)) {
            let filter = if self.skip(|token| matches!(token, Token::Pipe))? {
                Some(self.parse_filter_chain()?)
            } else {
                None
            };
            self.expect(|token| matches!(token, Token::BlockEnd), "end of block")?;
            let body = self.subparse(&|tok| matches!(tok, Token::Ident("endset")))?;
            self.stream.next()?;
            Ok(SetParseResult::SetBlock(ast::SetBlock {
                target,
                filter,
                body,
            }))
        } else {
            self.expect(
                |token| matches!(token, Token::Assign),
                "assignment operator",
            )?;

            // Parse RHS - single expression or comma-separated tuple
            let expr = self.parse_expr()?;
            let expr = if self.skip(|token| matches!(token, Token::Comma))? {
                let span = self.stream.current_span();
                let mut items = vec![expr];
                loop {
                    if matches!(self.peek()?, Some(Token::BlockEnd)) {
                        break;
                    }
                    items.push(self.parse_expr()?);
                    if !self.skip(|token| matches!(token, Token::Comma))? {
                        break;
                    }
                }
                let node = self.node(ast::List { items }, self.stream.expand_span(span))?;
                self.folder.fold(node)
            } else {
                expr
            };

            Ok(SetParseResult::Set(ast::Set { target, expr }))
        }
    }

    fn parse_auto_escape(&mut self) -> Result<ast::AutoEscape<'a>, Error> {
        let enabled = self.parse_expr()?;
        self.expect(|token| matches!(token, Token::BlockEnd), "end of block")?;
        let body = self.subparse(&|tok| matches!(tok, Token::Ident("endautoescape")))?;
        self.stream.next()?;
        Ok(ast::AutoEscape { enabled, body })
    }

    fn parse_filter_chain(&mut self) -> Result<ast::Expr<'a>, Error> {
        let mut filter = None;

        while !matches!(self.peek()?, Some(Token::BlockEnd)) {
            if filter.is_some() {
                self.expect(|token| matches!(token, Token::Pipe), "`|`")?;
            }
            let (name, span) = self.parse_filter_test_name()?;
            let args = if matches!(self.peek()?, Some(Token::ParenOpen)) {
                self.parse_args()?
            } else {
                Vec::new()
            };
            filter = Some(ast::Expr::Filter(self.node(
                ast::Filter {
                    name,
                    expr: filter,
                    args,
                },
                self.stream.expand_span(span),
            )?));
        }

        filter.ok_or_else(|| syntax_error("expected a filter"))
    }

    fn parse_filter_block(&mut self) -> Result<ast::FilterBlock<'a>, Error> {
        let filter = self.parse_filter_chain()?;
        self.expect(|token| matches!(token, Token::BlockEnd), "end of block")?;
        let body = self.subparse(&|tok| matches!(tok, Token::Ident("endfilter")))?;
        self.stream.next()?;
        Ok(ast::FilterBlock { filter, body })
    }

    fn parse_do(&mut self) -> Result<ast::Do<'a>, Error> {
        Ok(ast::Do {
            expr: self.parse_expr()?,
        })
    }

    fn subparse(
        &mut self,
        end_check: &dyn Fn(&Token) -> bool,
    ) -> Result<Vec<ast::Stmt<'a>>, Error> {
        let mut rv = Vec::with_capacity(16);
        while let Some((token, span)) = self.stream.next()? {
            match token {
                Token::TemplateData(raw) => {
                    rv.push(ast::Stmt::EmitRaw(Spanned::leaf(
                        ast::EmitRaw { raw },
                        span,
                    )));
                }
                Token::VariableStart => {
                    let expr = self.parse_expr()?;
                    rv.push(ast::Stmt::EmitExpr(
                        self.node(ast::EmitExpr { expr }, self.stream.expand_span(span))?,
                    ));
                    self.expect(
                        |token| matches!(token, Token::VariableEnd),
                        "end of variable block",
                    )?;
                }
                Token::BlockStart => {
                    let Some((tok, _span)) = self.stream.current()? else {
                        return Err(syntax_error("unexpected end of input, expected keyword"));
                    };
                    if end_check(tok) {
                        return Ok(rv);
                    }
                    rv.push(self.parse_stmt()?);
                    self.expect(|token| matches!(token, Token::BlockEnd), "end of block")?;
                }
                // Outside a tag the lexer makes only text and the tokens
                // that open a tag: a body read from inside one is the
                // parser's own defect, never the template's.
                _ => return Err(defect("a body is read only outside a tag")),
            }
        }
        Ok(rv)
    }

    #[inline]
    fn attach_location_to_error(&mut self, mut error: Error) -> Error {
        if error.line().is_none() {
            error.set_filename_and_span(self.filename(), self.stream.last_span());
        }
        error
    }
}

/// The syntax tree of the template `source`, called `filename` in what an
/// error says, or the syntax error that stopped it, where it stopped.
pub(crate) fn read<'source>(
    source: &'source str,
    filename: &'source str,
) -> Result<ast::Stmt<'source>, Error> {
    Parser::new(source, filename, Bounds::TEMPLATE).read()
}

#[cfg(test)]
mod tests {
    use atomos_error::said;

    use super::{Bounds, Parser};
    use crate::compiler::ast::{FOLDED_TEXT_MAX, FOLDED_TEXT_TOTAL};
    use crate::compiler::instructions::Instruction;
    use crate::template::CompiledTemplate;

    /// How long the text is of each constant the template's instructions
    /// load, in order.
    fn texts_loaded(source: &str) -> Vec<usize> {
        let compiled = CompiledTemplate::new("folding", source);
        let compiled = compiled.map_err(|error| said(&error)).unwrap();
        let code = &compiled.instructions;
        (0..code.next_index())
            .filter_map(|index| match code.get(index) {
                Some(Instruction::LoadConst(value)) => value.text_bytes().map(<[u8]>::len),
                _ => None,
            })
            .collect()
    }

    /// Text folded before a render is at most a kibibyte a value: at the
    /// bound the constant, one byte past it the operands, the render's to
    /// work out -- also where a fold under the bound is taken further.
    ///
    /// Verifies: REQ-TEMPLATE-2. Technique: boundary. Oracle: specification.
    #[test]
    fn a_value_folded_holds_at_most_a_kibibyte_of_text() {
        assert_eq!(FOLDED_TEXT_MAX, 1024);
        assert_eq!(texts_loaded("{{ 'a' * 1024 }}"), [1024]);
        assert_eq!(texts_loaded("{{ 'a' * 1025 }}"), [1]);
        assert_eq!(texts_loaded("{{ 'a' * 1023 ~ 'b' }}"), [1024]);
        assert_eq!(texts_loaded("{{ 'a' * 1024 ~ 'b' }}"), [1024, 1]);
        assert_eq!(texts_loaded("{{ 'a' * 512 + 'b' * 513 }}"), [512, 513]);
        // A number joined as text counts as the text it is.
        assert_eq!(texts_loaded("{{ 'a' * 1020 ~ 1234 }}"), [1024]);
        assert_eq!(texts_loaded("{{ 'a' * 1020 ~ 12345 }}"), [1020]);
    }

    /// The thousand repeats of sixteen megabytes a template of 49 KB can
    /// write hold no large constant once compiled: each is left to the
    /// render, which bounds it and pays for it. Folded, six of them held
    /// 110 MB at compile, in 16 ms, nothing rendered (archreview r30, a
    /// release build on atomos-build; Jinja2 388 MB), so a thousand some 16
    /// GB; unfolded, the thousand compile and render in 1 to 10 ms at a
    /// peak within 300 kB of a thousand repeats of 16 bytes, 4.3 to 5.8 MB
    /// by build (`VmHWM` on a build VM in the tests', the release, AFL's and
    /// coverage's builds, measurement 0247, 2026-12-24).
    ///
    /// Verifies: REQ-TEMPLATE-2. Technique: boundary. Oracle: specification.
    #[test]
    fn a_template_of_large_repeats_compiles_to_no_large_constant() {
        let source = "{% if false %}{{ 'a' * 16000000 }}{% endif %}".repeat(1000);
        assert_eq!(texts_loaded(&source), [1; 1000]);
    }

    /// The folding of one template makes at most a mebibyte of text in all:
    /// a thousand and twenty-four values of a kibibyte, and what follows is
    /// left to the render.
    ///
    /// Verifies: REQ-TEMPLATE-2. Technique: boundary. Oracle: specification.
    #[test]
    fn a_template_s_folding_makes_at_most_a_mebibyte_of_text() {
        let source = "{{ 'a' * 1024 }}".repeat(1100);
        let texts = texts_loaded(&source);
        let folded = FOLDED_TEXT_TOTAL / FOLDED_TEXT_MAX;
        assert_eq!(folded, 1024);
        assert_eq!(texts[..folded], [1024; 1024]);
        assert_eq!(texts[folded..], [1; 1100 - 1024]);
    }

    /// A constant inside a chain of a thousand links is worked out once,
    /// when the parser builds it, and not again at each link above it: the
    /// text the folding made is the constant's eight bytes.
    ///
    /// Verifies: REQ-TEMPLATE-2. Technique: boundary. Oracle: specification.
    #[test]
    fn a_constant_inside_a_chain_is_folded_once() {
        let source = format!("{{{{ x ~ ('ab' * 4){} }}}}", " ~ 0".repeat(996));
        let mut parser = Parser::new(&source, "folding", Bounds::TEMPLATE);
        let read = parser.read().map(drop);
        read.map_err(|error| said(&error)).unwrap();
        assert_eq!(parser.folder.text_made(), 8);
    }

    /// A body is text, variables and blocks, as the lexer makes them outside
    /// a tag: a body read where a tag's own tokens stand is the parser's
    /// defect -- one of its steps called another out of turn, which no
    /// template can cause -- said with the rule, never run on.
    ///
    /// Technique: partition (a body begun inside a tag). Oracle:
    /// specification (the grammar of a body).
    #[test]
    fn a_body_read_inside_a_tag_is_the_parser_s_defect() {
        let mut parser = Parser::new("{{ x }}", "body", Bounds::TEMPLATE);
        parser.stream.next().map_err(|error| said(&error)).unwrap();
        let error = parser.subparse(&|_| false).map(drop).unwrap_err();
        assert_eq!(error.kind(), crate::ErrorKind::Defect);
        assert_eq!(error.detail(), Some("a body is read only outside a tag"));
    }

    /// The parser's two bounds -- its own recursion, and the depth of the
    /// tree it makes -- held for any nesting of any construct: a template
    /// at the bound is read, compiled and dropped on a small stack, and one a
    /// level past it is refused with a syntax error at its place.
    mod bounds {
        use proptest::prelude::*;
        use proptest::test_runner::TestCaseError;

        use super::super::{Bounds, MAX_RECURSION, Parser};
        use crate::compiler::ast::MAX_DEPTH;
        use crate::compiler::codegen::CodeGenerator;
        use crate::error::{Error, ErrorKind};

        /// The stack a template is read, compiled and dropped on here: the
        /// stack the engine's own tests run the deepest templates on
        /// (`tests/api.rs`), and REQ-TEMPLATE-6's.
        const SMALL_STACK: usize = 1 << 20;

        /// A construct that holds what is written inside it: its text
        /// before and after that, how many levels of the tree it adds, and
        /// how many levels of the parser's recursion it holds while what is
        /// inside is read.
        #[derive(Debug, Clone, Copy)]
        struct Construct {
            open: &'static str,
            close: &'static str,
            levels: usize,
            recursion: usize,
        }

        /// A construct as the tables below write it: its text before and
        /// after what it holds, its levels of the tree and of the parser's
        /// recursion.
        type Written = (&'static str, &'static str, usize, usize);

        impl From<Written> for Construct {
            fn from((open, close, levels, recursion): Written) -> Construct {
                Construct {
                    open,
                    close,
                    levels,
                    recursion,
                }
            }
        }

        /// Every statement that holds others, in each of its bodies: a node
        /// of the tree each, and a level of the parser's recursion.
        static STATEMENTS: [Written; 8] = [
            ("{% if t %}", "{% endif %}", 1, 1),
            ("{% if f %}{% elif t %}", "{% endif %}", 1, 1),
            ("{% for i in l %}", "{% endfor %}", 1, 1),
            ("{% for i in l %}{% else %}", "{% endfor %}", 1, 1),
            ("{% with a = 1 %}", "{% endwith %}", 1, 1),
            ("{% set a %}", "{% endset %}", 1, 1),
            ("{% filter upper %}", "{% endfilter %}", 1, 1),
            ("{% autoescape true %}", "{% endautoescape %}", 1, 1),
        ];

        /// Every expression that holds another inside brackets of its own,
        /// so that none takes from what follows it more than it holds: a
        /// bracket, which makes no node; a list, a table, a call -- its
        /// argument by position, by keyword or spread -- a filter's
        /// argument, a subscript and a slice, which make one; a sign and
        /// `not`, before a bracket.
        static EXPRESSIONS: [Written; 12] = [
            ("(", ")", 0, 2),
            ("[", "]", 1, 2),
            ("{'k': ", "}", 1, 2),
            CALL,
            ("f(k=", ")", 1, 1),
            ("f(*", ")", 1, 1),
            ("f(**", ")", 1, 1),
            ("x|default(", ")", 1, 1),
            ("l[", "]", 1, 1),
            ("l[0:", "]", 1, 1),
            ("-(", ")", 1, 3),
            ("not (", ")", 1, 3),
        ];

        /// A call: a node of the tree, and a level of the parser's
        /// recursion, the least any construct holds.
        const CALL: Written = ("f(", ")", 1, 1);

        /// A chain whose every link -- each the same -- is a level of the
        /// tree, or two, and none of the parser's recursion: what is read
        /// in a loop.
        #[derive(Debug, Clone, Copy)]
        enum Chain {
            /// Written after what it applies to, each link `levels` deep.
            After(&'static str, usize),
            /// Written before what it applies to: `if` expressions, each in
            /// the `else` of the one before, in brackets of their own.
            Nested,
            /// A statement's head: the text before the links, each a level,
            /// and after them, and the levels the statement and its head
            /// make beside the links. No expression holds it.
            Head(&'static str, &'static str, &'static str, usize),
        }

        /// Every chain.
        static CHAINS: [Chain; 12] = [
            Chain::After("|abs", 1),
            Chain::After(" + 0", 1),
            Chain::After(".k", 1),
            Chain::After("[0]", 1),
            Chain::After("()", 1),
            Chain::After(" is defined", 1),
            Chain::After(" is not none", 2),
            Chain::After(" if t", 1),
            Chain::Nested,
            Chain::Head("{% filter ", "abs|", "abs %}1{% endfilter %}", 2),
            Chain::Head("{% set a | ", "abs|", "abs %}1{% endset %}", 2),
            Chain::Head("{% set m", ".k", " = 1 %}", 2),
        ];

        /// An emission of a chain `levels` deep around `x` -- or, for a
        /// statement's head, that statement -- written between `inner`'s
        /// opening and closing, and the parser's recursion it holds at its
        /// innermost: an emission's expression and `x`, a bracket's more; a
        /// statement and its head.
        fn chain(chain: Chain, levels: usize, inner: (&str, &str)) -> (String, usize) {
            let (open, close) = inner;
            match chain {
                Chain::After(link, depth) => {
                    // Links of two levels, and one of one where an odd
                    // number of levels is left.
                    let mut text = format!("{{{{ {open}x{}", link.repeat(levels / depth));
                    if levels % depth == 1 {
                        text.push_str(" is defined");
                    }
                    (format!("{text}{close} }}}}"), 2)
                }
                Chain::Nested => {
                    let links = "0 if z else ".repeat(levels);
                    (format!("{{{{ {open}({links}x){close} }}}}"), 4)
                }
                Chain::Head(head, link, tail, _) => {
                    (format!("{head}{}{tail}", link.repeat(levels)), 2)
                }
            }
        }

        /// A template of `outer` statements around an emission of `inner`
        /// expressions around a chain -- or around a statement whose head is
        /// the chain, which no expression holds -- after `line` empty lines,
        /// on one line or, `spread`, each construct opening a line of its
        /// own, and text on the lines after it: `depth` levels of the tree
        /// deep. With it how deep the parser recurses at its innermost, and
        /// the line of the chain, where the tree's deepest leaf is.
        fn template(
            (line, spread): (usize, bool),
            outer: &[Construct],
            inner: &[Construct],
            last: Chain,
            depth: usize,
        ) -> (String, usize, usize) {
            let inner = match last {
                Chain::Head(..) => &[][..],
                _ => inner,
            };
            // The template, and the emission and `x` or the statement and
            // its head, and every construct's levels.
            let made = match last {
                Chain::Head(_, _, _, levels) => 1 + levels,
                _ => 3,
            } + outer.iter().chain(inner).map(|c| c.levels).sum::<usize>();
            let after = if spread { "\n" } else { "" };
            let opened: String = inner.iter().flat_map(|c| [c.open, after]).collect();
            let closed: String = inner.iter().rev().map(|c| c.close).collect();
            let (innermost, held) = chain(last, depth - made, (&opened, &closed));
            let mut text = "\n".repeat(line);
            for c in outer {
                text.push_str(c.open);
                text.push_str(after);
            }
            text.push_str(&innermost);
            for c in outer.iter().rev() {
                text.push_str(c.close);
            }
            text.push_str("\n\n{{ x }}\n");
            let recursion = held
                + outer
                    .iter()
                    .chain(inner)
                    .map(|c| c.recursion)
                    .sum::<usize>();
            let deepest = line + 1 + if spread { outer.len() + inner.len() } else { 0 };
            (text, recursion, deepest)
        }

        /// `source` read within `bounds` and compiled, and the tree and the
        /// instructions dropped, on [`SMALL_STACK`], and how deep the tree
        /// was: an overflow there ends the test's process, never passes.
        fn compiled(source: &str, bounds: Bounds) -> Result<usize, Error> {
            std::thread::scope(|scope| {
                let work = std::thread::Builder::new()
                    .stack_size(SMALL_STACK)
                    .spawn_scoped(scope, || {
                        let tree = Parser::new(source, "bounds", bounds).read()?;
                        let depth = tree.level().depth;
                        let mut generator = CodeGenerator::new("bounds");
                        generator.compile_stmt(&tree);
                        drop(generator.finish());
                        drop(tree);
                        Ok(depth)
                    })
                    .expect("a thread of a small stack starts");
                // A panic there is the test's failure, said by the thread.
                work.join()
                    .expect("the work on a small stack ends without a panic")
            })
        }

        /// That `source`, read within `bounds`, is read where `past` is
        /// false, a tree `depth` levels deep, and refused with `refusal` on
        /// its line, `line`, where it is true.
        fn held(
            source: &str,
            bounds: Bounds,
            past: bool,
            (line, depth): (usize, usize),
            refusal: &str,
        ) -> Result<(), TestCaseError> {
            match compiled(source, bounds) {
                Ok(made) => {
                    prop_assert!(!past, "{}: {:.80}", PAST_READ, source);
                    prop_assert_eq!(made, depth, "{:.80}", source);
                }
                Err(error) => {
                    let said = atomos_error::said(&error);
                    prop_assert!(past, "at the bound it was refused: {}", said);
                    prop_assert_eq!(error.kind(), ErrorKind::SyntaxError);
                    let says_it = error
                        .detail()
                        .is_some_and(|detail| detail.contains(refusal));
                    prop_assert!(says_it, "{}", said);
                    prop_assert_eq!(error.line(), Some(line));
                }
            }
            Ok(())
        }

        /// The tree's depth: `outer` statements, `inner` expressions and a
        /// chain made `MAX_DEPTH` levels deep, or one more, each construct
        /// opening a line of its own, read within `bounds`: one more is
        /// refused on the chain's line, where the deepest leaf is, not where
        /// the outermost construct begins or reading ended.
        fn the_tree_is_held(
            line: usize,
            outer: &[Construct],
            inner: &[Construct],
            last: Chain,
            past: bool,
            bounds: Bounds,
        ) -> Result<(), TestCaseError> {
            let (source, recursion, deepest) = template(
                (line, true),
                outer,
                inner,
                last,
                MAX_DEPTH + usize::from(past),
            );
            prop_assert!(recursion <= MAX_RECURSION, "{recursion}: {source:.80}");
            held(
                &source,
                bounds,
                past,
                (deepest, MAX_DEPTH),
                &format!("nests more than {MAX_DEPTH} levels deep"),
            )
        }

        /// The parser's recursion: `outer` statements and `inner`
        /// expressions, then calls filling the rest, made to recurse
        /// `MAX_RECURSION` levels deep, or one more, read within `bounds`.
        fn the_recursion_is_held(
            line: usize,
            outer: &[Construct],
            inner: &[Construct],
            past: bool,
            bounds: Bounds,
        ) -> Result<(), TestCaseError> {
            let wanted = MAX_RECURSION + usize::from(past);
            let mut inner = inner.to_vec();
            let (_, mut recursion, _) = template(
                (line, false),
                outer,
                &inner,
                Chain::After("|abs", 1),
                MAX_DEPTH,
            );
            while recursion < wanted {
                inner.push(Construct::from(CALL));
                recursion += 1;
            }
            let levels = 3 + outer.iter().chain(&inner).map(|c| c.levels).sum::<usize>();
            let (source, recursion, _) = template(
                (line, false),
                outer,
                &inner,
                Chain::After("|abs", 1),
                levels,
            );
            prop_assert_eq!(recursion, wanted);
            held(
                &source,
                bounds,
                past,
                (line + 1, levels),
                "maximum recursion limits",
            )
        }

        /// What the breaker's property says of a template a level past a
        /// bound that was read.
        const PAST_READ: &str = "a level past the bound was read";

        /// Statements nested in each other, fewer than `most`: as many as
        /// fit in the parser's recursion beside the most expressions drawn.
        fn statements(most: usize) -> impl Strategy<Value = Vec<Construct>> {
            prop::collection::vec(
                prop::sample::select(&STATEMENTS[..]).prop_map(Construct::from),
                0..most,
            )
        }

        /// Expressions nested in each other, fewer than `most`.
        fn expressions(most: usize) -> impl Strategy<Value = Vec<Construct>> {
            prop::collection::vec(
                prop::sample::select(&EXPRESSIONS[..]).prop_map(Construct::from),
                0..most,
            )
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]

            /// Any nesting of statements, of expressions and of a chain,
            /// `MAX_DEPTH` levels deep and spread over as many lines, is
            /// read, compiled and dropped on a small stack; one level deeper
            /// is refused with a syntax error on the line of its deepest
            /// leaf, whatever nests it.
            ///
            /// Verifies: REQ-TEMPLATE-6, REQ-TEMPLATE-7. Technique: property, boundary. Oracle: specification. Escape: ESC-19.
            #[test]
            fn any_nesting_is_read_at_the_tree_s_bound_and_refused_a_level_past_it(
                line in 0usize..3,
                outer in statements(40),
                inner in expressions(35),
                last in prop::sample::select(&CHAINS[..]),
                past in any::<bool>(),
            ) {
                the_tree_is_held(line, &outer, &inner, last, past, Bounds::TEMPLATE)?;
            }

            /// Any nesting of statements and expressions that makes the
            /// parser recurse `MAX_RECURSION` levels deep is read on a small
            /// stack; one level deeper is refused with a syntax error on
            /// its line.
            ///
            /// Verifies: REQ-TEMPLATE-6. Technique: property, boundary. Oracle: specification.
            #[test]
            fn any_nesting_is_read_at_the_recursion_s_bound_and_refused_a_level_past_it(
                line in 0usize..3,
                outer in statements(20),
                inner in expressions(20),
                past in any::<bool>(),
            ) {
                the_recursion_is_held(line, &outer, &inner, past, Bounds::TEMPLATE)?;
            }
        }

        /// The breakers: each bound lifted, the template a level past it
        /// is read, and the property that holds the bound fails -- so that
        /// it is the bound the properties see, for every construct.
        ///
        /// Verifies: REQ-TEMPLATE-6. Technique: boundary. Oracle: specification.
        #[test]
        fn with_either_bound_lifted_a_template_past_it_is_read_and_its_property_fails() {
            let lifted = Bounds {
                recursion: usize::MAX,
                depth: usize::MAX,
            };
            let past_read = |held: Result<(), TestCaseError>| {
                held.is_err_and(|failed| failed.to_string().contains(PAST_READ))
            };
            for statement in STATEMENTS.map(Construct::from) {
                for expression in EXPRESSIONS.map(Construct::from) {
                    for &last in &CHAINS {
                        let (outer, inner) = ([statement], [expression]);
                        assert!(past_read(the_tree_is_held(
                            0, &outer, &inner, last, true, lifted
                        )));
                        the_tree_is_held(0, &outer, &inner, last, false, lifted).unwrap();
                    }
                    let (outer, inner) = ([statement], [expression]);
                    assert!(past_read(the_recursion_is_held(
                        0, &outer, &inner, true, lifted
                    )));
                    the_recursion_is_held(0, &outer, &inner, false, lifted).unwrap();
                }
            }
        }
    }
}
