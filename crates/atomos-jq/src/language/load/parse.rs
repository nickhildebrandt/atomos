// SPDX-License-Identifier: Apache-2.0
//
// From jaq-core 3.1.2's `src/load/parse.rs` by Michael Faerber, under the MIT
// licence, whose notice is in this crate's ATTRIBUTION.md; adopted and
// changed for atomos as roadmap M24.46 records.

//! Follows `jaq-core`: `src/load/parse.rs`; its errors named for what they are,
//! its nesting counted against a bound of 128 (C-DEPTH-1).
//!
//! Parsing.

use super::lex::{StrPart, Tok, Token};
use super::{MOST_DEPTH, prec_climb};
use crate::language::ops;
use crate::language::path::{self, Path};

/// Parse error, storing what we expected and what we got instead.
pub(crate) type Error<S, T = S> = (Expect<S>, T);
/// Parse error that stores what token it found: an unexpected token, or the end of input.
pub(crate) type Unexpected<'t, S> = Error<S, Option<&'t Token<S>>>;

/// Type of token that we expected.
///
/// Each variant is annotated with jq programs that trigger it.
#[derive(Debug)]
pub(crate) enum Expect<S> {
    /// `if 0` (expected "then"), `reduce .` (expected "as"),
    /// `0 as $x` (expected "|"), `{(.)}` (expected ":")
    Just(S),
    /// `label`, `break`
    Var,
    /// `0 as`
    Pattern,
    /// `if 0 then 0`
    ElseOrEnd,
    /// `0 as [$x;]`
    CommaOrRBrack,
    /// `{a;}`
    CommaOrRBrace,
    /// `f(0:)`
    SemicolonOrRParen,
    /// an empty input, `-`, `()`
    Term,
    /// `.[].`
    Key,
    /// `def`, `import "foo" as`
    Ident,
    /// `def f()`
    Arg,
    /// `import`
    Str,
    /// `0;`
    Nothing,
    /// `- - - ... 0`, `1 | 1 | ... | 1`, nested past [`MOST_DEPTH`]
    Shallower,
}

impl<'a> Expect<&'a str> {
    /// String representation of an expected token.
    pub(crate) fn as_str(&self) -> &'a str {
        match self {
            Self::Just(s) => s,
            Self::Var => "variable",
            Self::Pattern => "pattern",
            Self::ElseOrEnd => "else or end",
            Self::CommaOrRBrack => "comma or right bracket",
            Self::CommaOrRBrace => "comma or right brace",
            Self::SemicolonOrRParen => "semicolon or right parenthesis",
            Self::Term => "term",
            Self::Key => "key",
            Self::Ident => "identifier",
            Self::Arg => "argument",
            Self::Str => "string",
            Self::Nothing => "nothing",
            Self::Shallower => "shallower nesting",
        }
    }
}

/// Output of a fallible parsing operation.
pub(crate) type Parsed<'s, 't, T> = Result<T, Unexpected<'t, &'s str>>;

/// Parser for jq programs.
pub(crate) struct Parser<'s, 't> {
    i: std::slice::Iter<'t, Token<&'s str>>,
    errors: Vec<Unexpected<'t, &'s str>>,
    /// How deep the term being read stands: the atoms it is inside and the
    /// operators before it in their chains.
    depth: usize,
}

/// Function from value to stream of values, such as `.[] | add / length`.
#[derive(Debug, Clone, Default)]
pub(crate) enum Term<S> {
    /// Identity, i.e. `.`
    #[default]
    Id,
    /// Recursion (`..`)
    Recurse,

    /// Integer or floating-point number
    Num(S),
    /// String
    ///
    /// This consists of an optional format filter starting with `@` (such as `@text`),
    /// followed by quoted string parts (such as `"Hello, \(.name)! \u263A"`).
    Str(Option<S>, Vec<StrPart<S, Self>>),
    /// Array, empty if `None`
    Arr(Option<Box<Self>>),
    /// Object, specifying its key-value pairs
    Obj(Vec<(Self, Option<Self>)>),

    /// Negation
    Neg(Box<Self>),

    /// Sequence of binary operations, e.g. `1 + 2 - 3 * 4`
    BinOp(Box<Self>, BinaryOp<S>, Box<Self>),

    /// Control flow variable declaration, e.g. `label $x | ...`
    Label(S, Box<Self>),
    /// Break out from control flow to location variable, e.g. `break $x`
    Break(S),

    /// `reduce` and `foreach`, e.g. `reduce .[] as $x (0; .+$x)`
    Fold(S, Box<Self>, Pattern<S>, Vec<Self>),
    /// `try` and optional `catch`
    TryCatch(Box<Self>, Option<Box<Self>>),
    /// If-then-else
    IfThenElse(Vec<(Self, Self)>, Option<Box<Self>>),

    /// Local definition
    Def(Vec<Def<S, Self>>, Box<Self>),
    /// Call to another filter, e.g. `map(.+1)`
    Call(S, Vec<Self>),
    /// Variable, such as `$x` (including leading '$')
    Var(S),

    /// Path such as `.a`, `.[][]."b"`, `f[0]`
    Path(Box<Self>, Path<Self>),
}

/// Variable-binding pattern, such as in `.[] as [$x, {$y, (f): $z}]`
#[derive(Debug, Clone)]
pub(crate) enum Pattern<S> {
    /// Variable
    Var(S),
    /// Array
    Arr(Vec<Self>),
    /// Object
    Obj(Vec<(Term<S>, Self)>),
}

/// Binary operators, such as `|`, `,`, `//`, ...
#[derive(Debug, Clone)]
pub(crate) enum BinaryOp<S> {
    /// Application, i.e. `l | r` if no string is given, else `l as $x | r`
    Pipe(Option<Pattern<S>>),
    /// Concatenation, i.e. `l, r`
    Comma,
    /// Alternation, i.e. `l // r`
    Alt,
    /// Logical disjunction, i.e. `l or r`
    Or,
    /// Logical conjunction, i.e. `l and r`
    And,
    /// Mathematical operation, e.g. `l + r`, `l - r`, ...
    Math(ops::Math),
    /// Comparison operation, e.g. `l == r`, `l <= r`, ...
    Cmp(ops::Cmp),
    /// Assignment, i.e. `l = r`,
    Assign,
    /// Update, i.e. `l |= r`
    Update,
    /// Mathematical assignment, i.e. `l += r`, `l -= r`, ...
    /// (this is identical to `r as $x | l |= . + $x`, ...)
    UpdateMath(ops::Math),
    /// `l //= r`
    UpdateAlt,
}

impl<S> Term<S> {
    /// The string `s`, without format and interpolation.
    pub(crate) fn from_str(s: S) -> Self {
        Self::Str(None, [StrPart::Str(s)].into())
    }

    /// `{}[]` returns zero values.
    pub(crate) fn empty() -> Self {
        // `[]`
        let path = (path::Part::Range(None, None), path::Opt::Essential);
        // `{}`
        let obj = Term::Obj(Vec::new());
        // `{}[]`
        Term::Path(obj.into(), Path(Vec::from([path])))
    }

    /// Perform precedence climbing of a term followed by operator-term pairs.
    ///
    /// Ensures that `... as $x | ...` is handled like `... as $x | (...)`.
    fn climb(self, tail: &mut impl Iterator<Item = (BinaryOp<S>, Self)>) -> Self {
        let tail = std::iter::from_fn(|| {
            tail.next().map(|(op, tm)| match op {
                BinaryOp::Pipe(Some(_)) => (op, tm.climb(tail)),
                _ => (op, tm),
            })
        });
        prec_climb::climb(self, tail)
    }
}

impl<S> Pattern<S> {
    /// The variables that the pattern binds, from left to right.
    pub(crate) fn vars(&self) -> Box<dyn Iterator<Item = &S> + '_> {
        match self {
            Pattern::Var(x) => Box::new(std::iter::once(x)),
            Pattern::Arr(a) => Box::new(a.iter().flat_map(Self::vars)),
            Pattern::Obj(o) => Box::new(o.iter().flat_map(|(_k, p)| p.vars())),
        }
    }
}

impl<'s, 't> Parser<'s, 't> {
    /// Initialise a new parser on a sequence of [`Token`]s.
    #[must_use]
    pub(crate) fn new(i: &'t [Token<&'s str>]) -> Self {
        Self {
            i: i.iter(),
            errors: Vec::new(),
            depth: 0,
        }
    }

    /// Read tokens with the given function.
    ///
    /// Returns [`Ok`] if the function consumes the whole output without producing any error.
    pub(crate) fn read<T: Default, F>(mut self, f: F) -> Result<T, Vec<Unexpected<'t, &'s str>>>
    where
        F: FnOnce(&mut Self) -> Parsed<'s, 't, T>,
    {
        let y = self.finish("", f);
        if self.errors.is_empty() {
            Ok(y)
        } else {
            Err(self.errors)
        }
    }

    /// Verifies that the remaining input tokens correspond to the given string.
    fn verify_last(&mut self, last: &'static str) -> Parsed<'s, 't, ()> {
        match (self.i.as_slice(), last) {
            ([], "") => Ok(()),
            ([Token(c, _)], last) if *c == last => Ok(()),
            ([], _) => Err((Expect::Just(last), None)),
            ([next, ..], "") => Err((Expect::Nothing, Some(next))),
            ([next, ..], _) => Err((Expect::Just(last), Some(next))),
        }
    }

    /// Run given parse function with given tokens, then reset tokens to previous tokens.
    fn with_tok<T>(&mut self, tokens: &'t [Token<&'s str>], f: impl FnOnce(&mut Self) -> T) -> T {
        let i = std::mem::replace(&mut self.i, tokens.iter());
        let y = f(self);
        self.i = i;
        y
    }

    /// Parse with given function, then
    /// ensure that remaining input tokens correspond to `last`, and
    /// return default if any error occurred.
    fn finish<T: Default, F>(&mut self, last: &'static str, f: F) -> T
    where
        F: FnOnce(&mut Self) -> Parsed<'s, 't, T>,
    {
        f(self)
            .and_then(|y| {
                self.verify_last(last)?;
                Ok(y)
            })
            .unwrap_or_else(|error| {
                self.errors.push(error);
                T::default()
            })
    }

    fn with<T: Default, F>(&mut self, tokens: &'t [Token<&'s str>], last: &'static str, f: F) -> T
    where
        F: FnOnce(&mut Self) -> Parsed<'s, 't, T>,
    {
        self.with_tok(tokens, |p| p.finish(last, f))
    }

    /// Parse with the given function, and rewind input if it returns `None`.
    fn maybe<T>(&mut self, f: impl Fn(&mut Self) -> Option<T>) -> Option<T> {
        let i = self.i.clone();
        let y = f(self);
        // rewind to previous state in case of non-match
        if y.is_none() {
            self.i = i;
        }
        y
    }

    /// Parse with the given function, and rewind input if it returns `Ok(None)`.
    fn try_maybe<T, F>(&mut self, f: F) -> Parsed<'s, 't, Option<T>>
    where
        F: Fn(&mut Self) -> Parsed<'s, 't, Option<T>>,
    {
        let i = self.i.clone();
        let y = f(self)?;
        // rewind to previous state in case of non-match
        if y.is_none() {
            self.i = i;
        }
        Ok(y)
    }

    fn many1<T>(
        &mut self,
        f: impl Fn(&mut Self) -> Parsed<'s, 't, T>,
        sep: &'s str,
        allow_trailing_sep: bool,
        last: &'s str,
        expect: Expect<&'s str>,
    ) -> Parsed<'s, 't, Vec<T>> {
        let mut y = Vec::from([f(self)?]);
        let get_last = |p: &mut Self| p.i.next().filter(|Token(s, _)| *s == last);
        let next_last = |p: &mut Self| allow_trailing_sep && p.maybe(get_last).is_some();
        loop {
            match self.i.next() {
                Some(Token(s, _)) if *s == last => break,
                Some(Token(s, _)) if *s == sep && next_last(self) => break,
                Some(Token(s, _)) if *s == sep => y.push(f(self)?),
                next => return Err((expect, next)),
            }
        }
        Ok(y)
    }

    /// Parse sequence of shape `f ("," f)* ","? "}"`.
    fn obj_items<T, F>(&mut self, f: F) -> Parsed<'s, 't, Vec<T>>
    where
        F: Fn(&mut Self) -> Parsed<'s, 't, T>,
    {
        self.many1(f, ",", true, "}", Expect::CommaOrRBrace)
    }

    /// Parse `("(" arg (";" arg)* ")")?`.
    fn args<T>(&mut self, f: fn(&mut Self) -> Parsed<'s, 't, T>) -> Vec<T> {
        self.maybe(|p| match p.i.next() {
            Some(Token(full, Tok::Block(tokens))) if full.starts_with('(') => {
                Some(p.with(tokens, "", |p| {
                    p.many1(f, ";", false, ")", Expect::SemicolonOrRParen)
                }))
            }
            _ => None,
        })
        .unwrap_or_default()
    }

    /// Parse a binary operator, including `,` if `with_comma` is true.
    fn op(&mut self, with_comma: bool) -> Parsed<'s, 't, Option<BinaryOp<&'s str>>> {
        use ops::{Cmp, Math};
        self.try_maybe(|p| match p.i.next() {
            Some(Token(s, _)) => Ok(Some(match *s {
                "|" => BinaryOp::Pipe(None),
                "as" => {
                    let x = p.pattern()?;
                    p.just("|")?;
                    BinaryOp::Pipe(Some(x))
                }
                "," if with_comma => BinaryOp::Comma,
                "+" => BinaryOp::Math(Math::Add),
                "-" => BinaryOp::Math(Math::Sub),
                "*" => BinaryOp::Math(Math::Mul),
                "/" => BinaryOp::Math(Math::Div),
                "%" => BinaryOp::Math(Math::Rem),
                "=" => BinaryOp::Assign,
                "|=" => BinaryOp::Update,
                "+=" => BinaryOp::UpdateMath(Math::Add),
                "-=" => BinaryOp::UpdateMath(Math::Sub),
                "*=" => BinaryOp::UpdateMath(Math::Mul),
                "/=" => BinaryOp::UpdateMath(Math::Div),
                "%=" => BinaryOp::UpdateMath(Math::Rem),
                "<" => BinaryOp::Cmp(Cmp::Lt),
                ">" => BinaryOp::Cmp(Cmp::Gt),
                "<=" => BinaryOp::Cmp(Cmp::Le),
                ">=" => BinaryOp::Cmp(Cmp::Ge),
                "==" => BinaryOp::Cmp(Cmp::Eq),
                "!=" => BinaryOp::Cmp(Cmp::Ne),
                "//" => BinaryOp::Alt,
                "//=" => BinaryOp::UpdateAlt,
                "or" => BinaryOp::Or,
                "and" => BinaryOp::And,
                _ => return Ok(None),
            })),
            None => Ok(None),
        })
    }

    /// If the next token corresponds to `c`, return its string and advance input.
    fn char0(&mut self, c: char) -> Option<&'s str> {
        self.maybe(|p| match p.i.next() {
            Some(Token(s, _)) if s.chars().eq([c]) => Some(*s),
            _ => None,
        })
    }

    /// If the next token starts with `.`, but is not `..`,
    /// return the string after the initial `.` and advance input.
    ///
    /// This matches `.` and `.key`, where `key` is any valid identifier that matches
    /// `[a-zA-Z_][a-zA-Z0-9_]*`.
    fn dot(&mut self) -> Option<&'s str> {
        self.maybe(|p| match p.i.next() {
            Some(Token(c, _)) if *c != ".." => c.strip_prefix('.'),
            _ => None,
        })
    }

    fn terminated<T, F>(&mut self, f: F) -> Parsed<'s, 't, T>
    where
        F: FnOnce(&mut Self) -> Parsed<'s, 't, T>,
    {
        let y = f(self)?;
        self.just(";")?;
        Ok(y)
    }

    fn just(&mut self, c: &'static str) -> Parsed<'s, 't, &'s str> {
        match self.i.next() {
            Some(Token(s, _)) if *s == c => Ok(*s),
            next => Err((Expect::Just(c), next)),
        }
    }

    fn var(&mut self) -> Parsed<'s, 't, &'s str> {
        match self.i.next() {
            Some(Token(x, Tok::Var)) => Ok(*x),
            next => Err((Expect::Var, next)),
        }
    }

    fn pattern(&mut self) -> Parsed<'s, 't, Pattern<&'s str>> {
        match self.i.next() {
            Some(Token(x, Tok::Var)) => Ok(Pattern::Var(*x)),
            next @ Some(Token(full, Tok::Block(tokens))) => match &full[..1] {
                "[" => Ok(Pattern::Arr(self.with(tokens, "", |p| {
                    p.many1(Self::pattern, ",", false, "]", Expect::CommaOrRBrack)
                }))),
                "{" => Ok(Pattern::Obj(
                    self.with(tokens, "", |p| p.obj_items(Self::pat_obj_entry)),
                )),
                _ => Err((Expect::Pattern, next)),
            },
            next => Err((Expect::Pattern, next)),
        }
    }

    /// Parse a term.
    ///
    /// Only if `with_comma` is true, the parsed term may be of the shape `t, u`.
    /// This matters for the parsing of object values, such as `{k1: v1, k2: v2}`:
    /// if we would permit terms of the shape `t, u` inside objects,
    /// then this would be parsed like `{k1: (v1, k2): v2}`, which is invalid.
    ///
    /// Each operator of the chain but `,` counts one level of
    /// [`MOST_DEPTH`] for the atoms after it: such a chain becomes as deep
    /// a tree. A chain of commas is grouped as a balanced tree, as deep as
    /// the logarithm of its length, so that a list of any length is read.
    fn term_with_comma(&mut self, with_comma: bool) -> Parsed<'s, 't, Term<&'s str>> {
        let depth = self.depth;
        let term = self.chain(with_comma);
        self.depth = depth;
        term
    }

    /// Parse a chain of atoms and binary operators, each operator but `,`
    /// deepening the atoms after it: a `|` or a binding (`as $x |`) for the
    /// rest of the chain, any other operator until the next `,` or `|`,
    /// where the items of a list start again as deep as the list.
    fn chain(&mut self, with_comma: bool) -> Parsed<'s, 't, Term<&'s str>> {
        let start = self.depth;
        let mut pipes = 0;
        let head = self.atom()?;
        let mut tail = Vec::new();
        while let Some(op) = self.op(with_comma)? {
            match op {
                BinaryOp::Comma => self.depth = start + pipes,
                BinaryOp::Pipe(_) => {
                    pipes += 1;
                    self.depth = start + pipes;
                }
                _ => self.depth += 1,
            }
            tail.push((op, self.atom()?));
        }
        Ok(head.climb(&mut tail.into_iter()))
    }

    /// Parse an atomic term.
    ///
    /// A term `t` is atomic if and only if `try t catch 0` is syntactically correct.
    /// For example, the term `1 + 2` is not atomic, because `try 1 + 2 catch 0` is invalid.
    /// However, the term `.[]` is atomic, because `try .[] catch 0` is valid.
    ///
    /// An atom deeper than [`MOST_DEPTH`] is refused: the parser, the
    /// compiler and the interpreter each recurse once a level.
    fn atom(&mut self) -> Parsed<'s, 't, Term<&'s str>> {
        let depth = self.depth;
        let atom = self.deepen().and_then(|()| self.atom_within());
        self.depth = depth;
        atom
    }

    /// One level deeper for what follows, refused past [`MOST_DEPTH`]; the
    /// caller restores the depth it began at.
    fn deepen(&mut self) -> Parsed<'s, 't, ()> {
        if self.depth > MOST_DEPTH {
            return Err((Expect::Shallower, self.i.as_slice().first()));
        }
        self.depth += 1;
        Ok(())
    }

    /// Parse an atomic term, its depth counted.
    fn atom_within(&mut self) -> Parsed<'s, 't, Term<&'s str>> {
        let tm = match self.i.next() {
            Some(Token("-", _)) => Term::Neg(Box::new(self.atom()?)),
            Some(Token("def", _)) => {
                let head = self.def_tail()?;
                let tail = self.defs()?;
                let tm = self.term()?;
                Term::Def(std::iter::once(head).chain(tail).collect(), Box::new(tm))
            }
            Some(Token("if", _)) => self.if_then_else()?,
            Some(Token("try", _)) => {
                let try_ = self.atom()?;
                let catch = self.try_maybe(|p| match p.i.next() {
                    Some(Token("catch", _)) => Ok(Some(p.atom()?)),
                    _ => Ok(None),
                })?;
                Term::TryCatch(Box::new(try_), catch.map(Box::new))
            }
            Some(Token("label", _)) => {
                let x = self.var()?;
                self.just("|")?;
                let tm = self.term()?;
                Term::Label(x, Box::new(tm))
            }
            Some(Token("break", _)) => Term::Break(self.var()?),
            Some(Token(fold @ ("reduce" | "foreach"), _)) => {
                let xs = self.atom()?;
                self.just("as")?;
                let x = self.pattern()?;
                let args = self.args(Self::term);
                Term::Fold(*fold, Box::new(xs), x, args)
            }
            Some(Token(id, Tok::Var)) => Term::Var(*id),
            Some(Token(id, Tok::Fmt)) => {
                let s = self.maybe(|p| match p.i.next() {
                    Some(Token(_, Tok::Str(parts))) => Some(p.str_parts(parts)),
                    _ => None,
                });
                match s {
                    None => Term::Call(*id, self.args(Self::term)),
                    Some(parts) => Term::Str(Some(*id), parts),
                }
            }
            Some(Token(id, Tok::Word)) => Term::Call(*id, self.args(Self::term)),
            Some(Token("..", _)) => Term::Recurse,
            Some(Token(c, Tok::Sym)) if c.starts_with('.') => self.dot_path(c)?,
            Some(Token(n, Tok::Num)) => Term::Num(*n),
            next @ Some(Token(full, Tok::Block(tokens))) => match &full[..1] {
                "[" if matches!(tokens[..], [Token("]", _)]) => Term::Arr(None),
                "{" if matches!(tokens[..], [Token("}", _)]) => Term::Obj(Vec::new()),
                "[" => Term::Arr(Some(Box::new(self.with(tokens, "]", Self::term)))),
                "{" => self.with(tokens, "", |p| p.obj_items(Self::obj_entry).map(Term::Obj)),
                "(" => self.with(tokens, ")", Self::term),
                // the lexer opens a block only with one of the three above
                _ => return Err((Expect::Term, next)),
            },
            Some(Token(_, Tok::Str(parts))) => Term::Str(None, self.str_parts(parts)),
            next => return Err((Expect::Term, next)),
        };

        let tm = match self.opt() {
            path::Opt::Optional => Term::TryCatch(Box::new(tm), None),
            path::Opt::Essential => tm,
        };

        let path = self.path()?;
        Ok(if path.0.is_empty() {
            tm
        } else {
            Term::Path(Box::new(tm), path)
        })
    }

    /// Parse what follows `if`: `if_1 then then_1 (elif ... then ...)* (else else_)? end`.
    ///
    /// Each `elif` counts one level of [`MOST_DEPTH`]: the compiler nests
    /// what follows it within the `else` before it.
    fn if_then_else(&mut self) -> Parsed<'s, 't, Term<&'s str>> {
        let depth = self.depth;
        let term = self.if_then_else_within();
        self.depth = depth;
        term
    }

    /// Parse what follows `if`, its depth restored by the caller.
    fn if_then_else_within(&mut self) -> Parsed<'s, 't, Term<&'s str>> {
        let if_then = |p: &mut Self| -> Parsed<'s, 't, _> {
            let if_ = p.term()?;
            p.just("then")?;
            Ok((if_, p.term()?))
        };
        let mut if_thens = Vec::from([if_then(self)?]);
        let else_ = loop {
            match self.i.next() {
                Some(Token("elif", _)) => {
                    self.deepen()?;
                    if_thens.push(if_then(self)?);
                }
                Some(Token("else", _)) => {
                    let else_ = self.term()?;
                    self.just("end")?;
                    break Some(else_);
                }
                Some(Token("end", _)) => break None,
                next => return Err((Expect::ElseOrEnd, next)),
            }
        };
        Ok(Term::IfThenElse(if_thens, else_.map(Box::new)))
    }

    /// Parse a term that starts with the symbol `c` that starts with `.`: `.`, `.key`, or `."key"`,
    /// and the path that follows it.
    fn dot_path(&mut self, c: &'s str) -> Parsed<'s, 't, Term<&'s str>> {
        let key = if c.len() > 1 {
            Some(Term::from_str(&c[1..]))
        } else {
            // this returns None on things like "@json .",
            // whereas it should return an error instead
            self.maybe(|p| p.str_key().ok())
        };

        Ok(if let Some(key) = key {
            let head = (path::Part::Index(key), self.opt());
            let path = std::iter::once(head).chain(self.path()?.0).collect();
            Term::Path(Box::new(Term::Id), Path(path))
        } else {
            Term::Id
        })
    }

    /// Parse a term such as `.[] | .+1`.
    pub(crate) fn term(&mut self) -> Parsed<'s, 't, Term<&'s str>> {
        self.term_with_comma(true)
    }

    /// Parse a pattern object entry.
    ///
    /// Examples:
    ///
    /// * `$x`
    /// * `(f): pat`
    /// * ` a : pat`
    /// * `"a": pat`
    fn pat_obj_entry(&mut self) -> Parsed<'s, 't, (Term<&'s str>, Pattern<&'s str>)> {
        let i = self.i.clone();
        let key = match self.i.next() {
            Some(Token(x, Tok::Var)) => return Ok((Term::from_str(&x[1..]), Pattern::Var(*x))),
            Some(Token(full, Tok::Block(tokens))) if full.starts_with('(') => {
                self.with(tokens, ")", Self::term)
            }
            Some(Token(id, Tok::Word)) if !id.contains("::") => Term::from_str(*id),
            _ => {
                self.i = i;
                self.str_key()?
            }
        };
        self.just(":")?;
        Ok((key, self.pattern()?))
    }

    /// Parse an object entry.
    ///
    /// An object is written as `{e1, ..., en}`, where `ei` is an object entry.
    /// An example of an object entry is `"key": value` or `(key): value`.
    /// When the key is a term surrounded by parentheses, a value is required,
    /// otherwise the value may be omitted (e.g. `"key"` or `$x`).
    fn obj_entry(&mut self) -> Parsed<'s, 't, (Term<&'s str>, Option<Term<&'s str>>)> {
        let i = self.i.clone();
        let key = match self.i.next() {
            Some(Token(full, Tok::Block(tokens))) if full.starts_with('(') => {
                let k = self.with(tokens, ")", Self::term);
                self.just(":")?;
                return Ok((k, Some(self.term_with_comma(false)?)));
            }
            Some(Token(id, Tok::Var)) => Term::Var(*id),
            Some(Token(id, Tok::Word)) if !id.contains("::") => Term::from_str(*id),
            _ => {
                self.i = i;
                self.str_key()?
            }
        };
        let v = self.char0(':').map(|_| self.term_with_comma(false));
        Ok((key, v.transpose()?))
    }

    fn str_parts(
        &mut self,
        parts: &'t [StrPart<&'s str, Token<&'s str>>],
    ) -> Vec<StrPart<&'s str, Term<&'s str>>> {
        let parts = parts.iter().map(|part| match part {
            StrPart::Str(s) => StrPart::Str(*s),
            StrPart::Term(Token(full, Tok::Block(tokens))) if full.starts_with('(') => {
                StrPart::Term(self.with(tokens, ")", Self::term))
            }
            // the lexer makes an interpolation only of a block in parentheses
            StrPart::Term(token) => {
                self.errors.push((Expect::Term, Some(token)));
                StrPart::Term(Term::default())
            }
            StrPart::Char(c) => StrPart::Char(*c),
        });
        parts.collect()
    }

    /// Parse a path, such as `[0].a."b"[]`.
    ///
    /// Each part counts one level of [`MOST_DEPTH`]: the interpreter
    /// nests the parts after it within it.
    fn path(&mut self) -> Parsed<'s, 't, Path<Term<&'s str>>> {
        let depth = self.depth;
        let path = self.path_within();
        self.depth = depth;
        path
    }

    /// Parse a path, its depth restored by the caller.
    fn path_within(&mut self) -> Parsed<'s, 't, Path<Term<&'s str>>> {
        let mut path = Vec::new();
        loop {
            let part = match self.path_part_opt() {
                Some(part_opt) => part_opt,
                None => match self.dot() {
                    Some("") => match self.path_part_opt() {
                        Some(part_opt) => part_opt,
                        None => (path::Part::Index(self.str_key()?), self.opt()),
                    },
                    Some(key) => (path::Part::Index(Term::from_str(key)), self.opt()),
                    None => return Ok(Path(path)),
                },
            };
            path.push(part);
            self.deepen()?;
        }
    }

    /// Parse `[]`, `[t]`, `[t:]`, `[t:t]`, `[:t]` (all without brackets).
    fn path_part(&mut self) -> Parsed<'s, 't, path::Part<Term<&'s str>>> {
        use path::Part::{Index, Range};
        let done = |p: &Self| matches!(p.i.as_slice(), [Token("]", _)]);
        Ok(if done(self) {
            Range(None, None)
        } else if self.char0(':').is_some() {
            Range(None, Some(self.term()?))
        } else {
            let tm = self.term()?;
            if self.char0(':').is_some() {
                if done(self) {
                    Range(Some(tm), None)
                } else {
                    Range(Some(tm), Some(self.term()?))
                }
            } else {
                Index(tm)
            }
        })
    }

    fn path_part_opt(&mut self) -> Option<(path::Part<Term<&'s str>>, path::Opt)> {
        let part = self.maybe(|p| match p.i.next() {
            Some(Token(full, Tok::Block(tokens))) if full.starts_with('[') => {
                Some(p.with(tokens, "]", Self::path_part))
            }
            _ => None,
        })?;
        Some((part, self.opt()))
    }

    fn str_key(&mut self) -> Parsed<'s, 't, Term<&'s str>> {
        match self.i.next() {
            Some(Token(id, Tok::Fmt)) => match self.i.next() {
                Some(Token(_, Tok::Str(parts))) => Ok(Term::Str(Some(*id), self.str_parts(parts))),
                next => Err((Expect::Str, next)),
            },
            Some(Token(_, Tok::Str(parts))) => Ok(Term::Str(None, self.str_parts(parts))),
            next => Err((Expect::Key, next)),
        }
    }

    fn opt(&mut self) -> path::Opt {
        let mut opt = path::Opt::Essential;
        while self.char0('?').is_some() {
            opt = path::Opt::Optional;
        }
        opt
    }

    /// Parse a sequence of definitions, such as `def x: 1; def y: 2;`.
    pub(crate) fn defs(&mut self) -> Parsed<'s, 't, Vec<Def<&'s str>>> {
        let head = |p: &mut Self| p.just("def").ok();
        std::iter::from_fn(|| self.maybe(head).map(|_| self.def_tail())).collect()
    }

    /// Parse `name args ":" term ";"`.
    fn def_tail(&mut self) -> Parsed<'s, 't, Def<&'s str, Term<&'s str>>> {
        let name = match self.i.next() {
            Some(Token(w, Tok::Word | Tok::Fmt)) if !w.contains("::") => *w,
            next => return Err((Expect::Ident, next)),
        };
        let args = self.args(|p| match p.i.next() {
            Some(Token(w, Tok::Word | Tok::Var)) if !w.contains("::") => Ok(*w),
            next => Err((Expect::Arg, next)),
        });
        self.just(":")?;

        let body = self.term()?;
        self.just(";")?;

        Ok(Def { name, args, body })
    }

    fn bare_str(&mut self) -> Parsed<'s, 't, &'s str> {
        match self.i.next() {
            next @ Some(Token(_, Tok::Str(parts))) => match parts[..] {
                [StrPart::Str(s)] => Ok(s),
                _ => Err((Expect::Str, next)),
            },
            next => Err((Expect::Str, next)),
        }
    }

    /// Parse what comes after an include / import.
    fn dep(&mut self, import: bool) -> Parsed<'s, 't, Dep<&'s str>> {
        let path = self.bare_str()?;
        let name = import.then(|| {
            self.just("as")?;
            match self.i.next() {
                Some(Token(v, Tok::Word | Tok::Var)) => Ok(*v),
                next => Err((Expect::Ident, next)),
            }
        });
        let name = name.transpose()?;
        let meta = !matches!(self.i.as_slice(), [Token(";", _), ..]);
        let meta = meta.then(|| self.term()).transpose()?;
        Ok((path, name, meta))
    }

    /// Parse a module with a body returned by the given function.
    pub(crate) fn module<B, F>(&mut self, f: F) -> Parsed<'s, 't, Module<&'s str, B>>
    where
        F: FnOnce(&mut Self) -> Parsed<'s, 't, B>,
    {
        // A module's metadata is read, and kept by nothing: no module file is
        // loaded.
        self.maybe(|p| match p.i.next() {
            Some(Token("module", _)) => Some(p.terminated(Self::term)),
            _ => None,
        })
        .transpose()?;

        let deps = std::iter::from_fn(|| {
            self.maybe(|p| match p.i.next() {
                Some(Token("include", _)) => Some(p.terminated(|p| p.dep(false))),
                Some(Token("import", _)) => Some(p.terminated(|p| p.dep(true))),
                _ => None,
            })
        })
        .collect::<Parsed<'s, 't, _>>()?;

        let body = f(self)?;

        Ok(Module { deps, body })
    }
}

type Dep<S> = (S, Option<S>, Option<Term<S>>);

/// jq module, consisting of imports/includes and a body, its metadata read and dropped.
///
/// Example (where the body is a sequence of definitions):
///
/// ~~~ jq
/// module {};
///
/// import "foo" as foo;
/// include "bar";
///
/// def iter: .[];
/// ~~~
#[derive(Debug, Default)]
pub(crate) struct Module<S, B> {
    /// includes and imports: each path, with its name if imported, and its metadata
    pub(crate) deps: Vec<Dep<S>>,
    /// everything that comes after the metadata and the includes and imports
    pub(crate) body: B,
}

/// jq definition, consisting of a name, optional arguments, and a body.
///
/// Examples:
///
/// ~~~ jq
/// def pi: 3.1415;
/// def double($x): $x + $x;
/// def map(f): [.[] | f];
/// def recurse(f; cond): recurse(f | select(cond));
/// ~~~
#[derive(Debug, Clone)]
pub(crate) struct Def<S = &'static str, F = Term<S>> {
    /// name, e.g. `"double"` or `"map"`
    pub(crate) name: S,
    /// arguments, e.g. `["$x"]`, `["f"]`, or `["f", "cond"]`
    pub(crate) args: Vec<S>,
    /// right-hand side, e.g. a term corresponding to `[.[] | f]`
    pub(crate) body: F,
}

impl<S, F> Def<S, F> {
    /// Make a definition of the given name, arguments and body.
    pub(crate) fn new(name: S, args: Vec<S>, body: F) -> Self {
        Self { name, args, body }
    }
}

impl<S> prec_climb::Op for BinaryOp<S> {
    fn precedence(&self) -> usize {
        use ops::{Cmp, Math};
        match self {
            Self::Pipe(None) => 0,
            Self::Comma => 1,
            Self::Pipe(Some(_)) => 2,
            Self::Assign | Self::Update | Self::UpdateMath(_) | Self::UpdateAlt => 3,
            Self::Alt => 4,
            Self::Or => Self::Alt.precedence() + 1,
            Self::And => Self::Or.precedence() + 1,
            Self::Cmp(Cmp::Eq | Cmp::Ne) => Self::And.precedence() + 1,
            Self::Cmp(Cmp::Lt | Cmp::Gt | Cmp::Le | Cmp::Ge) => Self::And.precedence() + 2,
            Self::Math(Math::Add | Math::Sub) => Self::And.precedence() + 3,
            Self::Math(Math::Mul | Math::Div) => Self::Math(Math::Add).precedence() + 1,
            Self::Math(Math::Rem) => Self::Math(Math::Mul).precedence() + 1,
        }
    }

    fn associativity(&self) -> prec_climb::Associativity {
        use prec_climb::Associativity;
        match self {
            Self::Pipe(_) | Self::Assign | Self::Update | Self::UpdateMath(_) | Self::UpdateAlt => {
                Associativity::Right
            }
            _ => Associativity::Left,
        }
    }

    fn regroups(&self) -> bool {
        matches!(self, Self::Comma)
    }
}

impl<S> prec_climb::Expr<BinaryOp<S>> for Term<S> {
    fn from_op(lhs: Self, op: BinaryOp<S>, rhs: Self) -> Self {
        Self::BinOp(Box::new(lhs), op, Box::new(rhs))
    }
}

#[cfg(test)]
mod tests {
    use super::{Expect, Parser, Term};
    use crate::language::load::lex::{StrPart, Tok, Token};

    /// Verifies: REQ-JQ-6. Technique: partition. Oracle: specification (a
    /// filter nested past the depth the parser reads is said to want
    /// shallower nesting).
    #[test]
    fn nesting_past_the_depth_is_said_to_want_shallower_nesting() {
        assert_eq!(Expect::<&str>::Shallower.as_str(), "shallower nesting");
    }

    /// Verifies: REQ-JQ-6. Technique: partition. Oracle: specification
    /// (tokens that the lexer never makes -- a block opened by another
    /// delimiter, an interpolation of no block in parentheses, a block
    /// without its closing delimiter -- are refused as errors, and no
    /// panic).
    #[test]
    fn tokens_the_lexer_never_makes_are_refused() {
        let block = [Token("<1>", Tok::Block(Vec::new()))];
        let refused = Parser::new(&block).term();
        assert!(matches!(
            refused,
            Err((Expect::Term, Some(Token("<1>", _))))
        ));

        let interpolation = [StrPart::Term(Token("x", Tok::Word))];
        let mut parser = Parser::new(&[]);
        let parts = parser.str_parts(&interpolation);
        assert!(matches!(parts.as_slice(), [StrPart::Term(Term::Id)]));
        let refused = parser.errors.as_slice();
        assert!(matches!(
            refused,
            [(Expect::Term, Some(Token("x", Tok::Word)))]
        ));

        let mut parser = Parser::new(&[]);
        let unclosed = parser.verify_last("]");
        assert!(matches!(unclosed, Err((Expect::Just("]"), None))));
    }
}
