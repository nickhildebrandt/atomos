// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/equation-parser.vala`; ported to Rust, arguments parsed
//! once and nesting bounded by the budget.
//!
//! The tree of an expression: the grammar and the tree building of
//! lib/equation-parser.vala, GNOME Calculator's `Parser`.
//!
//! The grammar is upstream's recursive descent -- `statement`,
//! `expression`, `expression_1`, `expression_2`, `variable`,
//! `function_invocation`, `term`, `term_2`, `conversion` and
//! `function_definition` -- and the tree is built as upstream builds it, by
//! inserting each node beside the rightmost one by precedence: a node climbs
//! past every node of higher precedence (or of equal precedence, unless it
//! associates to the right) and takes what it climbed past as its left
//! operand, a unary node as its operand. Every bracket and every function
//! call adds [`DEPTH`] to the precedence of what is inside. The algorithm is
//! kept literally, not re-derived as a Pratt parser, so that the many
//! special cases of the language (the porting specification, 2.5) come out
//! as upstream's: `x + y%`, the implicit multiplications, `log\u{2082} 8`,
//! `sin\u{b2} 30`, `2^10 mod 7`.
//!
//! Three things differ from upstream, each a correction of 13: a function's
//! arguments are parsed here, once, rather than re-lexed and re-parsed from
//! their joined text at every evaluation (#7); `log 2 (8)` takes the base as
//! one more argument rather than appending it at every bracket (#6); and a
//! function definition keeps its expression and description as written
//! rather than re-joined from tokens (#5). Brackets, functions and operator
//! chains nest no deeper than the budget's `nesting`, so that neither the
//! parser nor the evaluator can exhaust the stack.

use std::ops::Range;
use std::sync::Arc;

use crate::budget::Budget;
use crate::error::{Error, Kind};
use crate::lexer::{Names, Token, TokenKind};
use crate::text::Text;

/// The index of a node in its tree.
pub(crate) type NodeId = usize;

/// What precedence a whole bracket level adds (`Precedence.DEPTH`).
pub const DEPTH: u32 = 13;

/// Upstream's `Precedence` values.
mod precedence {
    /// A conversion, `in` or `to`: the loosest.
    pub(super) const CONVERT: u32 = 0;
    /// A unit after a number.
    pub(super) const UNIT: u32 = 1;
    /// The top of an expression.
    pub(super) const TOP: u32 = 2;
    /// Addition and subtraction.
    pub(super) const ADD_SUBTRACT: u32 = 3;
    /// Multiplication, explicit or implied.
    pub(super) const MULTIPLY: u32 = 4;
    /// Division and the modulus.
    pub(super) const DIVIDE: u32 = 5;
    /// Boolean negation.
    pub(super) const NOT: u32 = 6;
    /// A function applied to its argument.
    pub(super) const FUNCTION: u32 = 7;
    /// The boolean operators and shifts.
    pub(super) const BOOLEAN: u32 = 8;
    /// A percentage.
    pub(super) const PERCENTAGE: u32 = 9;
    /// A power and a root.
    pub(super) const POWER: u32 = 10;
    /// A factorial.
    pub(super) const FACTORIAL: u32 = 11;
    /// A number next to a variable: the tightest.
    pub(super) const NUMBER_VARIABLE: u32 = 12;
    /// What a whole bracket level adds.
    pub(super) const DEPTH: u32 = super::DEPTH;
}

/// How operators of equal precedence group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Associativity {
    /// `a - b - c` is `(a - b) - c`.
    Left,
    /// `a ^ b ^ c` is `a ^ (b ^ c)`.
    Right,
}

/// One argument of a function call: its tree, or why it could not be
/// parsed, which the call fails with when it is evaluated.
pub(crate) type Argument = Result<Tree, Error>;

/// What a node of the tree is (upstream's `ParseNode` subclasses).
#[derive(Debug, Clone, PartialEq)]
pub enum NodeKind {
    /// A number literal.
    Constant,
    /// A name that is no value: the target of an assignment, a unit of a
    /// conversion, the superscript of a power.
    Name,
    /// A variable, or a product of one-letter variables.
    Variable,
    /// A variable raised to a superscript power, its last letter alone where
    /// it is a product.
    VariableWithPower,
    /// The name of a called or defined function.
    FunctionName,
    /// The arguments of a call, parsed, and the base `log 2 (8)` writes
    /// before them.
    FunctionArguments {
        /// The arguments, each parsed on its own.
        arguments: Vec<Argument>,
        /// The base of `log n (x)`, as written.
        base: Option<String>,
    },
    /// The expression and description of a function definition.
    FunctionDescription,
    /// A function call, its name left and its arguments right.
    Function,
    /// `name = expression`.
    Assign,
    /// `name(a; b) = expression @ description`.
    AssignFunction,
    /// `-x`.
    UnaryMinus,
    /// `|x|`.
    Absolute,
    /// `\u{230a}x\u{230b}`.
    Floor,
    /// `\u{2308}x\u{2309}`.
    Ceiling,
    /// `{x}`.
    FractionalPart,
    /// `[x]`.
    Round,
    /// `x%`.
    Percent,
    /// `x!`.
    Factorial,
    /// `not x`.
    Not,
    /// `x + y`, or `x + y%` where `percentage` is set.
    Add {
        /// Whether it is `x \u{d7} (1 + y / 100)`.
        percentage: bool,
    },
    /// `x - y`, or `x - y%` where `percentage` is set.
    Subtract {
        /// Whether it is `x \u{d7} (1 - y / 100)`.
        percentage: bool,
    },
    /// `x \u{d7} y`, written or implied.
    Multiply,
    /// `x \u{f7} y`.
    Divide,
    /// `x mod y`.
    Modulus,
    /// A shift of the kind of its token.
    Shift,
    /// An `n`-th root: of a fixed degree, or of the degree its sub- or
    /// superscript token writes.
    Root {
        /// The fixed degree, or zero.
        degree: i64,
        /// The token of a written degree.
        degree_token: Option<usize>,
    },
    /// `x ^ y`.
    Power,
    /// `x` to a superscript power.
    PowerInteger,
    /// `x \u{2227} y`.
    And,
    /// `x \u{22bc} y`.
    Nand,
    /// `x \u{2228} y`.
    Or,
    /// `x \u{22bd} y`.
    Nor,
    /// `x \u{22bb} y`.
    Xor,
    /// `x \u{2299} y`.
    Xnor,
    /// `x in hex`.
    ConvertBase,
    /// `x unit in unit`.
    ConvertNumber,
}

/// One node of the tree.
#[derive(Debug, Clone, PartialEq)]
pub struct Node {
    /// What it is.
    pub kind: NodeKind,
    /// The tokens it stands for, as indices into the tree's tokens.
    pub tokens: Range<usize>,
    /// Its precedence, depth included.
    pub precedence: u32,
    /// How it groups with nodes of its precedence.
    pub associativity: Associativity,
    /// Its parent.
    pub parent: Option<NodeId>,
    /// Its left operand.
    pub left: Option<NodeId>,
    /// Its right operand, or its only one.
    pub right: Option<NodeId>,
    /// The text it carries: a name, a superscript, an expression.
    pub value: Option<String>,
}

/// The tree of one expression, with the tokens it was made of.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Tree {
    /// The tokens of the whole expression, the last the end: shared by the
    /// trees of a call's arguments, whose nodes index the same tokens.
    pub tokens: Arc<[Token]>,
    /// The nodes.
    pub nodes: Vec<Node>,
    /// The node evaluated first.
    pub root: Option<NodeId>,
    /// A failure the lexer noted that the grammar did not stop at: the
    /// expression fails with it once it is evaluated.
    pub failure: Option<Error>,
}

impl Tree {
    /// The node of an index.
    #[must_use]
    pub(crate) fn node(&self, id: NodeId) -> &Node {
        &self.nodes[id]
    }

    /// The first token of a node.
    #[must_use]
    pub(crate) fn first_token(&self, id: NodeId) -> Option<&Token> {
        let tokens = &self.nodes[id].tokens;
        if tokens.is_empty() {
            None
        } else {
            self.tokens.get(tokens.start)
        }
    }

    /// The last token of a node.
    #[must_use]
    pub(crate) fn last_token(&self, id: NodeId) -> Option<&Token> {
        let tokens = &self.nodes[id].tokens;
        if tokens.is_empty() {
            None
        } else {
            self.tokens.get(tokens.end - 1)
        }
    }

    /// The characters of a node's tokens.
    #[must_use]
    pub(crate) fn span(&self, id: NodeId) -> Range<usize> {
        let start = self.first_token(id).map_or(0, |token| token.span.start);
        let end = self.last_token(id).map_or(start, |token| token.span.end);
        start..end
    }

    /// The characters from the first written below `left` to the last
    /// written below `right`, where upstream reports a failed operation.
    ///
    /// By what is written, not by the tree's left and right: a postfix
    /// operator -- `%`, `!` -- holds its operand as its right, written
    /// before it, so that upstream's walk down the right of `0%%` ends at
    /// the `0`, before the walk down its left, which ends at the last `%`,
    /// and `71/0%%` failed over the span 5..4.
    #[must_use]
    pub(crate) fn operands_span(&self, left: NodeId, right: NodeId) -> Range<usize> {
        self.written(left).start..self.written(right).end
    }

    /// The characters of every token below a node, itself included: from
    /// the first written to the last. A node without a token below it is
    /// spanned as [`Tree::span`] spans it.
    fn written(&self, id: NodeId) -> Range<usize> {
        let mut written: Option<Range<usize>> = None;
        let mut below = vec![id];
        while let Some(node) = below.pop() {
            if let (Some(first), Some(last)) = (self.first_token(node), self.last_token(node)) {
                written = Some(written.map_or(first.span.start..last.span.end, |seen| {
                    seen.start.min(first.span.start)..seen.end.max(last.span.end)
                }));
            }
            below.extend(self.nodes[node].left);
            below.extend(self.nodes[node].right);
        }
        written.unwrap_or_else(|| self.span(id))
    }
}

/// Parses tokens into a tree.
///
/// `failures` holds, for each token, the failure the lexer noted making
/// it; the last of them stays with the tree. `depth` is the nesting the
/// tokens are parsed at: zero for an expression, one more for a function's
/// argument.
///
/// # Errors
///
/// The expression is not of the language (its failure as upstream's parser
/// reports it), or it nests deeper than the budget allows.
pub fn read(
    tokens: Vec<Token>,
    failures: &[Option<Error>],
    names: &dyn Names,
    budget: &Budget,
    depth: usize,
) -> Result<Tree, Error> {
    let failure = failures.iter().rev().find_map(Clone::clone);
    let end = tokens.len().saturating_sub(1);
    read_window(
        tokens.into(),
        0..end,
        failure,
        failures,
        names,
        budget,
        depth,
    )
}

/// Parses the tokens of a window of the expression's tokens into a tree:
/// the token at the window's end, whatever it is, reads as the end. A
/// call's arguments are parsed so, each its own window of the one token
/// list, so that nesting copies no token.
fn read_window(
    tokens: Arc<[Token]>,
    window: Range<usize>,
    failure: Option<Error>,
    failures: &[Option<Error>],
    names: &dyn Names,
    budget: &Budget,
    depth: usize,
) -> Result<Tree, Error> {
    let mut parser = Parser {
        tree: Tree {
            tokens,
            nodes: Vec::new(),
            root: None,
            failure: failure.clone(),
        },
        failures,
        window,
        next: 0,
        right_most: None,
        depth_level: 0,
        error: failure,
        names,
        budget,
        nesting: depth,
    };
    parser.next = parser.window.start;
    let parsed = parser.statement()?;
    let mut token = parser.next_token();
    if parser.kind(token) == TokenKind::Assign {
        token = parser.next_token();
    }
    if parser.kind(token) != TokenKind::End {
        let malformed = parser.malformed_at(token);
        return Err(parser.error.unwrap_or(malformed));
    }
    if !parsed {
        return Err(parser.error.unwrap_or_else(Error::malformed));
    }
    parser.tree.failure = parser.error;
    Ok(parser.tree)
}

/// The state of one parse.
struct Parser<'a> {
    tree: Tree,
    failures: &'a [Option<Error>],
    /// The tokens parsed; the one at its end reads as the end.
    window: Range<usize>,
    next: usize,
    right_most: Option<NodeId>,
    depth_level: u32,
    error: Option<Error>,
    names: &'a dyn Names,
    budget: &'a Budget,
    nesting: usize,
}

impl Parser<'_> {
    /// The next token's index (`lexer.get_next_token`): the end stays.
    fn next_token(&mut self) -> usize {
        let last = self.window.end;
        if self.next > last {
            return last;
        }
        self.next += 1;
        self.next - 1
    }

    /// Unreads a token (`lexer.roll_back`).
    fn roll_back(&mut self) {
        self.next = self.next.saturating_sub(1);
    }

    /// The kind of a token.
    fn kind(&self, token: usize) -> TokenKind {
        if token >= self.window.end {
            return TokenKind::End;
        }
        self.tree.tokens[token].kind
    }

    /// The text of a token.
    fn text(&self, token: usize) -> &str {
        if token >= self.window.end {
            return "";
        }
        &self.tree.tokens[token].text
    }

    /// "Malformed expression" about a token within the window: one that
    /// reads as no end.
    fn malformed_at(&self, token: usize) -> Error {
        Error::malformed().at(self.tree.tokens[token].span.clone())
    }

    /// Notes a failure, replacing the one before (`set_error`).
    fn set_error(&mut self, error: Error) {
        self.error = Some(error);
    }

    /// Goes one level deeper into the grammar, within the budget's bound.
    fn enter(&mut self) -> Result<(), Error> {
        self.nesting += 1;
        self.budget.check_nesting(self.nesting)
    }

    /// Comes back up a level.
    fn leave(&mut self) {
        self.nesting -= 1;
    }

    /// A precedence at the current depth (`make_precedence_p`).
    fn at_depth(&self, precedence: u32) -> u32 {
        precedence + self.depth_level * precedence::DEPTH
    }

    /// A node, not yet in the tree.
    fn node(
        &mut self,
        kind: NodeKind,
        token: Option<usize>,
        precedence: u32,
        associativity: Associativity,
    ) -> NodeId {
        let tokens = token.map_or(0..0, |token| token..token + 1);
        self.tree.nodes.push(Node {
            kind,
            tokens,
            precedence,
            associativity,
            parent: None,
            left: None,
            right: None,
            value: None,
        });
        self.tree.nodes.len() - 1
    }

    /// A node of an operator token, at the token's precedence and
    /// associativity (`make_precedence_t`, `get_associativity`).
    fn operator_node(&mut self, kind: NodeKind, token: usize) -> NodeId {
        let natural = precedence_of(self.kind(token));
        let precedence = self.at_depth(natural);
        self.node(kind, Some(token), precedence, associativity_of(natural))
    }

    /// A node at a given natural precedence.
    fn fixed_node(&mut self, kind: NodeKind, token: Option<usize>, natural: u32) -> NodeId {
        let precedence = self.at_depth(natural);
        self.node(kind, token, precedence, associativity_of(natural))
    }

    /// Whether `right` goes above `left` in the tree (`cmp_nodes`).
    fn climbs_past(&self, left: Option<NodeId>, right: NodeId) -> bool {
        let Some(left) = left else { return false };
        let left = &self.tree.nodes[left];
        let right = &self.tree.nodes[right];
        if left.precedence != right.precedence {
            return left.precedence > right.precedence;
        }
        right.associativity != Associativity::Right
    }

    /// Inserts a node beside the rightmost one (`insert_into_tree_all`).
    fn insert(&mut self, node: NodeId, unary: bool) {
        let Some(root) = self.tree.root else {
            self.tree.root = Some(node);
            self.right_most = Some(node);
            return;
        };
        let mut place = self.right_most;
        while self.climbs_past(place, node) {
            place = place.and_then(|id| self.tree.nodes[id].parent);
        }
        let child = match place {
            None => Some(root),
            Some(place) => self.tree.nodes[place].right,
        };
        if unary {
            self.tree.nodes[node].right = child;
        } else {
            self.tree.nodes[node].left = child;
        }
        if let Some(child) = child {
            self.tree.nodes[child].parent = Some(node);
        }
        match place {
            None => self.tree.root = Some(node),
            Some(place) => {
                self.tree.nodes[place].right = Some(node);
                self.tree.nodes[node].parent = Some(place);
            }
        }
        let mut right_most = node;
        if unary {
            while let Some(next) = self.tree.nodes[right_most].right {
                right_most = next;
            }
        }
        self.right_most = Some(right_most);
    }

    /// Inserts a binary node (`insert_into_tree`).
    fn insert_binary(&mut self, node: NodeId) {
        self.insert(node, false);
    }

    /// Inserts a unary node (`insert_into_tree_unary`).
    fn insert_unary(&mut self, node: NodeId) {
        self.insert(node, true);
    }

    /// Inserts an implicit multiplication.
    fn insert_implicit_multiply(&mut self) {
        let node = self.fixed_node(NodeKind::Multiply, None, precedence::MULTIPLY);
        self.insert_binary(node);
    }

    /// Whether a name is a variable, or each of its letters is one
    /// (`check_variable`).
    fn is_variable(&self, name: &str) -> bool {
        if self.names.is_variable(name) {
            return true;
        }
        let mut buffer = [0u8; 4];
        name.chars()
            .all(|letter| self.names.is_variable(letter.encode_utf8(&mut buffer)))
    }

    /// `statement`.
    fn statement(&mut self) -> Result<bool, Error> {
        let token = self.next_token();
        if !matches!(self.kind(token), TokenKind::Variable | TokenKind::Function) {
            self.roll_back();
            return self.expression();
        }
        let following = self.next_token();
        if self.kind(following) == TokenKind::Assign {
            let name = self.fixed_node(NodeKind::Name, Some(token), precedence::NUMBER_VARIABLE);
            self.insert_binary(name);
            let assign = self.node(NodeKind::Assign, Some(following), 0, Associativity::Left);
            self.insert_binary(assign);
            return self.expression();
        }
        self.roll_back();
        self.roll_back();
        if self.kind(following) == TokenKind::LeftRound && self.function_definition() {
            return Ok(true);
        }
        self.expression()
    }

    /// `function_definition`: `name(arguments)=expression`, the expression
    /// kept as written.
    fn function_definition(&mut self) -> bool {
        let start = self.next;
        let name_token = self.next_token();
        self.next_token();
        let mut token = self.next_token();
        let mut arguments = String::new();
        let first_argument = self.next - 1;
        while !matches!(self.kind(token), TokenKind::RightRound | TokenKind::End) {
            arguments.push_str(self.text(token));
            token = self.next_token();
        }
        let arguments_tokens = first_argument..self.next - 1;
        if self.kind(token) == TokenKind::End {
            self.next = start;
            return false;
        }
        let assign_token = self.next_token();
        if self.kind(assign_token) != TokenKind::Assign {
            self.next = start;
            return false;
        }
        let expression_start = self.next;
        loop {
            let token = self.next_token();
            if self.kind(token) == TokenKind::End {
                break;
            }
        }
        let expression = self.source_after(expression_start);
        let name_text = self.text(name_token).to_owned();
        let function_name =
            self.fixed_node(NodeKind::FunctionName, None, precedence::NUMBER_VARIABLE);
        self.tree.nodes[function_name].value = Some(name_text);
        self.insert_binary(function_name);
        let function = self.fixed_node(NodeKind::Function, None, precedence::FUNCTION);
        self.insert_binary(function);
        let arguments_node = self.fixed_node(
            NodeKind::FunctionArguments {
                arguments: Vec::new(),
                base: None,
            },
            None,
            precedence::NUMBER_VARIABLE,
        );
        self.tree.nodes[arguments_node].tokens = arguments_tokens;
        self.tree.nodes[arguments_node].value = Some(arguments);
        self.insert_binary(arguments_node);
        let assign = self.node(
            NodeKind::AssignFunction,
            Some(assign_token),
            0,
            Associativity::Left,
        );
        self.insert_binary(assign);
        let description = self.fixed_node(
            NodeKind::FunctionDescription,
            None,
            precedence::NUMBER_VARIABLE,
        );
        self.tree.nodes[description].value = Some(expression);
        self.insert_binary(description);
        true
    }

    /// The source text from a token on to the end: the tokens' texts with
    /// the white space between them as written.
    fn source_after(&self, from: usize) -> String {
        let tokens = &self.tree.tokens[from..self.window.end];
        let mut text = String::new();
        for (index, token) in tokens.iter().enumerate() {
            if index > 0 {
                let gap = token.span.start.saturating_sub(tokens[index - 1].span.end);
                text.extend(std::iter::repeat_n(' ', gap));
            }
            text.push_str(&token.text);
        }
        text
    }

    /// `conversion`: `in` a base at the end, or `unit in unit`.
    fn conversion(&mut self) -> bool {
        let token = self.next_token();
        match self.kind(token) {
            TokenKind::In => {
                let target = self.next_token();
                if self.kind(target) != TokenKind::Unit {
                    self.roll_back();
                    self.roll_back();
                    return false;
                }
                let end = self.next_token();
                if self.kind(end) != TokenKind::End {
                    self.roll_back();
                    self.roll_back();
                    self.roll_back();
                    return false;
                }
                let convert = self.operator_node(NodeKind::ConvertBase, token);
                self.insert_binary(convert);
                let name = self.fixed_node(NodeKind::Name, Some(target), precedence::UNIT);
                self.insert_binary(name);
                true
            }
            TokenKind::Unit => {
                let keyword = self.next_token();
                if self.kind(keyword) != TokenKind::In {
                    self.roll_back();
                    self.roll_back();
                    return false;
                }
                let target = self.next_token();
                if self.kind(target) != TokenKind::Unit {
                    self.roll_back();
                    self.roll_back();
                    self.roll_back();
                    return false;
                }
                let from = self.fixed_node(NodeKind::Name, Some(token), precedence::UNIT);
                self.insert_binary(from);
                let convert =
                    self.fixed_node(NodeKind::ConvertNumber, Some(keyword), precedence::CONVERT);
                self.insert_binary(convert);
                let to = self.fixed_node(NodeKind::Name, Some(target), precedence::UNIT);
                self.insert_binary(to);
                true
            }
            _ => {
                self.roll_back();
                false
            }
        }
    }

    /// `expression`.
    fn expression(&mut self) -> Result<bool, Error> {
        self.enter()?;
        let parsed = self.expression_1()? && self.expression_2()?;
        if parsed {
            self.conversion();
        }
        self.leave();
        Ok(parsed)
    }

    /// A bracketed expression inside a unary node of the top precedence,
    /// closed by `close`.
    fn bracketed(
        &mut self,
        kind: NodeKind,
        token: Option<usize>,
        close: TokenKind,
    ) -> Result<bool, Error> {
        self.depth_level += 1;
        let node = self.fixed_node(kind, token, precedence::TOP);
        self.insert_unary(node);
        if !self.expression()? {
            return Ok(false);
        }
        let closing = self.next_token();
        if self.kind(closing) != close {
            return Ok(false);
        }
        self.depth_level -= 1;
        Ok(true)
    }

    /// `expression_1`.
    fn expression_1(&mut self) -> Result<bool, Error> {
        self.enter()?;
        let parsed = self.expression_1_inner()?;
        self.leave();
        Ok(parsed)
    }

    /// The alternatives of `expression_1`.
    fn expression_1_inner(&mut self) -> Result<bool, Error> {
        let token = self.next_token();
        match self.kind(token) {
            TokenKind::End | TokenKind::Assign => {
                self.roll_back();
                Ok(false)
            }
            TokenKind::LeftRound => {
                self.depth_level += 1;
                if !self.expression()? {
                    return Ok(false);
                }
                let closing = self.next_token();
                if self.kind(closing) != TokenKind::RightRound {
                    return Ok(false);
                }
                self.depth_level -= 1;
                let following = self.next_token();
                self.roll_back();
                if self.kind(following) == TokenKind::Number {
                    self.insert_implicit_multiply();
                    return self.expression();
                }
                Ok(true)
            }
            TokenKind::LeftSquare => {
                self.bracketed(NodeKind::Round, Some(token), TokenKind::RightSquare)
            }
            TokenKind::LeftCurly => {
                self.bracketed(NodeKind::FractionalPart, Some(token), TokenKind::RightCurly)
            }
            TokenKind::Absolute => {
                self.bracketed(NodeKind::Absolute, Some(token), TokenKind::Absolute)
            }
            TokenKind::LeftFloor => self.bracketed(NodeKind::Floor, None, TokenKind::RightFloor),
            TokenKind::LeftCeiling => {
                self.bracketed(NodeKind::Ceiling, None, TokenKind::RightCeiling)
            }
            TokenKind::Not => {
                let node = self.operator_node(NodeKind::Not, token);
                self.insert_unary(node);
                self.expression()
            }
            TokenKind::Number => {
                let node = self.operator_node(NodeKind::Constant, token);
                self.insert_binary(node);
                let following = self.next_token();
                self.roll_back();
                if implies_multiplication(self.kind(following)) {
                    self.insert_implicit_multiply();
                    return self.variable();
                }
                Ok(true)
            }
            TokenKind::Subtract => {
                let node = self.fixed_node(NodeKind::UnaryMinus, Some(token), precedence::POWER);
                self.insert_unary(node);
                self.expression_1()
            }
            TokenKind::Add => {
                let number = self.next_token();
                if self.kind(number) != TokenKind::Number {
                    return Ok(false);
                }
                let node = self.operator_node(NodeKind::Constant, number);
                self.insert_binary(node);
                Ok(true)
            }
            _ => {
                self.roll_back();
                self.variable()
            }
        }
    }

    /// `expression_2`, its tail calls a loop: one round per operator.
    fn expression_2(&mut self) -> Result<bool, Error> {
        loop {
            self.budget.check()?;
            let token = self.next_token();
            let kind = self.kind(token);
            match kind {
                TokenKind::LeftRound => {
                    self.insert_implicit_multiply();
                    self.depth_level += 1;
                    if !self.expression()? {
                        return Ok(false);
                    }
                    let closing = self.next_token();
                    if self.kind(closing) != TokenKind::RightRound {
                        return Ok(false);
                    }
                    self.depth_level -= 1;
                }
                TokenKind::Superscript | TokenKind::NegativeSuperscript => {
                    let power = self.fixed_node(NodeKind::PowerInteger, None, precedence::POWER);
                    self.insert_binary(power);
                    let name =
                        self.fixed_node(NodeKind::Name, Some(token), precedence::NUMBER_VARIABLE);
                    self.insert_binary(name);
                }
                TokenKind::Factorial | TokenKind::Percentage => {
                    let node_kind = if kind == TokenKind::Factorial {
                        NodeKind::Factorial
                    } else {
                        NodeKind::Percent
                    };
                    let node = self.operator_node(node_kind, token);
                    self.insert_unary(node);
                }
                TokenKind::Add | TokenKind::Subtract => {
                    let node_kind = if kind == TokenKind::Add {
                        NodeKind::Add { percentage: false }
                    } else {
                        NodeKind::Subtract { percentage: false }
                    };
                    let node = self.operator_node(node_kind, token);
                    self.insert_binary(node);
                    if !self.expression_1()? {
                        return Ok(false);
                    }
                    let following = self.next_token();
                    if self.kind(following) == TokenKind::Percentage {
                        return self.percentage(node);
                    }
                    self.roll_back();
                }
                _ => {
                    let Some(node_kind) = binary_kind(kind) else {
                        self.roll_back();
                        return Ok(true);
                    };
                    let node = self.operator_node(node_kind, token);
                    self.insert_binary(node);
                    if !self.expression_1()? {
                        return Ok(false);
                    }
                }
            }
        }
    }

    /// The `%` after `x + y` or `x - y`: `x \u{b1} y%`, unless what follows
    /// binds looser than the percent and does not parse.
    ///
    /// Upstream first asks whether `y`'s node binds looser than a percent,
    /// and takes the `%` as a plain postfix then; but the only such node an
    /// operand of `+` or `-` can be is `not`, whose own expression has
    /// taken the `%` already, so the question is left out.
    fn percentage(&mut self, node: NodeId) -> Result<bool, Error> {
        let next = self.next_token();
        self.roll_back();
        let next_text = self.text(next);
        if !next_text.is_empty()
            && next_text != "="
            && precedence_of(self.kind(next)) < precedence::PERCENTAGE
        {
            self.roll_back();
            self.enter()?;
            let parsed = self.expression_2()?;
            self.leave();
            if !parsed {
                return Ok(true);
            }
        }
        let percentage_precedence = self.at_depth(precedence::PERCENTAGE);
        let percentage_node = &mut self.tree.nodes[node];
        percentage_node.precedence = percentage_precedence;
        percentage_node.kind = match percentage_node.kind {
            NodeKind::Subtract { .. } => NodeKind::Subtract { percentage: true },
            _ => NodeKind::Add { percentage: true },
        };
        Ok(true)
    }

    /// `variable`.
    fn variable(&mut self) -> Result<bool, Error> {
        self.enter()?;
        let parsed = self.variable_inner()?;
        self.leave();
        Ok(parsed)
    }

    /// The alternatives of `variable`.
    fn variable_inner(&mut self) -> Result<bool, Error> {
        let token = self.next_token();
        match self.kind(token) {
            TokenKind::Function | TokenKind::Modulus => {
                self.roll_back();
                self.function_invocation()
            }
            TokenKind::Subscript | TokenKind::Superscript => {
                let root = self.next_token();
                if self.kind(root) != TokenKind::SquareRoot {
                    return Ok(false);
                }
                let node = self.operator_node(
                    NodeKind::Root {
                        degree: 0,
                        degree_token: Some(token),
                    },
                    root,
                );
                self.insert_unary(node);
                self.expression()
            }
            TokenKind::SquareRoot | TokenKind::CubeRoot | TokenKind::FourthRoot => {
                let degree = match self.kind(token) {
                    TokenKind::SquareRoot => 2,
                    TokenKind::CubeRoot => 3,
                    _ => 4,
                };
                let node = self.operator_node(
                    NodeKind::Root {
                        degree,
                        degree_token: None,
                    },
                    token,
                );
                self.insert_unary(node);
                self.expression()
            }
            TokenKind::Variable => {
                self.roll_back();
                self.term()
            }
            _ => Ok(false),
        }
    }

    /// `function_invocation`: a name, an optional superscript power and the
    /// arguments in brackets or one without.
    fn function_invocation(&mut self) -> Result<bool, Error> {
        self.depth_level += 1;
        let start = self.next;
        let name_token = self.next_token();
        let name = self.text(name_token).to_owned();
        let name_node = self.fixed_node(
            NodeKind::FunctionName,
            Some(name_token),
            precedence::NUMBER_VARIABLE,
        );
        self.tree.nodes[name_node].value = Some(name.clone());
        self.insert_binary(name_node);
        let mut token = self.next_token();
        let mut power = None;
        if matches!(
            self.kind(token),
            TokenKind::Superscript | TokenKind::NegativeSuperscript
        ) {
            power = Some(self.text(token).to_owned());
            token = self.next_token();
        }
        let function = self.operator_node(NodeKind::Function, name_token);
        self.tree.nodes[function].value = power;
        self.insert_binary(function);
        let mut base = None;
        if name.to_lowercase() == "log" && self.kind(token) == TokenKind::Number {
            base = Some(self.text(token).to_owned());
            token = self.next_token();
        }
        if self.kind(token) != TokenKind::LeftRound {
            self.roll_back();
            if base.is_some() {
                self.roll_back();
            }
            if !self.expression_1()? {
                self.roll_back();
                self.depth_level -= 1;
                return Ok(false);
            }
            let factorial = self.next_token();
            if self.kind(factorial) == TokenKind::Factorial {
                let node = self.operator_node(NodeKind::Factorial, factorial);
                self.insert_unary(node);
            } else {
                self.roll_back();
            }
            self.depth_level -= 1;
            if !self.expression_2()? {
                self.roll_back();
                return Ok(false);
            }
            return Ok(true);
        }
        let open = self.next;
        let mut depth = 1usize;
        loop {
            let inner = self.next_token();
            match self.kind(inner) {
                TokenKind::End | TokenKind::Assign => {
                    self.next = start;
                    self.depth_level -= 1;
                    return Ok(false);
                }
                TokenKind::LeftRound => depth += 1,
                TokenKind::RightRound => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
        }
        let close = self.next - 1;
        let arguments = self.arguments(open..close)?;
        let listed: Vec<usize> = (open..close)
            .filter(|index| {
                !matches!(
                    self.kind(*index),
                    TokenKind::LeftRound | TokenKind::RightRound
                )
            })
            .collect();
        let arguments_node = self.fixed_node(
            NodeKind::FunctionArguments { arguments, base },
            None,
            precedence::NUMBER_VARIABLE,
        );
        self.tree.nodes[arguments_node].tokens = match (listed.first(), listed.last()) {
            (Some(first), Some(last)) => *first..*last + 1,
            _ => 0..0,
        };
        self.insert_binary(arguments_node);
        self.depth_level -= 1;
        Ok(true)
    }

    /// The arguments between a call's brackets, split at the separators
    /// outside inner brackets, each parsed on its own.
    fn arguments(&mut self, tokens: Range<usize>) -> Result<Vec<Argument>, Error> {
        if tokens.is_empty() {
            return Ok(Vec::new());
        }
        let mut pieces = Vec::new();
        let mut depth = 0usize;
        let mut start = tokens.start;
        for index in tokens.clone() {
            match self.kind(index) {
                TokenKind::LeftRound => depth += 1,
                TokenKind::RightRound => depth = depth.saturating_sub(1),
                TokenKind::ArgumentSeparator if depth == 0 => {
                    pieces.push(start..index);
                    start = index + 1;
                }
                _ => {}
            }
        }
        pieces.push(start..tokens.end);
        let mut arguments = Vec::with_capacity(pieces.len());
        for piece in pieces {
            let failure = self.failures[piece.clone()]
                .iter()
                .rev()
                .find_map(Clone::clone);
            match read_window(
                Arc::clone(&self.tree.tokens),
                piece,
                failure,
                self.failures,
                self.names,
                self.budget,
                self.nesting + 1,
            ) {
                Err(error) if matches!(error.kind, Kind::ResourceLimit | Kind::TimedOut) => {
                    return Err(error);
                }
                argument => arguments.push(argument),
            }
        }
        Ok(arguments)
    }

    /// `term`: a variable, its superscript power, and what multiplies it.
    fn term(&mut self) -> Result<bool, Error> {
        let token = self.next_token();
        let following = self.next_token();
        let name = self.text(token).to_owned();
        if !self.is_variable(&name) {
            let span = self.tree.tokens[token].span.clone();
            let error = if self.text(following) == "(" {
                Error::new(
                    Kind::UnknownFunction,
                    Text::with(crate::text::FUNCTION_NOT_DEFINED, &[&name]),
                )
            } else {
                Error::new(
                    Kind::UnknownVariable,
                    Text::with(crate::text::UNKNOWN_VARIABLE, &[&name]),
                )
            };
            self.set_error(error.at(span));
            return Ok(false);
        }
        if self.kind(following) == TokenKind::Superscript {
            let node = self.operator_node(NodeKind::VariableWithPower, token);
            self.tree.nodes[node].value = Some(self.text(following).to_owned());
            self.insert_binary(node);
        } else {
            self.roll_back();
            let node = self.operator_node(NodeKind::Variable, token);
            self.insert_binary(node);
        }
        self.term_2()
    }

    /// `term_2`: a function, variable, subscript or root right after a
    /// variable multiplies it.
    fn term_2(&mut self) -> Result<bool, Error> {
        let token = self.next_token();
        self.roll_back();
        if implies_multiplication(self.kind(token)) {
            self.insert_implicit_multiply();
            return self.variable();
        }
        Ok(true)
    }
}

/// Whether a token right after a number or variable multiplies it.
fn implies_multiplication(kind: TokenKind) -> bool {
    matches!(
        kind,
        TokenKind::Function
            | TokenKind::Variable
            | TokenKind::Subscript
            | TokenKind::SquareRoot
            | TokenKind::CubeRoot
            | TokenKind::FourthRoot
    )
}

/// The node of a binary operator that `expression_2` takes alike: the
/// operator, then `expression_1`.
fn binary_kind(kind: TokenKind) -> Option<NodeKind> {
    let node_kind = match kind {
        TokenKind::Power => NodeKind::Power,
        TokenKind::Multiply => NodeKind::Multiply,
        TokenKind::Divide => NodeKind::Divide,
        TokenKind::Modulus => NodeKind::Modulus,
        TokenKind::And => NodeKind::And,
        TokenKind::Nand => NodeKind::Nand,
        TokenKind::Or => NodeKind::Or,
        TokenKind::Nor => NodeKind::Nor,
        TokenKind::Xor => NodeKind::Xor,
        TokenKind::Xnor => NodeKind::Xnor,
        TokenKind::ShiftLeft | TokenKind::ShiftRight | TokenKind::ShiftRightUnsigned => {
            NodeKind::Shift
        }
        _ => return None,
    };
    Some(node_kind)
}

/// The natural precedence of a token (`get_precedence`).
fn precedence_of(kind: TokenKind) -> u32 {
    match kind {
        TokenKind::Add | TokenKind::Subtract => precedence::ADD_SUBTRACT,
        TokenKind::Multiply => precedence::MULTIPLY,
        TokenKind::Modulus | TokenKind::Divide => precedence::DIVIDE,
        TokenKind::Not => precedence::NOT,
        TokenKind::SquareRoot | TokenKind::CubeRoot | TokenKind::FourthRoot | TokenKind::Power => {
            precedence::POWER
        }
        TokenKind::Function => precedence::FUNCTION,
        TokenKind::And
        | TokenKind::Nand
        | TokenKind::Or
        | TokenKind::Nor
        | TokenKind::Xor
        | TokenKind::Xnor
        | TokenKind::ShiftLeft
        | TokenKind::ShiftRight
        | TokenKind::ShiftRightUnsigned => precedence::BOOLEAN,
        TokenKind::Percentage => precedence::PERCENTAGE,
        TokenKind::Factorial => precedence::FACTORIAL,
        TokenKind::Number | TokenKind::Variable => precedence::NUMBER_VARIABLE,
        TokenKind::Unit => precedence::UNIT,
        TokenKind::In => precedence::CONVERT,
        TokenKind::LeftRound | TokenKind::RightRound => precedence::DEPTH,
        _ => precedence::TOP,
    }
}

/// The associativity of a natural precedence (`get_associativity_p`): the
/// powers, roots and unary minus group to the right.
fn associativity_of(natural: u32) -> Associativity {
    if natural == precedence::POWER {
        Associativity::Right
    } else {
        Associativity::Left
    }
}
