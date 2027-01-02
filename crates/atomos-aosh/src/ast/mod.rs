// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/ast.rs`; the parser moved to a module of its own,
//! its items documented and its tests named by what they show.
//!
//! The abstract syntax tree of the Shell's language: its node types, the traversal over them
//! and the functions that parse a script into a tree. A module of its own because every part
//! of the Shell that reads a script -- the executor, the highlighter, `fish_indent`, the
//! completions -- reads it through these nodes.
//!
//! The tree is a tree data structure. The nodes of the tree are divided into three categories:
//!
//! - leaf nodes refer to a range of source, and have no child nodes.
//! - branch nodes have ONLY child nodes, and no other fields.
//! - list nodes contain a list of some other node type (branch or leaf).
//!
//! Most clients will be interested in visiting the nodes of a tree.

use std::borrow::Cow;
use std::convert::AsMut;
use std::fmt;
use std::ops::{ControlFlow, Deref};

use atomos_aosh_common::{UnescapeStringStyle, unescape_string};
use macro_rules_attribute::derive;

use crate::parse_constants::{
    ParseErrorList, ParseKeyword, ParseTokenType, ParseTreeFlags, SourceRange, StatementDecoration,
    token_type_user_presentable_description,
};
use crate::parse_tree::ParseToken;
use crate::prelude::*;
use crate::tokenizer::TokenType;
use populator::Populator;

mod populator;

/// A `NodeVisitor` is something which can visit an AST node.
///
/// To visit a node's fields, use the node's `accept()` function:
///
/// ```text
/// let mut v = MyNodeVisitor{};
/// node.accept(&mut v);
/// ```
pub trait NodeVisitor<'a> {
    /// Visit `node`, one child of the node whose fields are being visited.
    fn visit(&mut self, node: &'a dyn Node);
}

/// `Acceptor` is implemented on nodes which can be visited by a `NodeVisitor`.
///
/// It generally invokes the visitor's `visit()` method on each of its children.
pub trait Acceptor {
    /// Hand each child of this node to `visitor`, in source order.
    fn accept<'a>(&'a self, visitor: &mut dyn NodeVisitor<'a>);
}

impl<T: Acceptor> Acceptor for Option<T> {
    fn accept<'a>(&'a self, visitor: &mut dyn NodeVisitor<'a>) {
        if let Some(node) = self {
            node.accept(visitor);
        }
    }
}

/// A helper trait to invoke the `visit()` or `visit_mut()` method on a field.
trait VisitableField {
    fn do_visit<'a>(&'a self, visitor: &mut dyn NodeVisitor<'a>);
    fn do_visit_mut<V: NodeVisitorMut>(&mut self, visitor: &mut V) -> VisitResult;
}

impl<N: Node + NodeMut> VisitableField for N {
    fn do_visit<'a>(&'a self, visitor: &mut dyn NodeVisitor<'a>) {
        visitor.visit(self);
    }

    fn do_visit_mut<V: NodeVisitorMut>(&mut self, visitor: &mut V) -> VisitResult {
        visitor.visit_mut(self)
    }
}

impl<N: Node + NodeMut + CheckParse> VisitableField for Option<N> {
    fn do_visit<'a>(&'a self, visitor: &mut dyn NodeVisitor<'a>) {
        if let Some(node) = self {
            node.do_visit(visitor);
        }
    }

    fn do_visit_mut<V: NodeVisitorMut>(&mut self, visitor: &mut V) -> VisitResult {
        visitor.visit_optional_mut(self)
    }
}

/// A block's `end` keyword that the parser looked for and did not find: the keywords it
/// allowed and the token it found instead. Public because it is what a `VisitResult` breaks
/// with.
pub struct MissingEnd {
    allowed_keywords: &'static [ParseKeyword],
    token: ParseToken,
}

impl fmt::Debug for MissingEnd {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MissingEnd")
            .field("allowed_keywords", &self.allowed_keywords)
            .field("token", &self.token.user_presentable_description())
            .finish()
    }
}

/// Whether the population of a node's fields goes on, or stops at a missing `end`.
pub type VisitResult = ControlFlow<MissingEnd>;

/// Similar to `NodeVisitor`, but for mutable nodes.
trait NodeVisitorMut {
    /// `will_visit` (`did_visit`) is called before (after) a node's fields are visited.
    fn will_visit_fields_of<N: NodeMut>(&mut self, node: &mut N);
    fn visit_mut<N: NodeMut>(&mut self, node: &mut N) -> VisitResult;
    fn did_visit_fields_of<'a, N: NodeMut>(&'a mut self, node: &'a mut N, flow: VisitResult);

    // Visit an optional field, perhaps populating it.
    fn visit_optional_mut<N: NodeMut + CheckParse>(&mut self, node: &mut Option<N>) -> VisitResult;
}

/// A trait implemented on nodes which can be visited by a `NodeVisitorMut`.
///
/// It generally invokes the right `visit()` method on each of its children.
trait AcceptorMut {
    fn accept_mut<V: NodeVisitorMut>(&mut self, visitor: &mut V);
}

impl<T: AcceptorMut> AcceptorMut for Option<T> {
    fn accept_mut<V: NodeVisitorMut>(&mut self, visitor: &mut V) {
        if let Some(node) = self {
            node.accept_mut(visitor);
        }
    }
}

/// Node is the base trait of all AST nodes. A node borrows nothing
/// (`'static`): a [`NodeRef`](crate::parse_tree::NodeRef) holds one beside
/// its parsed source, which a projection does only of types that borrow
/// nothing.
pub trait Node: Acceptor + AsNode + std::fmt::Debug + 'static {
    /// Return the kind of this node.
    fn kind(&self) -> Kind<'_>;

    /// Return the kind of this node, as a mutable reference.
    fn kind_mut(&mut self) -> KindMut<'_>;

    /// Helper to try to cast to a keyword.
    fn as_keyword(&self) -> Option<&dyn Keyword> {
        match self.kind() {
            Kind::Keyword(n) => Some(n),
            _ => None,
        }
    }

    /// Helper to try to cast to a token.
    fn as_token(&self) -> Option<&dyn Token> {
        match self.kind() {
            Kind::Token(n) => Some(n),
            _ => None,
        }
    }

    /// Helper to try to cast to a leaf.
    /// Note this must be kept in sync with Leaf implementors.
    fn as_leaf(&self) -> Option<&dyn Leaf> {
        match self.kind() {
            Kind::Token(n) => Some(Token::as_leaf(n)),
            Kind::Keyword(n) => Some(Keyword::as_leaf(n)),
            Kind::VariableAssignment(n) => Some(n),
            Kind::MaybeNewlines(n) => Some(n),
            Kind::Argument(n) => Some(n),
            _ => None,
        }
    }

    /// Return a helpful string description of this node.
    fn describe(&self) -> WString {
        let mut res = ast_kind_to_string(self.kind()).to_owned();
        if let Some(n) = self.as_token() {
            let token_type = n.token_type().to_wstr();
            sprintf!(=> &mut res, " '%s'", token_type);
        } else if let Some(n) = self.as_keyword() {
            let keyword = n.keyword().to_wstr();
            sprintf!(=> &mut res, " '%s'", keyword);
        }
        res
    }

    /// Return the source range for this node, or none if unsourced.
    /// This may return none if the parse was incomplete or had an error.
    fn try_source_range(&self) -> Option<SourceRange> {
        let mut visitor = SourceRangeVisitor {
            total: SourceRange::new(0, 0),
            any_unsourced: false,
        };
        visitor.visit(self.as_node());
        if visitor.any_unsourced {
            None
        } else {
            Some(visitor.total)
        }
    }

    /// Return the source range for this node, or an empty range {0, 0} if unsourced.
    fn source_range(&self) -> SourceRange {
        self.try_source_range().unwrap_or_default()
    }

    /// Return the source code for this node, or none if unsourced.
    fn try_source<'s>(&self, orig: &'s wstr) -> Option<&'s wstr> {
        self.try_source_range().map(|r| &orig[r.start()..r.end()])
    }

    /// Return the source code for this node, or an empty string if unsourced.
    fn source<'s>(&self, orig: &'s wstr) -> &'s wstr {
        self.try_source(orig).unwrap_or_default()
    }

    /// The raw byte size of this node, excluding children.
    /// This also excludes the allocations stored in lists.
    fn self_memory_size(&self) -> usize {
        size_of_val(self)
    }
}

/// Convert to the dynamic `Node` type, for code generic over a concrete node type.
pub trait AsNode {
    /// Return this node as a `&dyn Node`.
    fn as_node(&self) -> &dyn Node;
}

impl<T: Node + Sized> AsNode for T {
    fn as_node(&self) -> &dyn Node {
        self
    }
}

/// Return true if two nodes are the same object.
#[expect(
    clippy::inline_always,
    reason = "fish marks this comparison performance-sensitive: a traversal's parent search makes it for each node on its stack"
)]
#[inline(always)]
#[must_use]
pub fn is_same_node(lhs: &dyn Node, rhs: &dyn Node) -> bool {
    // There are two subtleties here:
    //
    // 1. Two &dyn Node may reference the same underlying object
    //    with different vtables - for example if one is a &dyn Node
    //    and the other is a &dyn NodeMut.
    //
    // 2. Two &dyn Node may reference different underlying objects
    //    with the same base pointer - for example if a Node is a
    //    the first field in another Node.
    //
    // Therefore we make the following assumptions, which seem sound enough:
    //   1. If two nodes have different base pointers, they reference different objects
    //      (though NOT true in C++).
    //   2. If two nodes have the same base pointer and same vtable, they reference
    //      the same object.
    //   3. If two nodes have the same base pointer but different vtables, they are the same iff
    //      their kind discriminats are equal: a Node cannot have a Node of the same type at the
    //      same address (unless it's a ZST, which does not apply here).
    //
    // Note this is performance-sensitive.

    // Different base pointers => not the same.
    let lptr = std::ptr::from_ref(lhs).cast::<()>();
    let rptr = std::ptr::from_ref(rhs).cast::<()>();
    if !std::ptr::eq(lptr, rptr) {
        return false;
    }

    // Same base pointer and same vtable => same object.
    if std::ptr::eq(lhs, rhs) {
        return true;
    }

    // Same base pointer, but different vtables.
    // Compare the discriminants of their kinds.
    std::mem::discriminant(&lhs.kind()) == std::mem::discriminant(&rhs.kind())
}

/// `NodeMut` is a mutable node.
trait NodeMut: Node + AcceptorMut {}
impl<T> NodeMut for T where T: Node + AcceptorMut {}

/// The different kinds of nodes. Note that `Token` and `Keyword` have different subtypes.
#[derive(Debug, Clone, Copy)]
pub enum Kind<'a> {
    /// A redirection, such as `>out` or `2>&1`.
    Redirection(&'a Redirection),
    /// A token node, one of a fixed set of token types.
    Token(&'a dyn Token),
    /// A keyword node, one of a fixed set of keywords.
    Keyword(&'a dyn Keyword),
    /// A variable assignment before a command, such as `FOO=bar`.
    VariableAssignment(&'a VariableAssignment),
    /// The variable assignments before a command.
    VariableAssignmentList(&'a VariableAssignmentList),
    /// An argument or a redirection of a command.
    ArgumentOrRedirection(&'a ArgumentOrRedirection),
    /// The arguments and redirections of a command or a block.
    ArgumentOrRedirectionList(&'a ArgumentOrRedirectionList),
    /// A statement: a command, or a block.
    Statement(&'a Statement),
    /// A job: statements joined by pipes.
    JobPipeline(&'a JobPipeline),
    /// A job with its `&&` and `||` continuations.
    JobConjunction(&'a JobConjunction),
    /// The header of a `begin`, `for`, `while` or `function` block.
    BlockStatementHeader(&'a BlockStatementHeader),
    /// The header of a `for` loop.
    ForHeader(&'a ForHeader),
    /// The header of a `while` loop.
    WhileHeader(&'a WhileHeader),
    /// The header of a function definition.
    FunctionHeader(&'a FunctionHeader),
    /// The header of a `begin` block.
    BeginHeader(&'a BeginHeader),
    /// A `begin`, `for`, `while` or `function` block.
    BlockStatement(&'a BlockStatement),
    /// A block of jobs in braces.
    BraceStatement(&'a BraceStatement),
    /// An `if` with its condition and body.
    IfClause(&'a IfClause),
    /// An `else if` clause.
    ElseifClause(&'a ElseifClause),
    /// The `else if` clauses of an `if` statement.
    ElseifClauseList(&'a ElseifClauseList),
    /// The `else` clause of an `if` statement.
    ElseClause(&'a ElseClause),
    /// An `if` statement.
    IfStatement(&'a IfStatement),
    /// A `case` of a `switch` statement.
    CaseItem(&'a CaseItem),
    /// A `switch` statement.
    SwitchStatement(&'a SwitchStatement),
    /// A command with its arguments, possibly decorated with `command`, `builtin` or `exec`.
    DecoratedStatement(&'a DecoratedStatement),
    /// The `command`, `builtin` or `exec` decoration of a statement.
    DecoratedStatementDecorator(&'a DecoratedStatementDecorator),
    /// The `time` keyword before a job.
    TimeDecorator(&'a TimeDecorator),
    /// A negated statement, with `not` or `!`.
    NotStatement(&'a NotStatement),
    /// A pipe and the statement after it.
    JobContinuation(&'a JobContinuation),
    /// The piped remainder of a job.
    JobContinuationList(&'a JobContinuationList),
    /// An `&&` or `||` and the job after it.
    JobConjunctionContinuation(&'a JobConjunctionContinuation),
    /// A job decorated with `and` or `or`.
    AndorJob(&'a AndorJob),
    /// The `and` and `or` jobs after a condition.
    AndorJobList(&'a AndorJobList),
    /// An argument list parsed on its own, as `complete --arguments` reads one.
    FreestandingArgumentList(&'a FreestandingArgumentList),
    /// The `&&` and `||` continuations of a job.
    JobConjunctionContinuationList(&'a JobConjunctionContinuationList),
    /// Zero or more newlines.
    MaybeNewlines(&'a MaybeNewlines),
    /// The cases of a `switch` statement.
    CaseItemList(&'a CaseItemList),
    /// An argument.
    Argument(&'a Argument),
    /// A list of arguments.
    ArgumentList(&'a ArgumentList),
    /// A list of jobs, such as a script or a block's body.
    JobList(&'a JobList),
}

/// The different kinds of nodes, held mutably: what the parser fills in.
#[derive(Debug)]
pub enum KindMut<'a> {
    /// As [`Kind::Redirection`], held mutably.
    Redirection(&'a mut Redirection),
    /// As [`Kind::Token`], held mutably.
    Token(&'a mut dyn Token),
    /// As [`Kind::Keyword`], held mutably.
    Keyword(&'a mut dyn Keyword),
    /// As [`Kind::VariableAssignment`], held mutably.
    VariableAssignment(&'a mut VariableAssignment),
    /// As [`Kind::VariableAssignmentList`], held mutably.
    VariableAssignmentList(&'a mut VariableAssignmentList),
    /// As [`Kind::ArgumentOrRedirection`], held mutably.
    ArgumentOrRedirection(&'a mut ArgumentOrRedirection),
    /// As [`Kind::ArgumentOrRedirectionList`], held mutably.
    ArgumentOrRedirectionList(&'a mut ArgumentOrRedirectionList),
    /// As [`Kind::Statement`], held mutably.
    Statement(&'a mut Statement),
    /// As [`Kind::JobPipeline`], held mutably.
    JobPipeline(&'a mut JobPipeline),
    /// As [`Kind::JobConjunction`], held mutably.
    JobConjunction(&'a mut JobConjunction),
    /// As [`Kind::BlockStatementHeader`], held mutably.
    BlockStatementHeader(&'a mut BlockStatementHeader),
    /// As [`Kind::ForHeader`], held mutably.
    ForHeader(&'a mut ForHeader),
    /// As [`Kind::WhileHeader`], held mutably.
    WhileHeader(&'a mut WhileHeader),
    /// As [`Kind::FunctionHeader`], held mutably.
    FunctionHeader(&'a mut FunctionHeader),
    /// As [`Kind::BeginHeader`], held mutably.
    BeginHeader(&'a mut BeginHeader),
    /// As [`Kind::BlockStatement`], held mutably.
    BlockStatement(&'a mut BlockStatement),
    /// As [`Kind::BraceStatement`], held mutably.
    BraceStatement(&'a mut BraceStatement),
    /// As [`Kind::IfClause`], held mutably.
    IfClause(&'a mut IfClause),
    /// As [`Kind::ElseifClause`], held mutably.
    ElseifClause(&'a mut ElseifClause),
    /// As [`Kind::ElseifClauseList`], held mutably.
    ElseifClauseList(&'a mut ElseifClauseList),
    /// As [`Kind::ElseClause`], held mutably.
    ElseClause(&'a mut ElseClause),
    /// As [`Kind::IfStatement`], held mutably.
    IfStatement(&'a mut IfStatement),
    /// As [`Kind::CaseItem`], held mutably.
    CaseItem(&'a mut CaseItem),
    /// As [`Kind::SwitchStatement`], held mutably.
    SwitchStatement(&'a mut SwitchStatement),
    /// As [`Kind::DecoratedStatement`], held mutably.
    DecoratedStatement(&'a mut DecoratedStatement),
    /// As [`Kind::DecoratedStatementDecorator`], held mutably.
    DecoratedStatementDecorator(&'a mut DecoratedStatementDecorator),
    /// As [`Kind::TimeDecorator`], held mutably.
    TimeDecorator(&'a mut TimeDecorator),
    /// As [`Kind::NotStatement`], held mutably.
    NotStatement(&'a mut NotStatement),
    /// As [`Kind::JobContinuation`], held mutably.
    JobContinuation(&'a mut JobContinuation),
    /// As [`Kind::JobContinuationList`], held mutably.
    JobContinuationList(&'a mut JobContinuationList),
    /// As [`Kind::JobConjunctionContinuation`], held mutably.
    JobConjunctionContinuation(&'a mut JobConjunctionContinuation),
    /// As [`Kind::AndorJob`], held mutably.
    AndorJob(&'a mut AndorJob),
    /// As [`Kind::AndorJobList`], held mutably.
    AndorJobList(&'a mut AndorJobList),
    /// As [`Kind::FreestandingArgumentList`], held mutably.
    FreestandingArgumentList(&'a mut FreestandingArgumentList),
    /// As [`Kind::JobConjunctionContinuationList`], held mutably.
    JobConjunctionContinuationList(&'a mut JobConjunctionContinuationList),
    /// As [`Kind::MaybeNewlines`], held mutably.
    MaybeNewlines(&'a mut MaybeNewlines),
    /// As [`Kind::CaseItemList`], held mutably.
    CaseItemList(&'a mut CaseItemList),
    /// As [`Kind::Argument`], held mutably.
    Argument(&'a mut Argument),
    /// As [`Kind::ArgumentList`], held mutably.
    ArgumentList(&'a mut ArgumentList),
    /// As [`Kind::JobList`], held mutably.
    JobList(&'a mut JobList),
}

/// Support casting to this type, so that a caller holding a `&dyn Node` reaches the concrete
/// node through `cast`.
pub trait Castable {
    /// Return `node` as this type, or `None` if it is a node of another kind.
    fn cast(node: &dyn Node) -> Option<&Self>;
}

impl dyn Node + '_ {
    /// Cast to a concrete node type.
    pub fn cast<T: Castable>(&self) -> Option<&T> {
        T::cast(self)
    }
}

/// Trait for all "leaf" nodes: nodes with no children in the tree.
pub trait Leaf: Node {
    /// Returns none if this node is "unsourced." This happens if for whatever reason we are
    /// unable to parse the node, either because we had a parse error and recovered, or because
    /// we accepted incomplete and the token stream was exhausted.
    fn range(&self) -> Option<SourceRange>;
    /// Return the source range of this node, to be set by the parser.
    fn range_mut(&mut self) -> &mut Option<SourceRange>;
    /// Return whether this node has a source range.
    fn has_source(&self) -> bool {
        self.range().is_some()
    }
}

/// A token node is a node which contains a token, which must be one of a fixed set.
pub trait Token: Leaf {
    /// The token type which was parsed.
    fn token_type(&self) -> ParseTokenType;
    /// The token type which was parsed, to be set by the parser.
    fn token_type_mut(&mut self) -> &mut ParseTokenType;
    /// The token types this node may hold.
    fn allowed_tokens(&self) -> &'static [ParseTokenType];
    /// Return whether a token type is allowed in this token node, i.e. is a member of
    /// `allowed_tokens()`.
    fn allows_token(&self, token_type: ParseTokenType) -> bool {
        self.allowed_tokens().contains(&token_type)
    }
    /// Return this node as a leaf.
    fn as_leaf(&self) -> &dyn Leaf;
}

/// A keyword node is a node which contains a keyword, which must be one of a fixed set.
pub trait Keyword: Leaf {
    /// The keyword which was parsed.
    fn keyword(&self) -> ParseKeyword;
    /// The keyword which was parsed, to be set by the parser.
    fn keyword_mut(&mut self) -> &mut ParseKeyword;
    /// The keywords this node may hold.
    fn allowed_keywords(&self) -> &'static [ParseKeyword];
    /// Return whether `kw` is one of `allowed_keywords()`.
    fn allows_keyword(&self, kw: ParseKeyword) -> bool {
        self.allowed_keywords().contains(&kw)
    }
    /// Return this node as a leaf.
    fn as_leaf(&self) -> &dyn Leaf;
}

/// This is for optional values and for lists.
trait CheckParse: Default {
    /// A true return means we should descend into the production, false means stop.
    fn can_be_parsed(pop: &mut Populator<'_>) -> bool;
}

/// Implement the node trait.
macro_rules! Node {
    ($name:ident) => {
        impl Node for $name {
            fn kind(&self) -> Kind<'_> {
                Kind::$name(self)
            }
            fn kind_mut(&mut self) -> KindMut<'_> {
                KindMut::$name(self)
            }
        }

        impl Castable for $name {
            // Try casting a Node to this type.
            fn cast(node: &dyn Node) -> Option<&Self> {
                match node.kind() {
                    Kind::$name(res) => Some(res),
                    _ => None,
                }
            }
        }
    };

    ( $(#[$_m:meta])* $_v:vis struct $name:ident $_:tt $(;)? ) => {
        Node!($name);
    };

    ( $(#[$_m:meta])* $_v:vis enum $name:ident $_:tt ) => {
        Node!($name);
    };
}

/// Implement the leaf trait.
macro_rules! Leaf {
    ($name:ident) => {
        impl Leaf for $name {
            fn range(&self) -> Option<SourceRange> {
                self.range
            }
            fn range_mut(&mut self) -> &mut Option<SourceRange> {
                &mut self.range
            }
        }
        impl Acceptor for $name {
            fn accept<'a>(&'a self, _visitor: &mut dyn NodeVisitor<'a>) {}
        }
        impl AcceptorMut for $name {
            fn accept_mut<V: NodeVisitorMut>(&mut self, visitor: &mut V) {
                visitor.will_visit_fields_of(self);
                visitor.did_visit_fields_of(self, VisitResult::Continue(()));
            }
        }
    };

    ( $(#[$_m:meta])* $_v:vis struct $name:ident $_:tt $(;)? ) => {
        Leaf!($name);
    };
}

/// Define a node that implements the keyword trait.
macro_rules! define_keyword_node {
    ( $(#[$meta:meta])* $name:ident, $($allowed:ident),* $(,)? ) => {
        $(#[$meta])*
        #[derive(Debug, Default, Leaf!)]
        pub struct $name {
            range: Option<SourceRange>,
            keyword: ParseKeyword,
        }
        impl Node for $name {
            fn kind(&self) -> Kind<'_> {
                Kind::Keyword(self)
            }
            fn kind_mut(&mut self) -> KindMut<'_> {
                KindMut::Keyword(self)
            }
        }
        impl Keyword for $name {
            fn keyword(&self) -> ParseKeyword {
                self.keyword
            }
            fn keyword_mut(&mut self) -> &mut ParseKeyword {
                &mut self.keyword
            }
            fn allowed_keywords(&self) -> &'static [ParseKeyword] {
                &[$(ParseKeyword::$allowed),*]
            }
            fn as_leaf(&self) -> &dyn Leaf {
                self
            }
        }
    }
}

/// Define a node that implements the token trait.
macro_rules! define_token_node {
    ( $(#[$meta:meta])* $name:ident, $($allowed:ident),* $(,)? $(; $check:expr)? ) => {
        $(#[$meta])*
        #[derive(Debug, Default, Leaf!)]
        pub struct $name {
            range: Option<SourceRange>,
            parse_token_type: ParseTokenType,
        }
        impl Node for $name {
            fn kind(&self) -> Kind<'_> {
                Kind::Token(self)
            }
            fn kind_mut(&mut self) -> KindMut<'_> {
                KindMut::Token(self)
            }
        }
        impl Token for $name {
            fn token_type(&self) -> ParseTokenType {
                self.parse_token_type
            }
            fn token_type_mut(&mut self) -> &mut ParseTokenType {
                &mut self.parse_token_type
            }
            fn allowed_tokens(&self) -> &'static [ParseTokenType] {
                Self::ALLOWED_TOKENS
            }
            fn as_leaf(&self) -> &dyn Leaf {
                self
            }
        }
        impl CheckParse for $name {
            fn can_be_parsed(pop: &mut Populator<'_>) -> bool {
                let typ = pop.peek_type(0);
                Self::ALLOWED_TOKENS.contains(&typ) $(&& $check(pop))?
            }
        }
        impl $name {
            const ALLOWED_TOKENS: &'static [ParseTokenType] = &[$(ParseTokenType::$allowed),*];
        }
    }
}

/// Define a list node.
macro_rules! define_list_node {
    (
        $(#[$meta:meta])*
        $name:ident,
        $contents:ident
    ) => {
        $(#[$meta])*
        #[derive(Debug, Default, Node!)]
        pub struct $name(Box<[$contents]>);

        impl Deref for $name {
            type Target = Box<[$contents]>;
            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        impl<'a> IntoIterator for &'a $name {
            type Item = &'a $contents;
            type IntoIter = std::slice::Iter<'a, $contents>;

            fn into_iter(self) -> Self::IntoIter {
                self.0.iter()
            }
        }

        impl AsMut<Box<[$contents]>> for $name {
            fn as_mut(&mut self) -> &mut Box<[$contents]> {
                &mut self.0
            }
        }

        impl Acceptor for $name {
            fn accept<'a>(&'a self, visitor: &mut dyn NodeVisitor<'a>) {
                self.iter().for_each(|item| visitor.visit(item));
            }
        }

        impl AcceptorMut for $name {
            fn accept_mut<V: NodeVisitorMut>(&mut self, visitor: &mut V) {
                visitor.will_visit_fields_of(self);
                let flow = self
                    .0
                    .iter_mut()
                    .try_for_each(|item| visitor.visit_mut(item));
                visitor.did_visit_fields_of(self, flow);
            }
        }
    };
}

/// Implement the acceptor trait for the given branch node.
macro_rules! Acceptor {
    (
        $(#[$_m:meta])*
        $_v:vis struct $name:ident {
            $(
                $(#[$_fm:meta])*
                $_fv:vis $field_name:ident : $_ft:ty
            ),* $(,)?
        }
    ) => {
        impl Acceptor for $name {
            fn accept<'a>(&'a self, visitor: &mut dyn NodeVisitor<'a>){
                $(
                    self.$field_name.do_visit(visitor);
                )*
            }
        }
        impl AcceptorMut for $name {
            fn accept_mut<V: NodeVisitorMut>(&mut self, visitor: &mut V) {
                visitor.will_visit_fields_of(self);
                let flow = loop {
                    $(
                        let result = self.$field_name.do_visit_mut(visitor);
                        if result.is_break() {
                            break result;
                        }
                    )*
                    break VisitResult::Continue(());
                };
                visitor.did_visit_fields_of(self, flow);
            }
        }
    };
}

/// A redirection has an operator like `>` or `2>`, and a target like `/dev/null` or `&1`.
/// Note that pipes are not redirections.
#[derive(Debug, Default, Acceptor!, Node!)]
pub struct Redirection {
    /// The operator, such as `>` or `2>`.
    pub oper: TokenRedirection,
    /// The target, such as `/dev/null` or `&1`.
    pub target: String_,
}

impl CheckParse for Redirection {
    fn can_be_parsed(pop: &mut Populator<'_>) -> bool {
        pop.peek_type(0) == ParseTokenType::Redirection
    }
}

define_list_node!(
    /// The variable assignments before a command, such as `FOO=bar BAZ=qux`.
    VariableAssignmentList,
    VariableAssignment
);

/// One of a command's or block's trailing words: an argument or a redirection.
#[derive(Debug, Node!)]
pub enum ArgumentOrRedirection {
    /// An argument.
    Argument(Argument),
    /// A redirection. Boxed because it's bigger.
    Redirection(Box<Redirection>),
}

impl Default for ArgumentOrRedirection {
    fn default() -> Self {
        Self::Argument(Argument::default())
    }
}

impl Acceptor for ArgumentOrRedirection {
    fn accept<'a>(&'a self, visitor: &mut dyn NodeVisitor<'a>) {
        match self {
            Self::Argument(child) => visitor.visit(child),
            Self::Redirection(child) => visitor.visit(&**child),
        }
    }
}
impl AcceptorMut for ArgumentOrRedirection {
    fn accept_mut<V: NodeVisitorMut>(&mut self, visitor: &mut V) {
        visitor.will_visit_fields_of(self);
        let flow = visitor.visit_mut(self);
        visitor.did_visit_fields_of(self, flow);
    }
}

impl ArgumentOrRedirection {
    /// Return whether this represents an argument.
    #[must_use]
    pub fn is_argument(&self) -> bool {
        matches!(self, Self::Argument(_))
    }

    /// Return whether this represents a redirection.
    #[must_use]
    pub fn is_redirection(&self) -> bool {
        matches!(self, Self::Redirection(_))
    }

    /// Return this as an argument, assuming it wraps one.
    ///
    /// # Panics
    ///
    /// If this is a redirection: the caller has to know it is an argument.
    #[must_use]
    pub fn argument(&self) -> &Argument {
        match self {
            Self::Argument(arg) => arg,
            Self::Redirection(_) => panic!("Is not an argument"),
        }
    }

    /// Return this as a redirection, assuming it wraps one.
    ///
    /// # Panics
    ///
    /// If this is an argument: the caller has to know it is a redirection.
    #[must_use]
    pub fn redirection(&self) -> &Redirection {
        match self {
            Self::Redirection(redir) => redir,
            Self::Argument(_) => panic!("Is not a redirection"),
        }
    }
}

impl CheckParse for ArgumentOrRedirection {
    fn can_be_parsed(pop: &mut Populator<'_>) -> bool {
        let typ = pop.peek_type(0);
        matches!(typ, ParseTokenType::String | ParseTokenType::Redirection)
    }
}

define_list_node!(
    /// The arguments and redirections of a command or a block.
    ArgumentOrRedirectionList,
    ArgumentOrRedirection
);

/// A statement is a normal command, or an if / while / etc.
#[derive(Debug, Node!)]
pub enum Statement {
    /// A command, possibly decorated with `command`, `builtin` or `exec`.
    Decorated(DecoratedStatement),
    /// A negated statement.
    Not(Box<NotStatement>),
    /// A `begin`, `for`, `while` or `function` block.
    Block(Box<BlockStatement>),
    /// A block in braces.
    Brace(Box<BraceStatement>),
    /// An `if` statement.
    If(Box<IfStatement>),
    /// A `switch` statement.
    Switch(Box<SwitchStatement>),
}

impl Default for Statement {
    fn default() -> Self {
        Self::Decorated(DecoratedStatement::default())
    }
}

impl Statement {
    /// Convenience function to get this statement as a decorated statement, if it is one.
    #[must_use]
    pub fn as_decorated_statement(&self) -> Option<&DecoratedStatement> {
        match self {
            Self::Decorated(child) => Some(child),
            _ => None,
        }
    }

    /// Return the node embedded in this statement.
    fn embedded_node(&self) -> &dyn Node {
        match self {
            Self::Not(child) => &**child,
            Self::Block(child) => &**child,
            Self::Brace(child) => &**child,
            Self::If(child) => &**child,
            Self::Switch(child) => &**child,
            Self::Decorated(child) => child,
        }
    }
}

impl Acceptor for Statement {
    fn accept<'a>(&'a self, visitor: &mut dyn NodeVisitor<'a>) {
        visitor.visit(self.embedded_node());
    }
}

impl AcceptorMut for Statement {
    fn accept_mut<V: NodeVisitorMut>(&mut self, visitor: &mut V) {
        visitor.will_visit_fields_of(self);
        let flow = visitor.visit_mut(self);
        visitor.did_visit_fields_of(self, flow);
    }
}

/// A job is a non-empty list of statements, separated by pipes. (Non-empty is useful for cases
/// like if statements, where we require a command).
#[derive(Debug, Default, Acceptor!, Node!)]
pub struct JobPipeline {
    /// Maybe the time keyword.
    pub time: Option<TimeDecorator>,
    /// A (possibly empty) list of variable assignments.
    pub variables: VariableAssignmentList,
    /// The statement.
    pub statement: Statement,
    /// Piped remainder.
    pub continuation: JobContinuationList,
    /// Maybe backgrounded.
    pub bg: Option<TokenBackground>,
}

/// A job conjunction is a job followed by `&&` or `||` continuations.
#[derive(Debug, Default, Acceptor!, Node!)]
pub struct JobConjunction {
    /// The job conjunction decorator.
    pub decorator: Option<JobConjunctionDecorator>,
    /// The job itself.
    pub job: JobPipeline,
    /// The rest of the job conjunction, with `&&` or `||`s.
    pub continuations: JobConjunctionContinuationList,
    /// A terminating semicolon or newline.  This is marked optional because it may not be
    /// present, for example the command `echo foo` may not have a terminating newline. It will
    /// only fail to be present if we ran out of tokens.
    pub semi_nl: Option<SemiNl>,
}

impl CheckParse for JobConjunction {
    fn can_be_parsed(pop: &mut Populator<'_>) -> bool {
        let token = pop.peek_token(0);
        // These keywords end a job list.
        token.typ == ParseTokenType::LeftBrace
            || (token.typ == ParseTokenType::String
                && !matches!(
                    token.keyword,
                    ParseKeyword::Case | ParseKeyword::End | ParseKeyword::Else
                ))
    }
}

/// The header of a `for` loop: `for VARIABLE in ARGUMENTS;`.
#[derive(Debug, Default, Acceptor!, Node!)]
pub struct ForHeader {
    /// `for`
    pub kw_for: KeywordFor,
    /// The name of the loop's variable.
    pub var_name: String_,
    /// `in`
    pub kw_in: KeywordIn,
    /// The list of arguments.
    pub args: ArgumentList,
    /// The newline or semicolon.
    pub semi_nl: SemiNl,
}

/// The header of a `while` loop: `while CONDITION;` and its `and` or `or` jobs.
#[derive(Debug, Default, Acceptor!, Node!)]
pub struct WhileHeader {
    /// `while`
    pub kw_while: KeywordWhile,
    /// The loop's condition.
    pub condition: JobConjunction,
    /// The `and` or `or` jobs that continue the condition.
    pub andor_tail: AndorJobList,
}

/// The header of a function definition: `function NAME OPTIONS;`.
#[derive(Debug, Default, Acceptor!, Node!)]
pub struct FunctionHeader {
    /// `function`
    pub kw_function: KeywordFunction,
    /// The function's name: functions require at least one argument.
    pub first_arg: Argument,
    /// The arguments after the name.
    pub args: ArgumentList,
    /// The newline or semicolon.
    pub semi_nl: SemiNl,
}

/// The header of a `begin` block.
#[derive(Debug, Default, Acceptor!, Node!)]
pub struct BeginHeader {
    /// `begin`
    pub kw_begin: KeywordBegin,
    /// Note that `begin` does NOT require a semicolon or newline afterwards.
    /// This is valid: `begin echo hi; end`
    pub semi_nl: Option<SemiNl>,
}

/// A `begin`, `for`, `while` or `function` block, from its header to its `end`.
#[derive(Debug, Default, Acceptor!, Node!)]
pub struct BlockStatement {
    /// A header like for, while, etc.
    pub header: BlockStatementHeader,
    /// List of jobs in this block.
    pub jobs: JobList,
    /// The 'end' node.
    pub end: KeywordEnd,
    /// Arguments and redirections associated with the block.
    pub args_or_redirs: ArgumentOrRedirectionList,
}

/// A block of jobs in braces, `{ ...; }`.
#[derive(Debug, Default, Acceptor!, Node!)]
pub struct BraceStatement {
    /// The opening brace, in command position.
    pub left_brace: TokenLeftBrace,
    /// List of jobs in this block.
    pub jobs: JobList,
    /// The closing brace.
    pub right_brace: TokenRightBrace,
    /// Arguments and redirections associated with the block.
    pub args_or_redirs: ArgumentOrRedirectionList,
}

/// An `if` with its condition and its body.
#[derive(Debug, Default, Acceptor!, Node!)]
pub struct IfClause {
    /// The `if` keyword.
    pub kw_if: KeywordIf,
    /// The `if` condition.
    pub condition: JobConjunction,
    /// `and`/`or` tail.
    pub andor_tail: AndorJobList,
    /// The body to execute if the condition is true.
    pub body: JobList,
}

/// An `else if` clause.
#[derive(Debug, Default, Acceptor!, Node!)]
pub struct ElseifClause {
    /// The `else` keyword.
    pub kw_else: KeywordElse,
    /// The `if` clause following it.
    pub if_clause: IfClause,
}
impl CheckParse for ElseifClause {
    fn can_be_parsed(pop: &mut Populator<'_>) -> bool {
        pop.peek_token(0).keyword == ParseKeyword::Else
            && pop.peek_token(1).keyword == ParseKeyword::If
    }
}

define_list_node!(
    /// The `else if` clauses of an `if` statement.
    ElseifClauseList,
    ElseifClause
);

/// The `else` clause of an `if` statement: `else; BODY`.
#[derive(Debug, Default, Acceptor!, Node!)]
pub struct ElseClause {
    /// `else`
    pub kw_else: KeywordElse,
    /// The semicolon or newline after `else`.
    pub semi_nl: Option<SemiNl>,
    /// The body to execute if no condition was true.
    pub body: JobList,
}
impl CheckParse for ElseClause {
    fn can_be_parsed(pop: &mut Populator<'_>) -> bool {
        pop.peek_token(0).keyword == ParseKeyword::Else
    }
}

/// An `if` statement, from `if` to `end`.
#[derive(Debug, Default, Acceptor!, Node!)]
pub struct IfStatement {
    /// The `if` part.
    pub if_clause: IfClause,
    /// The `else if` list.
    pub elseif_clauses: ElseifClauseList,
    /// The `else` part.
    pub else_clause: Option<ElseClause>,
    /// The literal `end`.
    pub end: KeywordEnd,
    /// The block's arguments and redirections.
    pub args_or_redirs: ArgumentOrRedirectionList,
}

/// A `case` of a `switch` statement: `case ARGUMENTS; BODY`.
#[derive(Debug, Default, Acceptor!, Node!)]
pub struct CaseItem {
    /// `case`
    pub kw_case: KeywordCase,
    /// The patterns the case matches.
    pub arguments: ArgumentList,
    /// The semicolon or newline after the patterns.
    pub semi_nl: SemiNl,
    /// The body to execute if a pattern matches.
    pub body: JobList,
}
impl CheckParse for CaseItem {
    fn can_be_parsed(pop: &mut Populator<'_>) -> bool {
        pop.peek_token(0).keyword == ParseKeyword::Case
    }
}

/// A `switch` statement: `switch ARGUMENT; CASES; end ARGUMENTS_OR_REDIRECTIONS`.
#[derive(Debug, Default, Acceptor!, Node!)]
pub struct SwitchStatement {
    /// `switch`
    pub kw_switch: KeywordSwitch,
    /// The value the cases are matched against.
    pub argument: Argument,
    /// The semicolon or newline after the value.
    pub semi_nl: SemiNl,
    /// The cases.
    pub cases: CaseItemList,
    /// The literal `end`.
    pub end: KeywordEnd,
    /// The block's arguments and redirections.
    pub args_or_redirs: ArgumentOrRedirectionList,
}

/// A decorated statement is a command with a list of arguments or redirections, possibly with
/// `builtin` or `command` or `exec`.
#[derive(Debug, Default, Acceptor!, Node!)]
pub struct DecoratedStatement {
    /// An optional decoration (command, builtin, exec, etc).
    pub opt_decoration: Option<DecoratedStatementDecorator>,
    /// Command to run.
    pub command: String_,
    /// The arguments and redirections.
    pub args_or_redirs: ArgumentOrRedirectionList,
}

/// A not statement like `not true` or `! true`.
#[derive(Debug, Default, Acceptor!, Node!)]
pub struct NotStatement {
    /// Keyword, either `not` or `!`.
    pub kw: KeywordNot,
    /// Maybe the `time` keyword.
    pub time: Option<TimeDecorator>,
    /// A (possibly empty) list of variable assignments.
    pub variables: VariableAssignmentList,
    /// The negated statement.
    pub contents: Statement,
}

/// A pipe and the statement after it: `| STATEMENT`.
#[derive(Debug, Default, Acceptor!, Node!)]
pub struct JobContinuation {
    /// The pipe.
    pub pipe: TokenPipe,
    /// Newlines after the pipe.
    pub newlines: MaybeNewlines,
    /// A (possibly empty) list of variable assignments.
    pub variables: VariableAssignmentList,
    /// The statement the pipe leads to.
    pub statement: Statement,
}
impl CheckParse for JobContinuation {
    fn can_be_parsed(pop: &mut Populator<'_>) -> bool {
        pop.peek_type(0) == ParseTokenType::Pipe
    }
}

define_list_node!(
    /// The piped remainder of a job.
    JobContinuationList,
    JobContinuation
);

/// An `&&` or `||` and the job after it.
#[derive(Debug, Default, Acceptor!, Node!)]
pub struct JobConjunctionContinuation {
    /// The `&&` or `||` token.
    pub conjunction: TokenConjunction,
    /// Newlines after the token.
    pub newlines: MaybeNewlines,
    /// The job itself.
    pub job: JobPipeline,
}
impl CheckParse for JobConjunctionContinuation {
    fn can_be_parsed(pop: &mut Populator<'_>) -> bool {
        let typ = pop.peek_type(0);
        matches!(typ, ParseTokenType::AndAnd | ParseTokenType::OrOr)
    }
}

/// An `AndorJob` just wraps a job, but requires that the job have an `and` or `or` decorator.
/// Note this is only used for `AndorJobList`; jobs that are not part of an `AndorJobList` are not
/// instances of this.
#[derive(Debug, Default, Acceptor!, Node!)]
pub struct AndorJob {
    /// The job, with its `and` or `or`.
    pub job: JobConjunction,
}
impl CheckParse for AndorJob {
    fn can_be_parsed(pop: &mut Populator<'_>) -> bool {
        let keyword = pop.peek_token(0).keyword;
        if !matches!(keyword, ParseKeyword::And | ParseKeyword::Or) {
            return false;
        }
        // Check that the argument to and/or is a string that's not help. Otherwise
        // it's either 'and --help' or a naked 'and', and not part of this list.
        let next_token = pop.peek_token(1);
        matches!(
            next_token.typ,
            ParseTokenType::String | ParseTokenType::LeftBrace
        ) && !next_token.is_help_argument
    }
}

define_list_node!(
    /// The `and` and `or` jobs after a condition.
    AndorJobList,
    AndorJob
);

/// A freestanding argument list is equivalent to a normal argument list, except it may contain
/// `TokenType::End` (newlines, and even semicolons, for historical reasons).
/// In practice the ends are ignored by the Shell's code so we do not bother to store them.
#[derive(Debug, Default, Acceptor!, Node!)]
pub struct FreestandingArgumentList {
    /// The arguments.
    pub arguments: ArgumentList,
}

define_list_node!(
    /// The `&&` and `||` continuations of a job.
    JobConjunctionContinuationList,
    JobConjunctionContinuation
);

define_list_node!(
    /// A list of arguments.
    ArgumentList,
    Argument
);

// For historical reasons, a job list is a list of job *conjunctions*. This should be fixed.
define_list_node!(
    /// A list of jobs, such as a script or a block's body.
    JobList,
    JobConjunction
);

define_list_node!(
    /// The cases of a `switch` statement.
    CaseItemList,
    CaseItem
);

/// A variable assignment contains a source range like `FOO=bar`.
#[derive(Debug, Default, Leaf!, Node!)]
pub struct VariableAssignment {
    range: Option<SourceRange>,
}
impl CheckParse for VariableAssignment {
    fn can_be_parsed(pop: &mut Populator<'_>) -> bool {
        // Do we have a variable assignment at all?
        if !pop.peek_token(0).may_be_variable_assignment {
            return false;
        }
        // What is the token after it?
        match pop.peek_type(1) {
            // We have `a= cmd` and should treat it as a variable assignment.
            ParseTokenType::String | ParseTokenType::LeftBrace => true,
            // We have `a=` which is OK if we are allowing incomplete, an error otherwise.
            ParseTokenType::Terminate => pop.allow_incomplete(),
            // We have e.g. `a= >` which is an error.
            // Note that we do not produce an error here. Instead we return false
            // so this the token will be seen by allocate_populate_statement.
            _ => false,
        }
    }
}

/// Zero or more newlines.
#[derive(Debug, Default, Leaf!, Node!)]
pub struct MaybeNewlines {
    range: Option<SourceRange>,
}

/// An argument is just a node whose source range determines its contents.
/// This is a separate type because it is sometimes useful to find all arguments.
#[derive(Debug, Default, Leaf!, Node!)]
pub struct Argument {
    range: Option<SourceRange>,
}
impl CheckParse for Argument {
    fn can_be_parsed(pop: &mut Populator<'_>) -> bool {
        pop.peek_type(0) == ParseTokenType::String
    }
}

define_token_node!(
    /// A semicolon or newline that ends a job.
    SemiNl,
    End
);
define_token_node!(
    /// A word: a command, an argument or a redirection's target.
    String_,
    String
);
define_token_node!(
    /// The `&` that puts a job in the background.
    TokenBackground,
    Background
);
define_token_node!(
    /// An `&&` or `||`.
    TokenConjunction,
    AndAnd,
    OrOr
);
define_token_node!(
    /// A pipe, `|`.
    TokenPipe,
    Pipe
);
define_token_node!(
    /// An opening brace, `{`.
    TokenLeftBrace,
    LeftBrace
);
define_token_node!(
    /// A closing brace, `}`.
    TokenRightBrace,
    RightBrace
);
define_token_node!(
    /// A redirection's operator, such as `>` or `2>`.
    TokenRedirection,
    Redirection
);

define_keyword_node!(
    /// `command`, `builtin` or `exec` before a command.
    KeywordDecoration,
    Command,
    Builtin,
    Exec
);
define_keyword_node!(
    /// `and` or `or` before a job.
    JobConjunctionDecorator,
    And,
    Or
);
define_keyword_node!(
    /// `begin`
    KeywordBegin,
    Begin
);
define_keyword_node!(
    /// `case`
    KeywordCase,
    Case
);
define_keyword_node!(
    /// `else`
    KeywordElse,
    Else
);
define_keyword_node!(
    /// `end`
    KeywordEnd,
    End
);
define_keyword_node!(
    /// `for`
    KeywordFor,
    For
);
define_keyword_node!(
    /// `function`
    KeywordFunction,
    Function
);
define_keyword_node!(
    /// `if`
    KeywordIf,
    If
);
define_keyword_node!(
    /// `in`
    KeywordIn,
    In
);
define_keyword_node!(
    /// `not` or `!`
    KeywordNot,
    Not,
    Exclam
);
define_keyword_node!(
    /// `switch`
    KeywordSwitch,
    Switch
);
define_keyword_node!(
    /// `time`
    KeywordTime,
    Time
);
define_keyword_node!(
    /// `while`
    KeywordWhile,
    While
);

impl CheckParse for JobConjunctionDecorator {
    fn can_be_parsed(pop: &mut Populator<'_>) -> bool {
        // This is for a job conjunction like `and stuff`
        // But if it's `and --help` then we treat it as an ordinary command.
        let keyword = pop.peek_token(0).keyword;
        if !matches!(keyword, ParseKeyword::And | ParseKeyword::Or) {
            return false;
        }
        !pop.peek_token(1).is_help_argument
    }
}

define_token_node!(
    /// A `--` after a decoration, which ends the decoration's options.
    TokenDoubleDash, String;
    |pop: &mut Populator<'_>| pop.peek_token(0).is_double_dash_string());

/// The `command`, `builtin` or `exec` decoration of a statement, maybe with `--`.
#[derive(Debug, Default, Acceptor!, Node!)]
pub struct DecoratedStatementDecorator {
    /// `command`, `builtin` or `exec`.
    pub keyword: KeywordDecoration,
    /// A `--` after the keyword.
    pub separator: Option<TokenDoubleDash>,
}

impl CheckParse for DecoratedStatementDecorator {
    fn can_be_parsed(pop: &mut Populator<'_>) -> bool {
        // Here the keyword is 'command' or 'builtin' or 'exec'.
        // `command stuff` executes a command called stuff.
        // `command -n` passes the -n argument to the 'command' builtin.
        // `command -- stuff` executes a command called stuff.
        // `command` by itself is a command.
        let keyword = pop.peek_token(0).keyword;
        if !matches!(
            keyword,
            ParseKeyword::Command | ParseKeyword::Builtin | ParseKeyword::Exec
        ) {
            return false;
        }
        let next_token = pop.peek_token(1);
        if next_token.is_double_dash_string() {
            return pop.peek_token(2).typ == ParseTokenType::String;
        }
        next_token.typ == ParseTokenType::String && !next_token.is_dash_prefix_string()
    }
}

/// The `time` keyword before a job, maybe with `--`.
#[derive(Debug, Default, Acceptor!, Node!)]
pub struct TimeDecorator {
    /// `time`
    pub keyword: KeywordTime,
    /// A `--` after the keyword.
    pub separator: Option<TokenDoubleDash>,
}

impl CheckParse for TimeDecorator {
    fn can_be_parsed(pop: &mut Populator<'_>) -> bool {
        // Time keyword is only the time builtin if the next argument doesn't have a dash.
        let keyword = pop.peek_token(0).keyword;
        if !matches!(keyword, ParseKeyword::Time) {
            return false;
        }
        let next_token = pop.peek_token(1);
        if next_token.is_double_dash_string() {
            // `time -- cmd` uses `--` as a separator, like the other decorators.
            return matches!(
                pop.peek_token(2).typ,
                ParseTokenType::String | ParseTokenType::LeftBrace
            );
        }
        !next_token.is_dash_prefix_string()
    }
}

impl DecoratedStatement {
    /// Return the decoration for this statement.
    ///
    /// # Panics
    ///
    /// If the decoration holds a keyword other than `command`, `builtin` or `exec`, which its
    /// keyword node does not allow.
    #[must_use]
    pub fn decoration(&self) -> StatementDecoration {
        let Some(decorator) = &self.opt_decoration else {
            return StatementDecoration::None;
        };
        let decorator: &dyn Keyword = &decorator.keyword;
        match decorator.keyword() {
            ParseKeyword::Command => StatementDecoration::Command,
            ParseKeyword::Builtin => StatementDecoration::Builtin,
            ParseKeyword::Exec => StatementDecoration::Exec,
            _ => panic!("Unexpected keyword in statement decoration"),
        }
    }
}

/// The header of a block statement.
#[derive(Debug, Node!)]
pub enum BlockStatementHeader {
    /// The header of a `begin` block.
    Begin(BeginHeader),
    /// The header of a `for` loop.
    For(ForHeader),
    /// The header of a `while` loop.
    While(WhileHeader),
    /// The header of a function definition.
    Function(FunctionHeader),
}

impl Default for BlockStatementHeader {
    fn default() -> Self {
        Self::Begin(BeginHeader::default())
    }
}

impl BlockStatementHeader {
    /// Return the header this wraps, as a node.
    #[must_use]
    pub fn embedded_node(&self) -> &dyn Node {
        match self {
            Self::Begin(child) => child,
            Self::For(child) => child,
            Self::While(child) => child,
            Self::Function(child) => child,
        }
    }
}

impl Acceptor for BlockStatementHeader {
    fn accept<'a>(&'a self, visitor: &mut dyn NodeVisitor<'a>) {
        visitor.visit(self.embedded_node());
    }
}
impl AcceptorMut for BlockStatementHeader {
    fn accept_mut<V: NodeVisitorMut>(&mut self, visitor: &mut V) {
        visitor.will_visit_fields_of(self);
        let flow = visitor.visit_mut(self);
        visitor.did_visit_fields_of(self, flow);
    }
}

/// Return a string literal name for a node's kind.
#[must_use]
pub fn ast_kind_to_string(k: Kind<'_>) -> &'static wstr {
    match k {
        Kind::Token(_) => L!("token"),
        Kind::Keyword(_) => L!("keyword"),
        Kind::Redirection(_) => L!("redirection"),
        Kind::VariableAssignment(_) => L!("variable_assignment"),
        Kind::VariableAssignmentList(_) => L!("variable_assignment_list"),
        Kind::ArgumentOrRedirection(_) => L!("argument_or_redirection"),
        Kind::ArgumentOrRedirectionList(_) => L!("argument_or_redirection_list"),
        Kind::Statement(_) => L!("statement"),
        Kind::JobPipeline(_) => L!("job_pipeline"),
        Kind::JobConjunction(_) => L!("job_conjunction"),
        Kind::BlockStatementHeader(_) => L!("block_statement_header"),
        Kind::ForHeader(_) => L!("for_header"),
        Kind::WhileHeader(_) => L!("while_header"),
        Kind::FunctionHeader(_) => L!("function_header"),
        Kind::BeginHeader(_) => L!("begin_header"),
        Kind::BlockStatement(_) => L!("block_statement"),
        Kind::BraceStatement(_) => L!("brace_statement"),
        Kind::IfClause(_) => L!("if_clause"),
        Kind::ElseifClause(_) => L!("elseif_clause"),
        Kind::ElseifClauseList(_) => L!("elseif_clause_list"),
        Kind::ElseClause(_) => L!("else_clause"),
        Kind::IfStatement(_) => L!("if_statement"),
        Kind::CaseItem(_) => L!("case_item"),
        Kind::SwitchStatement(_) => L!("switch_statement"),
        Kind::DecoratedStatement(_) => L!("decorated_statement"),
        Kind::DecoratedStatementDecorator(_) => L!("decorated_statement_decorator"),
        Kind::TimeDecorator(_) => L!("time_decorator"),
        Kind::NotStatement(_) => L!("not_statement"),
        Kind::JobContinuation(_) => L!("job_continuation"),
        Kind::JobContinuationList(_) => L!("job_continuation_list"),
        Kind::JobConjunctionContinuation(_) => L!("job_conjunction_continuation"),
        Kind::AndorJob(_) => L!("andor_job"),
        Kind::AndorJobList(_) => L!("andor_job_list"),
        Kind::FreestandingArgumentList(_) => L!("freestanding_argument_list"),
        Kind::JobConjunctionContinuationList(_) => L!("job_conjunction_continuation_list"),
        Kind::MaybeNewlines(_) => L!("maybe_newlines"),
        Kind::CaseItemList(_) => L!("case_item_list"),
        Kind::Argument(_) => L!("argument"),
        Kind::ArgumentList(_) => L!("argument_list"),
        Kind::JobList(_) => L!("job_list"),
    }
}

/// An entry in the traversal stack. We retain nodes after visiting them, so that we can reconstruct the parent path
/// as the list of visited nodes remaining on the stack. Once we've visited a node twice, then it's popped, as that
/// means all of its children have been visited (or skipped).
#[derive(Debug)]
enum TraversalEntry<'a> {
    NeedsVisit(&'a dyn Node),
    Visited(&'a dyn Node),
}

/// A way to visit nodes iteratively.
/// This is pre-order. Each node is visited before its children.
/// Example:
///
/// ```text
/// let tv = Traversal::new(start);
/// while let Some(node) = tv.next() {...}
/// ```
#[derive(Debug)]
pub struct Traversal<'a> {
    stack: Vec<TraversalEntry<'a>>,
}

impl<'a> Traversal<'a> {
    /// Construct starting with a node.
    pub fn new(n: &'a dyn Node) -> Self {
        Self {
            stack: vec![TraversalEntry::NeedsVisit(n)],
        }
    }

    /// Return an iterator over the parent nodes - those which have been visited but not yet popped.
    /// Parents are returned in reverse order (immediate parent, grandparent, etc).
    /// The most recently visited node is first; that is first parent node will be the node most recently
    /// returned by `next()`.
    pub fn parent_nodes(&self) -> impl Iterator<Item = &'a dyn Node> + '_ {
        self.stack.iter().rev().filter_map(|entry| match entry {
            TraversalEntry::Visited(node) => Some(*node),
            TraversalEntry::NeedsVisit(_) => None,
        })
    }

    /// Return the parent node of the given node, asserting it is on the stack
    /// (i.e. we are processing it or one of its children, transitively).
    /// Note this does NOT return parents of nodes that have not yet been yielded by the iterator;
    /// for example `traversal.parent(&current.child)` will panic because `current.child` has not been
    /// yielded yet.
    ///
    /// # Panics
    ///
    /// If `node` is the root, or is not on the stack: it has been popped off, or not yet visited.
    pub fn parent(&self, node: &dyn Node) -> &'a dyn Node {
        let mut iter = self.parent_nodes();
        while let Some(n) = iter.next() {
            if is_same_node(node, n) {
                return iter
                    .next()
                    .unwrap_or_else(|| panic!("Node is root and has no parent"));
            }
        }
        panic!(
            "Node {:?} has either been popped off of the stack or not yet visited. Cannot find parent.",
            node.describe()
        );
    }

    /// Skip the children of the last visited node, which must be passed
    /// as a sanity check. This node must be the last visited node on the stack.
    /// For convenience, also remove the (visited) node itself.
    ///
    /// # Panics
    ///
    /// If `node` is not the last visited node on the stack.
    pub fn skip_children(&mut self, node: &dyn Node) {
        for index in (0..self.stack.len()).rev() {
            if let TraversalEntry::Visited(n) = self.stack[index] {
                assert!(
                    is_same_node(node, n),
                    "Passed node is not the last visited node"
                );
                self.stack.truncate(index);
                return;
            }
        }
        panic!("Passed node is not on the stack");
    }
}

impl<'a> Iterator for Traversal<'a> {
    type Item = &'a dyn Node;
    /// Return the next node.
    fn next(&mut self) -> Option<&'a dyn Node> {
        let node = loop {
            match self.stack.pop()? {
                TraversalEntry::NeedsVisit(n) => {
                    // Leave a marker for the node we just visited.
                    self.stack.push(TraversalEntry::Visited(n));
                    break n;
                }
                TraversalEntry::Visited(_) => {}
            }
        };
        // Append this node's children to our stack, and then reverse the order of the children
        // so that the last item on the stack is the first child.
        let before = self.stack.len();
        node.accept(self);
        self.stack[before..].reverse();
        Some(node)
    }
}

impl<'a, 'v: 'a> NodeVisitor<'v> for Traversal<'a> {
    /// Record that a child of a node needs to be visited.
    fn visit(&mut self, node: &'a dyn Node) {
        self.stack.push(TraversalEntry::NeedsVisit(node));
    }
}

/// A list of source ranges, such as the comments of a parsed script.
pub type SourceRangeList = Vec<SourceRange>;

/// Extra source ranges.
/// These are only generated if the corresponding flags are set.
#[derive(Debug, Default)]
pub struct Extras {
    /// Set of comments, sorted by offset.
    pub comments: SourceRangeList,

    /// Set of semicolons, sorted by offset.
    pub semis: SourceRangeList,

    /// Set of error ranges, sorted by offset.
    pub errors: SourceRangeList,
}

/// Parse a job list.
#[must_use]
pub fn parse(src: &wstr, flags: ParseTreeFlags, out_errors: Option<&mut ParseErrorList>) -> Ast {
    let mut pops = Populator::new(
        src, flags, false, /* not freestanding_arguments */
        out_errors,
    );
    let mut list = JobList::default();
    pops.populate_list(&mut list, true);
    pops.finish(list)
}

/// Parse a `FreestandingArgumentList`.
#[must_use]
pub fn parse_argument_list(
    src: &wstr,
    flags: ParseTreeFlags,
    out_errors: Option<&mut ParseErrorList>,
) -> Ast<FreestandingArgumentList> {
    let mut pops = Populator::new(
        src, flags, true, /* freestanding_arguments */
        out_errors,
    );
    let mut list = FreestandingArgumentList::default();
    pops.populate_list(&mut list.arguments, true);
    pops.finish(list)
}

/// The syntax tree itself: its top node, whether parsing found errors, and the extra ranges.
#[derive(Debug)]
#[expect(
    clippy::partial_pub_fields,
    reason = "the top node and the error flag are the parser's to set and are read through \
              `top()` and `errored()`, as in fish; the extras are read in place by the \
              highlighter and fish_indent in other modules"
)]
pub struct Ast<N: Node = JobList> {
    /// The top node.
    top: N,
    /// Whether any errors were encountered during parsing.
    any_error: bool,
    /// Extra fields.
    pub extras: Extras,
}

impl<N: Node> Ast<N> {
    /// Return a traversal, allowing iteration over the nodes.
    pub fn walk(&'_ self) -> Traversal<'_> {
        Traversal::new(&self.top)
    }
    /// Return the top node. This has the type requested in the `parse` method.
    pub fn top(&self) -> &N {
        &self.top
    }
    /// Return whether any errors were encountered during parsing.
    pub fn errored(&self) -> bool {
        self.any_error
    }

    /// Return a textual representation of the tree.
    /// Pass the original source as `orig`.
    pub fn dump(&self, orig: &wstr) -> WString {
        let mut result = WString::new();

        let mut traversal = self.walk();
        while let Some(node) = traversal.next() {
            let depth = traversal.parent_nodes().count() - 1;
            // dot-| padding
            result += &str::repeat("! ", depth)[..];

            if let Kind::Argument(n) = node.kind() {
                result += "argument";
                if let Some(argsrc) = n.try_source(orig) {
                    sprintf!(=> &mut result, ": '%s'", argsrc);
                }
            } else if let Some(n) = node.as_keyword() {
                sprintf!(=> &mut result, "keyword: %s", n.keyword().to_wstr());
            } else if let Some(n) = node.as_token() {
                let desc = match n.token_type() {
                    ParseTokenType::String => {
                        let mut desc = L!("string").to_owned();
                        if let Some(strsource) = n.try_source(orig) {
                            sprintf!(=> &mut desc, ": '%s'", strsource);
                        }
                        desc
                    }
                    ParseTokenType::Redirection => {
                        let mut desc = L!("redirection").to_owned();
                        if let Some(strsource) = n.try_source(orig) {
                            sprintf!(=> &mut desc, ": '%s'", strsource);
                        }
                        desc
                    }
                    ParseTokenType::End => L!("<;>").to_owned(),
                    ParseTokenType::Invalid => {
                        // This may occur with errors, e.g. we expected to see a string but saw a
                        // redirection.
                        L!("<error>").to_owned()
                    }
                    _ => {
                        token_type_user_presentable_description(n.token_type(), ParseKeyword::None)
                    }
                };
                result += &desc[..];
            } else {
                result += &node.describe()[..];
            }
            result += "\n";
        }
        result
    }
}

struct SourceRangeVisitor {
    /// Total range we have encountered.
    total: SourceRange,
    /// Whether any node was found to be unsourced.
    any_unsourced: bool,
}

impl<'a> NodeVisitor<'a> for SourceRangeVisitor {
    fn visit(&mut self, node: &'a dyn Node) {
        // Recurse for non-leaves.
        let Some(leaf) = node.as_leaf() else {
            node.accept(self);
            return;
        };
        if let Some(range) = leaf.range() {
            if range.length == 0 {
                // pass
            } else if self.total.length == 0 {
                self.total = range;
            } else {
                self.total = self.total.combine(range);
            }
        } else {
            self.any_unsourced = true;
        }
    }
}

fn is_keyword_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '\'' || c == '"' || c == '\\' || c == '\n' || c == '!'
}

/// Given a token, returns unescaped keyword, or the empty string.
pub(crate) fn unescape_keyword(tok: TokenType, token: &wstr) -> Cow<'_, wstr> {
    /* Only strings can be keywords */
    if tok != TokenType::String {
        return Cow::Borrowed(L!(""));
    }

    // If token is clean (which most are), we can compare it directly. Otherwise we have to expand
    // it. We only expand quotes, and we don't want to do expensive expansions like tilde
    // expansions. So we do our own "cleanliness" check; if we find a character not in our allowed
    // set we know it's not a keyword, and if we never find a quote we don't have to expand! Note
    // that this lowercase set could be shrunk to be just the characters that are in keywords.
    let mut needs_expand = false;
    for c in token.chars() {
        if !is_keyword_char(c) {
            return Cow::Borrowed(L!(""));
        }
        // If we encounter a quote, we need expansion.
        needs_expand = needs_expand || c == '"' || c == '\'' || c == '\\';
    }

    // Expand if necessary.
    if !needs_expand {
        return Cow::Borrowed(token);
    }

    Cow::Owned(unescape_string(token, UnescapeStringStyle::default()).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::{Node, NodeVisitor, is_same_node};
    use crate::ast;
    use crate::parse_constants::ParseTreeFlags;
    use crate::prelude::*;
    use crate::tests::prelude::*;

    /// Verifies: REQ-SHELL-6. Technique: syntax. Oracle: specification.
    #[test]
    fn a_lone_command_parses_without_an_error() {
        let _serial = serial();
        test_init();
        let src = L!("echo");
        let ast = ast::parse(src, ParseTreeFlags::default(), None);
        assert!(!ast.any_error);
    }

    /// Verifies: REQ-SHELL-6. Technique: syntax. Oracle: specification.
    ///
    /// A job list of two jobs: the first a pipeline -- a variable assignment, a command
    /// decorated with `command` with an argument and a redirection, piped into a second
    /// command -- continued by `&&` with a negated statement; the second a `begin` block put
    /// in the background. Each node holds the text it was read from (`doc_src/language.rst`,
    /// "Pipes", "Combining commands", "Blocks", "Background jobs").
    #[test]
    fn a_script_parses_into_the_nodes_of_the_grammar() {
        use super::{
            ArgumentOrRedirection, BlockStatement, BlockStatementHeader, Statement,
            StatementDecoration, Token as _,
        };
        use crate::parse_constants::ParseTokenType;

        let src = L!("x=1 command echo a 2>err | cat && not true; begin; end &");
        let ast = ast::parse(src, ParseTreeFlags::default(), None);
        assert!(!ast.errored());
        let jobs = ast.top();
        assert_eq!(jobs.len(), 2);

        let first = &jobs[0];
        assert!(first.decorator.is_none());
        assert_eq!(first.job.variables.len(), 1);
        assert_eq!(first.job.variables[0].source(src), "x=1");
        let echo = first
            .job
            .statement
            .as_decorated_statement()
            .expect("a decorated statement");
        assert_eq!(echo.decoration(), StatementDecoration::Command);
        assert_eq!(echo.command.source(src), "echo");
        let words: Vec<(bool, &wstr)> = echo
            .args_or_redirs
            .iter()
            .map(|word| {
                let is_argument = matches!(word, ArgumentOrRedirection::Argument(_));
                (is_argument, word.source(src))
            })
            .collect();
        assert_eq!(words, [(true, L!("a")), (false, L!("2>err"))]);
        assert_eq!(first.job.continuation.len(), 1);
        assert_eq!(first.job.continuation[0].statement.source(src), "cat");
        assert!(first.job.bg.is_none());
        assert_eq!(first.continuations.len(), 1);
        let and = &first.continuations[0];
        assert_eq!(and.conjunction.token_type(), ParseTokenType::AndAnd);
        assert!(matches!(and.job.statement, Statement::Not(_)));
        assert_eq!(and.job.statement.source(src), "not true");

        let second = &jobs[1];
        let block = second
            .job
            .statement
            .embedded_node()
            .cast::<BlockStatement>()
            .expect("a block statement");
        assert!(matches!(block.header, BlockStatementHeader::Begin(_)));
        assert!(block.jobs.is_empty());
        assert_eq!(
            second.job.bg.as_ref().map(|bg| bg.source(src)),
            Some(L!("&"))
        );
    }

    // TODO use 'indoc' but that fails on windows:
    //       0 [main] rustc 550 child_info_fork::abort: address space needed by 'indoc-1058d1a3f55eac1a.dll' (0x400000) is already occupied
    // error: could not exec the linker `x86_64-pc-cygwin-gcc`
    const FISH_FUNC: &str = {
        r#"
function stuff --description 'Stuff'
    set -l log "/tmp/chaos_log.(random)"
    set -x PATH /custom/bin $PATH

    echo "[$USER] Hooray" | tee -a $log 2>/dev/null

    time if test (count $argv) -eq 0
        echo "No targets specified" >> $log 2>&1
        return 1
    end

    for target in $argv
        command bash -c "echo" >> $log 2> /dev/null
        switch $status
            case 0
                echo "Success" | tee -a $log
            case '*'
                echo "Failure" >> $log
        end
    end
    set_color green
end
"#
    };

    /// Verifies: REQ-SHELL-6. Technique: exhaustive. Oracle: invariant.
    #[test]
    fn each_node_is_the_same_node_as_itself_alone() {
        // is_same_node is pretty subtle! Let's check it.
        let src = L!(FISH_FUNC).to_owned();
        let ast = ast::parse(&src, ParseTreeFlags::default(), None);
        assert!(!ast.errored());
        let all_nodes: Vec<&dyn Node> = ast.walk().collect();
        for i in 0..all_nodes.len() {
            for j in 0..all_nodes.len() {
                let same = is_same_node(all_nodes[i], all_nodes[j]);
                if i == j {
                    assert!(same, "Node {i} should be the same as itself");
                } else {
                    assert!(!same, "Node {i} should not be the same as node {j}");
                }
            }
        }
    }

    /// A collector of the children one node's `accept` hands a visitor.
    struct Children<'a>(Vec<&'a dyn Node>);

    impl<'a> NodeVisitor<'a> for Children<'a> {
        fn visit(&mut self, node: &'a dyn Node) {
            self.0.push(node);
        }
    }

    /// The nodes' own accessors: casts, the parts of a statement or a word, sizes and the
    /// optional children.
    mod accessors {
        use super::Children;
        use crate::ast::{
            self, Acceptor as _, ArgumentOrRedirection, BlockStatement, DecoratedStatement,
            JobConjunction, JobList, JobPipeline, Keyword as _, MissingEnd, Node, is_same_node,
        };
        use crate::parse_constants::{ParseKeyword, ParseTokenType, ParseTreeFlags};
        use crate::parse_tree::ParseToken;
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-6. Technique: partition. Oracle: invariant.
        ///
        /// A node held as a `dyn Node` casts to its own type, as the same node, and to no
        /// other.
        #[test]
        fn a_node_casts_to_its_own_type_alone() {
            let ast = ast::parse(L!("echo a"), ParseTreeFlags::default(), None);
            let node: &dyn Node = &ast.top()[0];
            let conjunction = node
                .cast::<JobConjunction>()
                .expect("a job conjunction casts to its type");
            assert!(is_same_node(conjunction, node));
            assert!(node.cast::<JobPipeline>().is_none());
        }

        /// Verifies: REQ-SHELL-6. Technique: partition. Oracle: specification.
        ///
        /// An optional node hands its visitor its own children where it is present
        /// (`time -- true`: the keyword and the `--`), and none where it is absent.
        #[test]
        fn an_optional_node_hands_its_children_only_when_present() {
            let src = L!("time -- true; true");
            let ast = ast::parse(src, ParseTreeFlags::default(), None);
            assert!(!ast.errored());
            let mut present = Children(Vec::new());
            ast.top()[0].job.time.accept(&mut present);
            let sources: Vec<&wstr> = present.0.iter().map(|node| node.source(src)).collect();
            assert_eq!(sources, [L!("time"), L!("--")]);
            let mut absent = Children(Vec::new());
            ast.top()[1].job.time.accept(&mut absent);
            assert!(absent.0.is_empty());
        }

        /// Verifies: REQ-SHELL-6. Technique: partition. Oracle: specification.
        ///
        /// A block is no decorated statement, and a statement's word is an argument or a
        /// redirection, each told by its own accessor.
        #[test]
        fn a_statement_and_a_word_tell_what_they_are() {
            let src = L!("begin; end; echo a >out");
            let ast = ast::parse(src, ParseTreeFlags::default(), None);
            assert!(!ast.errored());
            assert!(
                ast.top()[0]
                    .job
                    .statement
                    .as_decorated_statement()
                    .is_none()
            );
            let echo = ast.top()[1]
                .job
                .statement
                .as_decorated_statement()
                .expect("echo is a decorated statement");
            let (argument, redirection) = (&echo.args_or_redirs[0], &echo.args_or_redirs[1]);
            assert!(argument.is_argument() && !argument.is_redirection());
            assert!(redirection.is_redirection() && !redirection.is_argument());
            assert_eq!(argument.argument().source(src), "a");
            assert_eq!(redirection.redirection().target.source(src), "out");
        }

        /// Verifies: REQ-SHELL-6. Technique: partition. Oracle: specification.
        #[test]
        #[should_panic(expected = "Is not an argument")]
        fn a_redirection_is_not_read_as_an_argument() {
            let src = L!("echo >out");
            let ast = ast::parse(src, ParseTreeFlags::default(), None);
            let echo = ast.top()[0].job.statement.as_decorated_statement();
            let word = &echo.expect("a decorated statement").args_or_redirs[0];
            _ = word.argument();
        }

        /// Verifies: REQ-SHELL-6. Technique: partition. Oracle: specification.
        #[test]
        #[should_panic(expected = "Is not a redirection")]
        fn an_argument_is_not_read_as_a_redirection() {
            let word = ArgumentOrRedirection::default();
            _ = word.redirection();
        }

        /// Verifies: REQ-SHELL-6. Technique: partition. Oracle: invariant.
        ///
        /// A decoration holds `command`, `builtin` or `exec`; any other keyword in it breaks
        /// the tree's rule.
        #[test]
        #[should_panic(expected = "Unexpected keyword in statement decoration")]
        fn a_decoration_of_another_keyword_breaks_the_tree() {
            let mut statement = DecoratedStatement::default();
            let mut decorator = ast::DecoratedStatementDecorator::default();
            *decorator.keyword.keyword_mut() = ParseKeyword::Time;
            statement.opt_decoration = Some(decorator);
            _ = statement.decoration();
        }

        /// Verifies: REQ-SHELL-6. Technique: partition. Oracle: invariant.
        ///
        /// A node's own memory is the size of its type, held as itself or as a `dyn Node`.
        #[test]
        fn a_node_s_own_memory_is_the_size_of_its_type() {
            let ast = ast::parse(L!("begin; end"), ParseTreeFlags::default(), None);
            assert_eq!(ast.top().self_memory_size(), size_of::<JobList>());
            let statement: &dyn Node = ast.top()[0]
                .job
                .statement
                .embedded_node()
                .cast::<BlockStatement>()
                .expect("a block statement");
            assert_eq!(statement.self_memory_size(), size_of::<BlockStatement>());
        }

        /// Verifies: REQ-SHELL-7. Technique: partition. Oracle: relation.
        ///
        /// A missing `end` shows the keywords that were allowed and the token found, as that
        /// token describes itself.
        #[test]
        fn a_missing_end_shows_what_was_allowed_and_found() {
            let missing = MissingEnd {
                allowed_keywords: &[ParseKeyword::End],
                token: ParseToken::new(ParseTokenType::Terminate),
            };
            assert_eq!(
                format!("{missing:?}"),
                format!(
                    "MissingEnd {{ allowed_keywords: [End], token: {:?} }}",
                    WString::from("end of the input")
                )
            );
        }
    }

    /// `and` and `or` jobs after the condition of `if` and `while`.
    mod conditions {
        use crate::ast::{
            self, BlockStatement, Castable, IfStatement, Keyword as _, Node as _, Statement,
            WhileHeader,
        };
        use crate::parse_constants::{ParseKeyword, ParseTreeFlags};
        use crate::prelude::*;

        /// The node of type `T` that `statement` holds.
        fn embedded<T: Castable>(statement: &Statement) -> &T {
            statement
                .embedded_node()
                .cast::<T>()
                .expect("the statement holds a node of the type")
        }

        /// Verifies: REQ-SHELL-9. Technique: partition. Oracle: specification.
        ///
        /// The `and` and `or` jobs right after a `while` condition continue it
        /// (`doc_src/cmds/while.rst`, `doc_src/cmds/and.rst`), and the job after them is
        /// the body's.
        #[test]
        fn and_or_jobs_after_a_condition_continue_it() {
            let src = L!("while true; and false; or true; echo x; end");
            let ast = ast::parse(src, ParseTreeFlags::default(), None);
            assert!(!ast.errored());
            let block = embedded::<BlockStatement>(&ast.top()[0].job.statement);
            let header = block
                .header
                .embedded_node()
                .cast::<WhileHeader>()
                .expect("a while loop's header");
            let decorators: Vec<ParseKeyword> = header
                .andor_tail
                .iter()
                .map(|andor| {
                    let decorator = andor.job.decorator.as_ref();
                    decorator.expect("a decorator").keyword()
                })
                .collect();
            assert_eq!(decorators, [ParseKeyword::And, ParseKeyword::Or]);
            assert_eq!(header.andor_tail[0].describe(), "andor_job");
            assert_eq!(header.andor_tail[1].source(src), "or true;");
            assert_eq!(block.jobs.len(), 1);
            assert_eq!(block.jobs[0].source(src), "echo x;");
        }

        /// Verifies: REQ-SHELL-9. Technique: boundary. Oracle: specification.
        ///
        /// `and --help` after an `if` condition is the `and` command asked for its help
        /// (`doc_src/cmds/and.rst`, `-h or --help`), a job of the body, not of the condition.
        #[test]
        fn and_asked_for_help_is_a_command_of_the_body() {
            let src = L!("if true; and --help; end");
            let ast = ast::parse(src, ParseTreeFlags::default(), None);
            assert!(!ast.errored());
            let statement = embedded::<IfStatement>(&ast.top()[0].job.statement);
            assert!(statement.if_clause.andor_tail.is_empty());
            let job = &statement.if_clause.body[0];
            assert!(job.decorator.is_none());
            let and = job
                .job
                .statement
                .as_decorated_statement()
                .expect("a command");
            assert_eq!(and.command.source(src), "and");
            assert_eq!(and.args_or_redirs[0].source(src), "--help");
        }
    }

    /// The parse of one node on its own: each node's `accept_mut` hands it to the parser,
    /// which fills it from the source.
    mod populating {
        use crate::ast::populator::Populator;
        use crate::ast::{
            AcceptorMut as _, Argument, ArgumentOrRedirection, BlockStatement,
            BlockStatementHeader, JobConjunction, JobList, Leaf as _, Node as _, Statement,
            WhileHeader,
        };
        use crate::parse_constants::{ParseTokenType, ParseTreeFlags};
        use crate::prelude::*;

        /// A populator of `src`, read as a script.
        fn populator(src: &wstr) -> Populator<'_> {
            Populator::new(src, ParseTreeFlags::default(), false, None)
        }

        /// Verifies: REQ-SHELL-6. Technique: partition. Oracle: specification.
        ///
        /// A statement and a block header filled on their own become what their source
        /// begins, a `for` block and a `while` header.
        #[test]
        fn a_statement_and_a_header_become_what_their_source_begins() {
            let src = L!("for i in a b; end");
            let mut statement = Statement::default();
            statement.accept_mut(&mut populator(src));
            let block = statement.embedded_node().cast::<BlockStatement>();
            assert_eq!(block.map(|block| block.source(src)), Some(src));
            let mut header = BlockStatementHeader::default();
            header.accept_mut(&mut populator(L!("while true\n")));
            assert!(header.embedded_node().cast::<WhileHeader>().is_some());
        }

        /// Verifies: REQ-SHELL-6. Technique: partition. Oracle: specification.
        ///
        /// A word filled on its own from a redirection becomes one, with its target.
        #[test]
        fn a_word_filled_from_a_redirection_becomes_one() {
            let src = L!(">out");
            let mut word = ArgumentOrRedirection::default();
            word.accept_mut(&mut populator(src));
            assert_eq!(word.redirection().target.source(src), "out");
        }

        /// Verifies: REQ-SHELL-6. Technique: partition. Oracle: specification.
        ///
        /// A leaf handed to the parser by its own `accept_mut` has no fields to fill: it
        /// stays unsourced, and the parser reads no token for it.
        #[test]
        fn a_leaf_on_its_own_takes_no_token() {
            let mut populator = populator(L!("echo"));
            let mut argument = Argument::default();
            argument.accept_mut(&mut populator);
            assert_eq!(argument.range(), None);
            assert_eq!(populator.peek_type(0), ParseTokenType::String);
        }

        /// Verifies: REQ-SHELL-6. Technique: partition. Oracle: specification.
        ///
        /// The items of a list and an optional node that is present are filled from the
        /// source; an absent optional node stays absent.
        #[test]
        fn list_items_and_present_options_are_filled() {
            let src = L!("echo a; echo b");
            let mut populator = populator(src);
            let mut jobs = JobList(vec![JobConjunction::default()].into_boxed_slice());
            jobs.accept_mut(&mut populator);
            assert_eq!(jobs[0].source(src), "echo a;");
            let mut present = Some(JobConjunction::default());
            present.accept_mut(&mut populator);
            let job = present.as_ref().map(|job| job.source(src));
            assert_eq!(job, Some(L!("echo b")));
            let mut absent: Option<JobConjunction> = None;
            absent.accept_mut(&mut populator);
            assert!(absent.is_none());
        }
    }

    /// The walk over a tree's nodes, and the misuses it refuses.
    mod traversal {
        use crate::ast;
        use crate::parse_constants::ParseTreeFlags;
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-6. Technique: boundary. Oracle: specification.
        #[test]
        #[should_panic(expected = "Node is root and has no parent")]
        fn the_root_of_a_walk_has_no_parent() {
            let ast = ast::parse(L!("true"), ParseTreeFlags::default(), None);
            let mut walk = ast.walk();
            let root = walk.next().expect("the job list");
            _ = walk.parent(root);
        }

        /// Verifies: REQ-SHELL-6. Technique: boundary. Oracle: specification.
        #[test]
        #[should_panic(expected = "Passed node is not on the stack")]
        fn children_of_a_node_not_yet_visited_cannot_be_skipped() {
            let ast = ast::parse(L!("true"), ParseTreeFlags::default(), None);
            let mut walk = ast.walk();
            walk.skip_children(ast.top());
        }
    }

    /// The tree written out as text, as `fish_indent --dump-parse-tree` shows it.
    mod dumps {
        use crate::ast::{self, Node as _};
        use crate::parse_constants::ParseTreeFlags;
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-6. Technique: syntax. Oracle: observation.
        ///
        /// Each node on a line of its own, behind one `! ` for each node above it: the
        /// branches and lists by their kinds, the words with their text, the other tokens
        /// by what they are.
        #[test]
        fn a_dump_shows_each_node_below_its_parent() {
            let src = L!("echo a >f | cat && x;");
            let ast = ast::parse(src, ParseTreeFlags::default(), None);
            assert!(!ast.errored());
            let expected = concat!(
                "job_list\n",
                "! job_conjunction\n",
                "! ! job_pipeline\n",
                "! ! ! variable_assignment_list\n",
                "! ! ! statement\n",
                "! ! ! ! decorated_statement\n",
                "! ! ! ! ! string: 'echo'\n",
                "! ! ! ! ! argument_or_redirection_list\n",
                "! ! ! ! ! ! argument_or_redirection\n",
                "! ! ! ! ! ! ! argument: 'a'\n",
                "! ! ! ! ! ! argument_or_redirection\n",
                "! ! ! ! ! ! ! redirection\n",
                "! ! ! ! ! ! ! ! redirection: '>'\n",
                "! ! ! ! ! ! ! ! string: 'f'\n",
                "! ! ! job_continuation_list\n",
                "! ! ! ! job_continuation\n",
                "! ! ! ! ! a pipe\n",
                "! ! ! ! ! maybe_newlines\n",
                "! ! ! ! ! variable_assignment_list\n",
                "! ! ! ! ! statement\n",
                "! ! ! ! ! ! decorated_statement\n",
                "! ! ! ! ! ! ! string: 'cat'\n",
                "! ! ! ! ! ! ! argument_or_redirection_list\n",
                "! ! job_conjunction_continuation_list\n",
                "! ! ! job_conjunction_continuation\n",
                "! ! ! ! '&&'\n",
                "! ! ! ! maybe_newlines\n",
                "! ! ! ! job_pipeline\n",
                "! ! ! ! ! variable_assignment_list\n",
                "! ! ! ! ! statement\n",
                "! ! ! ! ! ! decorated_statement\n",
                "! ! ! ! ! ! ! string: 'x'\n",
                "! ! ! ! ! ! ! argument_or_redirection_list\n",
                "! ! ! ! ! job_continuation_list\n",
                "! ! <;>\n",
            );
            assert_eq!(ast.dump(src), WString::from(expected));
        }

        /// Verifies: REQ-SHELL-6. Technique: syntax. Oracle: observation.
        ///
        /// A keyword is shown as itself, and a token the parser did not find as an error.
        #[test]
        fn a_dump_shows_keywords_and_missing_tokens() {
            let src = L!("not {");
            let ast = ast::parse(src, ParseTreeFlags::default(), None);
            assert!(ast.errored());
            let expected = concat!(
                "job_list\n",
                "! job_conjunction\n",
                "! ! job_pipeline\n",
                "! ! ! variable_assignment_list\n",
                "! ! ! statement\n",
                "! ! ! ! not_statement\n",
                "! ! ! ! ! keyword: not\n",
                "! ! ! ! ! variable_assignment_list\n",
                "! ! ! ! ! statement\n",
                "! ! ! ! ! ! brace_statement\n",
                "! ! ! ! ! ! ! a '{'\n",
                "! ! ! ! ! ! ! job_list\n",
                "! ! ! ! ! ! ! <error>\n",
                "! ! ! ! ! ! ! argument_or_redirection_list\n",
                "! ! ! job_continuation_list\n",
                "! ! job_conjunction_continuation_list\n",
            );
            assert_eq!(ast.dump(src), WString::from(expected));
        }

        /// Verifies: REQ-SHELL-6. Technique: partition. Oracle: specification.
        ///
        /// The top of a freestanding argument list (`complete --arguments`) is described as
        /// one, and holds its words.
        #[test]
        fn a_freestanding_argument_list_describes_itself() {
            let src = L!("a b");
            let ast = ast::parse_argument_list(src, ParseTreeFlags::default(), None);
            assert_eq!(ast.top().describe(), "freestanding_argument_list");
            assert_eq!(ast.top().arguments.len(), 2);
        }
    }

    /// The tree's ranges and the parse's determinism, over scripts drawn from a small grammar
    /// of the language: commands with words, quotes, pipes, `;`, `&&`, `||`, `and`, `or` and
    /// `not`, the blocks with their `end`, redirections and comments.
    mod properties {
        // Named, not `as _`: the cryptography audit's reader takes `as _` for a name `_`, and
        // every `'_` of the file's public API for it.
        use rand::RngExt;
        use rand::rngs::SmallRng;

        use crate::ast::{self, Ast, Node, NodeVisitor};
        use crate::io::{IoBufferfill, IoChain};
        use crate::parse_constants::ParseTreeFlags;
        use crate::prelude::*;
        use crate::tests::prelude::{TestParser, property, serial, test_init};

        /// How deep blocks nest in a drawn script.
        const MAXIMUM_DEPTH: u32 = 3;

        /// Commands, none of them a keyword, some with their own arguments or decorations.
        const COMMANDS: &[&str] = &[
            "echo",
            "true",
            "false",
            "cat",
            "printf '%s\\n'",
            "set -l x 1",
            "test -n x",
            "string match a b",
            "command ls",
            "builtin echo",
        ];

        /// Arguments: plain, quoted, escaped, expanded and option words.
        const ARGUMENTS: &[&str] = &[
            "a",
            "b1",
            "$x",
            "$x[1]",
            "'single quoted'",
            "\"double $x\"",
            "\"$(echo inner)\"",
            "a\\ b",
            "{a,b}",
            "*.txt",
            "~/file",
            "(echo sub)",
            "--flag",
            "-x",
        ];

        /// Redirections, with and without a space before their target.
        const REDIRECTIONS: &[&str] = &[
            ">out",
            "> out",
            ">>log",
            "<in",
            "2>/dev/null",
            "2>&1",
            "&>all",
        ];

        /// What ends a job: semicolons, newlines and comments.
        const SEPARATORS: &[&str] = &[
            "; ",
            "\n",
            ";\n",
            " # a comment\n",
            "\n\n# a line of its own\n",
        ];

        /// The flags of both properties' parses: the comments and extra semicolons kept too.
        fn flags() -> ParseTreeFlags {
            ParseTreeFlags {
                include_comments: true,
                show_extra_semis: true,
                ..ParseTreeFlags::default()
            }
        }

        /// A script drawn from the grammar with `random`.
        fn drawn(random: &mut SmallRng) -> String {
            Scripts {
                random,
                text: String::new(),
            }
            .script()
        }

        /// A writer of scripts drawn from the grammar.
        struct Scripts<'r> {
            random: &'r mut SmallRng,
            text: String,
        }

        impl Scripts<'_> {
            fn chance(&mut self, numerator: u32, denominator: u32) -> bool {
                self.random.random_ratio(numerator, denominator)
            }

            fn count(&mut self, most: u32) -> u32 {
                self.random.random_range(0..=most)
            }

            fn write(&mut self, choices: &[&str]) {
                let choice = choices[self.random.random_range(0..choices.len())];
                self.text.push_str(choice);
            }

            /// A script: one or more job lines, each ended by a separator but maybe the last.
            fn script(mut self) -> String {
                let lines = 1 + self.count(3);
                for line in 0..lines {
                    self.job_line(MAXIMUM_DEPTH, line > 0);
                    if line + 1 < lines || self.chance(1, 2) {
                        self.write(SEPARATORS);
                    }
                }
                std::mem::take(&mut self.text)
            }

            /// A job line: a conjunction, maybe decorated with `and` or `or`, a job put in the
            /// background, or a block in braces.
            fn job_line(&mut self, depth: u32, may_decorate: bool) {
                if depth > 0 && self.chance(1, 10) {
                    self.text.push('{');
                    self.write(&[" ", "\n"]);
                    self.body(depth - 1);
                    self.text.push('}');
                    return;
                }
                if may_decorate && self.chance(1, 5) {
                    self.write(&["and ", "or "]);
                }
                if self.chance(1, 8) {
                    self.pipeline(depth);
                    self.text.push_str(" &");
                } else {
                    self.conjunction(depth);
                }
            }

            /// The job lines of a block's body, each ended by a separator.
            fn body(&mut self, depth: u32) {
                for line in 0..self.count(3) {
                    self.job_line(depth, line > 0);
                    self.write(SEPARATORS);
                }
            }

            /// A pipeline and its `&&` and `||` continuations.
            fn conjunction(&mut self, depth: u32) {
                self.pipeline(depth);
                for _ in 0..self.count(2) {
                    self.write(&[" && ", " || "]);
                    self.pipeline(depth);
                }
            }

            /// A statement and the commands it is piped into.
            fn pipeline(&mut self, depth: u32) {
                self.statement(depth);
                for _ in 0..self.count(2) {
                    self.text.push_str(" | ");
                    self.command(false);
                }
            }

            /// A block, a negated command or a command.
            fn statement(&mut self, depth: u32) {
                if depth > 0 && self.chance(1, 3) {
                    self.block(depth - 1);
                } else if self.chance(1, 8) {
                    self.text.push_str("not ");
                    self.command(false);
                } else {
                    self.command(true);
                }
            }

            /// A command with its arguments and redirections, maybe after `time` and a
            /// variable assignment.
            fn command(&mut self, decorated: bool) {
                if decorated && self.chance(1, 8) {
                    self.text.push_str("time ");
                }
                if decorated && self.chance(1, 8) {
                    self.text.push_str("x=1 ");
                }
                self.write(COMMANDS);
                for _ in 0..self.count(3) {
                    self.text.push(' ');
                    if self.chance(1, 4) {
                        self.write(REDIRECTIONS);
                    } else {
                        self.write(ARGUMENTS);
                    }
                }
            }

            /// A block statement with its `end`, maybe redirected.
            fn block(&mut self, depth: u32) {
                match self.random.random_range(0..6) {
                    0 => {
                        self.text.push_str("if ");
                        self.conjunction(0);
                        self.write(SEPARATORS);
                        self.body(depth);
                        for _ in 0..self.count(2) {
                            self.text.push_str("else if ");
                            self.conjunction(0);
                            self.write(SEPARATORS);
                            self.body(depth);
                        }
                        if self.chance(1, 2) {
                            self.text.push_str("else");
                            self.write(SEPARATORS);
                            self.body(depth);
                        }
                    }
                    1 => {
                        self.text.push_str("while ");
                        self.conjunction(0);
                        self.write(SEPARATORS);
                        self.body(depth);
                    }
                    2 => {
                        self.text.push_str("for i in");
                        for _ in 0..self.count(3) {
                            self.text.push(' ');
                            self.write(ARGUMENTS);
                        }
                        self.write(SEPARATORS);
                        self.body(depth);
                    }
                    3 => {
                        self.text.push_str("switch ");
                        self.write(&["a", "$x", "'b c'"]);
                        self.write(SEPARATORS);
                        for _ in 0..self.count(3) {
                            self.text.push_str("case ");
                            self.write(&["a", "'*'", "b1", "$x"]);
                            self.write(SEPARATORS);
                            self.body(depth);
                        }
                    }
                    4 => {
                        self.text.push_str("begin");
                        self.write(SEPARATORS);
                        self.body(depth);
                    }
                    _ => {
                        self.text.push_str("function f1");
                        if self.chance(1, 2) {
                            self.text.push_str(" --description 'a function'");
                        }
                        self.write(SEPARATORS);
                        self.body(depth);
                    }
                }
                self.text.push_str("end");
                if self.chance(1, 4) {
                    self.text.push(' ');
                    self.write(REDIRECTIONS);
                }
            }
        }

        /// The children of one node, as its `accept` hands them.
        struct Children<'a>(Vec<&'a dyn Node>);

        impl<'a> NodeVisitor<'a> for Children<'a> {
            fn visit(&mut self, node: &'a dyn Node) {
                self.0.push(node);
            }
        }

        /// `Ok` where `holds`, else `why`: the properties' refusals, whose text is written
        /// whether or not the case holds, so that no line of a property runs only when it
        /// fails.
        fn refuse_unless(holds: bool, why: String) -> Result<(), String> {
            holds.then_some(()).ok_or(why)
        }

        /// Whether each node of `ast` has a range inside a source of `length` characters, and
        /// each child's range that is not empty lies inside its parent's: REQ-SHELL-6's ranges.
        fn ranges_nest(ast: &Ast, length: usize) -> bool {
            ast.walk().all(|node| {
                let range = node.try_source_range();
                let mut children = Children(Vec::new());
                node.accept(&mut children);
                range.is_some_and(|range| range.end() <= length)
                    && children.0.iter().all(|child| {
                        child
                            .try_source_range()
                            .zip(range)
                            .is_some_and(|(inner, outer)| {
                                inner.length() == 0
                                    || (outer.start() <= inner.start()
                                        && inner.end() <= outer.end())
                            })
                    })
            })
        }

        /// Verifies: REQ-SHELL-6. Technique: property. Oracle: invariant.
        #[test]
        fn every_node_lies_inside_the_source_and_its_parent() {
            property(
                "every_node_lies_inside_the_source_and_its_parent",
                drawn,
                |script| {
                    let source = WString::from(script.as_str());
                    let ast = ast::parse(&source, flags(), None);
                    let why = format!(
                        "the script does not parse, or a node lies outside the source or its \
                         parent:\n{}",
                        ast.dump(&source)
                    );
                    refuse_unless(!ast.errored() && ranges_nest(&ast, source.len()), why)
                },
            );
        }

        /// Verifies: REQ-SHELL-6. Technique: property. Oracle: relation.
        #[test]
        fn parsing_a_script_twice_gives_the_same_tree() {
            property(
                "parsing_a_script_twice_gives_the_same_tree",
                drawn,
                |script| {
                    let source = WString::from(script.as_str());
                    let first = format!("{:?}", ast::parse(&source, flags(), None));
                    let second = format!("{:?}", ast::parse(&source, flags(), None));
                    let why = format!("two parses differ:\n{first}\n{second}");
                    refuse_unless(first == second, why)
                },
            );
        }

        /// What `fish_indent` writes for `script`, run by a parser of its own.
        fn indented(script: &str) -> String {
            let quoted = script.replace('\\', "\\\\").replace('\'', "\\'");
            let filler = IoBufferfill::create().expect("a buffer for fish_indent's output");
            let mut io = IoChain::new();
            io.push(filler.clone());
            let mut parser = TestParser::new();
            let command = WString::from(format!("printf %s '{quoted}' | fish_indent"));
            parser.eval(&command, &io);
            String::from_utf8(IoBufferfill::finish(filler).newline_serialized())
                .expect("fish_indent writes UTF-8")
        }

        /// The tree of `script` as its shape: each node's type in the order of a walk, with the
        /// text of each leaf, but no separator -- a leaf of no text or of nothing but whitespace
        /// and `;`, which `fish_indent` may write as another, or add after the last job -- so that
        /// two scripts that differ only in their layout, separators and comments have the same
        /// shape.
        fn shape(script: &str) -> Option<Vec<String>> {
            let source = WString::from(script);
            let ast = ast::parse(&source, ParseTreeFlags::default(), None);
            (!ast.errored()).then(|| {
                ast.walk()
                    .filter_map(|node| {
                        let Some(leaf) = node.as_leaf() else {
                            return Some(node.describe().to_string());
                        };
                        let range = leaf.range()?;
                        let text: String = source.as_char_slice()[range.start()..range.end()]
                            .iter()
                            .collect();
                        if text.chars().all(|c| c.is_whitespace() || c == ';') {
                            None
                        } else {
                            Some(format!("{} {text}", node.describe()))
                        }
                    })
                    .collect()
            })
        }

        /// Verifies: REQ-SHELL-8. Technique: property. Oracle: relation.
        ///
        /// For generated scripts, what `fish_indent` writes parses to the tree the script
        /// parses to -- the same nodes with the same leaves -- and `fish_indent` leaves its own
        /// output as it is (`fish_indent.rst`: it changes only the layout).
        #[test]
        fn fish_indent_output_parses_to_the_same_tree_and_is_kept() {
            let _serial = serial();
            test_init();
            property(
                "fish_indent_output_parses_to_the_same_tree_and_is_kept",
                drawn,
                |script| {
                    let once = indented(script);
                    let twice = indented(&once);
                    let (before, after) = (shape(script), shape(&once));
                    let why = format!(
                        "the script's tree {before:?} became {after:?} in fish_indent's output, \
                         or that output {once:?} became {twice:?} when indented again"
                    );
                    refuse_unless(before.is_some() && before == after && twice == once, why)
                },
            );
        }
    }
}
