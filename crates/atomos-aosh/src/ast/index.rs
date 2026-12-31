// SPDX-License-Identifier: GPL-2.0-only
//! atomos's own.
//!
//! The nodes of a syntax tree named by their places in it. A node's place has
//! two names: its index, its number in the tree's walk in pre-order
//! ([`Ast::walk`]), the top node 0 and each node before its children, the
//! children in the order their parent hands them to a visitor; and its path,
//! the position of each node on the way down from the top among the children
//! its parent hands a visitor. What keeps a node beyond a borrow of its tree --
//! a job, a function or a block that runs (`parse_tree::NodeRef`) -- keeps the
//! tree and the node's place, and reaches the node down its path on each
//! access: no reference into the tree is kept, so none needs `unsafe` to
//! outlive its borrow (the coordinator's ruling of 2026-12-30 on the Shell's
//! `unsafe`, item 2: indices, no `yoke`).
//!
//! A node's place is found by a walk that stops at the node ([`Cursor`]). The
//! walk starts where the last one stopped, so that the nodes an evaluation
//! keeps, in the order it runs them, are each found a few nodes on, and the
//! tree keeps no table of its nodes beside it: a tree a function holds for
//! the rest of a session costs its own heap alone (the coordinator's ruling
//! of 2026-12-31 on the review of this module, item 3).
//!
//! A module of its own beside the node types because it reads every node alike,
//! through the visitor, and keeps nothing of the parser's.

use std::collections::HashMap;
use std::sync::Arc;

use super::{AsNode as _, Ast, Kind, Node, NodeVisitor, is_same_node};

/// The place of a node in its tree by its number in the tree's walk in
/// pre-order, the top node 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct NodeIndex(usize);

impl NodeIndex {
    /// The index of the tree's top node.
    pub(crate) const TOP: NodeIndex = NodeIndex(0);
}

/// The place of a node in its tree by both its names: its index and its path,
/// the position of each node on the way down from the top among its parent's
/// children (none for the top).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Place {
    /// The node's index.
    index: NodeIndex,
    /// The node's path from the top.
    path: Arc<[usize]>,
}

impl Place {
    /// The place of the tree's top node.
    #[must_use]
    pub(crate) fn top() -> Self {
        Place {
            index: NodeIndex::TOP,
            path: Arc::from([]),
        }
    }

    /// The node of this place in `ast`, reached down its path, or `None`
    /// where `ast` has no node there.
    #[must_use]
    pub(crate) fn reach<'a>(&self, ast: &'a Ast) -> Option<&'a dyn Node> {
        self.path
            .iter()
            .try_fold(ast.top.as_node(), |node, position| child(node, *position))
    }
}

/// A node on the way down to the node a walk stopped at.
#[derive(Clone, Copy)]
struct Frame<'a> {
    /// The node.
    node: &'a dyn Node,
    /// Its index.
    index: NodeIndex,
    /// Its position among its parent's children.
    position: usize,
}

/// The room a cursor makes for the nodes on the way down to the one it stands
/// at, beyond which it grows: deeper than most scripts' jobs.
const FRAMES: usize = 16;

/// A walk through one tree that answers the places of its nodes, each walk
/// starting at the node the last one stopped at. It looks below that node
/// first, then at the nodes after it, then at those before it, each time
/// within the children of the nearest of its ancestors that has any more; it
/// starts at a node whose place is known, and walks the whole tree from the
/// top only for a node that is not below that node. It keeps, while it lives,
/// the places it found before the node it stood at, so that a loop's nodes,
/// asked again on each round, are walked to once.
pub(crate) struct Cursor<'a> {
    /// The tree's top node.
    top: &'a dyn Node,
    /// The path from the top to the node the cursor started at.
    start: Arc<[usize]>,
    /// The nodes from the one the cursor started at down to the one the last
    /// walk stopped at.
    frames: Vec<Frame<'a>>,
    /// The nodes of a walk under way, kept between walks for their room.
    spare: Vec<Frame<'a>>,
    /// The places found before the node the cursor stood at, by the address
    /// of their node.
    found: HashMap<usize, (&'a dyn Node, Place)>,
}

impl<'a> Cursor<'a> {
    /// A cursor at the top of `ast`.
    #[must_use]
    pub(crate) fn new(ast: &'a Ast) -> Self {
        let top = ast.top.as_node();
        Cursor::at(ast, top, &Place::top())
    }

    /// A cursor at `node` of `ast`, whose place is `place`.
    #[must_use]
    pub(crate) fn at(ast: &'a Ast, node: &'a dyn Node, place: &Place) -> Self {
        let mut cursor = Cursor {
            top: ast.top.as_node(),
            start: Arc::clone(&place.path),
            frames: Vec::with_capacity(FRAMES),
            spare: Vec::new(),
            found: HashMap::new(),
        };
        cursor.frames.push(Frame {
            node,
            index: place.index,
            position: 0,
        });
        cursor
    }

    /// The place of `node` in the cursor's tree, or `None` where `node` is no
    /// node of that tree; the next walk starts at `node`, unless it was
    /// found before by climbing.
    pub(crate) fn find(&mut self, node: &dyn Node) -> Option<Place> {
        if let Some((kept, place)) = self.found.get(&address(node))
            && is_same_node(*kept, node)
        {
            return Some(place.clone());
        }
        if let Some(found) = self.near(node) {
            return Some(found);
        }
        let mut seek = self.seek(node, NodeIndex::TOP);
        if is_same_node(self.top, node) {
            seek.found = true;
        } else {
            seek.below(self.top);
        }
        if !seek.found {
            self.spare = seek.frames;
            return None;
        }
        self.start = Arc::from([]);
        self.frames.clear();
        self.frames.push(Frame {
            node: self.top,
            index: NodeIndex::TOP,
            position: 0,
        });
        Some(self.climbed(1, seek))
    }

    /// The place of `node` where it is the node the cursor started at or
    /// below it, the next walk starting there.
    fn near(&mut self, node: &dyn Node) -> Option<Place> {
        let deepest = self.frames.len() - 1;
        let last = self.frames[deepest];
        if is_same_node(last.node, node) {
            return Some(self.place());
        }
        // Below the node the last walk stopped at.
        let mut seek = self.seek(node, last.index);
        seek.below(last.node);
        if seek.found {
            return Some(self.stop(deepest + 1, seek));
        }
        // The node after the subtree just walked has the index after its last.
        let mut after = seek.last;
        for depth in (0..deepest).rev() {
            let parent = self.frames[depth];
            let on_path = self.frames[depth + 1].position;
            if is_same_node(parent.node, node) {
                self.frames.truncate(depth + 1);
                return Some(self.place());
            }
            // The parent's children after the one on the path, then those
            // before it.
            seek.restart(NodeIndex(after));
            let mut position = on_path + 1;
            while let Some(child) = child(parent.node, position) {
                seek.subtree(child, position);
                if seek.found {
                    return Some(self.stop(depth + 1, seek));
                }
                position += 1;
            }
            after = seek.last;
            seek.restart(parent.index);
            let before =
                (0..on_path).map_while(|position| Some((position, child(parent.node, position)?)));
            for (position, child) in before {
                seek.subtree(child, position);
                if seek.found {
                    return Some(self.climbed(depth + 1, seek));
                }
            }
        }
        self.spare = seek.frames;
        None
    }

    /// A walk for `sought` whose first node counted has the index after
    /// `last`, in the room of the walks before it.
    fn seek<'b>(&mut self, sought: &'b dyn Node, last: NodeIndex) -> Seek<'a, 'b> {
        let mut frames = std::mem::take(&mut self.spare);
        frames.clear();
        frames.reserve(FRAMES);
        Seek {
            sought,
            last: last.0,
            next: 0,
            frames,
            found: false,
        }
    }

    /// The place of the node `seek` stopped at, found before the node the
    /// cursor stood at, below its frame at `depth - 1`, and kept for the
    /// cursor's life.
    fn climbed(&mut self, depth: usize, seek: Seek<'a, '_>) -> Place {
        let place = self.stop(depth, seek);
        let node = self.frames[self.frames.len() - 1].node;
        self.found.insert(address(node), (node, place.clone()));
        place
    }

    /// The place of the node `seek` stopped at, the nodes on the way down to
    /// it from the cursor's frame at `depth - 1` replacing those below it.
    fn stop(&mut self, depth: usize, seek: Seek<'a, '_>) -> Place {
        let mut found = seek.frames;
        self.frames.truncate(depth);
        self.frames.append(&mut found);
        self.spare = found;
        self.place()
    }

    /// The place of the node the last walk stopped at.
    fn place(&self) -> Place {
        let below = self.frames.get(1..).unwrap_or_default();
        Place {
            index: self.frames[self.frames.len() - 1].index,
            path: self
                .start
                .iter()
                .copied()
                .chain(below.iter().map(|frame| frame.position))
                .collect(),
        }
    }
}

/// The address of `node`, compared and never read through.
fn address(node: &dyn Node) -> usize {
    std::ptr::from_ref(node).cast::<()>().addr()
}

/// The visitor that counts the nodes it is handed and those below them in
/// pre-order until it meets one node, keeping the nodes on the way down to it.
struct Seek<'a, 'b> {
    /// The node sought.
    sought: &'b dyn Node,
    /// The index of the last node counted.
    last: usize,
    /// The position of the next node handed among its parent's children.
    next: usize,
    /// The nodes on the way down to the node being walked, or to the node
    /// sought once met.
    frames: Vec<Frame<'a>>,
    /// Whether the node sought was met.
    found: bool,
}

impl<'a> Seek<'a, '_> {
    /// Starts the walk again, its first node counted having the index after
    /// `last`.
    fn restart(&mut self, last: NodeIndex) {
        self.last = last.0;
        self.frames.clear();
    }

    /// Walks the children of `node`, which has the index last counted.
    fn below(&mut self, node: &'a dyn Node) {
        self.next = 0;
        node.accept(self);
    }

    /// Walks `node`, its parent's child at `position`, and its subtree.
    fn subtree(&mut self, node: &'a dyn Node, position: usize) {
        self.next = position;
        self.visit(node);
    }
}

impl<'a> NodeVisitor<'a> for Seek<'a, '_> {
    fn visit(&mut self, node: &'a dyn Node) {
        if self.found {
            return;
        }
        self.last += 1;
        let position = self.next;
        self.frames.push(Frame {
            node,
            index: NodeIndex(self.last),
            position,
        });
        if is_same_node(node, self.sought) {
            self.found = true;
            return;
        }
        self.next = 0;
        node.accept(self);
        if self.found {
            return;
        }
        self.frames.pop();
        self.next = position + 1;
    }
}

/// The visitor that keeps the child at one position of those a node hands it.
struct ChildAt<'a> {
    /// The position of the child kept.
    position: usize,
    /// The number of children handed so far.
    counted: usize,
    /// The child kept, once handed.
    found: Option<&'a dyn Node>,
}

impl<'a> NodeVisitor<'a> for ChildAt<'a> {
    fn visit(&mut self, node: &'a dyn Node) {
        if self.counted == self.position {
            self.found = Some(node);
        }
        self.counted += 1;
    }
}

/// The child of `parent` at `position`, from 0, among those it hands a visitor,
/// or `None` past the last: a list's item taken by its position, another
/// node's child counted through the visitor.
fn child(parent: &dyn Node, position: usize) -> Option<&dyn Node> {
    /// The item of `list` at `position`.
    fn item<T: Node>(list: &[T], position: usize) -> Option<&dyn Node> {
        list.get(position).map(|item| item as &dyn Node)
    }
    match parent.kind() {
        Kind::VariableAssignmentList(list) => item(list, position),
        Kind::ArgumentOrRedirectionList(list) => item(list, position),
        Kind::ElseifClauseList(list) => item(list, position),
        Kind::JobContinuationList(list) => item(list, position),
        Kind::AndorJobList(list) => item(list, position),
        Kind::JobConjunctionContinuationList(list) => item(list, position),
        Kind::CaseItemList(list) => item(list, position),
        Kind::ArgumentList(list) => item(list, position),
        Kind::JobList(list) => item(list, position),
        _ => {
            let mut visitor = ChildAt {
                position,
                counted: 0,
                found: None,
            };
            parent.accept(&mut visitor);
            visitor.found
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Cursor, NodeIndex, Place};
    use crate::ast::{self, Ast, BlockStatement, Node};
    use crate::parse_constants::ParseTreeFlags;
    use crate::prelude::*;

    /// A script of each kind of block, a pipeline, a conjunction, variable
    /// assignments, redirections and a list of many jobs, so that nodes stand
    /// at every depth and every kind of list is reached by position.
    const SCRIPT: &str = "function f --argument-names a\n\
        \x20   for i in 1 2 3\n\
        \x20       if test $i = 2; and not false\n\
        \x20           echo $i | cat >/dev/null &\n\
        \x20       else if true\n\
        \x20           switch $i; case 1; echo one; case '*'; echo other; end\n\
        \x20       end\n\
        \x20   end\n\
        end\n\
        begin; echo a; end; { echo b }; while false; end\n\
        x=1 command echo c && echo d || echo e\n\
        true; true; true; true; true; true; true; true\n";

    fn parsed(text: &wstr) -> Ast {
        let ast = ast::parse(text, ParseTreeFlags::default(), None);
        assert!(!ast.errored(), "the test's script parses");
        ast
    }

    /// Asserts that `place` is `node`'s: its index is `number`, the node's
    /// number in the walk, and its path reaches that very node.
    fn assert_place(ast: &Ast, node: &dyn Node, number: usize, place: Option<Place>) {
        let place = place.unwrap_or_else(|| panic!("{} has a place", node.describe()));
        assert_eq!(place.index, NodeIndex(number), "{}", node.describe());
        let reached = place.reach(ast).expect("the path reaches a node");
        assert!(ast::is_same_node(reached, node), "{}", node.describe());
    }

    /// Verifies: REQ-SHELL-3. Technique: exhaustive. Oracle: invariant.
    ///
    /// Each node's index is its number in the tree's walk in pre-order and
    /// its path reaches that very node, found by a cursor at the top, by one
    /// cursor asked of every node in the walk's order, and by one asked in
    /// the reverse order, which climbs back over the nodes it passed, and
    /// then again, from the places it kept.
    #[test]
    fn each_node_s_index_is_its_number_in_the_walk_and_its_path_reaches_it() {
        let ast = parsed(L!(SCRIPT));
        let walked: Vec<&dyn Node> = ast.walk().collect();
        assert!(walked.len() > 200, "the script holds many nodes");
        let mut forward = Cursor::new(&ast);
        for (number, node) in walked.iter().enumerate() {
            assert_place(&ast, *node, number, Cursor::new(&ast).find(*node));
            assert_place(&ast, *node, number, forward.find(*node));
        }
        let mut backward = Cursor::new(&ast);
        for (number, node) in walked.iter().enumerate().rev() {
            assert_place(&ast, *node, number, backward.find(*node));
        }
        assert!(
            !backward.found.is_empty(),
            "it kept the places it climbed to"
        );
        for (number, node) in walked.iter().enumerate() {
            assert_place(&ast, *node, number, backward.find(*node));
        }
        let past = Place {
            index: NodeIndex(walked.len()),
            path: [walked.len()].into(),
        };
        assert!(past.reach(&ast).is_none());
    }

    /// Verifies: REQ-SHELL-3. Technique: decision-table. Oracle: invariant.
    ///
    /// A cursor answers the place of its tree's top and of a node below it,
    /// asked again or not, and no place for a node of another tree, though of
    /// the same text and type; it answers its own tree's nodes after one it
    /// refused.
    #[test]
    fn a_cursor_answers_the_places_of_its_own_tree_s_nodes_alone() {
        let ast = parsed(L!("echo a\necho b"));
        let other = parsed(L!("echo a\necho b"));
        let mut cursor = Cursor::new(&ast);
        assert_eq!(cursor.find(ast.top()), Some(Place::top()));
        let second = &ast.top()[1].job;
        let number = ast.walk().position(|node| ast::is_same_node(node, second));
        let number = number.expect("the job is in the walk");
        assert_place(&ast, second, number, cursor.find(second));
        assert_place(&ast, second, number, cursor.find(second));
        assert_eq!(cursor.find(other.top()), None);
        assert_eq!(cursor.find(&other.top()[1].job), None);
        assert_place(&ast, second, number, cursor.find(second));
        assert_eq!(cursor.find(ast.top()), Some(Place::top()));
    }

    /// Verifies: REQ-SHELL-3. Technique: scenario. Oracle: invariant.
    ///
    /// A cursor started at a node finds that node, the nodes below it, an
    /// ancestor of the node it last found, and the nodes outside the one it
    /// started at, up to the tree's top.
    #[test]
    fn a_cursor_started_at_a_node_finds_the_nodes_inside_it_and_outside() {
        let ast = parsed(L!("echo a\nbegin\n  echo b\n  echo c\nend\necho d"));
        let walked: Vec<&dyn Node> = ast.walk().collect();
        let number = |node: &dyn Node| {
            walked
                .iter()
                .position(|other| ast::is_same_node(*other, node))
                .expect("the node is in the walk")
        };
        let block: &BlockStatement = ast
            .walk()
            .find_map(|node| node.cast())
            .expect("the second job is a block");
        let start = Cursor::new(&ast)
            .find(block)
            .expect("the block has a place");
        let mut cursor = Cursor::at(&ast, block, &start);
        assert_eq!(cursor.find(block), Some(start.clone()));
        let inner = &block.jobs[1].job;
        assert_place(&ast, inner, number(inner), cursor.find(inner));
        let statement = &block.jobs[1].job.statement;
        assert_place(&ast, statement, number(statement), cursor.find(statement));
        assert_place(&ast, inner, number(inner), cursor.find(inner));
        assert_place(&ast, block, number(block), cursor.find(block));
        let last = &ast.top()[2].job;
        assert_place(&ast, last, number(last), cursor.find(last));
        let first = &ast.top()[0].job;
        assert_place(&ast, first, number(first), cursor.find(first));
        let mut cursor = Cursor::at(&ast, block, &start);
        assert_eq!(cursor.find(ast.top()), Some(Place::top()));
    }

    /// Verifies: REQ-SHELL-3. Technique: scenario. Oracle: invariant.
    ///
    /// A place holds after its tree has moved: the nodes below the top keep
    /// their addresses, and the path is read from the top down.
    #[test]
    fn a_place_holds_after_its_tree_moves() {
        let ast = parsed(L!("begin\n  echo a\nend"));
        let statement = &ast.top()[0].job.statement;
        let place = Cursor::new(&ast).find(statement).expect("a place");
        let described = place.reach(&ast).map(Node::describe);
        let moved = Box::new(ast);
        let reached = place.reach(&moved).expect("the path reaches a node");
        assert_eq!(Some(reached.describe()), described);
        assert!(ast::is_same_node(reached, &moved.top()[0].job.statement));
        assert_eq!(
            Cursor::new(&moved).find(&moved.top()[0].job.statement),
            Some(place)
        );
    }

    /// Verifies: REQ-SHELL-3. Technique: boundary. Oracle: invariant.
    ///
    /// The tree of the empty script has its top alone: the empty path
    /// reaches it, at index 0, and a path one step down reaches nothing.
    #[test]
    fn the_empty_script_has_its_top_alone() {
        let ast = parsed(L!(""));
        let top = Place::top()
            .reach(&ast)
            .expect("the top has the empty path");
        assert!(ast::is_same_node(top, ast.top()));
        assert_eq!(Cursor::new(&ast).find(ast.top()), Some(Place::top()));
        let below = Place {
            index: NodeIndex(1),
            path: [0].into(),
        };
        assert!(below.reach(&ast).is_none());
        assert_eq!(
            format!("{:?}", Place::top()),
            "Place { index: NodeIndex(0), path: [] }"
        );
    }
}
