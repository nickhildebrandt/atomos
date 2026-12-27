// SPDX-License-Identifier: Apache-2.0

//! The tree a layout runs over: leaves with their [`Content`], containers
//! with their children, each node with what it tells its parent
//! ([`Item`]) and, where it says one, its own reading direction. The tree
//! keeps each node's measures and last layout, cached, and forgets them
//! for a node and every node above it when anything of it changes.

use std::fmt;

use crate::pass::Laid;
use crate::{
    Breakpoint, Constraints, Container, Content, Direction, Extent, Height, Item, Rectangle,
};

/// A node of a [`Tree`], valid in the tree that made it alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(usize);

/// Where the last layout put a node, and on what terms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Placement {
    /// Its rectangle in its parent, without its margin: a root's at the
    /// origin.
    pub rectangle: Rectangle,
    /// Its first baseline, from its top, where it has one.
    pub baseline: Option<i32>,
    /// What its parent allowed it.
    pub constraints: Constraints,
    /// The direction its lines are read in: its own, or its parent's.
    pub direction: Direction,
    /// The breakpoint that applied to it.
    pub breakpoint: Option<Breakpoint>,
    /// Whether it was given less than its minimum along either axis, so
    /// that its content does not fit: what a view at the smallest size
    /// must never be (R23.7, R49).
    pub squeezed: bool,
}

/// What the last layout pass did: how many nodes it laid out anew, and how
/// many it took as they were from the last pass whose terms were the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Statistics {
    /// Nodes laid out anew.
    pub laid: usize,
    /// Nodes whose last layout was kept, their subtrees with them.
    pub kept: usize,
}

/// A leaf's content or a container.
pub(crate) enum Kind {
    /// A leaf.
    Leaf(Box<dyn Content>),
    /// A container of children.
    Container(Container),
}

impl fmt::Debug for Kind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Leaf(content) => formatter.debug_tuple("Leaf").field(content).finish(),
            Self::Container(container) => {
                formatter.debug_tuple("Container").field(container).finish()
            }
        }
    }
}

/// The terms a node was laid out on: equal terms give an equal layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Terms {
    /// What its parent allowed.
    pub(crate) constraints: Constraints,
    /// The baseline its parent set it on.
    pub(crate) baseline: Option<i32>,
    /// The direction it inherited.
    pub(crate) direction: Direction,
    /// The breakpoint that applied above it.
    pub(crate) breakpoint: Option<Breakpoint>,
}

/// How many heights a node remembers, for as many widths: a layout asks
/// one or two, a box measuring and then laying out the same child.
const REMEMBERED_HEIGHTS: usize = 8;

/// A node's measures and last layout, forgotten when it or anything below
/// it changes.
#[derive(Debug, Default)]
pub(crate) struct Cache {
    /// Its width, by the breakpoint that applies: none, then the three.
    pub(crate) widths: [Option<Extent>; 4],
    /// Its heights for widths, by the breakpoint, newest last.
    pub(crate) heights: Vec<(Option<Breakpoint>, i32, Height)>,
    /// Whether it expands across and down, by the breakpoint.
    pub(crate) expand: [Option<(bool, bool)>; 4],
    /// Its last layout and the terms it was made on.
    pub(crate) laid: Option<(Terms, Laid)>,
}

impl Cache {
    /// The height remembered for `width` where `breakpoint` applies.
    pub(crate) fn height(&self, breakpoint: Option<Breakpoint>, width: i32) -> Option<Height> {
        self.heights
            .iter()
            .find(|(at, remembered, _)| *at == breakpoint && *remembered == width)
            .map(|(_, _, height)| *height)
    }

    /// Remembers `height` for `width`, forgetting the oldest beyond the
    /// bound.
    pub(crate) fn remember_height(
        &mut self,
        breakpoint: Option<Breakpoint>,
        width: i32,
        height: Height,
    ) {
        if self.heights.len() == REMEMBERED_HEIGHTS {
            self.heights.remove(0);
        }
        self.heights.push((breakpoint, width, height));
    }
}

/// The index of a breakpoint's measures in a cache's arrays: the measures
/// outside any breakpoint first, then each breakpoint's in the one order
/// of [`Breakpoint::ALL`].
pub(crate) fn breakpoint_index(breakpoint: Option<Breakpoint>) -> usize {
    breakpoint.map_or(0, |breakpoint| breakpoint.index() + 1)
}

/// A node and all the tree keeps of it.
#[derive(Debug)]
pub(crate) struct Slot {
    /// A leaf or a container.
    pub(crate) kind: Kind,
    /// What it tells its parent.
    pub(crate) item: Item,
    /// Its own direction, where it says one; its parent's where not.
    pub(crate) direction: Option<Direction>,
    /// Its parent, where it has one.
    pub(crate) parent: Option<NodeId>,
    /// Its children, in order.
    pub(crate) children: Vec<NodeId>,
    /// Its measures and last layout.
    pub(crate) cache: Cache,
    /// Where the last layout put it, where it was laid out and shown.
    pub(crate) placement: Option<Placement>,
    /// The pass that last laid it out or kept its layout.
    pub(crate) pass: u64,
}

/// A tree of nodes to lay out, built from the leaves up.
///
/// A node is made with its children, which it takes from any parent they
/// had; a change to a node -- its item, its container, its content, its
/// children or its direction -- forgets the measures and the layout of the
/// node and of every node above it, and nothing else. A layout pass
/// ([`Tree::layout`]) lays out each node it reaches once, and keeps the
/// last layout of a node whose terms are unchanged.
#[derive(Debug, Default)]
pub struct Tree {
    /// Every node, by its id.
    pub(crate) slots: Vec<Slot>,
    /// The number of the current or last pass.
    pub(crate) pass: u64,
    /// What the last pass did.
    pub(crate) statistics: Statistics,
}

impl Tree {
    /// An empty tree.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A new leaf showing `content`.
    pub fn leaf(&mut self, content: impl Content + 'static, item: Item) -> NodeId {
        self.add(Kind::Leaf(Box::new(content)), item, &[])
    }

    /// A new container with `children`, in that order, each taken from the
    /// parent it had.
    pub fn container(&mut self, container: Container, item: Item, children: &[NodeId]) -> NodeId {
        self.add(Kind::Container(container), item, children)
    }

    /// A new node.
    fn add(&mut self, kind: Kind, item: Item, children: &[NodeId]) -> NodeId {
        let id = NodeId(self.slots.len());
        self.slots.push(Slot {
            kind,
            item,
            direction: None,
            parent: None,
            children: Vec::new(),
            cache: Cache::default(),
            placement: None,
            pass: 0,
        });
        self.set_children(id, children);
        id
    }

    /// Replaces what `node` tells its parent.
    pub fn set_item(&mut self, node: NodeId, item: Item) {
        self.slot_mut(node).item = item;
        self.changed(node);
    }

    /// Makes `node` the container `container`, its children kept.
    pub fn set_container(&mut self, node: NodeId, container: Container) {
        self.slot_mut(node).kind = Kind::Container(container);
        self.changed(node);
    }

    /// Makes `node` a leaf showing `content`: what a paragraph's new text
    /// or a picture's new size gives. A container made a leaf keeps its
    /// children in the tree, unlaid.
    pub fn set_content(&mut self, node: NodeId, content: impl Content + 'static) {
        self.slot_mut(node).kind = Kind::Leaf(Box::new(content));
        self.changed(node);
    }

    /// Gives `node` a direction of its own, which its subtree inherits --
    /// a calculator's keypad and expressions read left to right in an
    /// Arabic session -- or, with none, its parent's.
    pub fn set_direction(&mut self, node: NodeId, direction: Option<Direction>) {
        self.slot_mut(node).direction = direction;
        self.changed(node);
    }

    /// Makes `children` the children of `node`, in that order, each taken
    /// from the parent it had. A node is never made a child of itself or
    /// of a node below it: such a child is left where it was. A child that
    /// leaves or comes has no placement until a layout places it.
    pub fn set_children(&mut self, node: NodeId, children: &[NodeId]) {
        let former = std::mem::take(&mut self.slot_mut(node).children);
        for &child in &former {
            self.slot_mut(child).parent = None;
        }
        let mut taken = Vec::with_capacity(children.len());
        for &child in children {
            if self.is_at_or_above(child, node) || taken.contains(&child) {
                continue;
            }
            if let Some(parent) = self.slot(child).parent {
                self.slot_mut(parent).children.retain(|&it| it != child);
                self.changed(parent);
            }
            self.slot_mut(child).parent = Some(node);
            taken.push(child);
        }
        for &child in former.iter().filter(|child| !taken.contains(child)) {
            crate::pass::forget(self, child);
        }
        for &child in taken.iter().filter(|child| !former.contains(child)) {
            crate::pass::forget(self, child);
        }
        self.slot_mut(node).children = taken;
        self.changed(node);
    }

    /// Whether `candidate` is `node` or a node above it.
    fn is_at_or_above(&self, candidate: NodeId, node: NodeId) -> bool {
        let mut current = Some(node);
        while let Some(at) = current {
            if at == candidate {
                return true;
            }
            current = self.slot(at).parent;
        }
        false
    }

    /// The children of `node`, in order.
    #[must_use]
    pub fn children(&self, node: NodeId) -> &[NodeId] {
        &self.slot(node).children
    }

    /// The parent of `node`, where it has one.
    #[must_use]
    pub fn parent(&self, node: NodeId) -> Option<NodeId> {
        self.slot(node).parent
    }

    /// Where the last layout put `node`; none where it was never laid out,
    /// or not by the last layout of its parent -- a stack's hidden page, an
    /// item not shown.
    #[must_use]
    pub fn placement(&self, node: NodeId) -> Option<Placement> {
        self.slot(node).placement
    }

    /// The rectangle of `node` in the root's space: its placement's,
    /// moved by every parent's above it. None where a node on the way was
    /// not placed by the last layout.
    #[must_use]
    pub fn bounds(&self, node: NodeId) -> Option<Rectangle> {
        let mut rectangle = self.placement(node)?.rectangle;
        let mut current = self.slot(node).parent;
        while let Some(parent) = current {
            let above = self.placement(parent)?.rectangle;
            rectangle.x += above.x;
            rectangle.y += above.y;
            current = self.slot(parent).parent;
        }
        Some(rectangle)
    }

    /// What the last layout pass did.
    #[must_use]
    pub fn statistics(&self) -> Statistics {
        self.statistics
    }

    /// The least and natural width of `node` with its margin, where no
    /// breakpoint applies above it: a window's least and natural width.
    pub fn width(&mut self, node: NodeId) -> Extent {
        crate::measure::width(self, node, None)
    }

    /// The heights of `node` with its margin at `width`, where no
    /// breakpoint applies above it.
    pub fn height(&mut self, node: NodeId, width: i32) -> Height {
        crate::measure::height(self, node, None, width)
    }

    /// The slot of `node`.
    pub(crate) fn slot(&self, node: NodeId) -> &Slot {
        &self.slots[node.0]
    }

    /// The slot of `node`, to change.
    pub(crate) fn slot_mut(&mut self, node: NodeId) -> &mut Slot {
        &mut self.slots[node.0]
    }

    /// Forgets the measures and layouts of `node` and every node above it.
    fn changed(&mut self, node: NodeId) {
        let mut current = Some(node);
        while let Some(at) = current {
            let slot = self.slot_mut(at);
            slot.cache = Cache::default();
            current = slot.parent;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Cache, Tree, breakpoint_index};
    use crate::{Breakpoint, Constraints, Container, Direction, Extent, Fixed, Height, Item, Size};

    fn fixed(tree: &mut Tree, width: i32, height: i32) -> super::NodeId {
        tree.leaf(
            Fixed {
                size: Size::new(width, height),
            },
            Item::default(),
        )
    }

    #[test]
    fn a_child_taken_by_another_parent_leaves_the_first() {
        let mut tree = Tree::new();
        let child = fixed(&mut tree, 1, 1);
        let first = tree.container(Container::Overlay, Item::default(), &[child]);
        let second = tree.container(Container::Overlay, Item::default(), &[child]);
        assert_eq!(tree.children(first), []);
        assert_eq!(tree.children(second), [child]);
        assert_eq!(tree.parent(child), Some(second));
    }

    #[test]
    fn a_node_is_never_made_a_child_of_itself_or_of_one_below_it() {
        let mut tree = Tree::new();
        let leaf = fixed(&mut tree, 1, 1);
        let inner = tree.container(Container::Overlay, Item::default(), &[leaf]);
        let outer = tree.container(Container::Overlay, Item::default(), &[inner]);
        tree.set_children(inner, &[leaf, outer, inner, leaf]);
        assert_eq!(tree.children(inner), [leaf]);
        assert_eq!(tree.parent(outer), None);
        assert_eq!(tree.children(outer), [inner]);
    }

    #[test]
    fn a_change_forgets_the_measures_of_the_node_and_of_those_above_it_alone() {
        let mut tree = Tree::new();
        let changed = fixed(&mut tree, 10, 10);
        let beside = fixed(&mut tree, 20, 10);
        let parent = tree.container(Container::Overlay, Item::default(), &[changed, beside]);
        tree.width(parent);
        tree.width(beside);
        tree.set_content(
            changed,
            Fixed {
                size: Size::new(30, 10),
            },
        );
        assert_eq!(tree.slot(parent).cache.widths[0], None);
        assert_eq!(tree.slot(changed).cache.widths[0], None);
        assert_eq!(tree.slot(beside).cache.widths[0], Some(Extent::exactly(20)));
        assert_eq!(tree.width(parent), Extent::exactly(30));
    }

    #[test]
    fn a_node_remembers_a_bounded_number_of_heights_the_newest_kept() {
        let mut cache = Cache::default();
        for width in 0..20 {
            cache.remember_height(None, width, Height::new(Extent::exactly(width)));
        }
        assert_eq!(cache.heights.len(), super::REMEMBERED_HEIGHTS);
        assert_eq!(cache.height(None, 0), None);
        assert_eq!(
            cache.height(None, 19),
            Some(Height::new(Extent::exactly(19)))
        );
        assert_eq!(cache.height(Some(Breakpoint::Compact), 19), None);
    }

    #[test]
    fn each_breakpoint_has_a_place_of_its_own_in_a_cache() {
        let places: Vec<usize> = [None]
            .into_iter()
            .chain(Breakpoint::ALL.map(Some))
            .map(breakpoint_index)
            .collect();
        assert_eq!(places, [0, 1, 2, 3]);
    }

    #[test]
    fn a_child_that_moves_or_leaves_has_no_placement_until_it_is_laid_out_again() {
        let mut tree = Tree::new();
        let moving = fixed(&mut tree, 4, 4);
        let leaving = fixed(&mut tree, 4, 4);
        let first = tree.container(Container::Overlay, Item::default(), &[moving, leaving]);
        let second = tree.container(Container::Overlay, Item::default(), &[]);
        let root = tree.container(Container::Overlay, Item::default(), &[first, second]);
        let size = Constraints::exactly(Size::new(10, 10));
        tree.layout(root, size, Direction::LeftToRight);
        assert!(tree.placement(moving).is_some() && tree.placement(leaving).is_some());
        tree.set_children(second, &[moving]);
        tree.set_children(first, &[]);
        assert_eq!(
            (tree.placement(moving), tree.placement(leaving)),
            (None, None)
        );
        tree.layout(root, size, Direction::LeftToRight);
        assert_eq!(
            tree.bounds(moving),
            Some(crate::Rectangle {
                x: 0,
                y: 0,
                width: 10,
                height: 10
            })
        );
        assert_eq!(tree.placement(leaving), None);
    }

    #[test]
    fn a_node_never_laid_out_has_no_placement_and_no_bounds() {
        let mut tree = Tree::new();
        let leaf = fixed(&mut tree, 4, 4);
        assert_eq!(tree.placement(leaf), None);
        assert_eq!(tree.bounds(leaf), None);
    }

    #[test]
    fn a_tree_says_its_leaves_and_containers_and_what_a_pass_did() {
        let mut tree = Tree::new();
        let leaf = fixed(&mut tree, 4, 4);
        let row = tree.container(
            Container::Box(crate::Linear::default()),
            Item::default(),
            &[leaf],
        );
        let shown = format!("{tree:?}");
        assert!(shown.contains("Leaf(Fixed"), "{shown}");
        assert!(shown.contains("Container(Box"), "{shown}");
        tree.layout(row, Constraints::width(10), Direction::LeftToRight);
        assert_eq!((tree.statistics().laid, tree.statistics().kept), (2, 0));
    }
}
