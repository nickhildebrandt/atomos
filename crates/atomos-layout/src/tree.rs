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

/// A node of a [`Tree`], valid in the tree that made it alone and until it
/// is removed: its place among the tree's nodes and the place's
/// generation, so that a removed node's id names no later node made at
/// its place.
#[derive(Debug, Clone, Copy, Eq, PartialOrd, Ord)]
pub struct NodeId {
    /// Its place among the tree's nodes.
    index: usize,
    /// The generation of the place it names.
    generation: u32,
}

#[cfg(test)]
thread_local! {
    /// How many times two ids were compared: what the tests count an
    /// edit's work by, beside the nodes it reaches, so that a list searched
    /// for an id counts as the walk it is.
    static COMPARED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Two ids are equal where they name the same place in the same generation.
impl PartialEq for NodeId {
    fn eq(&self, other: &Self) -> bool {
        #[cfg(test)]
        COMPARED.with(|compared| compared.set(compared.get() + 1));
        self.index == other.index && self.generation == other.generation
    }
}

/// Hashed by what [`NodeId`]'s equality compares: the place and its
/// generation.
impl std::hash::Hash for NodeId {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.index.hash(state);
        self.generation.hash(state);
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{}", self.index, self.generation)
    }
}

/// What a tree refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A node was named after it was removed.
    #[error(
        "the layout node {node} was removed from its tree, and its id names no node any more: a node removed with its subtree is gone for good, so whoever keeps its id -- a view's node, a row scrolled away -- drops it with the node, and a node shown again is made anew"
    )]
    Removed {
        /// The id named.
        node: NodeId,
    },
}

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
    /// The generation of the place: the one the node standing there is
    /// named by, or the next node made there will be.
    generation: u32,
    /// Whether a node stands at the place: a removed node's place waits to
    /// be given again, or, its generations spent, is given no more.
    live: bool,
    /// The mark the last child edit that reached the node gave it.
    mark: u64,
    /// The mark of the last child edit that took a child from the node and
    /// kept its other children, so that it keeps them once.
    left: u64,
}

impl Slot {
    /// A node of `kind` telling its parent `item`, in the place's
    /// `generation`, with no parent, no children and nothing measured.
    fn new(kind: Kind, item: Item, generation: u32) -> Self {
        Self {
            kind,
            item,
            direction: None,
            parent: None,
            children: Vec::new(),
            cache: Cache::default(),
            placement: None,
            pass: 0,
            generation,
            live: true,
            mark: 0,
            left: 0,
        }
    }
}

/// A tree of nodes to lay out, built from the leaves up.
///
/// A node is made with its children, which it takes from any parent they
/// had; a change to a node -- its item, its container, its content, its
/// children or its direction -- forgets the measures and the layout of the
/// node and of every node above it, and nothing else. A layout pass
/// ([`Tree::layout`]) lays out each node it reaches once, and keeps the
/// last layout of a node whose terms are unchanged.
///
/// A node removed ([`Tree::remove`]) is freed with its subtree, and its id
/// is refused from then on ([`Error::Removed`]): the place it held is
/// given to a later node in a new generation, whose id is another.
#[derive(Debug, Default)]
pub struct Tree {
    /// Every node, by its place.
    pub(crate) slots: Vec<Slot>,
    /// The places of removed nodes, to be given again in a new generation.
    vacant: Vec<usize>,
    /// How many nodes stand.
    count: usize,
    /// How many marks child edits have given.
    marks: u64,
    /// The number of the current or last pass.
    pub(crate) pass: u64,
    /// What the last pass did.
    pub(crate) statistics: Statistics,
    /// How many times a node was reached, read or changed: what the tests
    /// count an edit's work by.
    #[cfg(test)]
    reached: std::cell::Cell<usize>,
}

impl Tree {
    /// An empty tree.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A new leaf showing `content`.
    pub fn leaf(&mut self, content: impl Content + 'static, item: Item) -> NodeId {
        self.add(Kind::Leaf(Box::new(content)), item)
    }

    /// A new container with `children`, in that order, each taken from the
    /// parent it had.
    ///
    /// # Errors
    ///
    /// [`Error::Removed`] where a child was removed; nothing is made then.
    pub fn container(
        &mut self,
        container: Container,
        item: Item,
        children: &[NodeId],
    ) -> Result<NodeId, Error> {
        self.standing_all(children)?;
        let node = self.add(Kind::Container(container), item);
        self.adopt(node, children);
        Ok(node)
    }

    /// A new node, at a place a removed node left or at a new one.
    fn add(&mut self, kind: Kind, item: Item) -> NodeId {
        self.count += 1;
        if let Some(index) = self.vacant.pop() {
            let slot = &mut self.slots[index];
            *slot = Slot::new(kind, item, slot.generation);
            return NodeId {
                index,
                generation: slot.generation,
            };
        }
        self.slots.push(Slot::new(kind, item, 0));
        NodeId {
            index: self.slots.len() - 1,
            generation: 0,
        }
    }

    /// Removes `node` and every node below it: each is freed -- its
    /// content, its measures, its layout -- and its id refused from then
    /// on. The parent `node` had, if it had one, keeps its other children,
    /// and its measures and those above it are forgotten.
    ///
    /// # Errors
    ///
    /// [`Error::Removed`] where `node` was removed already.
    ///
    /// ```
    /// use atomos_layout::{Container, Error, Fixed, Item, Size, Tree};
    ///
    /// let mut tree = Tree::new();
    /// let row = tree.leaf(Fixed { size: Size::new(80, 20) }, Item::default());
    /// let list = tree.container(Container::Overlay, Item::default(), &[row])?;
    /// tree.remove(row)?;
    /// assert_eq!(tree.children(list)?, []);
    /// assert_eq!(tree.remove(row), Err(Error::Removed { node: row }));
    /// // A node made later is another, at whatever place.
    /// let next = tree.leaf(Fixed { size: Size::new(80, 20) }, Item::default());
    /// assert_ne!(next, row);
    /// assert_eq!(tree.len(), 2);
    /// # Ok::<(), Error>(())
    /// ```
    pub fn remove(&mut self, node: NodeId) -> Result<(), Error> {
        self.standing(node)?;
        if let Some(parent) = self.slot(node).parent {
            // Its parent keeps the children still its own, reaching each:
            // every list an edit walks, it walks by reaching the nodes.
            self.slot_mut(node).parent = None;
            let mut kept = std::mem::take(&mut self.slot_mut(parent).children);
            kept.retain(|&child| self.slot(child).parent == Some(parent));
            self.slot_mut(parent).children = kept;
            self.changed(parent);
        }
        let mut going = vec![node];
        while let Some(at) = going.pop() {
            let slot = self.slot_mut(at);
            going.append(&mut slot.children);
            // A place whose generations are spent is given no more, so that
            // no id of an earlier generation names a later node.
            let next = slot.generation.checked_add(1);
            *slot = Slot::new(
                Kind::Container(Container::Overlay),
                Item::default(),
                next.unwrap_or(slot.generation),
            );
            slot.live = false;
            if next.is_some() {
                self.vacant.push(at.index);
            }
            self.count -= 1;
        }
        Ok(())
    }

    /// Whether `node` stands in the tree: made by it and not removed.
    #[must_use]
    pub fn contains(&self, node: NodeId) -> bool {
        self.slots
            .get(node.index)
            .is_some_and(|slot| slot.live && slot.generation == node.generation)
    }

    /// How many nodes stand in the tree: made and not removed.
    #[must_use]
    pub fn len(&self) -> usize {
        self.count
    }

    /// Whether no node stands in the tree.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Refuses `node` where it does not stand in the tree.
    pub(crate) fn standing(&self, node: NodeId) -> Result<(), Error> {
        if self.contains(node) {
            Ok(())
        } else {
            Err(Error::Removed { node })
        }
    }

    /// Refuses `nodes` where one does not stand in the tree.
    fn standing_all(&self, nodes: &[NodeId]) -> Result<(), Error> {
        nodes.iter().try_for_each(|&node| self.standing(node))
    }

    /// Replaces what `node` tells its parent.
    ///
    /// # Errors
    ///
    /// [`Error::Removed`] where `node` was removed.
    pub fn set_item(&mut self, node: NodeId, item: Item) -> Result<(), Error> {
        self.standing(node)?;
        self.slot_mut(node).item = item;
        self.changed(node);
        Ok(())
    }

    /// Makes `node` the container `container`, its children kept.
    ///
    /// # Errors
    ///
    /// [`Error::Removed`] where `node` was removed.
    pub fn set_container(&mut self, node: NodeId, container: Container) -> Result<(), Error> {
        self.standing(node)?;
        self.slot_mut(node).kind = Kind::Container(container);
        self.changed(node);
        Ok(())
    }

    /// Makes `node` a leaf showing `content`: what a paragraph's new text
    /// or a picture's new size gives. A container made a leaf keeps its
    /// children in the tree, unlaid.
    ///
    /// # Errors
    ///
    /// [`Error::Removed`] where `node` was removed.
    pub fn set_content(
        &mut self,
        node: NodeId,
        content: impl Content + 'static,
    ) -> Result<(), Error> {
        self.standing(node)?;
        self.slot_mut(node).kind = Kind::Leaf(Box::new(content));
        self.changed(node);
        Ok(())
    }

    /// Gives `node` a direction of its own, which its subtree inherits --
    /// a calculator's keypad and expressions read left to right in an
    /// Arabic session -- or, with none, its parent's.
    ///
    /// # Errors
    ///
    /// [`Error::Removed`] where `node` was removed.
    pub fn set_direction(
        &mut self,
        node: NodeId,
        direction: Option<Direction>,
    ) -> Result<(), Error> {
        self.standing(node)?;
        self.slot_mut(node).direction = direction;
        self.changed(node);
        Ok(())
    }

    /// Makes `children` the children of `node`, in that order, each taken
    /// from the parent it had. A node is never made a child of itself or
    /// of a node below it, nor twice: such a child is left where it was,
    /// or where it was put first. A child that leaves or comes has no
    /// placement until a layout places it.
    ///
    /// The work is linear in the children `node` had and is given and in
    /// the children of each parent a given one is taken from: each is
    /// reached a bounded number of times, and no list is searched, beside
    /// one walk up from `node` and from each such parent, whose measures
    /// are forgotten, and the placements forgotten of each child that
    /// comes or leaves and of the placed nodes below it.
    ///
    /// # Errors
    ///
    /// [`Error::Removed`] where `node` or a child was removed; nothing is
    /// changed then.
    pub fn set_children(&mut self, node: NodeId, children: &[NodeId]) -> Result<(), Error> {
        self.standing(node)?;
        self.standing_all(children)?;
        self.adopt(node, children);
        Ok(())
    }

    /// Makes `children`, which all stand, the children of `node`, which
    /// stands, as [`Tree::set_children`] says.
    fn adopt(&mut self, node: NodeId, children: &[NodeId]) {
        // Three marks tell, each in one reach of a node, what it is to the
        // edit: `node` or a node above it, a child `node` had, a child
        // taken.
        let above = self.mark();
        let had = self.mark();
        let taken_mark = self.mark();
        let mut current = Some(node);
        while let Some(at) = current {
            let slot = self.slot_mut(at);
            slot.mark = above;
            current = slot.parent;
        }
        let former = std::mem::take(&mut self.slot_mut(node).children);
        for &child in &former {
            let slot = self.slot_mut(child);
            slot.parent = None;
            slot.mark = had;
        }
        let mut taken = Vec::with_capacity(children.len());
        let mut came = Vec::new();
        // The parents children were taken from, once for each child taken:
        // each keeps its other children once, known by its mark below.
        let mut left: Vec<NodeId> = Vec::new();
        for &child in children {
            let slot = self.slot_mut(child);
            if slot.mark == above || slot.mark == taken_mark {
                continue;
            }
            if slot.mark != had {
                came.push(child);
                if let Some(parent) = slot.parent {
                    left.push(parent);
                }
            }
            slot.parent = Some(node);
            slot.mark = taken_mark;
            taken.push(child);
        }
        // Each parent a child was taken from keeps the children still its
        // own, in one pass over its children.
        for parent in left {
            let slot = self.slot_mut(parent);
            if slot.left == taken_mark {
                continue;
            }
            slot.left = taken_mark;
            let mut kept = std::mem::take(&mut slot.children);
            kept.retain(|&child| self.slot(child).parent == Some(parent));
            self.slot_mut(parent).children = kept;
            self.changed(parent);
        }
        for &child in &former {
            if self.slot(child).mark != taken_mark {
                crate::pass::forget(self, child);
            }
        }
        for &child in &came {
            crate::pass::forget(self, child);
        }
        self.slot_mut(node).children = taken;
        self.changed(node);
    }

    /// A mark no node holds yet.
    fn mark(&mut self) -> u64 {
        self.marks += 1;
        self.marks
    }

    /// The children of `node`, in order.
    ///
    /// # Errors
    ///
    /// [`Error::Removed`] where `node` was removed.
    pub fn children(&self, node: NodeId) -> Result<&[NodeId], Error> {
        self.standing(node)?;
        Ok(&self.slot(node).children)
    }

    /// The parent of `node`, where it has one.
    ///
    /// # Errors
    ///
    /// [`Error::Removed`] where `node` was removed.
    pub fn parent(&self, node: NodeId) -> Result<Option<NodeId>, Error> {
        self.standing(node)?;
        Ok(self.slot(node).parent)
    }

    /// Where the last layout put `node`; none where it was never laid out,
    /// or not by the last layout of its parent -- a stack's hidden page, an
    /// item not shown.
    ///
    /// # Errors
    ///
    /// [`Error::Removed`] where `node` was removed.
    pub fn placement(&self, node: NodeId) -> Result<Option<Placement>, Error> {
        self.standing(node)?;
        Ok(self.slot(node).placement)
    }

    /// The rectangle of `node` in the root's space: its placement's,
    /// moved by every parent's above it. None where a node on the way was
    /// not placed by the last layout.
    ///
    /// # Errors
    ///
    /// [`Error::Removed`] where `node` was removed.
    pub fn bounds(&self, node: NodeId) -> Result<Option<Rectangle>, Error> {
        self.standing(node)?;
        Ok(self.placed_bounds(node))
    }

    /// The rectangle of `node`, which stands, in the root's space, as
    /// [`Tree::bounds`] says.
    fn placed_bounds(&self, node: NodeId) -> Option<Rectangle> {
        let mut rectangle = self.slot(node).placement?.rectangle;
        let mut current = self.slot(node).parent;
        while let Some(parent) = current {
            let above = self.slot(parent).placement?.rectangle;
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
    ///
    /// # Errors
    ///
    /// [`Error::Removed`] where `node` was removed.
    pub fn width(&mut self, node: NodeId) -> Result<Extent, Error> {
        self.standing(node)?;
        Ok(crate::measure::width(self, node, None))
    }

    /// The heights of `node` with its margin at `width`, where no
    /// breakpoint applies above it.
    ///
    /// # Errors
    ///
    /// [`Error::Removed`] where `node` was removed.
    pub fn height(&mut self, node: NodeId, width: i32) -> Result<Height, Error> {
        self.standing(node)?;
        Ok(crate::measure::height(self, node, None, width))
    }

    /// The slot of `node`.
    pub(crate) fn slot(&self, node: NodeId) -> &Slot {
        #[cfg(test)]
        self.reached.set(self.reached.get() + 1);
        &self.slots[node.index]
    }

    /// The slot of `node`, to change.
    pub(crate) fn slot_mut(&mut self, node: NodeId) -> &mut Slot {
        #[cfg(test)]
        self.reached.set(self.reached.get() + 1);
        &mut self.slots[node.index]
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
    use super::{COMPARED, Cache, NodeId, Tree, breakpoint_index};
    use crate::{
        Breakpoint, Constraints, Container, Direction, Error, Extent, Fixed, Height, Item, Size,
    };

    fn fixed(tree: &mut Tree, width: i32, height: i32) -> NodeId {
        tree.leaf(
            Fixed {
                size: Size::new(width, height),
            },
            Item::default(),
        )
    }

    #[test]
    fn a_child_taken_by_another_parent_leaves_the_first() -> Result<(), Error> {
        let mut tree = Tree::new();
        let child = fixed(&mut tree, 1, 1);
        let first = tree.container(Container::Overlay, Item::default(), &[child])?;
        let second = tree.container(Container::Overlay, Item::default(), &[child])?;
        assert_eq!(tree.children(first)?, []);
        assert_eq!(tree.children(second)?, [child]);
        assert_eq!(tree.parent(child)?, Some(second));
        Ok(())
    }

    #[test]
    fn a_node_is_never_made_a_child_of_itself_or_of_one_below_it() -> Result<(), Error> {
        let mut tree = Tree::new();
        let leaf = fixed(&mut tree, 1, 1);
        let inner = tree.container(Container::Overlay, Item::default(), &[leaf])?;
        let outer = tree.container(Container::Overlay, Item::default(), &[inner])?;
        tree.set_children(inner, &[leaf, outer, inner, leaf])?;
        assert_eq!(tree.children(inner)?, [leaf]);
        assert_eq!(tree.parent(outer)?, None);
        assert_eq!(tree.children(outer)?, [inner]);
        Ok(())
    }

    #[test]
    fn a_change_forgets_the_measures_of_the_node_and_of_those_above_it_alone() -> Result<(), Error>
    {
        let mut tree = Tree::new();
        let changed = fixed(&mut tree, 10, 10);
        let beside = fixed(&mut tree, 20, 10);
        let parent = tree.container(Container::Overlay, Item::default(), &[changed, beside])?;
        tree.width(parent)?;
        tree.width(beside)?;
        tree.set_content(
            changed,
            Fixed {
                size: Size::new(30, 10),
            },
        )?;
        assert_eq!(tree.slot(parent).cache.widths[0], None);
        assert_eq!(tree.slot(changed).cache.widths[0], None);
        assert_eq!(tree.slot(beside).cache.widths[0], Some(Extent::exactly(20)));
        assert_eq!(tree.width(parent)?, Extent::exactly(30));
        Ok(())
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
    fn a_child_that_moves_or_leaves_has_no_placement_until_it_is_laid_out_again()
    -> Result<(), Error> {
        let mut tree = Tree::new();
        let moving = fixed(&mut tree, 4, 4);
        let leaving = fixed(&mut tree, 4, 4);
        let first = tree.container(Container::Overlay, Item::default(), &[moving, leaving])?;
        let second = tree.container(Container::Overlay, Item::default(), &[])?;
        let root = tree.container(Container::Overlay, Item::default(), &[first, second])?;
        let size = Constraints::exactly(Size::new(10, 10));
        tree.layout(root, size, Direction::LeftToRight)?;
        assert!(tree.placement(moving)?.is_some() && tree.placement(leaving)?.is_some());
        tree.set_children(second, &[moving])?;
        tree.set_children(first, &[])?;
        assert_eq!(
            (tree.placement(moving)?, tree.placement(leaving)?),
            (None, None)
        );
        tree.layout(root, size, Direction::LeftToRight)?;
        assert_eq!(
            tree.bounds(moving)?,
            Some(crate::Rectangle {
                x: 0,
                y: 0,
                width: 10,
                height: 10
            })
        );
        assert_eq!(tree.placement(leaving)?, None);
        Ok(())
    }

    #[test]
    fn a_node_never_laid_out_has_no_placement_and_no_bounds() -> Result<(), Error> {
        let mut tree = Tree::new();
        let leaf = fixed(&mut tree, 4, 4);
        assert_eq!(tree.placement(leaf)?, None);
        assert_eq!(tree.bounds(leaf)?, None);
        Ok(())
    }

    #[test]
    fn a_tree_says_its_leaves_and_containers_and_what_a_pass_did() -> Result<(), Error> {
        let mut tree = Tree::new();
        let leaf = fixed(&mut tree, 4, 4);
        let row = tree.container(
            Container::Box(crate::Linear::default()),
            Item::default(),
            &[leaf],
        )?;
        let shown = format!("{tree:?}");
        assert!(shown.contains("Leaf(Fixed"), "{shown}");
        assert!(shown.contains("Container(Box"), "{shown}");
        tree.layout(row, Constraints::width(10), Direction::LeftToRight)?;
        assert_eq!((tree.statistics().laid, tree.statistics().kept), (2, 0));
        Ok(())
    }

    /// How many times `edit` reaches a node of `tree` or compares two ids.
    fn reached(tree: &mut Tree, edit: impl FnOnce(&mut Tree) -> Result<(), Error>) -> usize {
        tree.reached.set(0);
        COMPARED.with(|compared| compared.set(0));
        let done = edit(tree);
        let work = tree.reached.get() + COMPARED.with(std::cell::Cell::get);
        assert_eq!(done, Ok(()));
        work
    }

    #[test]
    fn an_id_compared_counts_as_work_and_hashes_as_its_place_and_generation() {
        use std::hash::{DefaultHasher, Hash as _, Hasher as _};
        let mut tree = Tree::new();
        let nodes: Vec<NodeId> = (0..3).map(|_| fixed(&mut tree, 1, 1)).collect();
        let work = reached(&mut tree, |_| {
            assert!(nodes.contains(&nodes[2]));
            Ok(())
        });
        assert_eq!(work, 3);
        assert_ne!(nodes[0], nodes[1]);
        let hashed = |value: &dyn Fn(&mut DefaultHasher)| {
            let mut hasher = DefaultHasher::new();
            value(&mut hasher);
            hasher.finish()
        };
        assert_eq!(
            hashed(&|hasher| nodes[1].hash(hasher)),
            hashed(&|hasher| (nodes[1].index, nodes[1].generation).hash(hasher))
        );
    }

    /// The work of taking the first half of the children of two parents of
    /// `count` children each, in turn: each parent keeps its other half.
    fn alternating_work(count: usize) -> Result<usize, Error> {
        let mut tree = Tree::new();
        let first_children: Vec<NodeId> = (0..count).map(|_| fixed(&mut tree, 1, 1)).collect();
        let second_children: Vec<NodeId> = (0..count).map(|_| fixed(&mut tree, 1, 1)).collect();
        let first_parent = tree.container(Container::Overlay, Item::default(), &first_children)?;
        let second_parent =
            tree.container(Container::Overlay, Item::default(), &second_children)?;
        let receiver = tree.container(Container::Overlay, Item::default(), &[])?;
        let half = count / 2;
        let taken: Vec<NodeId> = first_children[..half]
            .iter()
            .zip(&second_children[..half])
            .flat_map(|(&first, &second)| [first, second])
            .collect();
        let work = reached(&mut tree, |tree| tree.set_children(receiver, &taken));
        assert_eq!(tree.children(receiver)?, taken.as_slice());
        assert_eq!(
            (tree.children(first_parent)?, tree.children(second_parent)?),
            (&first_children[half..], &second_children[half..])
        );
        Ok(work)
    }

    #[test]
    fn children_taken_in_turn_from_two_parents_cost_work_linear_in_them() -> Result<(), Error> {
        let [small, middle, large] = [10, 100, 1000].map(alternating_work);
        let (small, middle, large) = (small?, middle?, large?);
        // Each parent keeps its others in one pass, however often a child
        // was taken from it: a pass for each child taken would be a hundred
        // times the work at ten times the children.
        assert!(
            middle <= small * 12 && large <= middle * 11,
            "{small} {middle} {large}"
        );
        Ok(())
    }

    /// The work of edits of `count` children: the children set in the
    /// reverse order, all of them taken by another parent, and the last
    /// one removed from it.
    fn edit_work(count: usize) -> Result<(usize, usize, usize), Error> {
        let mut tree = Tree::new();
        let children: Vec<NodeId> = (0..count).map(|_| fixed(&mut tree, 1, 1)).collect();
        let first = tree.container(Container::Overlay, Item::default(), &children)?;
        let second = tree.container(Container::Overlay, Item::default(), &[])?;
        let root = tree.container(Container::Overlay, Item::default(), &[first, second])?;
        let reversed: Vec<NodeId> = children.iter().rev().copied().collect();
        let set = reached(&mut tree, |tree| tree.set_children(first, &reversed));
        let moved = reached(&mut tree, |tree| tree.set_children(second, &children));
        assert_eq!(tree.children(second)?, children.as_slice());
        assert_eq!(
            (tree.children(first)?, tree.parent(second)?),
            (&[][..], Some(root))
        );
        let last = children[count - 1];
        let removed = reached(&mut tree, |tree| tree.remove(last));
        assert_eq!(tree.children(second)?, &children[..count - 1]);
        Ok((set, moved, removed))
    }

    #[test]
    fn a_child_edit_s_work_is_linear_in_the_children() -> Result<(), Error> {
        let works = [10, 100, 1000].map(edit_work);
        let [small, middle, large] =
            works.map(|work| work.map(|(set, moved, removed)| set + moved + removed));
        let (small, middle, large) = (small?, middle?, large?);
        // Ten times the children, ten times the work -- with a margin for
        // the walk up and the marks. The work counted is every node
        // reached and every two ids compared: a child sought among those
        // taken, as `taken.contains` once did, compares it with each one it
        // passes, a hundred times the work at ten times the children.
        assert!(
            middle <= small * 12 && large <= middle * 11,
            "{small} {middle} {large}"
        );
        assert!(large <= 1000 * 12, "{large}");
        Ok(())
    }

    #[test]
    fn a_removed_child_refuses_the_edit_and_the_edit_changes_nothing() -> Result<(), Error> {
        let mut tree = Tree::new();
        let kept = fixed(&mut tree, 1, 1);
        let gone = fixed(&mut tree, 1, 1);
        let parent = tree.container(Container::Overlay, Item::default(), &[kept])?;
        tree.remove(gone)?;
        assert_eq!(
            tree.set_children(parent, &[gone, kept]),
            Err(Error::Removed { node: gone })
        );
        assert_eq!(tree.children(parent)?, [kept]);
        assert_eq!((tree.len(), tree.is_empty()), (2, false));
        tree.remove(parent)?;
        assert_eq!((tree.len(), tree.is_empty()), (0, true));
        assert!(!tree.contains(kept));
        Ok(())
    }

    #[test]
    fn a_place_whose_generations_are_spent_is_given_no_more() -> Result<(), Error> {
        let mut tree = Tree::new();
        let last = fixed(&mut tree, 1, 1);
        tree.slots[last.index].generation = u32::MAX;
        let last = NodeId {
            generation: u32::MAX,
            ..last
        };
        assert!(tree.contains(last));
        tree.remove(last)?;
        assert_eq!(tree.remove(last), Err(Error::Removed { node: last }));
        let next = fixed(&mut tree, 1, 1);
        assert_ne!(next.index, last.index);
        // A place freed in a generation to come is given again, once.
        tree.remove(next)?;
        let again = fixed(&mut tree, 1, 1);
        assert_eq!((again.index, again.generation), (next.index, 1));
        assert_eq!(again.to_string(), format!("{}.1", next.index));
        Ok(())
    }

    #[test]
    fn children_taken_from_two_parents_in_turn_leave_each_its_others() -> Result<(), Error> {
        let mut tree = Tree::new();
        let [first, second, third, fourth, fifth] = [(); 5].map(|()| fixed(&mut tree, 1, 1));
        let one = tree.container(Container::Overlay, Item::default(), &[first, second, third])?;
        let other = tree.container(Container::Overlay, Item::default(), &[fourth, fifth])?;
        let taker = tree.container(Container::Overlay, Item::default(), &[])?;
        tree.set_children(taker, &[first, fourth, third])?;
        assert_eq!(tree.children(taker)?, [first, fourth, third]);
        assert_eq!(
            (tree.children(one)?, tree.children(other)?),
            (&[second][..], &[fifth][..])
        );
        assert_eq!(
            [first, fourth, third].map(|child| tree.parent(child)),
            [Ok(Some(taker)); 3]
        );
        Ok(())
    }

    #[test]
    fn a_node_taken_from_a_parent_that_is_removed_stays_with_its_new_one() -> Result<(), Error> {
        let mut tree = Tree::new();
        let child = fixed(&mut tree, 1, 1);
        let old = tree.container(Container::Overlay, Item::default(), &[child])?;
        let new = tree.container(Container::Overlay, Item::default(), &[])?;
        tree.set_children(new, &[child, child])?;
        tree.remove(old)?;
        assert!(tree.contains(child));
        assert_eq!(
            (tree.parent(child)?, tree.children(new)?),
            (Some(new), &[child][..])
        );
        Ok(())
    }
}
