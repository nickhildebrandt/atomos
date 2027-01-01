// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-jpeg2000`: `hayro-jpeg2000/src/j2c/tag_tree.rs`; the nodes
//! held of the budget, the reading without indexing, and the build that makes
//! only the nodes with leaves under them, each paid for before it is made, are
//! atomos's own.
//!
//! Tag trees (T.800 B.10.2): the code-block inclusion and the zero
//! bit-planes of a precinct's code-blocks, each node the least value of
//! the four below it, coded from the root down.
//!
//! A tree's level comes from the longer side of its leaves, so a tall,
//! narrow precinct has a deep tree whose quarters are mostly beyond its
//! width. Only the nodes with leaves under them are made: level `k` holds
//! `ceil(width / 2^k)` by `ceil(height / 2^k)` of them, and the tree's
//! work is spent ([`spend`]), a node as a sample, before the first of them
//! is made. Upstream built every quarter before it looked at its size, so
//! the empty quarters of a precinct of 1 by 4,097 code-blocks cost some
//! 9 x 10^7 calls a tree, none of them paid (attack-r30, pdf.md D5).

use atomos_budget::{Budget, HeldVec};

use crate::Error;
use crate::reader::CodestreamReader;
use crate::work::spend;

/// A tag tree over `width` by `height` leaves, its nodes in a list.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TagTree {
    root: usize,
}

impl TagTree {
    /// A tree of `width` by `height` leaves, its nodes pushed to `nodes`:
    /// the root first, then each node's children after it, level by
    /// level, only those with leaves under them; their work spent of
    /// `budget` first.
    ///
    /// # Errors
    ///
    /// [`Error::Stopped`] when the budget refuses the work or the nodes'
    /// room.
    pub(crate) fn new(
        width: u32,
        height: u32,
        nodes: &mut HeldVec<TagNode>,
        budget: &Budget,
    ) -> Result<Self, Error> {
        let level = levels(width, height);
        spend(budget, node_count(width, height, level))?;
        let root = nodes.len();
        nodes.push(TagNode::new(width, height, level))?;
        // The nodes after the root are the queue: each is split when it is
        // reached, its children pushed behind the last, in order.
        let mut parent = root;
        loop {
            let next = nodes.len();
            let Some(node) = nodes.get_mut(parent) else {
                break;
            };
            if node.level > 0 {
                let level = node.level - 1;
                let (width, height) = (node.width, node.height);
                let (left, top) = (node.left_width(), node.top_height());
                let sizes = [
                    (left, top),
                    (width - left, top),
                    (left, height - top),
                    (width - left, height - top),
                ];
                let mut made = [None; 4];
                let mut child = next;
                for ((entry, size), kept) in node.children.iter_mut().zip(sizes).zip(&mut made) {
                    if size.0 > 0 && size.1 > 0 {
                        *entry = child;
                        *kept = Some(size);
                        child += 1;
                    }
                }
                for (child_width, child_height) in made.into_iter().flatten() {
                    nodes.push(TagNode::new(child_width, child_height, level))?;
                }
            }
            parent += 1;
        }
        Ok(Self { root })
    }

    /// The value of leaf (`x`, `y`), read as far as it is below
    /// `maximum`: the value once known, or `maximum` where it is at least
    /// that. None where the bits run out.
    pub(crate) fn read(
        self,
        x: u32,
        y: u32,
        reader: &mut CodestreamReader<'_>,
        maximum: u32,
        nodes: &mut [TagNode],
    ) -> Option<u32> {
        let mut index = self.root;
        let (mut x, mut y) = (x, y);
        let mut parent = 0;
        loop {
            let node = nodes.get_mut(index)?;
            if !node.known {
                let mut value = parent.max(node.value);
                while value < maximum {
                    if reader.read_bits_with_stuffing(1)? == 1 {
                        node.known = true;
                        break;
                    }
                    value += 1;
                }
                node.value = value;
            }
            if node.value >= maximum || node.level == 0 {
                return Some(node.value);
            }
            let left_width = node.left_width();
            let top_height = node.top_height();
            let right = x >= left_width;
            let bottom = y >= top_height;
            if right {
                x -= left_width;
            }
            if bottom {
                y -= top_height;
            }
            parent = node.value;
            index = node.children[usize::from(right) + 2 * usize::from(bottom)];
        }
    }
}

/// A node of a tag tree: the leaves it spans, its value and children.
#[derive(Debug, Clone)]
pub(crate) struct TagNode {
    width: u32,
    height: u32,
    value: u32,
    known: bool,
    level: u32,
    /// The top left, top right, bottom left and bottom right children;
    /// `usize::MAX` where a side is empty.
    children: [usize; 4],
}

impl TagNode {
    /// A node of `level` over `width` by `height` leaves, its value not
    /// yet read and its children not yet made.
    fn new(width: u32, height: u32, level: u32) -> Self {
        Self {
            width,
            height,
            level,
            value: 0,
            known: false,
            children: [usize::MAX; 4],
        }
    }

    fn left_width(&self) -> u32 {
        (1 << (self.level - 1)).min(self.width)
    }

    fn top_height(&self) -> u32 {
        (1 << (self.level - 1)).min(self.height)
    }
}

/// The levels below the root of a tree over `width` by `height` leaves:
/// enough that the root's side, 2 to the level, covers the longer of the
/// two; none for a tree without leaves, whose root is all it has.
fn levels(width: u32, height: u32) -> u32 {
    if width == 0 || height == 0 {
        return 0;
    }
    width
        .next_power_of_two()
        .ilog2()
        .max(height.next_power_of_two().ilog2())
}

/// The nodes of a tree over `width` by `height` leaves with `level`
/// levels below its root: at level `k`, those of `ceil(width / 2^k)` by
/// `ceil(height / 2^k)`; the root alone for a tree without leaves.
fn node_count(width: u32, height: u32, level: u32) -> u64 {
    (0..=level)
        .map(|k| u64::from(width.div_ceil(1 << k)) * u64::from(height.div_ceil(1 << k)))
        .sum::<u64>()
        .max(1)
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Exhausted, HeldVec, Limits, Resource, Stop};

    use super::{TagNode, TagTree, levels};
    use crate::Error;
    use crate::reader::CodestreamReader;

    /// A budget of no limit.
    fn unlimited() -> Budget {
        Budget::new(Limits::UNLIMITED)
    }

    /// The nodes with leaves under them of a tree of `level` over `width`
    /// by `height` leaves, by T.800 B.10.2's definition, quarter by
    /// quarter from the root down.
    fn defined(width: u32, height: u32, level: u32) -> u64 {
        if width == 0 || height == 0 {
            return 0;
        }
        if level == 0 {
            return 1;
        }
        let split = 1 << (level - 1);
        let (left, top) = (split.min(width), split.min(height));
        1 + defined(left, top, level - 1)
            + defined(width - left, top, level - 1)
            + defined(left, height - top, level - 1)
            + defined(width - left, height - top, level - 1)
    }

    /// Verifies: REQ-PDF-19. Technique: partition. Oracle: specification.
    /// (T.800 B.10.2: from the root down, each node not yet known codes a 0
    /// for each step its value rises above its parent's and a 1 where it
    /// stops; leaves 1 and 3 under a root of 1 are 0 1 1, then 0 0 1.)
    #[test]
    fn a_tag_tree_decodes_each_leaf_from_its_parents_value() {
        let budget = unlimited();
        let mut nodes = HeldVec::new(&budget);
        let tree = TagTree::new(2, 1, &mut nodes, &budget).expect("the tree is built");
        let mut reader = CodestreamReader::new(&[0b0110_0100]);
        assert_eq!(tree.read(0, 0, &mut reader, u32::MAX, &mut nodes), Some(1));
        assert_eq!(tree.read(1, 0, &mut reader, u32::MAX, &mut nodes), Some(3));
        // A value read only to a limit stops there.
        let mut nodes = HeldVec::new(&budget);
        let tree = TagTree::new(1, 1, &mut nodes, &budget).expect("the tree is built");
        let mut reader = CodestreamReader::new(&[0x00]);
        assert_eq!(tree.read(0, 0, &mut reader, 2, &mut nodes), Some(2));
        let mut reader = CodestreamReader::new(&[]);
        let mut nodes = HeldVec::new(&budget);
        let tree = TagTree::new(1, 1, &mut nodes, &budget).expect("the tree is built");
        assert_eq!(tree.read(0, 0, &mut reader, 5, &mut nodes), None);
    }

    /// Verifies: REQ-PDF-18, REQ-PDF-19. Technique: exhaustive (every
    /// grid of leaves up to 33 by 33, empty ones among them). Oracle:
    /// specification (T.800 B.10.2's quarters, counted by their recursive
    /// definition) and invariant (the build makes exactly the nodes with
    /// leaves under them, each linked from its parent's slot, an empty
    /// quarter's slot left unlinked; and spends them, a node as a sample,
    /// before it makes one: a unit per 1,024, one at least).
    /// Escape: ESC-112.
    #[test]
    fn a_tree_makes_and_pays_for_exactly_the_nodes_with_leaves() {
        for width in 0..=33 {
            for height in 0..=33 {
                let budget = unlimited();
                let mut nodes = HeldVec::new(&budget);
                let tree = TagTree::new(width, height, &mut nodes, &budget).expect("unlimited");
                let count = defined(width, height, levels(width, height)).max(1);
                assert_eq!(nodes.len() as u64, count, "{width} by {height}");
                assert_eq!(
                    budget.drawn(Resource::Work),
                    (count / 1_024).max(1),
                    "{width} by {height}"
                );
                let root = nodes.get(tree.root).expect("the root");
                assert_eq!((root.width, root.height), (width, height));
                for (index, node) in nodes.iter().enumerate() {
                    if index != tree.root {
                        assert!(node.width > 0 && node.height > 0, "{width} by {height}");
                    }
                    if node.level == 0 {
                        assert_eq!(node.children, [usize::MAX; 4]);
                        continue;
                    }
                    let (left, top) = (node.left_width(), node.top_height());
                    let sizes = [
                        (left, top),
                        (node.width - left, top),
                        (left, node.height - top),
                        (node.width - left, node.height - top),
                    ];
                    for (child, size) in node.children.into_iter().zip(sizes) {
                        match nodes.get(child) {
                            Some(child) => assert_eq!(
                                (child.width, child.height, child.level),
                                (size.0, size.1, node.level - 1)
                            ),
                            None => assert!(size.0 == 0 || size.1 == 0, "{width} by {height}"),
                        }
                    }
                }
            }
        }
    }

    /// Verifies: REQ-PDF-18. Technique: boundary (attack-r30's precinct of
    /// 1 by 4,097 code-blocks, 13 levels deep, and a budget of a unit less
    /// than its nodes' work). Oracle: specification (its 8,205 nodes, 4,097
    /// leaves and the 4,108 above them, cost 8 units; at 7 the budget
    /// refuses the tree before a node of it is made).
    /// Escape: ESC-112.
    #[test]
    fn a_tall_narrow_tree_is_paid_for_before_it_is_made() {
        let budget = unlimited();
        let mut nodes: HeldVec<TagNode> = HeldVec::new(&budget);
        let tree = TagTree::new(1, 4_097, &mut nodes, &budget).expect("unlimited");
        assert_eq!(nodes.len(), 8_205);
        assert_eq!(nodes.get(tree.root).map(|root| root.level), Some(13));
        assert_eq!(budget.drawn(Resource::Work), 8);
        // Each leaf is found from the root: leaf 4,096, below the rest,
        // reads a one at each of the 14 nodes on its path (after 0xFF a
        // byte's first bit is stuffed, T.800 B.10.1).
        let ones = [0xFF, 0x7F, 0xFF, 0x7F];
        let mut reader = CodestreamReader::new(&ones);
        assert_eq!(tree.read(0, 4_096, &mut reader, 1, &mut nodes), Some(0));

        let budget = Budget::new(Limits {
            bytes: u64::MAX,
            work: 7,
        });
        let mut nodes: HeldVec<TagNode> = HeldVec::new(&budget);
        assert!(matches!(
            TagTree::new(1, 4_097, &mut nodes, &budget),
            Err(Error::Stopped(Stop::Exhausted(Exhausted {
                resource: Resource::Work,
                ..
            })))
        ));
        assert!(nodes.is_empty());
    }
}
