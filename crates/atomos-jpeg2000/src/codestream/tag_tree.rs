// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `j2c::tag_tree` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the nodes held of the budget and the reading without
// indexing are atomos's own.

//! Tag trees (T.800 B.10.2): the code-block inclusion and the zero
//! bit-planes of a precinct's code-blocks, each node the least value of
//! the four below it, coded from the root down.

use atomos_budget::Budget;

use crate::Error;
use crate::held::Held;
use crate::reader::BitReader;

/// A tag tree over `width` by `height` leaves, its nodes in a list.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TagTree {
    root: usize,
}

impl TagTree {
    /// A tree of `width` by `height` leaves, its nodes pushed to `nodes`.
    pub(crate) fn new(
        width: u32,
        height: u32,
        nodes: &mut Held<TagNode>,
        budget: &Budget,
    ) -> Result<Self, Error> {
        let level = width
            .next_power_of_two()
            .ilog2()
            .max(height.next_power_of_two().ilog2());
        let node = TagNode::build(width, height, level, nodes, budget)?;
        let root = nodes.len();
        nodes.push(budget, node)?;
        Ok(Self { root })
    }

    /// The value of leaf (`x`, `y`), read as far as it is below
    /// `maximum`: the value once known, or `maximum` where it is at least
    /// that. None where the bits run out.
    pub(crate) fn read(
        self,
        x: u32,
        y: u32,
        reader: &mut BitReader<'_>,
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
    fn left_width(&self) -> u32 {
        (1 << (self.level - 1)).min(self.width)
    }

    fn top_height(&self) -> u32 {
        (1 << (self.level - 1)).min(self.height)
    }

    /// A node of `level` over `width` by `height` leaves, its children
    /// pushed to `nodes` first.
    fn build(
        width: u32,
        height: u32,
        level: u32,
        nodes: &mut Held<Self>,
        budget: &Budget,
    ) -> Result<Self, Error> {
        let mut node = Self {
            width,
            height,
            level,
            value: 0,
            known: false,
            children: [usize::MAX; 4],
        };
        if level == 0 {
            return Ok(node);
        }
        let left = node.left_width();
        let top = node.top_height();
        let sizes = [
            (left, top),
            (width - left, top),
            (left, height - top),
            (width - left, height - top),
        ];
        for ((child_width, child_height), entry) in sizes.into_iter().zip(&mut node.children) {
            let child = Self::build(child_width, child_height, level - 1, nodes, budget)?;
            if child_width > 0 && child_height > 0 {
                *entry = nodes.len();
                nodes.push(budget, child)?;
            }
        }
        Ok(node)
    }
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Limits};

    use super::TagTree;
    use crate::held::Held;
    use crate::reader::BitReader;

    /// Verifies: REQ-PDF-19. Technique: partition. Oracle: specification.
    /// (T.800 B.10.2: from the root down, each node not yet known codes a 0
    /// for each step its value rises above its parent's and a 1 where it
    /// stops; leaves 1 and 3 under a root of 1 are 0 1 1, then 0 0 1.)
    #[test]
    fn a_tag_tree_decodes_each_leaf_from_its_parents_value() {
        let budget = Budget::new(Limits::UNLIMITED);
        let mut nodes = Held::new(&budget);
        let tree = TagTree::new(2, 1, &mut nodes, &budget).expect("the tree is built");
        let mut reader = BitReader::new(&[0b0110_0100]);
        assert_eq!(tree.read(0, 0, &mut reader, u32::MAX, &mut nodes), Some(1));
        assert_eq!(tree.read(1, 0, &mut reader, u32::MAX, &mut nodes), Some(3));
        // A value read only to a limit stops there.
        let mut nodes = Held::new(&budget);
        let tree = TagTree::new(1, 1, &mut nodes, &budget).expect("the tree is built");
        let mut reader = BitReader::new(&[0x00]);
        assert_eq!(tree.read(0, 0, &mut reader, 2, &mut nodes), Some(2));
        let mut reader = BitReader::new(&[]);
        let mut nodes = Held::new(&budget);
        let tree = TagTree::new(1, 1, &mut nodes, &budget).expect("the tree is built");
        assert_eq!(tree.read(0, 0, &mut reader, 5, &mut nodes), None);
    }
}
