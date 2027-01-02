// SPDX-License-Identifier: Apache-2.0

//! What the layout tests share: content that wraps as a paragraph does,
//! nodes made in one line, and a placement read as its rectangle.

#![allow(
    dead_code,
    reason = "each test target uses the helpers it needs, and Rust compiles this module into each"
)]

use atomos_layout::{
    Baseline, Container, Content, Error, Extent, Fixed, Height, Item, NodeId, Rectangle, Size, Tree,
};

/// A paragraph of words of fixed widths, one space between them, set in
/// lines of a fixed height that break between words: a stand-in for
/// atomos-text's paragraph, height for width as it is, its first baseline
/// four fifths down its first line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Words {
    /// Each word's width.
    pub(crate) widths: Vec<i32>,
    /// The width of a space.
    pub(crate) space: i32,
    /// The height of a line.
    pub(crate) line: i32,
}

impl Words {
    /// `count` words, each `width` wide, a space of 4 and lines 20 high.
    pub(crate) fn of(count: usize, width: i32) -> Self {
        Self {
            widths: vec![width; count],
            space: 4,
            line: 20,
        }
    }

    /// The lines the paragraph takes at `width`, each word on the line it
    /// fits on, a word wider than the width alone on its line.
    pub(crate) fn lines(&self, width: i32) -> i32 {
        let mut lines = 0;
        let mut used: Option<i32> = None;
        for &word in &self.widths {
            used = match used {
                Some(used) if used + self.space + word <= width => Some(used + self.space + word),
                _ => {
                    lines += 1;
                    Some(word)
                }
            };
        }
        lines.max(1)
    }
}

impl Content for Words {
    fn width(&self) -> Extent {
        let longest = self.widths.iter().copied().max().unwrap_or(0);
        let spaces =
            self.space * i32::try_from(self.widths.len().saturating_sub(1)).unwrap_or(i32::MAX);
        Extent::new(longest, self.widths.iter().sum::<i32>() + spaces)
    }

    fn height(&self, width: i32) -> Height {
        let height = self.lines(width) * self.line;
        let baseline = self.line * 4 / 5;
        Height::new(Extent::exactly(height)).with_baseline(Baseline {
            minimum: baseline,
            natural: baseline,
        })
    }
}

/// Content whose least and natural width differ, and whose height does
/// not depend on its width: a label that ellipsizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Elastic {
    /// Its least and natural width.
    pub(crate) width: Extent,
    /// Its least and natural height.
    pub(crate) height: Extent,
}

impl Content for Elastic {
    fn width(&self) -> Extent {
        self.width
    }

    fn height(&self, _width: i32) -> Height {
        Height::new(self.height)
    }
}

/// A fixed leaf `width` by `height`, told `item`.
pub(crate) fn fixed(tree: &mut Tree, width: i32, height: i32, item: Item) -> NodeId {
    tree.leaf(
        Fixed {
            size: Size::new(width, height),
        },
        item,
    )
}

/// A leaf whose width may lie between `minimum` and `natural`, `height`
/// high, told `item`.
pub(crate) fn elastic(
    tree: &mut Tree,
    minimum: i32,
    natural: i32,
    height: i32,
    item: Item,
) -> NodeId {
    tree.leaf(
        Elastic {
            width: Extent::new(minimum, natural),
            height: Extent::exactly(height),
        },
        item,
    )
}

/// A container told the default item.
pub(crate) fn container(
    tree: &mut Tree,
    container: Container,
    children: &[NodeId],
) -> Result<NodeId, Error> {
    tree.container(container, Item::default(), children)
}

/// The rectangle the last layout gave `node`, in its parent.
pub(crate) fn rectangle(tree: &Tree, node: NodeId) -> Result<Rectangle, Error> {
    Ok(tree.placement(node)?.map_or_else(
        || panic!("{node:?} was not placed by the last layout"),
        |placement| placement.rectangle,
    ))
}

/// A rectangle at `x`, `y`, `width` by `height`.
pub(crate) fn at(x: i32, y: i32, width: i32, height: i32) -> Rectangle {
    Rectangle {
        x,
        y,
        width,
        height,
    }
}
