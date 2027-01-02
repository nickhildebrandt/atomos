// SPDX-License-Identifier: Apache-2.0

//! Layout: constraints down, sizes up, in one pass (decision 0393, the
//! user interface library's `atomos-layout`).
//!
//! A [`Tree`] holds leaves, whose [`Content`] says how wide it can be and
//! how tall it is for a width, and containers, which lay out their
//! children: a [`Stack`], a box ([`Linear`]), a box with weights
//! ([`Flex`]), a [`Grid`], an overlay, a [`Clamp`], lines that [`Wrap`]
//! and the node at which a [`Breakpoint`] is chosen. A pass
//! ([`Tree::layout`]) gives each node [`Constraints`] -- the least and the
//! greatest width and height it may take -- and each node answers with the
//! size within them nearest to its natural one; its parent then sets its
//! position. Each node is laid out once a pass: a parent lays a child out
//! through a handle that laying it out consumes, so a second layout of a
//! child does not compile. What a parent needs to know before it shares its
//! room -- each child's least and natural width, its heights for a width
//! and its first baseline -- it asks as often as it needs, and the tree
//! caches the answers in each node, as it keeps each node's last layout
//! for a pass on the same terms.
//!
//! The rules are GTK's and libadwaita's where the desktop's apps use them
//! today (GTK 4.18, libadwaita 1.7): how a box shares its line, how a grid
//! sizes spanned columns, how a clamp narrows, how a flow box wraps, how
//! children are set on a baseline, so that a ported view keeps its look;
//! each module says where it departs. Nothing in the interface says left
//! or right: an edge is a line's start or end, which a node's
//! [`Direction`] -- its own, or its parent's -- puts on the right in a
//! right-to-left language, so that a layout read right to left is the
//! left-to-right layout mirrored. A subtree that keeps its direction
//! whatever the language's -- a calculator's keypad -- says so
//! ([`Tree::set_direction`]).
//!
//! The tree is edited in place as a view changes: a node's children are
//! set anew in time linear in them, and a node removed -- an element taken
//! out, a row scrolled away -- is freed with its subtree, its id refused
//! from then on ([`Error::Removed`]) and never taken by a later node.
//!
//! ```
//! use atomos_layout::{
//!     Alignment, Constraints, Container, Direction, Error, Expand, Fixed, Item, Linear,
//!     Rectangle, Size, Tree,
//! };
//!
//! let mut tree = Tree::new();
//! let icon = tree.leaf(Fixed { size: Size::new(16, 16) }, Item::default());
//! let title = tree.leaf(
//!     Fixed { size: Size::new(80, 20) },
//!     Item {
//!         expand: Expand { horizontal: Some(true), vertical: None },
//!         ..Item::default()
//!     },
//! );
//! let menu = tree.leaf(
//!     Fixed { size: Size::new(16, 16) },
//!     Item { vertical: Alignment::Centre, ..Item::default() },
//! );
//! let header = tree.container(
//!     Container::Box(Linear { spacing: 6, ..Linear::default() }),
//!     Item::default(),
//!     &[icon, title, menu],
//! )?;
//!
//! tree.layout(header, Constraints::exactly(Size::new(360, 24)), Direction::LeftToRight)?;
//! let place = |tree: &Tree, node| -> Result<Option<Rectangle>, Error> {
//!     Ok(tree.placement(node)?.map(|placement| placement.rectangle))
//! };
//! assert_eq!(place(&tree, title)?, Some(Rectangle { x: 22, y: 0, width: 316, height: 24 }));
//! assert_eq!(place(&tree, menu)?, Some(Rectangle { x: 344, y: 4, width: 16, height: 16 }));
//!
//! // Read right to left, the same header is its mirror image.
//! tree.layout(header, Constraints::exactly(Size::new(360, 24)), Direction::RightToLeft)?;
//! assert_eq!(place(&tree, menu)?, Some(Rectangle { x: 0, y: 4, width: 16, height: 16 }));
//!
//! // The title taken out: the menu moves up to it.
//! tree.remove(title)?;
//! tree.layout(header, Constraints::exactly(Size::new(360, 24)), Direction::LeftToRight)?;
//! assert_eq!(place(&tree, menu)?, Some(Rectangle { x: 22, y: 4, width: 16, height: 16 }));
//! assert_eq!(tree.placement(title), Err(Error::Removed { node: title }));
//! # Ok::<(), Error>(())
//! ```

#![forbid(unsafe_code)]

mod breakpoint;
mod clamp;
mod container;
mod content;
mod distribution;
mod geometry;
mod grid;
mod linear;
mod measure;
mod pass;
mod stack;
mod tree;
mod wrap;

pub use breakpoint::{Adaptive, Breakpoint, MINIMUM_SIZE};
pub use container::{Cell, Clamp, Container, Expand, Flex, Grid, Item, Linear, Stack, Wrap};
pub use content::{Baseline, Content, Extent, Fixed, Height};
pub use geometry::{Alignment, Axis, Bounds, Constraints, Direction, Insets, Rectangle, Size};
pub use tree::{Error, NodeId, Placement, Statistics, Tree};
