// SPDX-License-Identifier: Apache-2.0

//! Where the tree is read from: the nodes an app already keeps.

use crate::Semantics;

/// A node of the tree the semantics are read from: a handle to the
/// runtime's retained node -- a reference, or the tree and an index -- and
/// so copied freely.
///
/// No second tree is kept. The runtime's nodes hold what each element is
/// made of, and a query or a golden asks each node for its [`Semantics`]
/// through this trait when a test or the inspector asks, so that a running
/// app computes and updates nothing for it: a node makes its semantics
/// then, from its element and what the runtime knows of it at that moment
/// -- the focus, a state its ancestors give it. A node only of layout has
/// none: its children stand in its place. What a person cannot see -- a
/// page of a stack not shown, a popover closed -- is no child, so a query
/// does not find it, as a person cannot. Where an element is on the screen
/// is the layout's to say, not this tree's.
pub trait Source: Copy {
    /// What a person sees of the node at this moment; none for a node
    /// only of layout.
    fn semantics(&self) -> Option<Semantics>;

    /// The node's children a person can see, in reading order: the order a
    /// person reads them in, which in a right-to-left layout is the order
    /// of the text, not the order they are drawn in from the left.
    fn children(&self) -> impl Iterator<Item = Self>;
}
