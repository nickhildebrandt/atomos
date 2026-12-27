// SPDX-License-Identifier: Apache-2.0

//! A tree of nodes as an app's runtime keeps one, for the tests to read the
//! semantics from.

use atomos_semantics::{Semantics, Source};

/// A node of a tree: an element, or a node only of layout.
#[derive(Debug)]
pub(crate) struct Node {
    /// What a person sees of it; none for a node only of layout.
    pub(crate) semantics: Option<Semantics>,
    /// Its children, in reading order.
    pub(crate) children: Vec<Node>,
}

impl Source for &Node {
    fn semantics(&self) -> Option<Semantics> {
        self.semantics.clone()
    }

    fn children(&self) -> impl Iterator<Item = Self> {
        self.children.iter()
    }
}

/// An element with `children`.
pub(crate) fn element(semantics: Semantics, children: Vec<Node>) -> Node {
    Node {
        semantics: Some(semantics),
        children,
    }
}

/// An element without children.
pub(crate) fn leaf(semantics: Semantics) -> Node {
    element(semantics, Vec::new())
}

/// A node only of layout, with `children`.
pub(crate) fn layout(children: Vec<Node>) -> Node {
    Node {
        semantics: None,
        children,
    }
}
