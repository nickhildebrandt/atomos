// SPDX-License-Identifier: Apache-2.0

//! A retained tree as the library's nodes keep one, applying a flush's
//! changes in order and refusing a change that does not fit the tree --
//! a node made twice, put in two places, or named after its removal -- so
//! that a test holds the change list to what it must do and to its form.

use std::collections::BTreeMap;

use atomos_lookup::Lookup;
use atomos_view::{Change, PropertyValue, ViewNodeId};

/// A node of the tree.
#[derive(Debug)]
struct Held {
    kind: &'static str,
    properties: BTreeMap<&'static str, PropertyValue>,
    children: Vec<ViewNodeId>,
    parent: Option<ViewNodeId>,
}

/// What the tree shows, without the names of its nodes: two trees that
/// show the same are equal however their nodes are named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Picture {
    /// The node's kind.
    pub(crate) kind: &'static str,
    /// Its properties, by their words.
    pub(crate) properties: Vec<(&'static str, PropertyValue)>,
    /// Its children, in order.
    pub(crate) children: Vec<Picture>,
}

/// The retained tree: its nodes looked up by their names, which hold
/// their runtime by its address and so have no order to be walked in.
#[derive(Default)]
pub(crate) struct Mirror {
    nodes: Lookup<ViewNodeId, Held>,
    root: Option<ViewNodeId>,
}

impl Mirror {
    /// Applies `changes` in order.
    ///
    /// # Panics
    ///
    /// Where a change does not fit the tree as the changes before it left
    /// it.
    pub(crate) fn apply(&mut self, changes: &[Change]) {
        for change in changes {
            self.change(change);
        }
    }

    /// Applies one change.
    fn change(&mut self, change: &Change) {
        match change {
            Change::Create { node, kind } => {
                let held = Held {
                    kind: kind.word(),
                    properties: BTreeMap::new(),
                    children: Vec::new(),
                    parent: None,
                };
                assert!(
                    self.nodes.insert(node.clone(), held).is_none(),
                    "{node} is made once"
                );
            }
            Change::Set {
                node,
                property,
                value,
            } => {
                self.held(node)
                    .properties
                    .insert(property.word(), value.clone());
            }
            Change::Unset { node, property } => {
                assert!(
                    self.held(node).properties.remove(property.word()).is_some(),
                    "{node} had {} set",
                    property.word()
                );
            }
            Change::Insert {
                parent,
                node,
                before,
            } => {
                assert!(
                    self.held(node).parent.is_none() && self.root.as_ref() != Some(node),
                    "{node} is inserted while in no place"
                );
                self.place(parent, node, before.as_ref());
            }
            Change::Move {
                parent,
                node,
                before,
            } => {
                assert_eq!(
                    self.held(node).parent.as_ref(),
                    Some(parent),
                    "{node} is moved among its own siblings"
                );
                self.held(parent).children.retain(|child| child != node);
                self.place(parent, node, before.as_ref());
            }
            Change::Remove { node } => {
                match self.held(node).parent.clone() {
                    Some(parent) => self.held(&parent).children.retain(|child| child != node),
                    None => assert_ne!(
                        self.root.as_ref(),
                        Some(node),
                        "the root is replaced before it is removed"
                    ),
                }
                self.drop_subtree(node);
            }
            Change::Root { node } => {
                assert!(
                    self.held(node).parent.is_none(),
                    "the root is a child of nothing"
                );
                self.root = Some(node.clone());
            }
        }
    }

    /// Puts `node` among `parent`'s children before `before`.
    fn place(&mut self, parent: &ViewNodeId, node: &ViewNodeId, before: Option<&ViewNodeId>) {
        let children = &self.held(parent).children;
        let at = before.map_or(children.len(), |before| {
            children
                .iter()
                .position(|child| child == before)
                .unwrap_or_else(|| panic!("{before} is a child of {parent}"))
        });
        self.held(parent).children.insert(at, node.clone());
        self.held(node).parent = Some(parent.clone());
    }

    /// Drops `node` and every node below it.
    fn drop_subtree(&mut self, node: &ViewNodeId) {
        let held = self
            .nodes
            .remove(node)
            .unwrap_or_else(|| panic!("{node} is in the tree"));
        for child in &held.children {
            self.drop_subtree(child);
        }
    }

    /// The node `node`, to read.
    fn node(&self, node: &ViewNodeId) -> &Held {
        self.nodes
            .get(node)
            .unwrap_or_else(|| panic!("{node} is in the tree"))
    }

    /// The node `node`.
    fn held(&mut self, node: &ViewNodeId) -> &mut Held {
        self.nodes
            .get_mut(node)
            .unwrap_or_else(|| panic!("{node} is in the tree"))
    }

    /// What the tree shows from its root.
    pub(crate) fn picture(&self) -> Option<Picture> {
        self.root.as_ref().map(|root| self.picture_of(root))
    }

    /// What the tree shows from `node`.
    pub(crate) fn picture_of(&self, node: &ViewNodeId) -> Picture {
        let held = self.node(node);
        Picture {
            kind: held.kind,
            properties: held
                .properties
                .iter()
                .map(|(word, value)| (*word, value.clone()))
                .collect(),
            children: held
                .children
                .iter()
                .map(|child| self.picture_of(child))
                .collect(),
        }
    }

    /// The root's node.
    pub(crate) fn root(&self) -> Option<ViewNodeId> {
        self.root.clone()
    }

    /// The children of `node`, in order.
    pub(crate) fn children(&self, node: &ViewNodeId) -> Vec<ViewNodeId> {
        self.node(node).children.clone()
    }

    /// How many nodes the tree holds, every one below the root.
    pub(crate) fn len(&self) -> usize {
        let held = self.nodes.len();
        let reached = self.root.as_ref().map_or(0, |root| self.reached(root));
        assert_eq!(held, reached, "every node held is below the root");
        held
    }

    /// How many nodes are at `node` and below it.
    fn reached(&self, node: &ViewNodeId) -> usize {
        1 + self
            .node(node)
            .children
            .iter()
            .map(|child| self.reached(child))
            .sum::<usize>()
    }
}

/// A picture of `kind` with `properties` and `children`, for a test's
/// expectation.
pub(crate) fn picture(
    kind: &'static str,
    properties: &[(&'static str, PropertyValue)],
    children: Vec<Picture>,
) -> Picture {
    Picture {
        kind,
        properties: properties.to_vec(),
        children,
    }
}
