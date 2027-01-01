// SPDX-License-Identifier: Apache-2.0

//! What a flush hands the retained tree: one change at a time, each naming
//! the node it is about and tagged with the phase it invalidates
//! (frameworks §7 rule 9).

use std::fmt;

use crate::element::{KindId, PropertyId, PropertyValue};
use crate::signal::Identity;

/// What a change invalidates in the node it reaches: the retained tree's
/// three dirty bits (drawing §4). A changed colour is drawn again, a changed
/// text is laid out again, a changed list of children is built again.
///
/// ```
/// use atomos_view::Phase;
///
/// // Each phase includes the ones before it.
/// assert!(Phase::Paint < Phase::Layout && Phase::Layout < Phase::Structure);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Phase {
    /// The node is drawn again; its size and place stay.
    Paint,
    /// The node is measured and placed again, and drawn again.
    Layout,
    /// The node, or which children it has and in which order, is new.
    Structure,
}

impl Phase {
    /// The word the phase is written with in a record.
    ///
    /// ```
    /// use atomos_view::Phase;
    ///
    /// assert_eq!(Phase::Layout.word(), "layout");
    /// ```
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Paint => "paint",
            Self::Layout => "layout",
            Self::Structure => "structure",
        }
    }
}

/// A retained node of the view, as the runtime names it in its changes for
/// as long as the node exists: the node's identity, which another crate's
/// node -- a layout's, a scene's -- is not.
///
/// Its index is dense, so that the retained tree keeps its nodes in a
/// vector; the index of a removed node is given again later, with another
/// generation, so that a name kept past its node's removal names no node.
/// A name holds its runtime's identity too: another runtime's name names
/// none of this runtime's nodes.
///
/// ```
/// use atomos_view::{Change, Kind, NodeElement, Runtime, StateContext};
///
/// struct Label;
/// impl Kind for Label {
///     const WORD: &'static str = "label";
/// }
///
/// fn label(_: &mut StateContext<'_, ()>) -> NodeElement {
///     NodeElement::new(Label)
/// }
///
/// let mut runtime = Runtime::new(|_| ());
/// let shown = runtime.mount((), label)?;
/// let [Change::Create { node, .. }, Change::Root { .. }] = shown.changes.as_slice() else {
///     panic!("a node is made, then made the root");
/// };
/// assert_eq!((node.index(), node.generation()), (0, 0));
/// assert_eq!(node.to_string(), "node 0.0");
/// # Ok::<(), atomos_view::Error>(())
/// ```
///
/// It holds its runtime's identity, as a handler does, so it is
/// cloned, not copied.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ViewNodeId {
    store: Identity,
    index: usize,
    generation: u32,
}

impl ViewNodeId {
    /// The node of `index` in its `generation`, among the nodes of the
    /// runtime whose identity is `store`.
    pub(crate) fn new(store: Identity, index: usize, generation: u32) -> Self {
        Self {
            store,
            index,
            generation,
        }
    }

    /// The identity of the runtime that named the node.
    pub(crate) fn store(&self) -> &Identity {
        &self.store
    }

    /// The node's place in a dense table, shared over time with the nodes
    /// removed before it.
    ///
    /// ```
    /// use atomos_view::{Change, Kind, NodeElement, Runtime, StateContext};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// fn nested(_: &mut StateContext<'_, ()>) -> NodeElement {
    ///     NodeElement::new(Label).child(NodeElement::new(Label))
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| ());
    /// let shown = runtime.mount((), nested)?;
    /// let nodes: Vec<usize> = shown
    ///     .changes
    ///     .iter()
    ///     .filter_map(|change| match change {
    ///         Change::Create { node, .. } => Some(node.index()),
    ///         _ => None,
    ///     })
    ///     .collect();
    /// assert_eq!(nodes, [0, 1]);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[must_use]
    pub fn index(&self) -> usize {
        self.index
    }

    /// How many nodes held the index before this one.
    ///
    /// ```
    /// use atomos_view::{Change, Kind, NodeElement, Runtime, StateContext};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    /// struct Button;
    /// impl Kind for Button {
    ///     const WORD: &'static str = "button";
    /// }
    ///
    /// fn label(_: &mut StateContext<'_, ()>) -> NodeElement {
    ///     NodeElement::new(Label)
    /// }
    ///
    /// fn button(_: &mut StateContext<'_, ()>) -> NodeElement {
    ///     NodeElement::new(Button)
    /// }
    ///
    /// /// The index and generation of the node a flush made.
    /// fn made(changes: &[Change]) -> Option<(usize, u32)> {
    ///     changes.iter().find_map(|change| match change {
    ///         Change::Create { node, .. } => Some((node.index(), node.generation())),
    ///         _ => None,
    ///     })
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| ());
    /// runtime.mount((), label)?;
    /// // Another view at the root: the label's node goes, and its index is
    /// // named again in a new generation.
    /// assert_eq!(made(&runtime.mount((), button)?.changes), Some((0, 1)));
    /// assert_eq!(made(&runtime.mount((), label)?.changes), Some((0, 2)));
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[must_use]
    pub fn generation(&self) -> u32 {
        self.generation
    }
}

impl fmt::Debug for ViewNodeId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ViewNodeId")
            .field("index", &self.index)
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for ViewNodeId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "node {}.{}", self.index, self.generation)
    }
}

/// One change of the retained tree, applied in the order a flush lists
/// them: the list as a whole turns the tree that showed the old elements
/// into the one that shows the new.
///
/// ```
/// use atomos_view::{Change, Kind, NodeElement, Phase, Property, Runtime, StateContext};
///
/// struct Label;
/// impl Kind for Label {
///     const WORD: &'static str = "label";
/// }
/// struct Text;
/// impl Property for Text {
///     type Value = &'static str;
///     const WORD: &'static str = "text";
///     const PHASE: Phase = Phase::Layout;
/// }
///
/// fn seven(_: &mut StateContext<'_, ()>) -> NodeElement {
///     NodeElement::new(Label).set(Text, "Seven")
/// }
///
/// let mut runtime = Runtime::new(|_| ());
/// let shown = runtime.mount((), seven)?;
/// assert!(matches!(
///     shown.changes.as_slice(),
///     [Change::Create { .. }, Change::Set { .. }, Change::Root { .. }]
/// ));
/// # Ok::<(), atomos_view::Error>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// A node of `kind` is made, without properties and outside the tree;
    /// its properties and children follow, and then its place.
    Create {
        /// The new node.
        node: ViewNodeId,
        /// What the node is.
        kind: KindId,
    },
    /// A property of a node takes a value.
    Set {
        /// The node.
        node: ViewNodeId,
        /// The property, which names the phase it invalidates.
        property: PropertyId,
        /// Its new value.
        value: PropertyValue,
    },
    /// A property of a node is set no longer, and takes its kind's default.
    Unset {
        /// The node.
        node: ViewNodeId,
        /// The property.
        property: PropertyId,
    },
    /// A node just made is put among `parent`'s children, before the child
    /// `before`, or last where there is none.
    Insert {
        /// The node whose child it becomes.
        parent: ViewNodeId,
        /// The node just made.
        node: ViewNodeId,
        /// The child it is put in front of.
        before: Option<ViewNodeId>,
    },
    /// A child of `parent` is moved, kept whole with its subtree, in front
    /// of the child `before`, or last where there is none.
    Move {
        /// The node whose child it is.
        parent: ViewNodeId,
        /// The child moved.
        node: ViewNodeId,
        /// The child it is put in front of.
        before: Option<ViewNodeId>,
    },
    /// A node leaves the tree with every node below it; none of their names
    /// is used again in this generation.
    Remove {
        /// The node removed, the top of what goes.
        node: ViewNodeId,
    },
    /// The tree's root is `node` from now on.
    Root {
        /// The new root.
        node: ViewNodeId,
    },
}

impl Change {
    /// The phase the change invalidates: a property's own phase for a value
    /// set or unset, the structure for everything else.
    ///
    /// ```
    /// use atomos_view::{Change, Kind, NodeElement, Phase, Property, Runtime, StateContext};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    /// struct Text;
    /// impl Property for Text {
    ///     type Value = &'static str;
    ///     const WORD: &'static str = "text";
    ///     const PHASE: Phase = Phase::Layout;
    /// }
    ///
    /// fn seven(_: &mut StateContext<'_, ()>) -> NodeElement {
    ///     NodeElement::new(Label).set(Text, "Seven")
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| ());
    /// let shown = runtime.mount((), seven)?;
    /// let phases: Vec<Phase> = shown.changes.iter().map(Change::phase).collect();
    /// assert_eq!(phases, [Phase::Structure, Phase::Layout, Phase::Structure]);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[must_use]
    pub fn phase(&self) -> Phase {
        match self {
            Self::Set { property, .. } | Self::Unset { property, .. } => property.phase(),
            Self::Create { .. }
            | Self::Insert { .. }
            | Self::Move { .. }
            | Self::Remove { .. }
            | Self::Root { .. } => Phase::Structure,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Change, Phase, ViewNodeId};
    use crate::element::{Kind, KindId, Property, PropertyId, PropertyValue};
    use crate::signal::Identity;

    struct Swatch;

    impl Kind for Swatch {
        const WORD: &'static str = "swatch";
    }

    struct Colour;

    impl Property for Colour {
        type Value = i64;
        const WORD: &'static str = "colour";
        const PHASE: Phase = Phase::Paint;
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_value_set_or_unset_invalidates_its_property_s_phase_and_the_rest_the_structure() {
        let node = ViewNodeId::new(Identity::new(), 3, 1);
        let colour = PropertyId::of::<Colour>();
        let set = Change::Set {
            node: node.clone(),
            property: colour,
            value: PropertyValue::Integer(1),
        };
        let unset = Change::Unset {
            node: node.clone(),
            property: colour,
        };
        assert_eq!((set.phase(), unset.phase()), (Phase::Paint, Phase::Paint));
        let structural = [
            Change::Create {
                node: node.clone(),
                kind: KindId::of::<Swatch>(),
            },
            Change::Insert {
                parent: node.clone(),
                node: node.clone(),
                before: None,
            },
            Change::Move {
                parent: node.clone(),
                node: node.clone(),
                before: Some(node.clone()),
            },
            Change::Remove { node: node.clone() },
            Change::Root { node },
        ];
        assert!(
            structural
                .iter()
                .all(|change| change.phase() == Phase::Structure)
        );
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_node_is_said_by_its_index_and_generation() {
        let identity = Identity::new();
        let node = ViewNodeId::new(identity.clone(), 7, 2);
        assert_eq!(
            (node.store(), node.index(), node.generation()),
            (&identity, 7, 2)
        );
        assert_eq!(node.to_string(), "node 7.2");
        assert_eq!(
            format!("{node:?}"),
            "ViewNodeId { index: 7, generation: 2, .. }"
        );
        let words = [Phase::Paint, Phase::Layout, Phase::Structure].map(Phase::word);
        assert_eq!(words, ["paint", "layout", "structure"]);
    }
}
