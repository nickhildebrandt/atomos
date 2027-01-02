// SPDX-License-Identifier: Apache-2.0

//! The tree edited as a view edits it: nodes made, their children set anew
//! and nodes removed with their subtrees, in long random sequences held to
//! a plain model of the same edits. The tree keeps as many nodes as the
//! model, each with the model's parent and children; a removed node's id is
//! refused from then on and names no node made later; and a layout of the
//! edited tree, its caches kept across the edits, is the layout a tree
//! built fresh in the model's shape makes.

mod common;

use atomos_layout::{
    Constraints, Container, Direction, Error, Fixed, Item, Linear, NodeId, Placement, Size, Tree,
};
use proptest::prelude::*;
use proptest::sample::Index;

/// One edit, its nodes chosen among those the model keeps.
#[derive(Debug, Clone)]
enum Edit {
    /// A leaf of a size.
    Leaf(i32, i32),
    /// A row or a column of some of the nodes, each taken from its parent.
    Container(bool, Vec<Index>),
    /// A node's children set to some of the nodes.
    Children(Index, Vec<Index>),
    /// A node removed with its subtree.
    Remove(Index),
    /// A removed node named again.
    Stale(Index),
}

fn edit() -> impl Strategy<Value = Edit> {
    let some = || proptest::collection::vec(any::<Index>(), 0..5);
    prop_oneof![
        3 => (1..40_i32, 1..40_i32).prop_map(|(width, height)| Edit::Leaf(width, height)),
        2 => (any::<bool>(), some()).prop_map(|(row, children)| Edit::Container(row, children)),
        2 => (any::<Index>(), some()).prop_map(|(node, children)| Edit::Children(node, children)),
        2 => any::<Index>().prop_map(Edit::Remove),
        1 => any::<Index>().prop_map(Edit::Stale),
    ]
}

/// What a node is, in the model.
#[derive(Debug, Clone, Copy)]
enum Made {
    /// A leaf of this size.
    Leaf(Size),
    /// A row, or a column.
    Container(bool),
}

impl Made {
    /// The container a node of this kind is.
    fn container(self) -> Container {
        let axis = if matches!(self, Self::Container(false)) {
            atomos_layout::Axis::Vertical
        } else {
            atomos_layout::Axis::Horizontal
        };
        Container::Box(Linear {
            axis: atomos_layout::Adaptive::new(axis),
            spacing: 3,
            homogeneous: false,
        })
    }
}

/// A node of the model: what it is, its parent and its children.
#[derive(Debug, Clone)]
struct Node {
    made: Made,
    id: NodeId,
    parent: Option<usize>,
    children: Vec<usize>,
}

/// The plain model: every node ever made, by the order it was made, none
/// where it was removed, and the ones that stand, in a list to choose from.
#[derive(Debug, Default)]
struct Model {
    nodes: Vec<Option<Node>>,
    standing: Vec<usize>,
    place: Vec<Option<usize>>,
    removed: Vec<NodeId>,
}

impl Model {
    fn node(&self, at: usize) -> &Node {
        self.nodes[at]
            .as_ref()
            .expect("a standing node of the model")
    }

    fn node_mut(&mut self, at: usize) -> &mut Node {
        self.nodes[at]
            .as_mut()
            .expect("a standing node of the model")
    }

    fn chosen(&self, index: Index) -> Option<usize> {
        (!self.standing.is_empty()).then(|| self.standing[index.index(self.standing.len())])
    }

    fn add(&mut self, made: Made, id: NodeId) -> usize {
        let at = self.nodes.len();
        self.nodes.push(Some(Node {
            made,
            id,
            parent: None,
            children: Vec::new(),
        }));
        self.place.push(Some(self.standing.len()));
        self.standing.push(at);
        at
    }

    /// Whether `candidate` is `node` or a node above it.
    fn at_or_above(&self, candidate: usize, node: usize) -> bool {
        let mut current = Some(node);
        while let Some(at) = current {
            if at == candidate {
                return true;
            }
            current = self.node(at).parent;
        }
        false
    }

    /// The children of `node` set to `children`, as the tree says it sets
    /// them: no node above it or itself, none twice.
    fn set_children(&mut self, node: usize, children: &[usize]) {
        for child in std::mem::take(&mut self.node_mut(node).children) {
            self.node_mut(child).parent = None;
        }
        let mut taken: Vec<usize> = Vec::new();
        for &child in children {
            if self.at_or_above(child, node) || taken.contains(&child) {
                continue;
            }
            if let Some(parent) = self.node(child).parent {
                self.node_mut(parent).children.retain(|&it| it != child);
            }
            self.node_mut(child).parent = Some(node);
            taken.push(child);
        }
        self.node_mut(node).children = taken;
    }

    /// `node` and its subtree removed.
    fn remove(&mut self, node: usize) {
        if let Some(parent) = self.node(node).parent {
            self.node_mut(parent).children.retain(|&it| it != node);
        }
        let mut going = vec![node];
        while let Some(at) = going.pop() {
            let gone = self.nodes[at].take().expect("a standing node of the model");
            going.extend(gone.children);
            self.removed.push(gone.id);
            let place = self.place[at].take().expect("a standing node's place");
            self.standing.swap_remove(place);
            if let Some(&moved) = self.standing.get(place) {
                self.place[moved] = Some(place);
            }
        }
    }

    /// The tree's ids of `nodes`.
    fn ids(&self, nodes: &[usize]) -> Vec<NodeId> {
        nodes.iter().map(|&at| self.node(at).id).collect()
    }
}

/// Applies `edit` to `tree` and to `model` alike.
fn apply(tree: &mut Tree, model: &mut Model, edit: &Edit) -> Result<(), TestCaseError> {
    match edit {
        Edit::Leaf(width, height) => {
            let size = Size::new(*width, *height);
            let id = tree.leaf(Fixed { size }, Item::default());
            model.add(Made::Leaf(size), id);
        }
        Edit::Container(row, picks) => {
            let children: Vec<usize> = picks
                .iter()
                .filter_map(|pick| model.chosen(*pick))
                .collect();
            let made = Made::Container(*row);
            let id = tree.container(made.container(), Item::default(), &model.ids(&children))?;
            let at = model.add(made, id);
            model.set_children(at, &children);
        }
        Edit::Children(node, picks) => {
            let Some(node) = model.chosen(*node) else {
                return Ok(());
            };
            let children: Vec<usize> = picks
                .iter()
                .filter_map(|pick| model.chosen(*pick))
                .collect();
            tree.set_children(model.node(node).id, &model.ids(&children))?;
            model.set_children(node, &children);
        }
        Edit::Remove(node) => {
            if let Some(node) = model.chosen(*node) {
                tree.remove(model.node(node).id)?;
                model.remove(node);
            }
        }
        Edit::Stale(pick) => {
            if let Some(&node) = model.removed.get(pick.index(model.removed.len().max(1))) {
                let refused = Some(Error::Removed { node });
                prop_assert!(!tree.contains(node));
                prop_assert_eq!(tree.children(node).err(), refused);
                prop_assert_eq!(tree.parent(node).err(), refused);
                prop_assert_eq!(tree.placement(node).err(), refused);
                prop_assert_eq!(tree.remove(node).err(), refused);
                prop_assert_eq!(tree.set_item(node, Item::default()).err(), refused);
                let fine = tree.leaf(
                    Fixed {
                        size: Size::new(1, 1),
                    },
                    Item::default(),
                );
                prop_assert_eq!(tree.set_children(fine, &[node]).err(), refused);
                prop_assert_eq!(tree.children(fine)?, &[][..]);
                prop_assert_ne!(fine, node);
                tree.remove(fine)?;
            }
        }
    }
    Ok(())
}

/// Holds every node of `tree` to the model: its parent and its children.
fn agrees(tree: &Tree, model: &Model) -> Result<(), TestCaseError> {
    prop_assert_eq!(tree.len(), model.standing.len());
    for &at in &model.standing {
        let node = model.node(at);
        prop_assert!(tree.contains(node.id));
        let children = model.ids(&node.children);
        prop_assert_eq!(tree.children(node.id)?, children.as_slice());
        prop_assert_eq!(
            tree.parent(node.id)?,
            node.parent.map(|parent| model.node(parent).id)
        );
    }
    Ok(())
}

/// The model's roots, in the order they were made.
fn roots(model: &Model) -> Vec<usize> {
    let mut roots: Vec<usize> = model
        .standing
        .iter()
        .copied()
        .filter(|&at| model.node(at).parent.is_none())
        .collect();
    roots.sort_unstable();
    roots
}

/// A tree built fresh in the model's shape, and the fresh id of each node
/// the model keeps, by the model's order.
fn fresh(model: &Model) -> Result<(Tree, Vec<Option<NodeId>>), Error> {
    fn build(
        tree: &mut Tree,
        model: &Model,
        at: usize,
        ids: &mut Vec<Option<NodeId>>,
    ) -> Result<NodeId, Error> {
        let node = model.node(at);
        let children = node
            .children
            .iter()
            .map(|&child| build(tree, model, child, ids))
            .collect::<Result<Vec<_>, _>>()?;
        // A leaf given children keeps them, unplaced, as the edited one.
        let id = match node.made {
            Made::Leaf(size) => {
                let id = tree.leaf(Fixed { size }, Item::default());
                tree.set_children(id, &children)?;
                id
            }
            Made::Container(_) => {
                tree.container(node.made.container(), Item::default(), &children)?
            }
        };
        ids[at] = Some(id);
        Ok(id)
    }
    let mut tree = Tree::new();
    let mut ids = vec![None; model.nodes.len()];
    for root in roots(model) {
        build(&mut tree, model, root, &mut ids)?;
    }
    Ok((tree, ids))
}

/// Lays out every root of the model in `tree`, whose ids of the model's
/// nodes `ids` gives, and gives each node's placement, by the model's
/// order.
fn laid(
    tree: &mut Tree,
    model: &Model,
    ids: &dyn Fn(usize) -> NodeId,
) -> Result<Vec<(usize, Option<Placement>)>, Error> {
    for root in roots(model) {
        tree.layout(
            ids(root),
            Constraints::up_to(Size::new(400, 300)),
            Direction::LeftToRight,
        )?;
    }
    let mut standing = model.standing.clone();
    standing.sort_unstable();
    standing
        .into_iter()
        .map(|at| -> Result<_, Error> { Ok((at, tree.placement(ids(at))?)) })
        .collect()
}

proptest! {
    // Each case is ten thousand edits long, held to the model after each:
    // sixteen cases reach a hundred and sixty thousand edits.
    #![proptest_config(atomos_testkit::properties::with_cases(16))]

    #[test]
    fn ten_thousand_edits_keep_the_model_s_nodes_and_a_layout_a_fresh_tree_makes(
        edits in proptest::collection::vec(edit(), 10_000),
    ) {
        let mut tree = Tree::new();
        let mut model = Model::default();
        for (step, edit) in edits.iter().enumerate() {
            apply(&mut tree, &mut model, edit)?;
            prop_assert_eq!(tree.len(), model.standing.len());
            prop_assert_eq!(tree.is_empty(), model.standing.is_empty());
            if step % 1000 == 999 {
                agrees(&tree, &model)?;
                // Laid out between the edits, so that the edited tree
                // keeps measures and layouts the next edits must forget.
                laid(&mut tree, &model, &|at| model.node(at).id)?;
            }
        }
        agrees(&tree, &model)?;
        let edited = laid(&mut tree, &model, &|at| model.node(at).id)?;
        let (mut built, ids) = fresh(&model)?;
        let fresh = laid(&mut built, &model, &|at| ids[at].expect("built fresh"))?;
        prop_assert_eq!(edited, fresh);
    }
}

#[test]
fn a_removed_node_is_refused_and_its_place_named_again_by_another_id() -> Result<(), Error> {
    let mut tree = Tree::new();
    let leaf = common::fixed(&mut tree, 4, 4, Item::default());
    let inner = common::container(&mut tree, Container::Overlay, &[leaf])?;
    let outer = common::container(&mut tree, Container::Overlay, &[inner])?;
    assert_eq!(tree.len(), 3);
    tree.remove(inner)?;
    assert_eq!((tree.len(), tree.children(outer)?), (1, &[][..]));
    for gone in [inner, leaf] {
        let refused = Err(Error::Removed { node: gone });
        assert_eq!(tree.set_container(gone, Container::Overlay), refused);
        assert_eq!(
            tree.set_content(
                gone,
                Fixed {
                    size: Size::new(1, 1)
                }
            ),
            refused
        );
        assert_eq!(tree.set_direction(gone, None), refused);
        assert_eq!(tree.bounds(gone).map(drop), refused);
        assert_eq!(tree.width(gone).map(drop), refused);
        assert_eq!(tree.height(gone, 4).map(drop), refused);
        assert_eq!(
            tree.layout(gone, Constraints::width(4), Direction::LeftToRight)
                .map(drop),
            refused
        );
        assert_eq!(
            tree.container(Container::Overlay, Item::default(), &[outer, gone])
                .map(drop),
            refused
        );
    }
    // The refused container was never made: the tree holds what it held.
    assert_eq!((tree.len(), tree.parent(outer)?), (1, None));
    let again = common::fixed(&mut tree, 4, 4, Item::default());
    let other = common::fixed(&mut tree, 4, 4, Item::default());
    assert!(![again, other].contains(&inner) && ![again, other].contains(&leaf));
    assert!(tree.contains(again) && !tree.contains(inner));
    let said = Error::Removed { node: inner }.to_string();
    assert!(
        said.starts_with(&format!(
            "the layout node {inner} was removed from its tree, and its id names no node any more:"
        )),
        "{said}"
    );
    Ok(())
}
