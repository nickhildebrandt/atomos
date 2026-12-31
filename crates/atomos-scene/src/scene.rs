// SPDX-License-Identifier: Apache-2.0

//! A scene as fragments: what each node draws, held by the node, with the
//! fragments of its children drawn by reference, so that a node whose
//! paint changed is drawn again alone (drawing §4 rule 3) and a renderer
//! passes over a fragment whose bounds miss its damage, children and all.
//!
//! The references form a tree by construction. A fragment is refused that
//! would draw a node a second time, make a node its own ancestor, draw the
//! root, or draw a node that has no fragment; a node another fragment
//! draws is not removed. So every node is drawn once at most, and drawing
//! a scene takes as long as its items, never more.
//!
//! The scene says what changed, so that nobody compares it: each insertion
//! and removal is recorded against the open frame, which keeps each changed
//! node's fragment as the frame began. A fragment inserted equal to the one
//! it replaces, or to the frame's first, changes nothing, so the frame's
//! changes are exactly the nodes whose fragments differ between its start
//! and now; their cost is the edits', never the scene's.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use atomos_display_scale::Scale;

use crate::{Area, Fault, Item, Node, Reference};

/// How deep items nest at most: the groups around an item and the
/// fragments it is drawn through, counted from the fragment drawn first.
/// A reference counts as a group around its fragment's items, so a node's
/// fragment lies one deeper than the reference that draws it, whether it
/// draws anything or not. GTK's deepest windows nest about forty widgets,
/// each a fragment with a group or two of its own. The fuzz target's corpus
/// holds a scene at the bound through groups and one through fragments,
/// which its replay reads on the fuzz workspace's fixed stack.
pub const MOST_DEPTH: u32 = 256;

/// How many fragments a scene holds at most: a node each, and a window has
/// thousands where its lists are virtualised, as every list is.
pub const MOST_FRAGMENTS: usize = 1 << 17;

/// How many items a scene's fragments hold at most, groups and references
/// counted, a run's masks not.
pub const MOST_ITEMS: usize = 1 << 20;

/// How many masks a scene's runs hold at most: a 3840 by 2160 screen of
/// eight-pixel glyphs on sixteen-pixel lines holds about 65,000, and a
/// scene with its margins for scrolling about three times that.
pub const MOST_MASKS: usize = 1 << 20;

/// What one node draws: its items, and the area they draw within.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Fragment {
    bounds: Area,
    items: Vec<Item>,
    /// The nodes it draws, in the order it draws them, each with the depth
    /// of its reference within the fragment.
    children: Vec<(Node, u32)>,
    /// The keys of its layers.
    layers: Vec<u32>,
    /// Its items, groups and references among them.
    count: usize,
    /// Its masks.
    masks: usize,
    /// The depth of its deepest item, its children's fragments not
    /// counted.
    height: u32,
}

impl Fragment {
    /// The fragment of `items`, which draw within `bounds`: both in the
    /// node's own coordinates, which the reference that draws the fragment
    /// places ([`Reference`]). The fragment draws nothing past its bounds,
    /// the fragments of its children included: a renderer cuts what
    /// reaches past them, and passes over a fragment whose bounds miss
    /// what it draws of a window, children and all. The scene cannot hold
    /// the bounds to the items, as a mask's extent is the atlas's.
    ///
    /// # Errors
    ///
    /// [`Fault::TooDeep`] where an item lies deeper than [`MOST_DEPTH`],
    /// [`Fault::TooManyItems`] or [`Fault::TooManyMasks`] past their
    /// bounds, [`Fault::DrawnTwice`] where a node is drawn twice and
    /// [`Fault::LayerTwice`] where two layers have one key.
    pub fn new(bounds: Area, items: Vec<Item>) -> Result<Self, Fault> {
        let mut fragment = Self {
            bounds,
            items: Vec::new(),
            children: Vec::new(),
            layers: Vec::new(),
            count: 0,
            masks: 0,
            height: 0,
        };
        fragment.survey(&items, 0, &mut Seen::default())?;
        fragment.items = items;
        Ok(fragment)
    }

    /// Counts `items`, which lie at `depth`, and what they hold; `seen`
    /// finds a node or a layer met before in logarithmic time, so that a
    /// fragment of many references costs no more than its length.
    fn survey(&mut self, items: &[Item], depth: u32, seen: &mut Seen) -> Result<(), Fault> {
        if !items.is_empty() && depth > MOST_DEPTH {
            return Err(Fault::TooDeep);
        }
        for item in items {
            self.count += 1;
            if self.count > MOST_ITEMS {
                return Err(Fault::TooManyItems);
            }
            self.height = self.height.max(depth);
            let inner = match item {
                Item::Masks(run) => {
                    self.masks += run.masks.len();
                    if self.masks > MOST_MASKS {
                        return Err(Fault::TooManyMasks);
                    }
                    continue;
                }
                Item::Node(Reference { node, .. }) => {
                    if !seen.nodes.insert(*node) {
                        return Err(Fault::DrawnTwice(*node));
                    }
                    self.children.push((*node, depth));
                    continue;
                }
                Item::Layer(layer) => {
                    if !seen.layers.insert(layer.key) {
                        return Err(Fault::LayerTwice(layer.key));
                    }
                    self.layers.push(layer.key);
                    &layer.items
                }
                Item::Clip(clip) => &clip.items,
                Item::Transform(transform) => &transform.items,
                Item::Opacity(opacity) => &opacity.items,
                Item::Rectangle(_)
                | Item::RoundedRectangle(_)
                | Item::Border(_)
                | Item::Shadow(_)
                | Item::Texture(_) => continue,
            };
            self.survey(inner, depth + 1, seen)?;
        }
        Ok(())
    }

    /// The area it draws within, in its node's own coordinates.
    #[must_use]
    pub const fn bounds(&self) -> Area {
        self.bounds
    }

    /// Its items, in painter's order.
    #[must_use]
    pub fn items(&self) -> &[Item] {
        &self.items
    }

    /// The nodes whose fragments it draws, in the order it draws them.
    pub fn children(&self) -> impl Iterator<Item = Node> {
        self.children.iter().map(|&(node, _)| node)
    }

    /// The depth of its deepest item, its children's fragments counted
    /// at `height` each.
    fn height(&self, height: impl Fn(Node) -> u32) -> u32 {
        self.children
            .iter()
            .map(|&(child, depth)| depth + 1 + height(child))
            .fold(self.height, u32::max)
    }
}

/// The nodes and the layer keys a fragment's survey has met.
#[derive(Debug, Default)]
struct Seen {
    nodes: BTreeSet<Node>,
    layers: BTreeSet<u32>,
}

/// What a scene holds, counted: what a renderer sizes its buffers by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Totals {
    /// Its fragments.
    pub fragments: usize,
    /// Its items, groups and references among them.
    pub items: usize,
    /// Its masks.
    pub masks: usize,
    /// The depth of its deepest item, or of the deepest fragment's place
    /// where that fragment is empty ([`MOST_DEPTH`] says how it is counted).
    pub depth: u32,
}

/// A fragment as the scene holds it: with its revision, the frame it took
/// its content in.
#[derive(Debug, Clone)]
struct Held {
    fragment: Fragment,
    revision: u64,
}

/// One node whose fragment the open frame changed: what it drew as the
/// frame began, and what it draws now. The two differ: a fragment put back
/// as it was is no change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Change<'scene> {
    /// The node.
    pub node: Node,
    /// Its fragment as the frame began; none where it had none.
    pub before: Option<&'scene Fragment>,
    /// Its fragment now; none where it has none.
    pub after: Option<&'scene Fragment>,
}

/// A window's drawing: its fragments, each a node's, at the window's
/// scale, drawn from the root's, and what its open frame changed.
///
/// Two scenes are equal where they draw the same -- their scale, root and
/// fragments; their frames and revisions, the history of how they came to
/// draw it, are not compared.
#[derive(Debug, Clone)]
pub struct Scene {
    scale: Scale,
    root: Node,
    fragments: BTreeMap<Node, Held>,
    /// The node whose fragment draws each node another draws.
    parents: BTreeMap<Node, Node>,
    /// The height of each node's fragment, its children's counted.
    heights: BTreeMap<Node, u32>,
    /// The node whose fragment holds each layer.
    layers: BTreeMap<u32, Node>,
    /// Its items.
    count: usize,
    /// Its masks.
    masks: usize,
    /// The open frame: its number, counted from nought.
    frame: u64,
    /// Each node whose fragment the open frame changed, with its fragment
    /// as the frame began, if it had one.
    changed: BTreeMap<Node, Option<Held>>,
}

impl PartialEq for Scene {
    fn eq(&self, other: &Self) -> bool {
        self.scale == other.scale
            && self.root == other.root
            && self.fragments.len() == other.fragments.len()
            && self.fragments().eq(other.fragments())
    }
}

impl Eq for Scene {}

impl Scene {
    /// An empty scene drawn from `root`'s fragment, at `scale`: until the
    /// root has a fragment, it draws nothing.
    #[must_use]
    pub const fn new(scale: Scale, root: Node) -> Self {
        Self {
            scale,
            root,
            fragments: BTreeMap::new(),
            parents: BTreeMap::new(),
            heights: BTreeMap::new(),
            layers: BTreeMap::new(),
            count: 0,
            masks: 0,
            frame: 0,
            changed: BTreeMap::new(),
        }
    }

    /// The scale its device pixels are at.
    #[must_use]
    pub const fn scale(&self) -> Scale {
        self.scale
    }

    /// The node it is drawn from.
    #[must_use]
    pub const fn root(&self) -> Node {
        self.root
    }

    /// `node`'s fragment, if it has one.
    #[must_use]
    pub fn fragment(&self, node: Node) -> Option<&Fragment> {
        self.fragments.get(&node).map(|held| &held.fragment)
    }

    /// Every node's fragment, by the node's number.
    pub fn fragments(&self) -> impl Iterator<Item = (Node, &Fragment)> {
        self.fragments
            .iter()
            .map(|(&node, held)| (node, &held.fragment))
    }

    /// The node whose fragment draws `node`, if one does.
    #[must_use]
    pub fn parent(&self, node: Node) -> Option<Node> {
        self.parents.get(&node).copied()
    }

    /// The open frame's number: nought in a new scene, one more at each
    /// [`Scene::next_frame`]. A consumer that drew the frame before this
    /// one reads [`Scene::changes`] for what it has not drawn; one that
    /// drew an older frame has missed a frame's changes and draws whole.
    #[must_use]
    pub const fn frame(&self) -> u64 {
        self.frame
    }

    /// `node`'s revision, if it has a fragment: the frame its fragment
    /// took its content in, so that what a consumer makes of a fragment --
    /// its pieces, its instances -- is kept by node and revision, and
    /// never by comparing the fragment.
    #[must_use]
    pub fn revision(&self, node: Node) -> Option<u64> {
        self.fragments.get(&node).map(|held| held.revision)
    }

    /// The open frame's changes, by the node's number: each node whose
    /// fragment differs from what it was as the frame began -- drawn
    /// anew, given a fragment or removed --, and no other.
    pub fn changes(&self) -> impl Iterator<Item = Change<'_>> {
        self.changed.iter().map(|(&node, before)| Change {
            node,
            before: before.as_ref().map(|held| &held.fragment),
            after: self.fragment(node),
        })
    }

    /// Closes the open frame, once it is drawn, and opens the next: its
    /// changes are forgotten, and every fragment's revision stays.
    pub fn next_frame(&mut self) {
        self.changed.clear();
        self.frame += 1;
    }

    /// What it holds, counted.
    #[must_use]
    pub fn totals(&self) -> Totals {
        Totals {
            fragments: self.fragments.len(),
            items: self.count,
            masks: self.masks,
            depth: self.heights.values().copied().max().unwrap_or(0),
        }
    }

    /// `fragment` as what `node` draws, in place of what it drew: the one
    /// way a node's drawing changes, and a change of the open frame unless
    /// the fragment is equal to what it replaces; equal to what the node
    /// drew as the frame began, it takes the frame's change of the node
    /// back. A child the old fragment drew and the new one does not is
    /// then drawn by none until another fragment draws it or it is
    /// removed.
    ///
    /// # Errors
    ///
    /// The scene stays as it was where the fragment draws the root
    /// ([`Fault::RootDrawn`]), draws `node` or one of the nodes that draw
    /// it ([`Fault::Cycle`]), draws a node without a fragment
    /// ([`Fault::NoFragment`]) or one another fragment draws
    /// ([`Fault::DrawnTwice`]), holds a layer's key another fragment holds
    /// ([`Fault::LayerTwice`]), or would take the scene past one of its
    /// bounds ([`Fault::TooManyFragments`], [`Fault::TooManyItems`],
    /// [`Fault::TooManyMasks`], [`Fault::TooDeep`]).
    pub fn insert(&mut self, node: Node, fragment: Fragment) -> Result<(), Fault> {
        for child in fragment.children() {
            if child == self.root {
                return Err(Fault::RootDrawn);
            }
            if child == node || self.ancestors(node).any(|ancestor| ancestor == child) {
                return Err(Fault::Cycle(child));
            }
            if !self.fragments.contains_key(&child) {
                return Err(Fault::NoFragment(child));
            }
            if self
                .parents
                .get(&child)
                .is_some_and(|&parent| parent != node)
            {
                return Err(Fault::DrawnTwice(child));
            }
        }
        if let Some(&key) = fragment
            .layers
            .iter()
            .find(|&key| self.layers.get(key).is_some_and(|&holder| holder != node))
        {
            return Err(Fault::LayerTwice(key));
        }
        let old = self.fragments.get(&node).map(|held| &held.fragment);
        if old.is_none() && self.fragments.len() >= MOST_FRAGMENTS {
            return Err(Fault::TooManyFragments);
        }
        let count = self.count - old.map_or(0, |old| old.count) + fragment.count;
        if count > MOST_ITEMS {
            return Err(Fault::TooManyItems);
        }
        let masks = self.masks - old.map_or(0, |old| old.masks) + fragment.masks;
        if masks > MOST_MASKS {
            return Err(Fault::TooManyMasks);
        }
        let heights = self.heights_through(node, &fragment)?;
        if let Some(old) = old {
            for child in old.children() {
                self.parents.remove(&child);
            }
            for key in &old.layers {
                self.layers.remove(key);
            }
        }
        for child in fragment.children() {
            self.parents.insert(child, node);
        }
        for &key in &fragment.layers {
            self.layers.insert(key, node);
        }
        self.heights.extend(heights);
        self.count = count;
        self.masks = masks;
        let old = self.fragments.remove(&node);
        let held = match self.changed.entry(node) {
            // Changed before in this frame: the fragment in between is no
            // part of the frame's change, the one it began with is.
            Entry::Occupied(first) => {
                let put_back = first
                    .get()
                    .as_ref()
                    .is_some_and(|before| before.fragment == fragment);
                if put_back { first.remove() } else { None }
            }
            Entry::Vacant(first) => match old {
                Some(old) if old.fragment == fragment => Some(old),
                old => {
                    first.insert(old);
                    None
                }
            },
        };
        let held = held.unwrap_or(Held {
            fragment,
            revision: self.frame,
        });
        self.fragments.insert(node, held);
        Ok(())
    }

    /// The heights that change where `node` draws `fragment`: its own and
    /// those of the nodes that draw it, up to the first that keeps its
    /// height.
    fn heights_through(&self, node: Node, fragment: &Fragment) -> Result<Vec<(Node, u32)>, Fault> {
        // Every node drawn and every node that draws has a fragment and a
        // height: `insert` refuses a reference to a node without one, and
        // `remove` a node another draws.
        let mut current = (node, fragment.height(|child| self.heights[&child]));
        let mut changed = vec![current];
        for parent in self.ancestors(node) {
            if current.1 > MOST_DEPTH {
                break;
            }
            let drawn = self.fragments[&parent].fragment.height(|child| {
                if child == current.0 {
                    current.1
                } else {
                    self.heights[&child]
                }
            });
            if self.heights[&parent] == drawn {
                break;
            }
            current = (parent, drawn);
            changed.push(current);
        }
        if current.1 > MOST_DEPTH {
            return Err(Fault::TooDeep);
        }
        Ok(changed)
    }

    /// The nodes that draw `node`, nearest first.
    fn ancestors(&self, node: Node) -> impl Iterator<Item = Node> {
        std::iter::successors(self.parents.get(&node).copied(), |parent| {
            self.parents.get(parent).copied()
        })
    }

    /// `node`'s fragment taken out of the scene, a change of the open
    /// frame -- or, where the frame gave the node its fragment, that change
    /// taken back; whether it had one. The nodes it drew are then drawn by
    /// none until another fragment draws them or they are removed.
    ///
    /// # Errors
    ///
    /// [`Fault::StillDrawn`], the scene as it was, where another fragment
    /// draws `node`: that fragment is replaced first.
    pub fn remove(&mut self, node: Node) -> Result<bool, Fault> {
        if self.parents.contains_key(&node) {
            return Err(Fault::StillDrawn(node));
        }
        let Some(old) = self.fragments.remove(&node) else {
            return Ok(false);
        };
        for child in old.fragment.children() {
            self.parents.remove(&child);
        }
        for key in &old.fragment.layers {
            self.layers.remove(key);
        }
        self.heights.remove(&node);
        self.count -= old.fragment.count;
        self.masks -= old.fragment.masks;
        match self.changed.entry(node) {
            // Given its fragment in this frame: the frame changes nothing
            // of it.
            Entry::Occupied(first) if first.get().is_none() => {
                first.remove();
            }
            Entry::Occupied(_) => {}
            Entry::Vacant(first) => {
                first.insert(Some(old));
            }
        }
        Ok(true)
    }

    /// The fragments in the order the serial form writes them: each
    /// node's children before it, in the order it draws them, from the
    /// root; then each node no fragment draws, the root aside, by its
    /// number, in the same way.
    pub(crate) fn order(&self) -> Vec<(Node, &Fragment)> {
        let mut order = Vec::with_capacity(self.fragments.len());
        if let Some(root) = self.fragment(self.root) {
            self.after_children(self.root, root, &mut order);
        }
        for (node, fragment) in self.fragments() {
            if node != self.root && !self.parents.contains_key(&node) {
                self.after_children(node, fragment, &mut order);
            }
        }
        order
    }

    /// `node`'s children, each after its own, and then `node` with its
    /// `fragment`, onto `order`. Every node a fragment draws has one.
    fn after_children<'scene>(
        &'scene self,
        node: Node,
        fragment: &'scene Fragment,
        order: &mut Vec<(Node, &'scene Fragment)>,
    ) {
        for child in fragment.children() {
            self.after_children(child, &self.fragments[&child].fragment, order);
        }
        order.push((node, fragment));
    }
}
