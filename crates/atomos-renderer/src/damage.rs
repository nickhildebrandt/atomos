// SPDX-License-Identifier: Apache-2.0

//! What changed between two frames of a target, as rectangles of the
//! target: the bounds, before and after, of every fragment that changed,
//! moved, came or went, and of every texture drawn whose pixels changed.
//! A fragment held equal to its last is passed over, so that one changed
//! label damages one label (drawing §4).
//!
//! The rectangles are few: two that meet become their union, and past
//! [`MOST_RECTANGLES`] the pair whose union adds the fewest pixels is
//! joined, since every rectangle is a pass of the plan's draws under its
//! own scissor.

use std::collections::BTreeMap;

use atomos_scene::{ClipShape, Fragment, Item, Node, Scene, TextureHandle};

use crate::bounds::{Bounds, rectangle};
use crate::instance::Placement;
use crate::plan::Textures;

/// How many rectangles of damage a frame is drawn in at most.
pub(crate) const MOST_RECTANGLES: usize = 4;

/// What a frame drew of one node.
#[derive(Debug, Clone, PartialEq)]
struct Drawn {
    /// Its fragment.
    fragment: Fragment,
    /// Where it lay on the target, cut by the clips around it.
    bounds: Bounds,
}

/// What the last frame drawn into the target held.
#[derive(Debug, Default)]
pub(crate) struct Damage {
    /// The target's size, where a frame was drawn into it.
    size: Option<(u32, u32)>,
    /// Every node it drew.
    nodes: BTreeMap<Node, Drawn>,
    /// Every texture it drew: its identity and revision.
    textures: BTreeMap<TextureHandle, (u64, u64)>,
}

/// One frame's survey: what each node covers, and where each texture is.
#[derive(Debug, Default)]
struct Survey {
    nodes: BTreeMap<Node, Bounds>,
    textures: Vec<(TextureHandle, Bounds)>,
}

impl Damage {
    /// Forgets the last frame: the next is drawn whole.
    pub(crate) fn forget(&mut self) {
        self.size = None;
        self.nodes.clear();
        self.textures.clear();
    }

    /// The rectangles of a target `width` by `height` that `scene` changes
    /// against the last frame drawn into it, and that frame forgotten for
    /// this one: the whole target where there was none, or it was of
    /// another size.
    pub(crate) fn changed(
        &mut self,
        scene: &Scene,
        textures: &Textures,
        (width, height): (u32, u32),
    ) -> Vec<Bounds> {
        let whole = Bounds::whole(width, height);
        let mut survey = Survey::default();
        surveyed(scene, scene.root(), Placement::IDENTITY, whole, &mut survey);
        let mut damaged = Vec::new();
        if self.size == Some((width, height)) {
            for (node, bounds) in &survey.nodes {
                let fragment = scene.fragment(*node);
                match (self.nodes.get(node), fragment) {
                    (Some(last), Some(fragment))
                        if last.bounds == *bounds && last.fragment == *fragment => {}
                    (last, _) => {
                        damaged.push(*bounds);
                        damaged.extend(last.map(|last| last.bounds));
                    }
                }
            }
            for (node, last) in &self.nodes {
                if !survey.nodes.contains_key(node) {
                    damaged.push(last.bounds);
                }
            }
            for (handle, bounds) in &survey.textures {
                let now = textures
                    .get(handle)
                    .map(|texture| (texture.identity(), texture.revision()));
                if now.is_none() || self.textures.get(handle).copied() != now {
                    damaged.push(*bounds);
                }
            }
        } else {
            damaged.push(whole);
        }
        self.size = Some((width, height));
        self.nodes.retain(|node, _| survey.nodes.contains_key(node));
        // Every node surveyed has a fragment: the survey went through it.
        let surveyed = survey
            .nodes
            .into_iter()
            .filter_map(|(node, bounds)| Some((node, bounds, scene.fragment(node)?)));
        for (node, bounds, fragment) in surveyed {
            match self.nodes.get_mut(&node) {
                Some(last) if last.fragment == *fragment => last.bounds = bounds,
                _ => {
                    self.nodes.insert(
                        node,
                        Drawn {
                            fragment: fragment.clone(),
                            bounds,
                        },
                    );
                }
            }
        }
        self.textures = survey
            .textures
            .iter()
            .filter_map(|(handle, _)| {
                let texture = textures.get(handle)?;
                Some((*handle, (texture.identity(), texture.revision())))
            })
            .collect();
        joined(damaged.into_iter().map(|bounds| bounds.intersection(whole)))
    }
}

/// `node`'s fragment and every fragment it draws, surveyed where `placement`
/// places them and `scissor` lets them through.
fn surveyed(scene: &Scene, node: Node, placement: Placement, scissor: Bounds, survey: &mut Survey) {
    let Some(fragment) = scene.fragment(node) else {
        return;
    };
    let bounds = Bounds::of(placement, rectangle(fragment.bounds()), 0.0).intersection(scissor);
    survey.nodes.insert(node, bounds);
    surveyed_items(scene, fragment.items(), placement, bounds, survey);
}

/// `items` surveyed.
fn surveyed_items(
    scene: &Scene,
    items: &[Item],
    placement: Placement,
    scissor: Bounds,
    survey: &mut Survey,
) {
    for item in items {
        match item {
            Item::Node(reference) => {
                let placed = placement.then(crate::plan::reference(*reference));
                surveyed(scene, reference.node, placed, scissor, survey);
            }
            Item::Texture(texture) => {
                let bounds = Bounds::of(placement, rectangle(texture.area), 0.0);
                survey
                    .textures
                    .push((texture.handle, bounds.intersection(scissor)));
            }
            Item::Clip(clip) => {
                let area = match clip.shape {
                    ClipShape::Rectangle(area) => area,
                    ClipShape::RoundedRectangle(outline) => outline.area(),
                };
                let reach = Bounds::of(placement, rectangle(area), 0.0).intersection(scissor);
                surveyed_items(scene, &clip.items, placement, reach, survey);
            }
            Item::Layer(layer) => {
                let reach = Bounds::of(placement, rectangle(layer.area), 0.0).intersection(scissor);
                surveyed_items(scene, &layer.items, placement, reach, survey);
            }
            Item::Transform(transform) => {
                let affine = transform.affine;
                let inner = placement.then(crate::plan::placement(affine));
                surveyed_items(scene, &transform.items, inner, scissor, survey);
            }
            Item::Opacity(opacity) => {
                surveyed_items(scene, &opacity.items, placement, scissor, survey);
            }
            Item::Rectangle(_)
            | Item::RoundedRectangle(_)
            | Item::Border(_)
            | Item::Shadow(_)
            | Item::Masks(_) => {}
        }
    }
}

/// `rectangles`, those that hold a pixel, joined where two meet, and past
/// [`MOST_RECTANGLES`] where their union adds the fewest pixels.
pub(crate) fn joined(rectangles: impl IntoIterator<Item = Bounds>) -> Vec<Bounds> {
    let mut joined: Vec<Bounds> = Vec::new();
    for rectangle in rectangles.into_iter().filter(|bounds| !bounds.is_empty()) {
        joined_in(&mut joined, rectangle);
    }
    while joined.len() > MOST_RECTANGLES {
        let mut best = (0, 1, u64::MAX);
        for first in 0..joined.len() {
            for second in first + 1..joined.len() {
                let added = joined[first].union(joined[second]).area()
                    - joined[first].area()
                    - joined[second].area();
                if added < best.2 {
                    best = (first, second, added);
                }
            }
        }
        // The later first, so that the earlier keeps its place.
        let second = joined.swap_remove(best.1);
        let first = joined.swap_remove(best.0);
        joined_in(&mut joined, first.union(second));
    }
    joined
}

/// `rectangle` joined into `joined` with every rectangle it meets, and
/// every one its union then meets.
fn joined_in(joined: &mut Vec<Bounds>, mut rectangle: Bounds) {
    while let Some(index) = joined.iter().position(|other| other.meets(rectangle)) {
        rectangle = rectangle.union(joined.swap_remove(index));
    }
    joined.push(rectangle);
}

#[cfg(test)]
mod tests {
    use super::{Bounds, MOST_RECTANGLES, joined};

    fn at(left: i32, top: i32, right: i32, bottom: i32) -> Bounds {
        Bounds {
            left,
            top,
            right,
            bottom,
        }
    }

    /// Technique: partition, boundary. Oracle: specification.
    #[test]
    fn rectangles_that_meet_are_joined_and_few_are_kept() {
        assert_eq!(joined([at(0, 0, 0, 5)]), Vec::new());
        assert_eq!(
            joined([at(0, 0, 10, 10), at(5, 5, 15, 15)]),
            vec![at(0, 0, 15, 15)]
        );
        // Touching edges share no pixel: kept apart.
        assert_eq!(joined([at(0, 0, 10, 10), at(10, 0, 20, 10)]).len(), 2);
        // A union that reaches a third joins it too.
        assert_eq!(
            joined([at(0, 0, 4, 4), at(10, 0, 14, 4), at(3, 0, 11, 2)]),
            vec![at(0, 0, 14, 4)]
        );
        let apart: Vec<Bounds> = (0..8)
            .map(|step| at(step * 100, 0, step * 100 + 10, 10))
            .collect();
        let kept = joined(apart.clone());
        assert_eq!(kept.len(), MOST_RECTANGLES);
        let covered: u64 = apart.iter().map(|bounds| bounds.area()).sum();
        let held: u64 = kept.iter().map(|bounds| bounds.area()).sum();
        assert!(held >= covered);
        for bounds in apart {
            assert!(kept.iter().any(|kept| kept.intersection(bounds) == bounds));
        }
    }
}
