// SPDX-License-Identifier: Apache-2.0

//! `wl_subcompositor` and `wl_subsurface` over the wire: synchronised and
//! desynchronised commits, places and the stacking order, the bounds of the
//! tree, and what a destroyed parent or child leaves behind.

mod common;

use atomos_wayland::compositor::{self, BufferAssignment, Role};
use atomos_wayland::geometry::Point;
use atomos_wayland::quota;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;

use common::World;
use common::server::Quiet;

/// `wl_subcompositor.error.bad_surface` and `bad_parent`, and
/// `wl_subsurface.error.bad_surface`, as wayland.xml numbers them.
const BAD_SURFACE: u32 = 0;
const BAD_PARENT: u32 = 1;

/// `wl_display.error.no_memory`.
const NO_MEMORY: u32 = 2;

type ClientSurface = wayland_client::protocol::wl_surface::WlSurface;

/// The server's side of each of `surfaces`.
fn held(world: &World, surfaces: &[&ClientSurface]) -> Vec<WlSurface> {
    surfaces
        .iter()
        .map(|surface| world.on_server(*surface))
        .collect()
}

/// The surfaces of the tree under `root`, as the compositor draws them.
fn drawn(
    world: &World,
    root: &ClientSurface,
) -> Vec<(WlSurface, Point<atomos_wayland::geometry::Logical>)> {
    compositor::surface_tree(&world.on_server(root))
}

/// Whether the server's side of `surface` shows a buffer now.
fn shows(world: &World, surface: &ClientSurface) -> bool {
    let surface: WlSurface = world.on_server(surface);
    compositor::with_state(&surface, |state| {
        matches!(state.buffer, Some(BufferAssignment::New(_)))
    })
    .expect("a surface of the crate's")
}

#[test]
fn a_synchronised_subsurface_waits_for_its_parent_s_commit() {
    let mut world = World::new();
    let parent = world.surface();
    let child = world.surface();
    let _subsurface = world.subsurface(&child, &parent);
    let [parent_held, child_held] = held(&world, &[&parent, &child])
        .try_into()
        .expect("two surfaces");
    assert_eq!(compositor::role(&child_held), Some(Role::Subsurface));
    assert_eq!(compositor::parent(&child_held), Some(parent_held.clone()));
    assert!(compositor::is_synchronised(&child_held));
    let buffer = world.buffer(4, 4);
    child.attach(Some(&buffer), 0, 0);
    child.commit();
    world.pump();
    assert_eq!(world.server.committed.len(), 0);
    assert!(!shows(&world, &child));
    parent.commit();
    world.pump();
    // The parent first, then the child whose state waited.
    assert_eq!(world.server.committed, [parent_held, child_held]);
    assert!(shows(&world, &child));
    world.assert_served();
}

#[test]
fn a_desynchronised_subsurface_applies_its_own_commits() {
    let mut world = World::new();
    let parent = world.surface();
    let child = world.surface();
    let subsurface = world.subsurface(&child, &parent);
    subsurface.set_desync();
    world.pump();
    let child_held: WlSurface = world.on_server(&child);
    assert!(!compositor::is_synchronised(&child_held));
    child.commit();
    world.pump();
    assert_eq!(world.server.committed, std::slice::from_ref(&child_held));
    // Synchronised again, it waits again.
    subsurface.set_sync();
    child.commit();
    world.pump();
    assert_eq!(world.server.committed, [child_held]);
}

#[test]
fn a_subsurface_desynchronised_applies_what_waited_at_once() {
    let mut world = World::new();
    let parent = world.surface();
    let child = world.surface();
    let subsurface = world.subsurface(&child, &parent);
    let buffer = world.buffer(4, 4);
    child.attach(Some(&buffer), 0, 0);
    child.commit();
    world.pump();
    assert!(!shows(&world, &child));
    subsurface.set_desync();
    world.pump();
    assert!(shows(&world, &child));
    assert_eq!(world.server.committed, held(&world, &[&child]));
    // Desynchronised again with nothing waiting, nothing is applied.
    subsurface.set_desync();
    world.pump();
    assert_eq!(world.server.committed.len(), 1);
}

#[test]
fn a_subsurface_desynchronised_applies_what_waited_and_not_what_is_pending() {
    let mut world = World::new();
    let parent = world.surface();
    let child = world.surface();
    let subsurface = world.subsurface(&child, &parent);
    child.offset(2, 3);
    child.commit();
    // Asked for after the commit: pending, not waiting.
    child.offset(7, 7);
    subsurface.set_desync();
    world.pump();
    let child_held: WlSurface = world.on_server(&child);
    assert_eq!(
        compositor::with_state(&child_held, |state| state.buffer_delta),
        Some(Some(Point::new(2, 3)))
    );
    // The child's own commit applies what was pending.
    child.commit();
    world.pump();
    assert_eq!(
        compositor::with_state(&child_held, |state| state.buffer_delta),
        Some(Some(Point::new(9, 10)))
    );
    world.assert_served();
}

#[test]
fn what_waited_for_a_destroyed_parent_applies_with_the_orphan_s_next_commit() {
    let mut world = World::new();
    let parent = world.surface();
    let child = world.surface();
    let _subsurface = world.subsurface(&child, &parent);
    child.offset(2, 3);
    child.commit();
    parent.destroy();
    world.pump();
    let child_held: WlSurface = world.on_server(&child);
    assert_eq!(
        compositor::with_state(&child_held, |state| state.buffer_delta),
        Some(None)
    );
    child.offset(4, 5);
    child.commit();
    world.pump();
    // Applied once, both commits in it.
    assert_eq!(world.server.committed, std::slice::from_ref(&child_held));
    assert_eq!(
        compositor::with_state(&child_held, |state| state.buffer_delta),
        Some(Some(Point::new(6, 8)))
    );
    world.assert_served();
}

#[test]
fn frame_callbacks_waiting_in_a_synchronised_subsurface_s_cache_are_bounded() {
    let mut world = World::new();
    let parent = world.surface();
    let child = world.surface();
    let _subsurface = world.subsurface(&child, &parent);
    // Each commit waits for the parent, its callbacks with it.
    for _ in 0..quota::FRAME_CALLBACKS {
        let _ = child.frame(&world.queue(), ());
        child.commit();
    }
    world.assert_served();
    // The parent's commit applies them: they count no more.
    parent.commit();
    world.pump();
    let child_held: WlSurface = world.on_server(&child);
    assert_eq!(
        compositor::with_state(&child_held, |state| state.frame_callbacks.len()),
        Some(quota::FRAME_CALLBACKS)
    );
    for _ in 0..quota::FRAME_CALLBACKS {
        let _ = child.frame(&world.queue(), ());
        child.commit();
    }
    world.assert_served();
    // One more, waiting or pending alike, is past the bound.
    let _ = child.frame(&world.queue(), ());
    assert_eq!(
        world.assert_refused("wl_display", NO_MEMORY),
        "at most 64 frame callbacks of one surface not yet applied"
    );
}

#[test]
fn a_surface_s_layers_are_itself_and_its_own_children_in_their_order() {
    let mut world = World::new();
    let root = world.surface();
    let [child, grandchild] = [world.surface(), world.surface()];
    let child_sub = world.subsurface(&child, &root);
    let _grandchild_sub = world.subsurface(&grandchild, &child);
    child_sub.set_position(5, 7);
    child_sub.place_below(&root);
    child.commit();
    root.commit();
    world.pump();
    let [root_held, child_held] = held(&world, &[&root, &child])
        .try_into()
        .expect("two surfaces");
    // One level: the child below the root at its place; the grandchild is
    // the child's.
    assert_eq!(
        compositor::layers(&root_held),
        [
            (child_held.clone(), Point::new(5, 7)),
            (root_held.clone(), Point::default())
        ]
    );
    assert_eq!(compositor::layers(&child_held).len(), 2);
    world.assert_served();
}

#[test]
fn a_stacking_order_applies_as_its_parent_committed_it() {
    let mut world = World::new();
    let root = world.surface();
    let middle = world.surface();
    let [a, b] = [world.surface(), world.surface()];
    let _middle_sub = world.subsurface(&middle, &root);
    let a_sub = world.subsurface(&a, &middle);
    let b_sub = world.subsurface(&b, &middle);
    middle.commit();
    root.commit();
    world.pump();
    let [root_held, middle_held, a_held, b_held] = held(&world, &[&root, &middle, &a, &b])
        .try_into()
        .expect("four surfaces");
    let order = |world: &World| -> Vec<WlSurface> {
        drawn(world, &root)
            .into_iter()
            .map(|(surface, _)| surface)
            .collect()
    };
    assert_eq!(
        order(&world),
        [&root_held, &middle_held, &a_held, &b_held].map(Clone::clone)
    );
    // a above b, committed by the middle, whose commit waits for the root.
    a_sub.place_above(&b);
    middle.commit();
    // b below the middle, after the middle's commit: pending still.
    b_sub.place_below(&middle);
    root.commit();
    world.pump();
    assert_eq!(
        order(&world),
        [&root_held, &middle_held, &b_held, &a_held].map(Clone::clone)
    );
    // The middle's next commit takes the rest with it.
    middle.commit();
    root.commit();
    world.pump();
    assert_eq!(order(&world), [root_held, b_held, middle_held, a_held]);
    world.assert_served();
}

#[test]
fn a_subsurface_s_place_applies_as_its_parent_committed_it() {
    let mut world = World::new();
    let root = world.surface();
    let middle = world.surface();
    let leaf = world.surface();
    let middle_sub = world.subsurface(&middle, &root);
    let leaf_sub = world.subsurface(&leaf, &middle);
    middle_sub.set_position(100, 100);
    leaf_sub.set_position(1, 1);
    middle.commit();
    // Asked for after the middle's commit: not part of it.
    leaf_sub.set_position(9, 9);
    root.commit();
    world.pump();
    let leaf_held: WlSurface = world.on_server(&leaf);
    assert_eq!(
        drawn(&world, &root)[2],
        (leaf_held.clone(), Point::new(101, 101))
    );
    middle.commit();
    root.commit();
    world.pump();
    assert_eq!(drawn(&world, &root)[2], (leaf_held, Point::new(109, 109)));
    world.assert_served();
}

#[test]
fn a_subsurface_gone_while_its_parent_s_commit_waits_is_neither_stacked_nor_placed() {
    let mut world = World::new();
    let root = world.surface();
    let middle = world.surface();
    let leaf = world.surface();
    let _middle_sub = world.subsurface(&middle, &root);
    let leaf_sub = world.subsurface(&leaf, &middle);
    leaf_sub.set_position(5, 5);
    middle.commit();
    // The middle's commit, waiting, names the leaf; its wl_subsurface goes
    // before the commit applies, and the leaf is made another's.
    leaf_sub.destroy();
    let other = world.surface();
    let _again = world.subsurface(&leaf, &other);
    other.commit();
    root.commit();
    world.pump();
    let [root_held, middle_held, leaf_held, other_held] =
        held(&world, &[&root, &middle, &leaf, &other])
            .try_into()
            .expect("four surfaces");
    assert_eq!(
        drawn(&world, &root),
        [
            (root_held, Point::default()),
            (middle_held, Point::default()),
        ]
    );
    // Its place was the middle's to set no more.
    assert_eq!(
        drawn(&world, &other),
        [
            (other_held, Point::default()),
            (leaf_held, Point::default()),
        ]
    );
    world.assert_served();
}

#[test]
fn a_surface_whose_subsurface_object_lives_cannot_be_made_a_subsurface_again() {
    let mut world = World::new();
    let parent = world.surface();
    let child = world.surface();
    let _subsurface = world.subsurface(&child, &parent);
    // Its parent gone, the surface is still a subsurface, of none.
    parent.destroy();
    world.pump();
    let other = world.surface();
    let _again = world.subsurface(&child, &other);
    assert_eq!(
        world.assert_refused("wl_subcompositor", BAD_SURFACE),
        "the surface already has a role or a wl_subsurface, or it or its parent is no live \
         surface of this compositor"
    );
}

#[test]
fn a_surface_whose_subsurface_object_is_destroyed_may_be_given_another_parent() {
    let mut world = World::new();
    let parent = world.surface();
    let child = world.surface();
    let subsurface = world.subsurface(&child, &parent);
    parent.destroy();
    subsurface.destroy();
    world.pump();
    let other = world.surface();
    let _again = world.subsurface(&child, &other);
    other.commit();
    world.pump();
    world.assert_served();
    let [other_held, child_held] = held(&world, &[&other, &child])
        .try_into()
        .expect("two surfaces");
    assert_eq!(compositor::parent(&child_held), Some(other_held.clone()));
    assert_eq!(
        drawn(&world, &other),
        [
            (other_held, Point::default()),
            (child_held, Point::default()),
        ]
    );
}

#[test]
fn a_subsurface_desynchronised_under_a_synchronised_one_still_waits() {
    let mut world = World::new();
    let root = world.surface();
    let middle = world.surface();
    let leaf = world.surface();
    let _middle_sub = world.subsurface(&middle, &root);
    let leaf_sub = world.subsurface(&leaf, &middle);
    leaf_sub.set_desync();
    world.pump();
    let leaf_held: WlSurface = world.on_server(&leaf);
    assert!(compositor::is_synchronised(&leaf_held));
    let buffer = world.buffer(4, 4);
    leaf.attach(Some(&buffer), 0, 0);
    leaf.commit();
    // Desynchronised while an ancestor waits: what waited keeps waiting.
    leaf_sub.set_desync();
    world.pump();
    assert_eq!(world.server.committed.len(), 0);
    assert!(!shows(&world, &leaf));
    // The middle's commit waits too; the root's applies all three.
    middle.commit();
    world.pump();
    assert_eq!(world.server.committed.len(), 0);
    root.commit();
    world.pump();
    assert_eq!(
        world.server.committed,
        held(&world, &[&root, &middle, &leaf])
    );
    assert!(shows(&world, &leaf));
}

#[test]
fn two_commits_waiting_move_the_buffer_by_both_offsets() {
    let mut world = World::new();
    let parent = world.surface();
    let child = world.surface();
    let _subsurface = world.subsurface(&child, &parent);
    child.offset(2, 3);
    child.commit();
    child.offset(4, 5);
    child.commit();
    parent.commit();
    world.pump();
    let child_held: WlSurface = world.on_server(&child);
    assert_eq!(
        compositor::with_state(&child_held, |state| state.buffer_delta),
        Some(Some(Point::new(6, 8)))
    );
}

#[test]
fn a_subsurface_s_place_applies_with_its_parent_s_commit() {
    let mut world = World::new();
    let parent = world.surface();
    let child = world.surface();
    let subsurface = world.subsurface(&child, &parent);
    let [parent_held, child_held] = held(&world, &[&parent, &child])
        .try_into()
        .expect("two surfaces");
    // A new subsurface is stacked at its parent's next commit.
    assert_eq!(
        drawn(&world, &parent),
        [(parent_held.clone(), Point::default())]
    );
    parent.commit();
    world.pump();
    assert_eq!(
        drawn(&world, &parent),
        [
            (parent_held.clone(), Point::default()),
            (child_held.clone(), Point::default()),
        ]
    );
    subsurface.set_position(10, 20);
    world.pump();
    assert_eq!(
        drawn(&world, &parent)[1],
        (child_held.clone(), Point::default())
    );
    parent.commit();
    world.pump();
    assert_eq!(drawn(&world, &parent)[1], (child_held, Point::new(10, 20)));
}

#[test]
fn subsurfaces_are_drawn_below_and_above_their_parent_in_stacking_order() {
    let mut world = World::new();
    let root = world.surface();
    let [a, b, c, d] = [
        world.surface(),
        world.surface(),
        world.surface(),
        world.surface(),
    ];
    let a_sub = world.subsurface(&a, &root);
    let b_sub = world.subsurface(&b, &root);
    let c_sub = world.subsurface(&c, &root);
    let d_sub = world.subsurface(&d, &b);
    a_sub.set_position(1, 1);
    b_sub.set_position(10, 10);
    c_sub.set_position(100, 100);
    d_sub.set_position(5, 5);
    // a below the root, c below b: root's stack is a, root, c, b.
    a_sub.place_below(&root);
    c_sub.place_below(&b);
    b.commit();
    root.commit();
    world.pump();
    let [root_held, a_held, b_held, c_held, d_held] = held(&world, &[&root, &a, &b, &c, &d])
        .try_into()
        .expect("five surfaces");
    assert_eq!(
        drawn(&world, &root),
        [
            (a_held.clone(), Point::new(1, 1)),
            (root_held.clone(), Point::new(0, 0)),
            (c_held.clone(), Point::new(100, 100)),
            (b_held.clone(), Point::new(10, 10)),
            // b's own subsurface, placed against b.
            (d_held.clone(), Point::new(15, 15)),
        ]
    );
    // a above c: root, c, a, b.
    a_sub.place_above(&c);
    root.commit();
    world.pump();
    let order: Vec<WlSurface> = drawn(&world, &root)
        .into_iter()
        .map(|(surface, _)| surface)
        .collect();
    assert_eq!(order, [root_held, c_held, a_held, b_held, d_held]);
    world.assert_served();
}

#[test]
fn a_subsurface_placed_against_a_stranger_is_bad_surface() {
    let mut world = World::new();
    let parent = world.surface();
    let child = world.surface();
    let stranger = world.surface();
    let subsurface = world.subsurface(&child, &parent);
    subsurface.place_above(&stranger);
    world.assert_refused("wl_subsurface", BAD_SURFACE);
}

#[test]
fn a_subsurface_placed_against_itself_is_bad_surface() {
    let mut world = World::new();
    let parent = world.surface();
    let child = world.surface();
    let subsurface = world.subsurface(&child, &parent);
    subsurface.place_below(&child);
    world.assert_refused("wl_subsurface", BAD_SURFACE);
}

#[test]
fn a_surface_cannot_be_its_own_parent() {
    let mut world = World::new();
    let surface = world.surface();
    let _subsurface = world.subsurface(&surface, &surface);
    world.assert_refused("wl_subcompositor", BAD_PARENT);
}

#[test]
fn a_surface_cannot_be_its_own_ancestor() {
    let mut world = World::new();
    let parent = world.surface();
    let child = world.surface();
    let _subsurface = world.subsurface(&child, &parent);
    let _loop = world.subsurface(&parent, &child);
    world.assert_refused("wl_subcompositor", BAD_PARENT);
}

#[test]
fn subsurfaces_nest_no_deeper_than_the_bound() {
    let mut world = World::new();
    let root = world.surface();
    let mut parent = root.clone();
    for _ in 0..quota::SUBSURFACE_DEPTH {
        let child = world.surface();
        let _subsurface = world.subsurface(&child, &parent);
        parent = child;
    }
    world.assert_served();
    let deeper = world.surface();
    let _subsurface = world.subsurface(&deeper, &parent);
    let message = world.assert_refused("wl_subcompositor", BAD_PARENT);
    assert_eq!(
        message,
        "at most 32 levels of subsurfaces nested under one root"
    );
}

#[test]
fn a_tree_made_a_subsurface_counts_its_own_depth() {
    let mut world = World::new();
    // A tree 31 levels below its root, then that root put under another
    // surface: 32 deep, as far as is allowed.
    let tree = world.surface();
    let mut parent = tree.clone();
    for _ in 1..quota::SUBSURFACE_DEPTH {
        let child = world.surface();
        let _subsurface = world.subsurface(&child, &parent);
        parent = child;
    }
    let top = world.surface();
    let under_top = world.surface();
    let _below = world.subsurface(&under_top, &top);
    let _tree = world.subsurface(&tree, &top);
    world.assert_served();
    // Under a surface that is a subsurface itself, one deeper: refused.
    let other_tree = world.surface();
    let mut parent = other_tree.clone();
    for _ in 1..quota::SUBSURFACE_DEPTH {
        let child = world.surface();
        let _subsurface = world.subsurface(&child, &parent);
        parent = child;
    }
    let _refused = world.subsurface(&other_tree, &under_top);
    world.assert_refused("wl_subcompositor", BAD_PARENT);
}

#[test]
fn a_parent_with_too_many_children_ends_the_client_with_no_memory() {
    let mut world = World::new();
    let parent = world.surface();
    for _ in 0..quota::SUBSURFACE_CHILDREN {
        let child = world.surface();
        let _subsurface = world.subsurface(&child, &parent);
    }
    world.assert_served();
    let one_more = world.surface();
    let _subsurface = world.subsurface(&one_more, &parent);
    let message = world.assert_refused("wl_display", NO_MEMORY);
    assert_eq!(message, "at most 256 subsurfaces of one surface");
}

#[test]
fn a_tree_of_subsurfaces_holds_no_more_surfaces_than_the_bound() {
    let mut world = World::new();
    let root = world.surface();
    // Four children, and under them grandchildren until the tree holds one
    // surface less than the bound: none of them past the bound of children.
    let middles: Vec<ClientSurface> = (0..4)
        .map(|_| {
            let middle = world.surface();
            let _subsurface = world.subsurface(&middle, &root);
            middle
        })
        .collect();
    for index in 0..quota::SUBSURFACE_TREE - 6 {
        let leaf = world.surface();
        let _subsurface = world.subsurface(&leaf, &middles[index % middles.len()]);
    }
    world.assert_served();
    // A lone surface makes it exactly as large as the bound.
    let last = world.surface();
    let _last = world.subsurface(&last, &root);
    world.assert_served();
    // Committed, every one of them is drawn.
    for middle in &middles {
        middle.commit();
    }
    root.commit();
    world.pump();
    assert_eq!(
        compositor::surface_tree(&world.on_server(&root)).len(),
        quota::SUBSURFACE_TREE
    );
    // A tree of two joined to it would be one past.
    let pair = world.surface();
    let below = world.surface();
    let _below = world.subsurface(&below, &pair);
    let _pair = world.subsurface(&pair, &middles[0]);
    assert_eq!(
        world.assert_refused("wl_display", NO_MEMORY),
        "at most 1024 surfaces in one tree of subsurfaces"
    );
}

#[test]
fn a_destroyed_subsurface_object_is_told_to_the_compositor_once_its_surface_left() {
    let mut world = World::new();
    let parent = world.surface();
    let child = world.surface();
    let subsurface = world.subsurface(&child, &parent);
    parent.commit();
    world.pump();
    assert_eq!(world.server.subsurfaces_destroyed, []);
    subsurface.destroy();
    world.pump();
    // Told once, with the surface already out of its parent's tree.
    let child_held: WlSurface = world.on_server(&child);
    assert_eq!(world.server.subsurfaces_destroyed, [(child_held, None)]);
    let parent_held: WlSurface = world.on_server(&parent);
    assert_eq!(drawn(&world, &parent), [(parent_held, Point::default())]);
    world.assert_served();
}

#[test]
fn a_compositor_with_the_default_handlers_is_told_nothing_of_a_destroyed_subsurface_object() {
    let mut world = World::<Quiet>::served();
    let parent = world.surface();
    let child = world.surface();
    let subsurface = world.subsurface(&child, &parent);
    parent.commit();
    subsurface.destroy();
    world.pump();
    assert_eq!(compositor::surface_tree(&world.on_server(&parent)).len(), 1);
    assert_eq!(world.server.committed, 1);
    world.assert_served();
}

#[test]
fn a_surface_that_is_a_subsurface_already_is_bad_surface() {
    let mut world = World::new();
    let parent = world.surface();
    let child = world.surface();
    let _first = world.subsurface(&child, &parent);
    let _second = world.subsurface(&child, &parent);
    world.assert_refused("wl_subcompositor", BAD_SURFACE);
}

#[test]
fn a_window_cannot_become_a_subsurface() {
    let mut world = World::new();
    let parent = world.surface();
    let window = world.window();
    let _subsurface = world.subsurface(&window.surface, &parent);
    world.assert_refused("wl_subcompositor", BAD_SURFACE);
}

#[test]
fn a_destroyed_subsurface_object_unmaps_its_surface_which_may_be_one_again() {
    let mut world = World::new();
    let parent = world.surface();
    let child = world.surface();
    let subsurface = world.subsurface(&child, &parent);
    parent.commit();
    world.pump();
    let [parent_held, child_held] = held(&world, &[&parent, &child])
        .try_into()
        .expect("two surfaces");
    assert_eq!(drawn(&world, &parent).len(), 2);
    subsurface.destroy();
    world.pump();
    assert_eq!(compositor::parent(&child_held), None);
    assert_eq!(
        drawn(&world, &parent),
        [(parent_held.clone(), Point::default())]
    );
    // The surface keeps its role, and may be made a subsurface again.
    assert_eq!(compositor::role(&child_held), Some(Role::Subsurface));
    let _again = world.subsurface(&child, &parent);
    assert_eq!(compositor::parent(&child_held), Some(parent_held));
    world.assert_served();
}

#[test]
fn a_destroyed_parent_orphans_its_children() {
    let mut world = World::new();
    let parent = world.surface();
    let child = world.surface();
    let subsurface = world.subsurface(&child, &parent);
    parent.commit();
    world.pump();
    let child_held: WlSurface = world.on_server(&child);
    parent.destroy();
    world.pump();
    assert_eq!(compositor::parent(&child_held), None);
    // An orphan waits for nobody, and has no stack to be placed in.
    assert!(!compositor::is_synchronised(&child_held));
    child.commit();
    world.pump();
    assert_eq!(world.server.committed.last(), Some(&child_held));
    let other = world.surface();
    subsurface.place_above(&other);
    subsurface.place_below(&other);
    world.assert_served();
}

#[test]
fn a_destroyed_child_surface_leaves_its_parent_s_stacks() {
    let mut world = World::new();
    let parent = world.surface();
    let child = world.surface();
    let _subsurface = world.subsurface(&child, &parent);
    parent.commit();
    world.pump();
    let parent_held: WlSurface = world.on_server(&parent);
    child.destroy();
    world.pump();
    assert_eq!(
        drawn(&world, &parent),
        [(parent_held.clone(), Point::default())]
    );
    parent.commit();
    world.pump();
    assert_eq!(drawn(&world, &parent), [(parent_held, Point::default())]);
}

#[test]
fn the_subcompositor_destroyed_leaves_its_subsurfaces_working() {
    let mut world = World::new();
    let parent = world.surface();
    let child = world.surface();
    let subsurface = world.subsurface(&child, &parent);
    world.subcompositor.destroy();
    world.pump();
    subsurface.set_desync();
    child.commit();
    world.pump();
    assert_eq!(world.server.committed, held(&world, &[&child]));
    world.assert_served();
}
