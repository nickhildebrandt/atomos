// SPDX-License-Identifier: Apache-2.0

//! xdg-toplevel-tag over the wire: a window's tag kept as its client sets
//! it, before its first commit or after, changed by a later one, a tag past
//! the bound kept as none, and the description taken and kept nowhere.

mod common;

use atomos_wayland::quota;
use atomos_wayland::toplevel_tag::TOPLEVEL_TAG_VERSION;
use atomos_wayland_protocols::xdg_toplevel_tag::client::xdg_toplevel_tag_manager_v1::XdgToplevelTagManagerV1;

use common::World;

/// The tag the compositor holds of the last window made.
fn tag_of_last(world: &World) -> Option<String> {
    world.server.toplevels.last().expect("a window").tag()
}

#[test]
fn a_window_s_tag_is_kept_as_its_client_set_it_last() {
    let mut world = World::new();
    let tags = world.bind::<XdgToplevelTagManagerV1>(TOPLEVEL_TAG_VERSION);
    let window = world.window();
    assert_eq!(tag_of_last(&world), None, "a window untagged");
    tags.set_toplevel_tag(&window.toplevel, common::wire("main window"));
    world.pump();
    assert_eq!(tag_of_last(&world), Some("main window".to_owned()));
    tags.set_toplevel_tag(&window.toplevel, common::wire("composer"));
    world.pump();
    assert_eq!(tag_of_last(&world), Some("composer".to_owned()));
    // The description is taken, and the tag stays.
    tags.set_toplevel_description(&window.toplevel, common::wire("E-mail composer"));
    tags.destroy();
    world.pump();
    assert_eq!(tag_of_last(&world), Some("composer".to_owned()));
    world.assert_served();
}

#[test]
fn a_tag_longer_than_the_bound_names_no_window() {
    let mut world = World::new();
    let tags = world.bind::<XdgToplevelTagManagerV1>(TOPLEVEL_TAG_VERSION);
    let window = world.window();
    let longest = "t".repeat(quota::TAG_BYTES);
    tags.set_toplevel_tag(&window.toplevel, common::wire(&longest));
    world.pump();
    assert_eq!(tag_of_last(&world), Some(longest));
    // One byte more, and the tag set before is forgotten with it.
    tags.set_toplevel_tag(
        &window.toplevel,
        common::wire(&"t".repeat(quota::TAG_BYTES + 1)),
    );
    world.pump();
    assert_eq!(tag_of_last(&world), None);
    world.assert_served();
}
