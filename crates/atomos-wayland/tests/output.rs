// SPDX-License-Identifier: Apache-2.0

//! `wl_output` over the wire: what each bound version is told, what a change
//! tells every instance, and an instance released.

mod common;

use atomos_display_scale::Scale;
use atomos_wayland::geometry::{Point, Size, Transform};
use atomos_wayland::output::{Mode, Output, State};
use wayland_client::Proxy;
use wayland_client::WEnum;
use wayland_client::protocol::wl_output::{self, WlOutput};
use wayland_server::backend::DisconnectReason;

use common::World;
use common::client::Event;
use common::server::screen;

/// The events `output` heard, each by its name and what it said.
fn output_heard(events: &[Event], output: &WlOutput) -> Vec<String> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::Output(id, event) if *id == output.id() => Some(said(event)),
            _ => None,
        })
        .collect()
}

/// An event of `wl_output`, as a line.
fn said(event: &wl_output::Event) -> String {
    match event {
        wl_output::Event::Geometry {
            x,
            y,
            physical_width,
            physical_height,
            subpixel,
            make,
            model,
            transform,
        } => format!(
            "geometry {x} {y} {physical_width}x{physical_height} {subpixel:?} {make} {model} {transform:?}"
        ),
        wl_output::Event::Mode {
            flags,
            width,
            height,
            refresh,
        } => format!("mode {flags:?} {width}x{height} {refresh}"),
        wl_output::Event::Scale { factor } => format!("scale {factor}"),
        wl_output::Event::Name { name } => format!("name {name}"),
        wl_output::Event::Description { description } => format!("description {description}"),
        wl_output::Event::Done => "done".to_owned(),
        other => format!("{other:?}"),
    }
}

/// The lines every instance is told of the tests' screen as it starts.
fn screen_events() -> [String; 6] {
    let mode = WEnum::Value(wl_output::Mode::Current | wl_output::Mode::Preferred);
    [
        format!(
            "geometry 0 0 300x200 {:?} atomos headless {:?}",
            WEnum::Value(wl_output::Subpixel::Unknown),
            WEnum::Value(wl_output::Transform::Normal)
        ),
        format!("mode {mode:?} 1920x1080 60000"),
        "scale 1".to_owned(),
        "name HEADLESS-1".to_owned(),
        "description the tests' screen".to_owned(),
        "done".to_owned(),
    ]
}

#[test]
fn each_version_is_told_only_the_events_it_knows() {
    let mut world = World::new();
    let [geometry, mode, scale, name, description, done] = screen_events();
    for (version, expected) in [
        (1, vec![geometry.clone(), mode.clone()]),
        (
            2,
            vec![geometry.clone(), mode.clone(), scale.clone(), done.clone()],
        ),
        (
            3,
            vec![geometry.clone(), mode.clone(), scale.clone(), done.clone()],
        ),
        (
            4,
            vec![
                geometry.clone(),
                mode.clone(),
                scale.clone(),
                name.clone(),
                description.clone(),
                done.clone(),
            ],
        ),
    ] {
        let output: WlOutput = world.bind(version);
        let heard = world.heard();
        assert_eq!(output_heard(&heard, &output), expected, "version {version}");
    }
    world.assert_served();
}

/// Verifies: REQ-DISPLAY-12. Technique: partition. Oracle: specification.
#[test]
fn a_change_describes_the_output_again_to_every_instance() {
    let mut world = World::new();
    let older: WlOutput = world.bind(3);
    let newer: WlOutput = world.bind(4);
    let _ = world.heard();
    let changed = State {
        mode: Mode {
            size: Size::new(1280, 720),
            refresh: 50_000,
        },
        transform: Transform::Rotated270,
        // A scale of 1.25: a client without fractional scaling is told its
        // ceiling.
        scale: Scale::from_120ths(150).expect("a scale"),
        location: Point::new(-5, 7),
    };
    world.server.output.change(changed);
    assert_eq!(world.server.output.state(), changed);
    let heard = world.heard();
    let mode = WEnum::Value(wl_output::Mode::Current | wl_output::Mode::Preferred);
    let geometry = format!(
        "geometry -5 7 300x200 {:?} atomos headless {:?}",
        WEnum::Value(wl_output::Subpixel::Unknown),
        WEnum::Value(wl_output::Transform::_270)
    );
    assert_eq!(
        output_heard(&heard, &older),
        [
            geometry.clone(),
            format!("mode {mode:?} 1280x720 50000"),
            "scale 2".to_owned(),
            "done".to_owned()
        ]
    );
    assert_eq!(output_heard(&heard, &newer).len(), 6);
    world.assert_served();
}

#[test]
fn a_released_instance_is_forgotten_and_told_nothing_more() {
    let mut world = World::new();
    let output: WlOutput = world.bind(4);
    let held: atomos_wayland_protocols::wayland::server::wl_output::WlOutput =
        world.on_server(&output);
    assert!(world.server.output.owns(&held));
    output.release();
    world.pump();
    assert!(!world.server.output.owns(&held));
    let _ = world.heard();
    world.server.output.change(world.server.output.state());
    assert_eq!(output_heard(&world.heard(), &output).len(), 0);
    world.assert_served();
}

#[test]
fn an_output_is_equal_to_its_clones_and_to_no_other() {
    let world = World::new();
    let output = world.server.output.clone();
    assert_eq!(output, world.server.output);
    assert_ne!(screen(), output);
    assert_eq!(output.name(), "HEADLESS-1");
    let _ = Output::clone(&output);
}

/// The outputs `surface` was told it entered (`true`) or left, in order.
fn surface_heard(
    events: &[Event],
    surface: &wayland_client::protocol::wl_surface::WlSurface,
) -> Vec<(bool, wayland_client::backend::ObjectId)> {
    use wayland_client::protocol::wl_surface;
    events
        .iter()
        .filter_map(|event| match event {
            Event::Surface(id, wl_surface::Event::Enter { output }) if *id == surface.id() => {
                Some((true, output.id()))
            }
            Event::Surface(id, wl_surface::Event::Leave { output }) if *id == surface.id() => {
                Some((false, output.id()))
            }
            _ => None,
        })
        .collect()
}

#[test]
fn a_surface_is_told_each_output_it_enters_and_leaves_once() {
    // Requirement: a client knows the outputs each of its surfaces is on
    // (wl_surface.enter and leave; porting record D-41). Technique: state
    // transition -- off, entered, entered again, left, left again, an
    // instance bound while entered, the output gone. Oracle: the protocol's
    // text -- one enter per instance on entering, one leave on leaving.
    let mut world = World::new();
    let first: WlOutput = world.bind(4);
    let surface = world.surface();
    let held: atomos_wayland_protocols::wayland::server::wl_surface::WlSurface =
        world.on_server(&surface);
    let output = world.server.output.clone();
    assert!(!output.shows(&held));
    output.enter(&held);
    output.enter(&held);
    assert!(output.shows(&held));
    assert_eq!(
        surface_heard(&world.heard(), &surface),
        [(true, first.id())]
    );
    // An instance bound while the surface is on the output is told too.
    let second: WlOutput = world.bind(3);
    assert_eq!(
        surface_heard(&world.heard(), &surface),
        [(true, second.id())]
    );
    output.leave(&held);
    output.leave(&held);
    assert!(!output.shows(&held));
    assert_eq!(
        surface_heard(&world.heard(), &surface),
        [(false, first.id()), (false, second.id())]
    );
    // An output gone takes every surface on it with it.
    output.enter(&held);
    let _ = world.heard();
    output.leave_all();
    assert!(!output.shows(&held));
    assert_eq!(
        surface_heard(&world.heard(), &surface),
        [(false, first.id()), (false, second.id())]
    );
    world.assert_served();
}

#[test]
fn a_surface_gone_enters_no_output() {
    let mut world = World::new();
    let _output: WlOutput = world.bind(4);
    let surface = world.surface();
    let held: atomos_wayland_protocols::wayland::server::wl_surface::WlSurface =
        world.on_server(&surface);
    surface.destroy();
    world.pump();
    world.server.output.enter(&held);
    assert!(!world.server.output.shows(&held));
    world.server.output.leave(&held);
    world.assert_served();
}

#[test]
fn a_surface_destroyed_is_forgotten_by_the_output_it_was_on() {
    let mut world = World::new();
    let _output: WlOutput = world.bind(4);
    let surface = world.surface();
    let held: atomos_wayland_protocols::wayland::server::wl_surface::WlSurface =
        world.on_server(&surface);
    world.server.output.enter(&held);
    assert!(world.server.output.shows(&held));
    surface.destroy();
    world.pump();
    world.server.output.forget(&held);
    assert!(!world.server.output.shows(&held));
    // Forgetting one not shown is nothing.
    world.server.output.forget(&held);
    world.assert_served();
}

#[test]
fn a_surface_whose_client_ended_leaves_its_output_without_a_word() {
    // Requirement: an output a surface leaves tells only a client still
    // there. Technique: the two ways to leave -- one surface, all of them
    // as the output goes -- after the client ended. Oracle: nothing sent
    // to a client gone (it would be a closed connection's write), the
    // surfaces no longer shown.
    let mut world = World::new();
    let _output: WlOutput = world.bind(4);
    let one = world.surface();
    let other = world.surface();
    let one: atomos_wayland_protocols::wayland::server::wl_surface::WlSurface =
        world.on_server(&one);
    let other: atomos_wayland_protocols::wayland::server::wl_surface::WlSurface =
        world.on_server(&other);
    world.server.output.enter(&one);
    world.server.output.enter(&other);
    world
        .handle()
        .backend_handle()
        .kill_client(world.client.id(), DisconnectReason::ConnectionClosed);
    // The display cleans up after the next thing the client sends.
    let _callback = world.connection.display().sync(&world.queue(), ());
    world.pump();
    assert!(wayland_server::Resource::client(&one).is_none());
    world.server.output.leave(&one);
    assert!(!world.server.output.shows(&one));
    assert!(world.server.output.shows(&other));
    world.server.output.leave_all();
    assert!(!world.server.output.shows(&other));
}

#[test]
fn a_surface_of_a_client_without_the_output_bound_is_told_nothing() {
    let mut world = World::new();
    let surface = world.surface();
    let held: atomos_wayland_protocols::wayland::server::wl_surface::WlSurface =
        world.on_server(&surface);
    world.server.output.enter(&held);
    assert!(world.server.output.shows(&held));
    assert_eq!(surface_heard(&world.heard(), &surface), []);
    world.assert_served();
}

/// Verifies: REQ-DISPLAY-12. Technique: partition. Oracle: specification.
#[test]
fn an_output_s_logical_area_is_its_mode_turned_at_its_scale() {
    let state = State {
        mode: Mode {
            size: Size::new(2560, 1600),
            refresh: 60_000,
        },
        transform: Transform::Rotated90,
        scale: Scale::from_120ths(200).expect("a scale"),
        location: Point::new(1920, 0),
    };
    // 1600x2560 at 5/3.
    assert_eq!(state.logical_size(), Size::new(960, 1536));
    assert_eq!(state.area().location, Point::new(1920, 0));
    assert_eq!(state.area().size, Size::new(960, 1536));
}
