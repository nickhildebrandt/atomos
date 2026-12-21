// SPDX-License-Identifier: Apache-2.0

//! `wl_output` over the wire: what each bound version is told, what a change
//! tells every instance, and an instance released.

mod common;

use atomos_wayland::geometry::{Point, Size, Transform};
use atomos_wayland::output::{Mode, Output, State};
use wayland_client::Proxy;
use wayland_client::WEnum;
use wayland_client::protocol::wl_output::{self, WlOutput};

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
        scale: 2,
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
