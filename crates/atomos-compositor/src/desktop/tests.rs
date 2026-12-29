// SPDX-License-Identifier: GPL-3.0-or-later

//! The desktop's own tests, in a file of their own beside the desktop
//! they hold (C-LENGTH-1: the module grew past 3000 lines with them).

#![cfg(test)]

use atomos_journal::Priority;
use atomos_journal::message::compositor::COMPOSITOR_DMABUF_NOT_SERVED;
use atomos_wayland::compositor::{Damage, SurfaceState};
use atomos_wayland::geometry::{Point, Rectangle, Size, Transform};
use atomos_wayland::output::{Identity, Mode, Output, State};
use atomos_wayland::seat::KeymapFile;
use atomos_wayland::viewporter::Viewport;
use atomos_wayland_server::Display;

use super::{Desktop, WireString, buffer_damage, clients_told, grown};

#[test]
fn a_device_is_named_by_its_major_and_minor_numbers_and_none_is_said_too() {
    // glibc's makedev(226, 128): the first render node.
    assert_eq!(
        clients_told(Some((226 << 8) | 128)),
        "clients told the DRM device 226:128"
    );
    assert_eq!(
        clients_told(None),
        "on no DRM device, so clients draw in software"
    );
}

#[test]
fn without_an_importer_no_dmabuf_is_served_and_that_is_said() {
    let display = Display::<Desktop>::new(atomos_wayland::quota::IDS).expect("a display");
    let output = Output::new(
        Identity {
            name: WireString::new("HEADLESS-1").expect("no NUL"),
            description: WireString::new("a screen of no device").expect("no NUL"),
            make: WireString::new("atomos").expect("no NUL"),
            model: WireString::new("headless").expect("no NUL"),
            size_millimetres: Size::default(),
        },
        State {
            mode: Mode {
                size: Size::new(64, 48),
                refresh: 60_000,
            },
            transform: Transform::Normal,
            scale: atomos_display_scale::Scale::ONE,
            location: Point::default(),
        },
    );
    let keymap = KeymapFile::new("xkb_keymap {};").expect("a keymap");
    // No pointer image, the system's cursor file not there: what is
    // served does not depend on one.
    let cursor = Err(crate::cursor::Error::absent());
    let mut desktop = Desktop::new(
        &display.handle(),
        vec![output],
        keymap,
        crate::input::keyboard::Keyboard::new(&crate::input::layout::Layout::default())
            .expect("us")
            .typing(),
        cursor,
    );
    let said = desktop.serve_dmabuf(
        &display.handle(),
        Err(atomos_graphics::Error::EglExtension {
            name: "EGL_EXT_image_dma_buf_import_modifiers",
        }),
    );
    assert_eq!(
        (said.0, said.1.name),
        (Priority::Warning, COMPOSITOR_DMABUF_NOT_SERVED.name)
    );
    // Why, with its cause.
    assert!(
        said.2
            .ends_with("the EGL display lacks EGL_EXT_image_dma_buf_import_modifiers"),
        "{}",
        said.2
    );
    assert!(desktop.dmabuf.is_none());
}

#[test]
fn a_rectangle_grows_by_its_margin_on_every_side_and_saturates() {
    let menu = Rectangle::new(Point::new(10, 20), Size::new(40, 30));
    assert_eq!(
        grown(menu, 5),
        Rectangle::new(Point::new(5, 15), Size::new(50, 40))
    );
    let far = Rectangle::new(Point::new(i32::MIN, 0), Size::new(i32::MAX, 1));
    let huge = grown(far, 32);
    assert_eq!(huge.location.x, i32::MIN);
    assert_eq!(huge.size.width, i32::MAX);
}

#[test]
fn damage_is_bounded_and_kept_inside_the_buffer() {
    let size = Size::new(100, 50);
    let at = |scale: i32| SurfaceState {
        buffer_scale: scale,
        ..SurfaceState::default()
    };
    assert_eq!(buffer_damage(&[], size, &at(1)), None);
    let surface = Damage::Surface(Rectangle::new(Point::new(10, 10), Size::new(5, 5)));
    assert_eq!(
        buffer_damage(&[surface], size, &at(2)),
        Some(Rectangle::new(Point::new(20, 20), Size::new(10, 10)))
    );
    let buffer = Damage::Buffer(Rectangle::new(Point::new(90, 40), Size::new(50, 50)));
    assert_eq!(
        buffer_damage(&[buffer], size, &at(1)),
        Some(Rectangle::new(Point::new(90, 40), Size::new(10, 10)))
    );
    assert_eq!(
        buffer_damage(&[buffer, Damage::Whole], size, &at(1)),
        Some(Rectangle::from_size(size))
    );
    let outside = Damage::Buffer(Rectangle::new(Point::new(200, 200), Size::new(5, 5)));
    assert_eq!(buffer_damage(&[outside], size, &at(1)), None);
}

/// Verifies: the porting record's W2-3 (damage through the viewport).
/// Technique: partition -- a viewport that halves, a quarter turn.
/// Oracle: wlroots' and Weston's mapping, worked by hand.
#[test]
fn surface_damage_names_the_pixels_through_the_viewport_and_the_transform() {
    let size = Size::new(200, 200);
    let halved = SurfaceState {
        viewport: Viewport {
            source: None,
            destination: Some(Size::new(100, 100)),
        },
        ..SurfaceState::default()
    };
    let lower_right = Damage::Surface(Rectangle::new(Point::new(50, 50), Size::new(50, 50)));
    assert_eq!(
        buffer_damage(&[lower_right], size, &halved),
        Some(Rectangle::new(Point::new(100, 100), Size::new(100, 100)))
    );
    let turned = SurfaceState {
        buffer_transform: Transform::Rotated90,
        ..SurfaceState::default()
    };
    let wide = Size::new(200, 100);
    // The surface is 100 wide and 200 high; its top left square of 10
    // is the buffer's bottom left: the buffer turned 90 degrees
    // counter-clockwise shows its left edge at the surface's top
    // (Weston's `weston_transformed_coord`).
    let corner = Damage::Surface(Rectangle::new(Point::new(0, 0), Size::new(10, 10)));
    assert_eq!(
        buffer_damage(&[corner], wide, &turned),
        Some(Rectangle::new(Point::new(0, 90), Size::new(10, 10)))
    );
}
