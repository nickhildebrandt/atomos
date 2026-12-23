// SPDX-License-Identifier: GPL-3.0-or-later

//! The shell's layer surfaces (`zwlr_layer_shell_v1`): seen only by the
//! roles given it, arranged on the output's four layers with their
//! exclusive zones taken from the windows' area, drawn beneath and above
//! the windows in order, their popups placed against them, the keyboard
//! taken exclusively or on demand, closed where their margins leave them
//! no room, and gone when destroyed.

mod common;

use atomos_wayland::geometry::{Point, Rectangle, Size};
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::wlr_layer_shell::client::zwlr_layer_surface_v1::{
    Anchor, KeyboardInteractivity,
};
use atomos_wayland_protocols::xdg_shell::client::{xdg_positioner, xdg_wm_base};
use wayland_client::Proxy as _;

use common::shell::Layer;
use common::world::{HEIGHT, Told, WIDTH, World, background, heard_by, id, near};

const KEY_A: u32 = 30;
const BTN_LEFT: u32 = 0x110;

/// The colours, ARGB, and as the screen reads them back, RGBA.
const RED: u32 = 0xffff_0000;
const GREEN: u32 = 0xff00_ff00;
const BLUE: u32 = 0xff00_00ff;
const YELLOW: u32 = 0xffff_ff00;
const WHITE: u32 = 0xffff_ffff;
const RED_READ: [u8; 4] = [0xff, 0, 0, 0xff];
const GREEN_READ: [u8; 4] = [0, 0xff, 0, 0xff];
const BLUE_READ: [u8; 4] = [0, 0, 0xff, 0xff];
const YELLOW_READ: [u8; 4] = [0xff, 0xff, 0, 0xff];
const WHITE_READ: [u8; 4] = [0xff, 0xff, 0xff, 0xff];

/// The interfaces of the globals a client was told of.
fn globals(told: &Told) -> Vec<String> {
    told.globals
        .iter()
        .map(|(_, interface, _)| interface.clone())
        .collect()
}

/// The whole output, as a work area.
fn whole() -> Rectangle<atomos_wayland::geometry::Logical> {
    Rectangle::new(
        Point::new(0, 0),
        Size::new(
            i32::try_from(WIDTH).expect("a width"),
            i32::try_from(HEIGHT).expect("a height"),
        ),
    )
}

/// A press and release of the left button at `x`, `y`.
fn click(world: &mut World, x: f64, y: f64) {
    world.point(x, y);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
}

#[test]
fn a_panel_sees_the_layer_shell_and_a_public_client_does_not() {
    let mut world = World::new(60_000);
    let public = globals(&world.told);
    for privileged in [
        "zwlr_layer_shell_v1",
        "ext_session_lock_manager_v1",
        "wp_security_context_manager_v1",
    ] {
        assert!(!public.iter().any(|held| held == privileged), "{public:?}");
    }
    // The public globals a toolkit uses are served to every client.
    for served in [
        "wp_viewporter",
        "wp_fractional_scale_manager_v1",
        "wp_presentation",
        "xdg_activation_v1",
        "wl_data_device_manager",
        "zwp_primary_selection_device_manager_v1",
    ] {
        assert!(public.iter().any(|held| held == served), "{public:?}");
    }
    let panel = world.shell(ShellRole::Panel);
    let seen = globals(&panel.told);
    assert!(seen.contains(&"zwlr_layer_shell_v1".to_owned()), "{seen:?}");
    assert!(!seen.contains(&"ext_session_lock_manager_v1".to_owned()));
    assert!(!seen.contains(&"wp_security_context_manager_v1".to_owned()));
    let lock = world.shell(ShellRole::Lock);
    let seen = globals(&lock.told);
    assert!(
        seen.contains(&"ext_session_lock_manager_v1".to_owned()),
        "{seen:?}"
    );
    assert!(!seen.contains(&"zwlr_layer_shell_v1".to_owned()));
}

#[test]
fn a_bar_s_exclusive_zone_takes_its_room_from_the_windows_until_it_goes() {
    let mut world = World::new(60_000);
    let window = world.shown(100, 80, GREEN);
    assert_eq!(world.session.desktop().work_area(), whole());
    let mut panel = world.shell(ShellRole::Panel);
    let (_surface, bar) = world.as_guest(&mut panel, |world| {
        world.layered(Layer::Top, RED, |bar| {
            bar.set_anchor(Anchor::TOP | Anchor::LEFT | Anchor::RIGHT);
            bar.set_size(0, 30);
            bar.set_exclusive_zone(30);
        })
    });
    let (_, _, width, height) = panel.told.layer_configures[0];
    assert_eq!((width, height), (WIDTH, 30));
    assert_eq!(
        world.session.desktop().work_area(),
        Rectangle::new(Point::new(0, 30), Size::new(320, 210))
    );
    assert_eq!(world.session.desktop().layer_surfaces().len(), 1);
    assert_eq!(world.pixel(5, 5), RED_READ);
    assert_eq!(world.pixel(5, 29), RED_READ);
    assert!(near(world.pixel(5, 30), background()));
    // Destroyed, it is gone: its room is the windows' again.
    world.as_guest(&mut panel, |world| {
        bar.destroy();
        world.until_session(
            |session| session.desktop().layer_surfaces().is_empty(),
            "the bar gone",
        );
    });
    assert_eq!(world.session.desktop().work_area(), whole());
    world.show(&window.surface, 100, 80, GREEN);
    assert!(near(world.pixel(5, 5), background()));
}

#[test]
fn the_layers_are_drawn_beneath_and_above_the_windows_in_order() {
    let mut world = World::new(60_000);
    let mut panel = world.shell(ShellRole::Panel);
    let corner = |width, height| {
        move |surface: &common::shell::LayerSurface| {
            surface.set_anchor(Anchor::TOP | Anchor::LEFT);
            surface.set_size(width, height);
        }
    };
    let _layers = world.as_guest(&mut panel, |world| {
        [
            world.layered(Layer::Background, BLUE, |surface| {
                surface.set_anchor(Anchor::all());
            }),
            world.layered(Layer::Bottom, YELLOW, corner(160, 120)),
            world.layered(Layer::Top, GREEN, corner(120, 90)),
            world.layered(Layer::Overlay, WHITE, corner(60, 40)),
        ]
    });
    // The window, centred at 110, 80, between the bottom and top layers.
    let _window = world.shown(100, 80, RED);
    assert_eq!(world.pixel(300, 200), BLUE_READ, "the background layer");
    assert_eq!(
        world.pixel(150, 10),
        YELLOW_READ,
        "the bottom layer above it"
    );
    assert_eq!(world.pixel(130, 100), RED_READ, "the window above that");
    assert_eq!(world.pixel(115, 85), GREEN_READ, "the top layer over it");
    assert_eq!(world.pixel(5, 5), WHITE_READ, "the overlay over all");
}

#[test]
fn a_popup_of_a_layer_surface_is_placed_against_it_and_goes_with_it() {
    let mut world = World::new(60_000);
    let mut panel = world.shell(ShellRole::Panel);
    world.as_guest(&mut panel, |world| {
        let (_surface, bar) = world.layered(Layer::Top, RED, |bar| {
            bar.set_anchor(Anchor::BOTTOM | Anchor::LEFT | Anchor::RIGHT);
            bar.set_size(0, 30);
        });
        let wm_base: xdg_wm_base::XdgWmBase = world.bind("xdg_wm_base", 6);
        let handle = world.handle();
        let surface = world.bare();
        let xdg_surface = wm_base.get_xdg_surface(&surface, &handle, ());
        let positioner = wm_base.create_positioner(&handle, ());
        positioner.set_size(50, 40);
        positioner.set_anchor_rect(10, 0, 10, 10);
        positioner.set_anchor(xdg_positioner::Anchor::TopLeft);
        positioner.set_gravity(xdg_positioner::Gravity::TopRight);
        let popup = xdg_surface.get_popup(None, &positioner, &handle, ());
        bar.get_popup(&popup);
        surface.commit();
        world.until(|told| told.configure.is_some(), "the popup's configure");
        assert_eq!(world.told.placed, Some((10, -40, 50, 40)));
        let serial = world.told.configure.take().expect("a serial");
        xdg_surface.ack_configure(serial);
        world.show(&surface, 50, 40, GREEN);
        // Above the bar, at 0, 210, its corner at 10, 170.
        assert_eq!(world.pixel(30, 190), GREEN_READ);
        assert_eq!(world.pixel(10, 170), GREEN_READ);
        assert!(near(world.pixel(9, 190), background()));
        assert_eq!(world.pixel(30, 220), RED_READ);
        // The bar gone, its popup is dismissed.
        bar.destroy();
        world.until(|told| told.popups_done == 1, "the popup dismissed");
    });
}

#[test]
fn an_exclusive_surface_takes_the_keyboard_above_every_window_while_shown() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let window = world.shown(100, 80, RED);
    let mut panel = world.shell(ShellRole::Panel);
    let _panel_seat = world.as_guest(&mut panel, World::seat);
    let exclusive = |surface: &common::shell::LayerSurface| {
        surface.set_anchor(Anchor::TOP | Anchor::LEFT | Anchor::RIGHT);
        surface.set_size(0, 20);
        surface.set_keyboard_interactivity(KeyboardInteractivity::Exclusive);
    };
    let (top, top_role) = world.as_guest(&mut panel, |world| {
        world.layered(Layer::Top, GREEN, exclusive)
    });
    let heard = heard_by(&mut world, &mut panel);
    assert!(
        heard.contains(&format!("keyboard enter {} []", id(&top))),
        "{heard:?}"
    );
    world.pump();
    assert!(
        world
            .told
            .take_heard()
            .contains(&format!("keyboard leave {}", id(&window.surface)))
    );
    // An exclusive overlay surface is above the top layer's.
    let (overlay, overlay_role) = world.as_guest(&mut panel, |world| {
        world.layered(Layer::Overlay, BLUE, exclusive)
    });
    world.tap(KEY_A);
    let heard = heard_by(&mut world, &mut panel);
    let leave = format!("keyboard leave {}", id(&top));
    let enter = format!("keyboard enter {} []", id(&overlay));
    let at = |line: &str| heard.iter().position(|held| held == line);
    assert!(at(&leave) < at(&enter) && at(&leave).is_some(), "{heard:?}");
    assert!(at(&enter) < at("key 30 pressed"), "{heard:?}");
    // Destroyed, each gives the keyboard back: to the top one, then to
    // the window.
    world.as_guest(&mut panel, |world| {
        overlay_role.destroy();
        world.until(
            |told| {
                told.heard
                    .contains(&format!("keyboard enter {} []", id(&top)))
            },
            "the keyboard back on the top layer",
        );
        top_role.destroy();
        world.until_session(
            |session| session.desktop().layer_surfaces().is_empty(),
            "both gone",
        );
    });
    world.until(
        |told| {
            told.heard
                .contains(&format!("keyboard enter {} []", id(&window.surface)))
        },
        "the keyboard back on the window",
    );
}

#[test]
fn a_closed_surface_shows_nothing_and_takes_no_keyboard_whatever_it_commits() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let window = world.shown(100, 80, RED);
    let mut panel = world.shell(ShellRole::Panel);
    let _panel_seat = world.as_guest(&mut panel, World::seat);
    let (surface, role) = world.as_guest(&mut panel, |world| {
        world.layered(Layer::Overlay, BLUE, |surface| {
            surface.set_anchor(Anchor::TOP | Anchor::LEFT | Anchor::RIGHT);
            surface.set_size(0, 20);
            surface.set_keyboard_interactivity(KeyboardInteractivity::Exclusive);
        })
    });
    assert_eq!(world.pixel(160, 10), BLUE_READ);
    world.told.take_heard();
    // Margins that leave it no room close it.
    world.as_guest(&mut panel, |world| {
        role.set_margin(0, 200, 0, 200);
        world.show(&surface, 320, 20, BLUE);
        assert_eq!(world.told.layer_closed, [role.id().protocol_id()]);
        // A buffer committed after is not shown, nor given the keyboard.
        world.show(&surface, 320, 20, BLUE);
    });
    world.show(&window.surface, 100, 80, RED);
    assert!(near(world.pixel(160, 10), background()));
    let heard = world.told.take_heard();
    assert!(
        heard.contains(&format!("keyboard enter {} []", id(&window.surface))),
        "{heard:?}"
    );
    world.tap(KEY_A);
    assert!(
        world
            .told
            .take_heard()
            .contains(&"key 30 pressed".to_owned())
    );
}

#[test]
fn a_surface_its_margins_leave_no_room_is_closed_unconfigured() {
    let mut world = World::new(60_000);
    let mut panel = world.shell(ShellRole::Panel);
    world.as_guest(&mut panel, |world| {
        let (_surface, role) = world.layer_surface(Layer::Top, |surface| {
            surface.set_anchor(Anchor::TOP | Anchor::LEFT | Anchor::RIGHT);
            surface.set_size(0, 20);
            surface.set_exclusive_zone(20);
            surface.set_margin(0, 200, 0, 200);
        });
        world.until(|told| !told.layer_closed.is_empty(), "the surface closed");
        assert_eq!(world.told.layer_closed, [role.id().protocol_id()]);
        assert_eq!(world.told.layer_configures, []);
    });
    assert_eq!(world.session.desktop().work_area(), whole());
}

#[test]
fn an_on_demand_surface_takes_the_keyboard_when_clicked_until_a_window_is_focused() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let window = world.shown(100, 80, RED);
    let mut panel = world.shell(ShellRole::Panel);
    let _panel_seat = world.as_guest(&mut panel, World::seat);
    let (on_demand, on_demand_role) = world.as_guest(&mut panel, |world| {
        world.layered(Layer::Top, GREEN, |surface| {
            surface.set_anchor(Anchor::TOP | Anchor::LEFT);
            surface.set_size(100, 30);
            surface.set_keyboard_interactivity(KeyboardInteractivity::OnDemand);
        })
    });
    let (_plain, _plain_role) = world.as_guest(&mut panel, |world| {
        world.layered(Layer::Top, BLUE, |surface| {
            surface.set_anchor(Anchor::TOP | Anchor::RIGHT);
            surface.set_size(100, 30);
        })
    });
    // Shown, it has not the keyboard until clicked.
    let heard = heard_by(&mut world, &mut panel);
    assert!(
        !heard.iter().any(|line| line.starts_with("keyboard enter")),
        "{heard:?}"
    );
    click(&mut world, 10.0, 10.0);
    let heard = heard_by(&mut world, &mut panel);
    assert!(
        heard.contains(&format!("keyboard enter {} []", id(&on_demand))),
        "{heard:?}"
    );
    // A click on a surface that takes no keyboard changes nothing.
    click(&mut world, 300.0, 10.0);
    let heard = heard_by(&mut world, &mut panel);
    assert!(
        !heard.iter().any(|line| line.starts_with("keyboard ")),
        "{heard:?}"
    );
    // A window clicked takes it back.
    world.told.take_heard();
    click(&mut world, 160.0, 120.0);
    assert!(
        world
            .told
            .take_heard()
            .contains(&format!("keyboard enter {} []", id(&window.surface)))
    );
    // Clicked again, then no longer asking for it: the window has it.
    click(&mut world, 10.0, 10.0);
    let heard = heard_by(&mut world, &mut panel);
    assert!(
        heard.contains(&format!("keyboard enter {} []", id(&on_demand))),
        "{heard:?}"
    );
    world.told.take_heard();
    world.as_guest(&mut panel, |world| {
        on_demand_role.set_keyboard_interactivity(KeyboardInteractivity::None);
        on_demand.commit();
        world.pump();
    });
    world.until(
        |told| {
            told.heard
                .contains(&format!("keyboard enter {} []", id(&window.surface)))
        },
        "the keyboard back on the window",
    );
}

#[test]
fn an_on_demand_surface_destroyed_with_the_keyboard_gives_it_back_to_the_window() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let window = world.shown(100, 80, RED);
    let mut panel = world.shell(ShellRole::Panel);
    let _panel_seat = world.as_guest(&mut panel, World::seat);
    let (on_demand, on_demand_role) = world.as_guest(&mut panel, |world| {
        world.layered(Layer::Top, GREEN, |surface| {
            surface.set_anchor(Anchor::TOP | Anchor::LEFT);
            surface.set_size(100, 30);
            surface.set_keyboard_interactivity(KeyboardInteractivity::OnDemand);
        })
    });
    click(&mut world, 10.0, 10.0);
    let heard = heard_by(&mut world, &mut panel);
    assert!(
        heard.contains(&format!("keyboard enter {} []", id(&on_demand))),
        "{heard:?}"
    );
    // Destroyed while it has the keyboard: the window has it again.
    world.told.take_heard();
    world.as_guest(&mut panel, |world| {
        on_demand_role.destroy();
        world.until_session(
            |session| session.desktop().layer_surfaces().is_empty(),
            "the surface gone",
        );
    });
    world.until(
        |told| {
            told.heard
                .contains(&format!("keyboard enter {} []", id(&window.surface)))
        },
        "the keyboard back on the window",
    );
    // The surface gone holds no claim on the keyboard: a key typed
    // reaches the window, and the panel hears none.
    world.tap(KEY_A);
    world.until(
        |told| told.heard.contains(&"key 30 pressed".to_owned()),
        "the key on the window",
    );
    let heard = heard_by(&mut world, &mut panel);
    assert!(
        !heard
            .iter()
            .any(|line| line.starts_with("key ") || line.starts_with("keyboard enter")),
        "{heard:?}"
    );
}

/// The client draws `window` at the size its last configure asks, after
/// acknowledging it.
fn drawn_as_configured(world: &mut World, window: &common::world::Window, pixel: u32) {
    let serial = world.told.configure.take().expect("a configure to answer");
    window.xdg_surface.ack_configure(serial);
    let (width, height, _) = world.told.toplevel.last().expect("a configure").clone();
    world.show(&window.surface, width, height, pixel);
}

/// Waits for a toplevel configure of `width` x `height`.
fn configured_to(world: &mut World, width: i32, height: i32) {
    world.until(
        |told| {
            told.toplevel
                .last()
                .is_some_and(|(told_width, told_height, _)| {
                    (*told_width, *told_height) == (width, height)
                })
        },
        "the configure",
    );
}

#[test]
fn a_maximised_window_follows_an_exclusive_zone_and_one_full_screen_covers_the_top_layer() {
    let mut world = World::new(60_000);
    let window = world.shown(100, 80, GREEN);
    window.toplevel.set_maximized();
    configured_to(&mut world, 320, 240);
    drawn_as_configured(&mut world, &window, GREEN);
    // A bar's exclusive zone takes its room from the work area, and the
    // maximised window is laid out to what is left.
    let mut panel = world.shell(ShellRole::Panel);
    let (_surface, _bar) = world.as_guest(&mut panel, |world| {
        world.layered(Layer::Top, RED, |bar| {
            bar.set_anchor(Anchor::TOP | Anchor::LEFT | Anchor::RIGHT);
            bar.set_size(0, 30);
            bar.set_exclusive_zone(30);
        })
    });
    configured_to(&mut world, 320, 210);
    drawn_as_configured(&mut world, &window, GREEN);
    let held = |world: &World| {
        world
            .session
            .desktop()
            .windows()
            .iter()
            .find_map(|held| held.location)
            .map(|at| (at.x, at.y))
    };
    assert_eq!(held(&world), Some((0, 30)));
    assert_eq!(world.pixel(5, 5), RED_READ);
    assert_eq!(world.pixel(5, 35), GREEN_READ);
    // Full screen, the window covers the top layer; left, the bar shows
    // above it again.
    window.toplevel.set_fullscreen(None);
    configured_to(&mut world, 320, 240);
    drawn_as_configured(&mut world, &window, GREEN);
    assert_eq!(held(&world), Some((0, 0)));
    assert_eq!(world.pixel(5, 5), GREEN_READ);
    window.toplevel.unset_fullscreen();
    configured_to(&mut world, 320, 210);
    drawn_as_configured(&mut world, &window, GREEN);
    assert_eq!(world.pixel(5, 5), RED_READ);
    assert_eq!(world.pixel(5, 35), GREEN_READ);
}
