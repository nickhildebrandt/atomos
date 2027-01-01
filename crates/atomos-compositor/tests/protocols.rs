// SPDX-License-Identifier: GPL-3.0-or-later

//! The public protocols a toolkit uses beyond the core: presentation
//! feedback, a viewport's crop and scale, the preferred fractional scale --
//! a client drawing at it shown pixel for pixel at every scale -- and
//! activation; and the launcher's security contexts, whose sockets
//! serve sandboxed clients.

mod common;

use std::os::fd::AsFd as _;
use std::os::unix::net::{UnixListener, UnixStream};

use atomos_compositor::headless::Headless;
use atomos_compositor::session::{Session, listen_on_sandboxes};
use atomos_display_scale::Scale;
use atomos_event_loop::EventLoop;
use atomos_journal::Priority;
use atomos_journal::message::compositor::COMPOSITOR_SANDBOX_SOCKET_LOST;
use atomos_syscall_process::Errno;
use atomos_testkit::timeout::Timeout;
use atomos_wayland_protocols::fractional_scale::client::wp_fractional_scale_manager_v1;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::security_context::client::wp_security_context_manager_v1;
use atomos_wayland_protocols::viewporter::client::wp_viewporter;
use atomos_wayland_protocols::xdg_activation::client::xdg_activation_v1;
use wayland_client::protocol::wl_surface::WlSurface;

use common::desktop::active;
use common::globals;
use common::world::{Feedback, World, at_scale, background, drawn, id, near, pixel};

const KEY_A: u32 = 30;
const KEY_LEFTSHIFT: u32 = 42;
const KEY_F10: u32 = 68;

/// The colours, ARGB, and as the screen reads them back, RGBA.
const RED: u32 = 0xffff_0000;
const GREEN: u32 = 0xff00_ff00;
const BLUE: u32 = 0xff00_00ff;
const RED_READ: [u8; 4] = [0xff, 0, 0, 0xff];
const BLUE_READ: [u8; 4] = [0, 0, 0xff, 0xff];

/// `CLOCK_MONOTONIC`, the clock the presentation times are of.
const CLOCK_MONOTONIC: u32 = 1;

/// `surface` given a buffer of `width` x `height` in `pixel`, committed
/// with a presentation feedback asked for.
fn commit_with_feedback(world: &World, surface: &WlSurface, width: i32, height: i32, pixel: u32) {
    let _feedback = world.feedback(surface);
    let buffer = world.buffer(width, height, pixel);
    surface.attach(Some(&buffer), 0, 0);
    surface.damage_buffer(0, 0, width, height);
    surface.commit();
}

#[test]
fn new_pixels_of_a_window_that_stays_put_tell_no_surface_its_outputs_anew() {
    // Requirement (M22.6, no work per frame that the frame does not need;
    // M22.9): each surface's outputs are followed when something moves,
    // not at every new buffer. Technique: state transition -- buffers of
    // the same size, as a video's, then one of another size. Oracle: the
    // desktop's count of the times it followed every surface's outputs.
    let mut world = World::new(60_000);
    let window = world.shown(100, 80, RED);
    // Its first frames placed it, focused it and drew it: settled after.
    world.show(&window.surface, 100, 80, BLUE);
    let settled = world.session.desktop().outputs_followed();
    assert!(settled > 0);
    for colour in [GREEN, BLUE, RED, GREEN] {
        world.show(&window.surface, 100, 80, colour);
    }
    assert_eq!(world.session.desktop().outputs_followed(), settled);
    // Larger: what is drawn moved its edges, and is followed.
    world.show(&window.surface, 120, 80, BLUE);
    assert!(world.session.desktop().outputs_followed() > settled);
}

#[test]
fn a_frame_shown_on_the_headless_screen_is_presented_at_a_predicted_time() {
    let mut world = World::new(60_000);
    let window = world.shown(100, 80, RED);
    let before = u64::try_from(world.now_us()).expect("a time");
    commit_with_feedback(&world, &window.surface, 100, 80, GREEN);
    world.until(|told| !told.feedback.is_empty(), "the feedback");
    assert_eq!(world.told.clock, Some(CLOCK_MONOTONIC));
    let interval_ns =
        u32::try_from(world.session.clock().refresh_interval_us() * 1000).expect("an interval");
    let [
        Feedback::Presented {
            time_us,
            refresh_ns,
            sequence,
            flags,
        },
    ] = world.told.feedback[..]
    else {
        panic!("{:?}", world.told.feedback);
    };
    assert_eq!(refresh_ns, interval_ns);
    assert_eq!(sequence, 0, "no retrace counter on a headless screen");
    assert_eq!(flags, 0, "a predicted time, no hardware's");
    assert!(time_us >= before, "{time_us} {before}");
}

#[test]
fn the_feedback_of_a_surface_not_shown_is_discarded() {
    let mut world = World::new(60_000);
    // A surface of no role is never shown.
    let bare = world.bare();
    commit_with_feedback(&world, &bare, 10, 10, RED);
    world.until(|told| !told.feedback.is_empty(), "the feedback");
    assert_eq!(world.told.feedback, [Feedback::Discarded]);
}

#[test]
fn of_two_commits_before_one_frame_only_the_later_is_presented() {
    let mut world = World::new(60_000);
    let window = world.shown(100, 80, RED);
    // Five commits, each with feedback, in one flush: each replaces the
    // content of the one before it unseen, so only the last is presented,
    // and the compositor holds one commit's feedback a surface however
    // long frames wait.
    for pixel in [GREEN, BLUE, RED, GREEN, BLUE] {
        commit_with_feedback(&world, &window.surface, 100, 80, pixel);
    }
    world.until(|told| told.feedback.len() == 5, "every feedback answered");
    assert!(
        world.told.feedback[..4]
            .iter()
            .all(|told| *told == Feedback::Discarded),
        "{:?}",
        world.told.feedback
    );
    assert!(
        matches!(world.told.feedback[4], Feedback::Presented { .. }),
        "{:?}",
        world.told.feedback
    );
}

#[test]
fn a_later_commit_without_feedback_discards_the_earlier_one() {
    let mut world = World::new(60_000);
    let window = world.shown(100, 80, RED);
    commit_with_feedback(&world, &window.surface, 100, 80, GREEN);
    let buffer = world.buffer(100, 80, BLUE);
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.damage_buffer(0, 0, 100, 80);
    window.surface.commit();
    world.until(|told| !told.feedback.is_empty(), "the feedback");
    // A frame drawn since shows the later content, which asked for none.
    drawn(&mut world, &window.surface);
    assert_eq!(world.told.feedback, [Feedback::Discarded]);
}

#[test]
fn a_surface_destroyed_before_its_frame_discards_the_feedback_held_for_it() {
    let mut world = World::new(60_000);
    let window = world.shown(100, 80, RED);
    commit_with_feedback(&world, &window.surface, 100, 80, GREEN);
    // Gone before a frame shows the content: the feedback the compositor
    // took at the commit is told `discarded`, and nothing of it is held.
    window.toplevel.destroy();
    window.xdg_surface.destroy();
    window.surface.destroy();
    world.until(|told| !told.feedback.is_empty(), "the feedback");
    assert_eq!(world.told.feedback, [Feedback::Discarded]);
}

#[test]
fn a_viewport_scales_a_buffer_to_its_destination_and_crops_it_to_its_source() {
    let mut world = World::new(60_000);
    let viewporter: wp_viewporter::WpViewporter = world.bind("wp_viewporter", 1);
    // A buffer of 20x20 drawn at 100x80: the window is that large.
    let scaled = world.window();
    let viewport = viewporter.get_viewport(&scaled.surface, &world.handle(), ());
    viewport.set_destination(100, 80);
    world.show(&scaled.surface, 20, 20, RED);
    assert_eq!(world.pixel(110, 80), RED_READ);
    assert_eq!(world.pixel(209, 159), RED_READ);
    assert!(near(world.pixel(210, 120), background()));
    assert!(near(world.pixel(160, 79), background()));
    scaled.toplevel.destroy();
    scaled.xdg_surface.destroy();
    scaled.surface.destroy();
    // A buffer of 40x20, red on the left and blue on the right, cropped to
    // its right half: 20x20 of blue, at a fractional source the far edges
    // rounded outwards.
    let cropped = world.window();
    let viewport = viewporter.get_viewport(&cropped.surface, &world.handle(), ());
    viewport.set_source(20.0, 0.0, 20.0, 20.0);
    let buffer = world.painted(40, 20, |x, _| if x < 20 { RED } else { BLUE });
    cropped.surface.attach(Some(&buffer), 0, 0);
    cropped.surface.damage_buffer(0, 0, 40, 20);
    let frames = world.told.done.len();
    let _frame = cropped.surface.frame(&world.handle(), ());
    cropped.surface.commit();
    world.until(|told| told.done.len() > frames, "the frame drawn");
    // 20x20 centred: at 150, 110.
    assert_eq!(world.pixel(150, 110), BLUE_READ);
    assert_eq!(world.pixel(169, 129), BLUE_READ);
    assert!(near(world.pixel(149, 120), background()));
    assert!(near(world.pixel(170, 120), background()));
}

/// Verifies: the porting record's F-21 (damage through the viewport), the
/// case GTK's fractional scaling makes. Technique: partition -- a viewport
/// that halves its buffer, damage given in the surface's coordinates over
/// its lower right quarter. Oracle: the viewporter protocol's text --
/// surface coordinates are the destination's, so the quarter names the
/// buffer's lower right quarter -- read back from the screen: those pixels
/// renewed, the rest kept, since only the damaged rows are read.
#[test]
fn surface_damage_through_a_halving_viewport_renews_the_buffer_pixels_it_names() {
    let mut world = World::new(60_000);
    let viewporter: wp_viewporter::WpViewporter = world.bind("wp_viewporter", 1);
    let window = world.window();
    let viewport = viewporter.get_viewport(&window.surface, &world.handle(), ());
    viewport.set_destination(100, 100);
    world.show(&window.surface, 200, 200, RED);
    let at = world.session.desktop().windows()[0]
        .location
        .expect("a placed window");
    let on_screen = |x: i32, y: i32| {
        (
            u32::try_from(at.x + x).expect("on the screen"),
            u32::try_from(at.y + y).expect("on the screen"),
        )
    };
    // A buffer of the same size, blue throughout; damage names the
    // surface's lower right quarter alone.
    let buffer = world.buffer(200, 200, BLUE);
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.damage(50, 50, 50, 50);
    let frames = world.told.done.len();
    let _frame = window.surface.frame(&world.handle(), ());
    window.surface.commit();
    world.until(|told| told.done.len() > frames, "the frame drawn");
    for (x, y) in [(50, 50), (75, 75), (99, 99)] {
        let (x, y) = on_screen(x, y);
        assert_eq!(world.pixel(x, y), BLUE_READ, "renewed at {x}, {y}");
    }
    for (x, y) in [(0, 0), (25, 25), (49, 49), (75, 25), (25, 75)] {
        let (x, y) = on_screen(x, y);
        assert_eq!(world.pixel(x, y), RED_READ, "kept at {x}, {y}");
    }
}

#[test]
fn a_client_drawing_at_its_output_s_scale_lands_pixel_for_pixel_where_its_geometry_says() {
    // Requirement (M22.9, porting record D-40): a window is drawn at its
    // output's scale, neither too small nor resampled. Technique:
    // partition by scale -- 1, 1.25, 1.5 and 2 -- on one panel of 960x600,
    // which each divides into whole logical pixels. Oracle: the protocols'
    // texts -- the client is told the scale and draws a buffer of its
    // logical size at it, rounded, shown through a viewport at its logical
    // size -- and the logical geometry: the window centred on the output,
    // its corner at its logical place at the scale, rounded. A
    // checkerboard of single pixels shows every pixel resampled.
    for value in [120, 150, 180, 240] {
        let scale = Scale::from_120ths(value).expect("a scale");
        let mut world = World::scaled(960, 600, scale);
        let manager: wp_fractional_scale_manager_v1::WpFractionalScaleManagerV1 =
            world.bind("wp_fractional_scale_manager_v1", 1);
        let viewporter: wp_viewporter::WpViewporter = world.bind("wp_viewporter", 1);
        let (_seat, _keyboard, _pointer) = world.seat();
        let window = world.window();
        let _fractional = manager.get_fractional_scale(&window.surface, &world.handle(), ());
        world.until(|told| told.preferred_scale.is_some(), "the preferred scale");
        assert_eq!(world.told.preferred_scale, Some(value), "at {scale}");
        let (width, height) = (101, 61);
        let (across, down) = (at_scale(width, value), at_scale(height, value));
        let viewport = viewporter.get_viewport(&window.surface, &world.handle(), ());
        viewport.set_destination(width, height);
        let buffer = world.painted(
            across,
            down,
            |x, y| if (x + y) % 2 == 0 { RED } else { BLUE },
        );
        window.surface.attach(Some(&buffer), 0, 0);
        window.surface.damage_buffer(0, 0, across, down);
        let frames = world.told.done.len();
        let _frame = window.surface.frame(&world.handle(), ());
        window.surface.commit();
        world.until(|told| told.done.len() > frames, "the frame drawn");
        // Centred on the logical output, 960x600 at the scale, within half
        // a pixel.
        let logical = (
            960 * 120 / i32::try_from(value).expect("a scale"),
            600 * 120 / i32::try_from(value).expect("a scale"),
        );
        let at = world.session.desktop().windows()[0]
            .location
            .expect("a placed window");
        assert!(
            (2 * at.x - (logical.0 - width)).abs() <= 1
                && (2 * at.y - (logical.1 - height)).abs() <= 1,
            "{at:?} at {scale}"
        );
        let (left, top) = (at_scale(at.x, value), at_scale(at.y, value));
        let pixels = world.session.screen().read().expect("the screen read back");
        for y in top - 2..top + down + 2 {
            for x in left - 2..left + across + 2 {
                let read = pixel(
                    &pixels,
                    960,
                    u32::try_from(x).expect("on the screen"),
                    u32::try_from(y).expect("on the screen"),
                );
                let inside = (left..left + across).contains(&x) && (top..top + down).contains(&y);
                if inside {
                    let wanted = if (x - left + y - top) % 2 == 0 {
                        RED_READ
                    } else {
                        BLUE_READ
                    };
                    assert_eq!(read, wanted, "({x}, {y}) at {scale}");
                } else {
                    assert!(near(read, background()), "({x}, {y}) at {scale}: {read:?}");
                }
            }
        }
        // The pointer is in the same logical space: a point of the window
        // is told at its place on it, whether the pointer entered it there
        // or moved there on it.
        world.told.heard.clear();
        world.point(f64::from(at.x) + 10.5, f64::from(at.y) + 20.25);
        let told = [
            format!("pointer enter {} 10.5 20.25", id(&window.surface)),
            "motion 10.5 20.25".to_owned(),
        ];
        world.until(
            |heard| heard.heard.iter().any(|line| told.contains(line)),
            "the point on the window",
        );
    }
}

#[test]
fn a_token_for_the_focused_client_s_last_press_activates_another_window() {
    let mut world = World::new(60_000);
    let (seat, _keyboard, _pointer) = world.seat();
    let first = world.shown(200, 160, RED);
    let second = world.shown(100, 80, GREEN);
    assert_eq!(active(&world), Some(id(&second.surface)));
    let activation: xdg_activation_v1::XdgActivationV1 = world.bind("xdg_activation_v1", 1);
    let token = |world: &mut World, serial: Option<u32>| {
        let asked = activation.get_activation_token(&world.handle(), ());
        if let Some(serial) = serial {
            asked.set_serial(serial, &seat);
        }
        asked.set_surface(&second.surface);
        asked.commit();
        let told = world.told.tokens.len();
        world.until(|heard| heard.tokens.len() > told, "the token");
        world.told.tokens[told].clone()
    };
    world.tap(KEY_A);
    let pressed = world.told.pressed.expect("the key told");
    let released = world.told.key_released.expect("the key's release told");
    // Refused: no serial, or a serial past the last key's release. A
    // refused token looks like any other, and activates nothing.
    for serial in [None, Some(released.wrapping_add(1))] {
        let refused = token(&mut world, serial);
        assert_ne!(refused, "");
        activation.activate(common::wire(&refused), &first.surface);
        world.pump();
        world.pump();
        assert_eq!(active(&world), Some(id(&second.surface)), "{serial:?}");
    }
    // Granted: the first window raised and focused.
    let granted = token(&mut world, Some(pressed));
    activation.activate(common::wire(&granted), &first.surface);
    world.until_session(
        |session| {
            session
                .desktop()
                .active()
                .is_some_and(|active| active.protocol_id() == id(&first.surface))
        },
        "the first window activated",
    );
    // Used once: handed back again, it does nothing.
    activation.activate(common::wire(&granted), &second.surface);
    world.pump();
    world.pump();
    assert_eq!(active(&world), Some(id(&first.surface)));
    // Granted for the key's release too, which GTK names where the key was
    // let go before it asks, as Mutter grants it: the second window back.
    world.tap(KEY_A);
    let released = world.told.key_released.expect("the key's release told");
    let granted = token(&mut world, Some(released));
    activation.activate(common::wire(&granted), &second.surface);
    world.until_session(
        |session| {
            session
                .desktop()
                .active()
                .is_some_and(|active| active.protocol_id() == id(&second.surface))
        },
        "the second window activated",
    );
    // Granted for a serial between a key's press and the last key's
    // release -- Shift and F10's, the modifiers' told between their
    // releases, which GTK names where both were let go before it asks
    // (decision 0116, amendment of 2026-12-29) -- and refused for one past
    // the last release: the first window back.
    world.key(KEY_LEFTSHIFT, true);
    world.key(KEY_F10, true);
    world.key(KEY_LEFTSHIFT, false);
    let between = world.told.modifiers.expect("the modifiers told");
    world.key(KEY_F10, false);
    let released = world.told.key_released.expect("the key's release told");
    let past = token(&mut world, Some(released.wrapping_add(1)));
    activation.activate(common::wire(&past), &first.surface);
    world.pump();
    world.pump();
    assert_eq!(active(&world), Some(id(&second.surface)));
    let granted = token(&mut world, Some(between));
    activation.activate(common::wire(&granted), &first.surface);
    world.until_session(
        |session| {
            session
                .desktop()
                .active()
                .is_some_and(|active| active.protocol_id() == id(&first.surface))
        },
        "the first window activated by the serial between the releases",
    );
    // A surface of no window is not activated.
    world.tap(KEY_A);
    let pressed = world.told.pressed.expect("the key told");
    let granted = token(&mut world, Some(pressed));
    let bare = world.bare();
    activation.activate(common::wire(&granted), &bare);
    world.pump();
    world.pump();
    assert_eq!(active(&world), Some(id(&first.surface)));
}

#[test]
fn a_shell_component_is_granted_a_token_but_nothing_is_raised_over_the_lock() {
    let mut world = World::new(60_000);
    let first = world.shown(200, 160, RED);
    let second = world.shown(100, 80, GREEN);
    let mut panel = world.shell(ShellRole::Panel);
    let token = world.as_guest(&mut panel, |world| {
        let activation: xdg_activation_v1::XdgActivationV1 = world.bind("xdg_activation_v1", 1);
        let asked = activation.get_activation_token(&world.handle(), ());
        asked.commit();
        world.until(|told| !told.tokens.is_empty(), "the token");
        world.told.tokens[0].clone()
    });
    // Handed to the window's own client, as `XDG_ACTIVATION_TOKEN`.
    let activation: xdg_activation_v1::XdgActivationV1 = world.bind("xdg_activation_v1", 1);
    activation.activate(common::wire(&token), &first.surface);
    world.until_session(
        |session| {
            session
                .desktop()
                .active()
                .is_some_and(|active| active.protocol_id() == id(&first.surface))
        },
        "the first window activated",
    );
    // Locked, a token granted activates nothing.
    let token = world.as_guest(&mut panel, |world| {
        let activation: xdg_activation_v1::XdgActivationV1 = world.bind("xdg_activation_v1", 1);
        let asked = activation.get_activation_token(&world.handle(), ());
        asked.commit();
        world.until(|told| told.tokens.len() > 1, "the token");
        world.told.tokens[1].clone()
    });
    let mut lock = world.shell(ShellRole::Lock);
    world.as_guest(&mut lock, |world| {
        let _lock = world.lock();
        world.until_session(|session| session.desktop().is_locked(), "the lock");
    });
    activation.activate(common::wire(&token), &second.surface);
    world.pump();
    world.pump();
    assert_eq!(active(&world), Some(id(&first.surface)));
}

/// Verifies: REQ-COMPOSITOR-4. Technique: partition (a sandbox that names no
/// app, one whose id would break a line, one that is served). Oracle:
/// specification (each refused socket said by the one name its source was
/// given: its app by the id its sandbox gave, quoted, or by the empty
/// claim; the session goes on).
#[test]
fn a_sandbox_s_socket_the_loop_refuses_is_given_up_and_the_others_still_served() {
    /// An app's id as a sandbox could give it: a line break, a field after
    /// it, a control sequence and a bidirectional mark.
    const FORGED: &str = "org.example\nATOMOS_FORGED=1\x1b[2J\u{202e}";
    let mut world = World::new(60_000);
    let mut event_loop = EventLoop::<Session<Headless>>::new().expect("a loop");
    let directory = atomos_testkit::shallow::directory("sandbox").expect("a directory");
    let mut sockets = Vec::new();
    let mut launcher = world.shell(ShellRole::Launcher);
    // The first names no app; the second names one whose id would break
    // a journal line and forge a field (REQ-COMPOSITOR-4).
    for (index, app) in [None, Some(FORGED), Some("org.example.Served")]
        .into_iter()
        .enumerate()
    {
        let path = directory.path().join(format!("sandbox-{index}"));
        let listener = UnixListener::bind(&path).expect("a listening socket");
        let (close_read, close_write) = std::io::pipe().expect("a pipe");
        world.as_guest(&mut launcher, |world| {
            let manager: wp_security_context_manager_v1::WpSecurityContextManagerV1 =
                world.bind("wp_security_context_manager_v1", 1);
            let context =
                manager.create_listener(listener.as_fd(), close_read.as_fd(), &world.handle(), ());
            if let Some(app) = app {
                context.set_app_id(common::wire(app));
            }
            context.commit();
            world.pump();
        });
        sockets.push((path, listener, close_write));
    }
    world.session.take_said();
    // The loop refuses the first two sockets, as epoll does with its
    // watches used up: each is given up and said, its app by the id its
    // sandbox gave, quoted, and the session goes on to listen on the next.
    world.session.listen_on_sandboxes(|source| {
        if source.identity().app_id.as_deref() != Some("org.example.Served") {
            return Err(atomos_event_loop::Error::Kernel {
                call: "epoll_ctl",
                errno: Errno::NOSPC,
            });
        }
        event_loop
            .handle()
            .insert_source(source, |(accepted, identity), session| {
                session.accept_sandboxed(accepted, identity);
            })
            .map(drop)
    });
    let refused = "is given up, as the loop refused it: the kernel refused the event loop's \
                   epoll_ctl: No space left on device (os error 28)";
    assert_eq!(
        common::named(world.session.take_said()),
        [
            (
                Priority::Warning,
                COMPOSITOR_SANDBOX_SOCKET_LOST.name,
                format!("the sandbox's socket of claimed=\"\" {refused}")
            ),
            (
                Priority::Warning,
                COMPOSITOR_SANDBOX_SOCKET_LOST.name,
                format!(
                    "the sandbox's socket of app=\"org.example\\nATOMOS_FORGED=1\\x1b[2J\\u{{202e}}\" \
                     {refused}"
                )
            ),
        ]
    );
    let stream = UnixStream::connect(&sockets[2].0).expect("connected");
    event_loop
        .dispatch(Some(Timeout::Answer.duration()), &mut world.session)
        .expect("the loop turned");
    let sandboxed = world.guest_on(stream);
    assert!(
        sandboxed
            .told
            .globals
            .iter()
            .any(|(_, interface, _)| interface == "wl_compositor")
    );
}

#[test]
fn a_launcher_s_security_context_serves_sandboxed_clients_until_it_hangs_up() {
    let mut world = World::new(60_000);
    let mut event_loop = EventLoop::<Session<Headless>>::new().expect("a loop");
    let directory = atomos_testkit::shallow::directory("sandbox").expect("a directory");
    let path = directory.path().join("app.socket");
    let listener = UnixListener::bind(&path).expect("a listening socket");
    let (close_read, close_write) = std::io::pipe().expect("a pipe");
    let mut launcher = world.shell(ShellRole::Launcher);
    world.as_guest(&mut launcher, |world| {
        let manager: wp_security_context_manager_v1::WpSecurityContextManagerV1 =
            world.bind("wp_security_context_manager_v1", 1);
        let context =
            manager.create_listener(listener.as_fd(), close_read.as_fd(), &world.handle(), ());
        context.set_sandbox_engine(common::wire("de.ts13.atomos.sandbox"));
        context.set_app_id(common::wire("org.example.App"));
        context.set_instance_id(common::wire("1"));
        context.commit();
        world.pump();
    });
    drop(close_read);
    listen_on_sandboxes(&event_loop.handle(), &mut world.session);
    // A client of the sandbox's socket is served, and is offered the
    // globals every connection is, as the porting record lists them.
    let stream = UnixStream::connect(&path).expect("connected");
    event_loop
        .dispatch(Some(Timeout::Answer.duration()), &mut world.session)
        .expect("the loop turned");
    let sandboxed = world.guest_on(stream);
    assert_eq!(globals::offered(&sandboxed.told), globals::offered_to(None));
    assert!(
        launcher
            .told
            .globals
            .iter()
            .any(|(_, interface, _)| interface == "wp_security_context_manager_v1")
    );
    // The launcher hangs up: the compositor stops accepting, and with the
    // sandbox's own copy closed, no one listens any more.
    drop(close_write);
    event_loop
        .dispatch(Some(Timeout::Answer.duration()), &mut world.session)
        .expect("the loop turned");
    drop(listener);
    let refused = UnixStream::connect(&path).expect_err("no one listens");
    assert_eq!(
        refused.kind(),
        std::io::ErrorKind::ConnectionRefused,
        "{}",
        atomos_error::said(&refused)
    );
}
