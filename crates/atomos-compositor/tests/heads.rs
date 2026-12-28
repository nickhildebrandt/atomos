// SPDX-License-Identifier: GPL-3.0-or-later

//! A session on a screen of two monitors, the second of which is plugged
//! in and out: the outputs laid side by side, each with a frame clock of
//! its own and drawn when the desktop changed, the overview moving on
//! each; a window opened on the monitor the pointer is on, a dialog on its
//! parent's, and a window tiled on the one it is dragged to; an absolute
//! pointer and a picture of the screen spanning every monitor; the pointer
//! held to the monitors; and a hot plug followed -- the output gone, its
//! windows brought onto the primary monitor, and the output back when the
//! monitor is; a monitor replaced on the primary's connector, its frames
//! answered; a configuration the screen cannot show whole, a monitor given
//! up and the rest laid out; the global of a monitor gone bound late and
//! removed only in its time; a monitor plugged while the session was
//! away found on its coming back; a lock told `locked` only once every
//! monitor shows it, each lock surface over its own monitor; and a kiosk's
//! program full screen on the primary monitor wherever the monitors go,
//! the others showing the background, every monitor turned off together
//! for want of input, one plugged while they are off kept off, and input
//! turning them all on again; and an app's motion counted on the monitors
//! that show its window alone.

mod common;

use std::rc::Rc;
use std::sync::mpsc;

use atomos_compositor::capture::{self, Asked, Delivery, FLASH_US};
use atomos_compositor::desktop::{
    ANIMATION_US, Desktop, Drawn, Mode, RETIRED_FOR, SUSPEND_AFTER_US, Side, Snap, Suspension,
};
use atomos_compositor::frame_clock::extrapolate_next_interval_boundary;
use atomos_compositor::headless::Headless;
use atomos_compositor::input::Event;
use atomos_compositor::kiosk::Kiosk;
use atomos_compositor::lock_record::Record;
use atomos_compositor::paint::View;
use atomos_compositor::session::{Drawing, Error, Flip, Head, Rendered, Screen, Session};
use atomos_compositor::time::now_us;
use atomos_display_scale::Scale;
use atomos_journal::Priority;
use atomos_journal::message::compositor::{
    COMPOSITOR_MONITORS_LAID_OUT, COMPOSITOR_SCREEN_FAILURE, COMPOSITOR_SCREEN_LOCKED,
    COMPOSITOR_SCREEN_ON, COMPOSITOR_SESSION_AWAY, COMPOSITOR_SESSION_IN_FRONT,
};
use atomos_monotonic::{Monotonic, Now};
use atomos_testkit::timeout::Timeout;
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
use atomos_wayland_protocols::atomos_motion::client::atomos_motion_manager_v1;
use atomos_wayland_protocols::fractional_scale::client::wp_fractional_scale_manager_v1;
use atomos_wayland_protocols::role::ShellRole;
use wayland_client::Proxy as _;
use wayland_client::protocol::wl_output;

use common::captures::{pixel_of, taken_picture};
use common::clock::{START_US, Stepped};
use common::devices::{FakeDevices, Queued};
use common::keyboard::us;
use common::logind::{
    Bus, Keeping, LogindStandIn, Say, said_by_logind_until, seat, seat_with, system_bus,
};
use common::motion::BLACK;
use common::world::{Told, Window, World, background, id, last_configure, near};

/// The Super key, which a window is dragged by.
const KEY_LEFTMETA: u32 = 125;
/// The left button.
const BTN_LEFT: u32 = 0x110;
/// A key that wakes a kiosk's screen.
const KEY_A: u32 = 30;

/// Two headless monitors, `LEFT-1` the primary at 60 Hz and `RIGHT-1` at
/// 75 Hz, both 320x240 -- the first as wide as `wiring` says --, drawn by
/// one renderer, as a device's heads are, numbered as `wiring` says; the
/// second plugged in while `wiring` says so. A rescan reads `wiring` into
/// `seen`, the heads the session is told of. It counts the frames each
/// drew, hands the session the flips of a head it does not have when asked
/// for flips, leaves its frames waiting for flips that never come while
/// `held` -- the second monitor's alone while `held_right`, until a flip
/// of it is `released` --, gives up the second monitor at its next frame when
/// `crowded`, as a device that refuses both at once, and fails to rescan
/// while `unreadable`. Each monitor shows a frame at the first of its own
/// vertical blanks after it is drawn, as a device's heads each have their
/// own, and never two at one.
#[derive(Debug)]
struct Pair {
    inner: Headless,
    /// The stepped clock both monitors present on, for the world its
    /// session serves.
    clock: Stepped,
    /// The time both monitors' vertical blanks are counted from.
    epoch_us: i64,
    /// When each monitor last showed a frame.
    last_shown: [i64; 2],
    wiring: Wiring,
    seen: Wiring,
    held: bool,
    held_right: bool,
    released: Vec<usize>,
    crowded: Crowded,
    unreadable: bool,
    drawn: [usize; 2],
    areas: Vec<Rectangle<Logical>>,
    /// How far the overview was open in each head's last frame.
    progress: [f64; 2],
    /// The predicted presentation of each frame each head drew.
    times: [Vec<i64>; 2],
    /// The monitor whose colours the second monitor's next frame maps
    /// anew, as a mode set that refuses a CRTC's colour pipeline does.
    recolour_at_right: Option<usize>,
    /// The heads mapped anew, until the session asks.
    recoloured: Vec<usize>,
    /// Every frame asked of the screen, by its head, in order.
    asked: Vec<usize>,
}

/// The monitors as they are plugged: whether the second is, each one's
/// serial, the first's width and the second's scale.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Wiring {
    plugged: bool,
    serials: [u64; 2],
    left_width: u32,
    right_scale: Scale,
}

/// Whether the screen gives up its second monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Crowded {
    /// It does not.
    No,
    /// At its next frame.
    AtNextFrame,
    /// It did, and has not said so yet.
    GaveUp,
}

impl Pair {
    /// A pair on a stepped clock of its own, whose vertical blanks fall on
    /// the clock's start plus whole refreshes.
    fn new() -> Self {
        let clock = Stepped::new();
        let epoch_us = clock.now();
        let inner = Headless::new(
            atomos_graphics::Size {
                width: 320,
                height: 240,
            },
            Scale::ONE,
            60_000,
            clock.moved(),
        )
        .expect("a headless screen");
        let wiring = Wiring {
            plugged: true,
            serials: [1, 2],
            left_width: 320,
            right_scale: Scale::ONE,
        };
        Self {
            inner,
            clock,
            epoch_us,
            last_shown: [0; 2],
            wiring,
            seen: wiring,
            held: false,
            held_right: false,
            released: Vec::new(),
            crowded: Crowded::No,
            unreadable: false,
            drawn: [0; 2],
            areas: Vec::new(),
            progress: [0.0; 2],
            times: [Vec::new(), Vec::new()],
            recolour_at_right: None,
            recoloured: Vec::new(),
            asked: Vec::new(),
        }
    }
}

/// `head` named `name` and numbered `serial`.
fn named(mut head: Head, name: &str, serial: u64) -> Head {
    name.clone_into(&mut head.name);
    head.serial = serial;
    head
}

impl Screen for Pair {
    fn clock(&self) -> Rc<dyn Now> {
        self.inner.clock()
    }

    fn renderer(&mut self) -> &mut atomos_graphics::Renderer {
        self.inner.renderer()
    }

    fn heads(&self) -> Vec<Head> {
        let seen = self.seen;
        let mut left = named(self.inner.heads().remove(0), "LEFT-1", seen.serials[0]);
        left.size.width = seen.left_width;
        let mut heads = vec![left];
        if seen.plugged {
            let mut right = named(self.inner.heads().remove(0), "RIGHT-1", seen.serials[1]);
            right.crtc = 1;
            right.refresh_millihertz = 75_000;
            right.scale = seen.right_scale;
            heads.push(right);
        }
        heads
    }

    fn render(
        &mut self,
        head: usize,
        desktop: &mut Desktop,
        view: &View,
        interval_us: i64,
        presentation_us: Option<i64>,
    ) -> Result<Rendered, Error> {
        if self.crowded == Crowded::AtNextFrame && self.seen.plugged {
            self.seen.plugged = false;
            self.wiring.plugged = false;
            self.crowded = Crowded::GaveUp;
            if head == 1 {
                return Ok(Rendered::Shown(self.inner.now_us()?));
            }
        }
        self.asked.push(head);
        if head == 1
            && let Some(mapped) = self.recolour_at_right.take()
        {
            self.recoloured.push(mapped);
        }
        self.drawn[head] += 1;
        self.areas.push(view.area());
        self.progress[head] = desktop.overview_progress();
        self.times[head].push(desktop.frame_time_us());
        let rendered = self
            .inner
            .render(0, desktop, view, interval_us, presentation_us)?;
        // The two monitors share one framebuffer here, whose scene compares
        // a frame with the other monitor's: a frame of the second held for
        // its flip is one drawn, as on buffers of its own.
        if head == 1 && self.held_right {
            return Ok(Rendered::Flipping);
        }
        Ok(match rendered {
            Rendered::Shown(_) if self.held => Rendered::Flipping,
            Rendered::Shown(_) => {
                let done_us = self.inner.now_us()?;
                // Never before the blank it was drawn for, as the session's
                // screens show a frame.
                let shown_us = extrapolate_next_interval_boundary(
                    self.epoch_us,
                    (done_us + 1).max(presentation_us.unwrap_or(i64::MIN)),
                    interval_us,
                )
                .max(self.last_shown[head] + interval_us);
                self.last_shown[head] = shown_us;
                Rendered::Shown(shown_us)
            }
            rendered => rendered,
        })
    }

    fn flips(&mut self) -> Result<Vec<(usize, Flip)>, Error> {
        let flip = Flip {
            time_us: self.inner.now_us()?,
            sequence: 1,
            drawing: Drawing::Unknown,
        };
        let mut flips = vec![(7, flip)];
        flips.extend(self.released.drain(..).map(|head| (head, flip)));
        Ok(flips)
    }

    fn rescan(&mut self) -> Result<bool, Error> {
        if self.unreadable {
            return Err(Error::Io(std::io::Error::other("the card is gone")));
        }
        if self.wiring.plugged && !self.seen.plugged {
            // Plugged in again: set anew, under a number of its own.
            self.wiring.serials[1] += 10;
        }
        let changed = self.wiring != self.seen;
        self.seen = self.wiring;
        Ok(changed)
    }

    fn is_busy(&self, head: usize) -> bool {
        self.inner.is_busy(head)
    }

    fn blank(&mut self) -> Result<(), Error> {
        self.inner.blank()
    }

    fn unblank(&mut self) {
        self.inner.unblank();
    }

    fn take_heads_changed(&mut self) -> bool {
        let gave_up = self.crowded == Crowded::GaveUp;
        if gave_up {
            self.crowded = Crowded::No;
        }
        gave_up
    }

    fn take_recoloured(&mut self) -> Vec<usize> {
        std::mem::take(&mut self.recoloured)
    }
}

/// A world on two monitors, the client bound to every global.
fn pair() -> World<Pair> {
    let pair = Pair::new();
    let clock = pair.clock.clone();
    let session = Session::new(pair, us(), None).expect("a session");
    World::serving_stepped(session, clock)
}

/// How many `wl_output` globals the client was told of and not told are
/// gone.
fn outputs(told: &Told) -> usize {
    told.globals
        .iter()
        .filter(|(_, interface, _)| interface == "wl_output")
        .count()
}

/// The names and versions of the `wl_output` globals the client was told
/// of and not told are gone, in the order told.
fn output_globals(told: &Told) -> Vec<(u32, u32)> {
    told.globals
        .iter()
        .filter(|(_, interface, _)| interface == "wl_output")
        .map(|&(name, _, version)| (name, version))
        .collect()
}

/// `window` given a new buffer and a frame callback, drawn on a screen
/// whose flips never come: the callback waits. Returns how many callbacks
/// were answered before.
fn hold_a_frame(world: &mut World<Pair>, window: &Window) -> usize {
    world.session.screen().held = true;
    let drawn = world.session.screen().drawn[0];
    let frames = world.told.done.len();
    let buffer = world.buffer(40, 30, 0xffff_0000);
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.damage_buffer(0, 0, 40, 30);
    let _frame = window.surface.frame(&world.handle(), ());
    window.surface.commit();
    for _ in 0..200 {
        world.pump();
        if world.session.screen().drawn[0] > drawn {
            break;
        }
        world.rest(std::time::Instant::now());
    }
    assert!(world.session.screen().drawn[0] > drawn, "the frame drawn");
    world.pump();
    assert_eq!(world.told.done.len(), frames, "no flip, no answer");
    frames
}

/// The last capture's flash, taken at `from_us`, drawn out by a frame a
/// refresh apart until it has ended, as the next capture waits for it to:
/// the time it ended by.
fn flash_out(world: &mut World<Pair>, from_us: i64) -> i64 {
    let mut now = from_us;
    loop {
        world.session.advance(now).expect("a frame");
        now += 16_667;
        if now > from_us + FLASH_US && world.session.desktop().flash().is_none() {
            return now;
        }
        assert!(now < from_us + 10 * FLASH_US, "the flash never ended");
    }
}

/// Each monitor's frame clock's state.
fn clock_states(world: &World<Pair>) -> Vec<atomos_compositor::frame_clock::State> {
    ["LEFT-1", "RIGHT-1"]
        .iter()
        .map(|name| {
            world
                .session
                .clock_of(name)
                .expect("a clock of its own")
                .state()
        })
        .collect()
}

/// The area of the window `world`'s desktop shows first.
fn first_window(world: &World<Pair>) -> Rectangle<Logical> {
    let desktop = world.session.desktop();
    let window = &desktop.windows()[0];
    let at = window.location.expect("a placed window");
    Rectangle::new(at, Size::new(40, 30))
}

#[test]
fn two_monitors_are_laid_side_by_side_each_an_output_with_its_own_clock() {
    let mut world = pair();
    world.until(|told| outputs(told) == 2, "both outputs");
    let desktop = world.session.desktop();
    assert_eq!(
        desktop.areas(),
        [
            Rectangle::new(Point::new(0, 0), Size::new(320, 240)),
            Rectangle::new(Point::new(320, 0), Size::new(320, 240)),
        ]
    );
    assert_eq!(desktop.output_names(), ["LEFT-1", "RIGHT-1"]);
    let right = world
        .session
        .clock_of("RIGHT-1")
        .expect("a clock of its own");
    assert_eq!(right.refresh_interval_us(), 13_333);
    assert_eq!(world.session.clock().refresh_interval_us(), 16_667);
    assert!(world.session.clock_of("NONE-1").is_none());
    // The pointer starts in the middle of the primary monitor.
    assert_eq!(desktop.pointer_position(), (160.0, 120.0));
}

#[test]
fn a_change_is_drawn_on_every_monitor_each_from_its_own_corner() {
    let mut world = pair();
    let window = world.shown(40, 30, 0xff00_ff00);
    let screen = world.session.screen();
    assert!(
        screen.drawn[0] >= 1 && screen.drawn[1] >= 1,
        "{:?}",
        screen.drawn
    );
    assert!(
        screen
            .areas
            .contains(&Rectangle::new(Point::new(320, 0), Size::new(320, 240)))
    );
    // A flip of a head the session does not have is no frame's: the frame
    // waiting for its own flip goes on waiting, its callback unanswered.
    let frames = hold_a_frame(&mut world, &window);
    let waiting = clock_states(&world);
    let now = world.now_us();
    world.session.flipped(now).expect("a stray flip read");
    world.pump();
    assert_eq!(world.told.done.len(), frames, "no answer for a stray flip");
    assert_eq!(clock_states(&world), waiting);
}

/// The attribution of frames (roadmap M22.426) waits for no monitor
/// unplugged -- its index names no head once the heads are laid out anew --
/// and for no surface destroyed, whose change no frame will show.
///
/// Verifies: M22.426. Technique: scenario. Oracle: specification.
#[test]
fn the_attribution_waits_for_no_monitor_unplugged_and_no_surface_destroyed() {
    let mut world = pair();
    world.session.set_attributing(true);
    let second = world.session.screen().drawn[1];
    let window = world.shown(40, 30, 0xff00_ff00);
    assert!(
        world.session.screen().drawn[1] > second,
        "the second monitor drew while the attribution counted"
    );
    // The second unplugged, the first draws a change alone: nothing waits
    // for the second.
    world.session.screen().wiring.plugged = false;
    let now = world.now_us();
    world
        .session
        .hotplugged(now)
        .expect("the monitors read again");
    world.until(|told| outputs(told) == 1, "the second's global gone");
    world.show(&window.surface, 40, 30, 0xff00_00ff);
    assert_eq!(world.session.desktop().attribution_waiting(), 0);
    // The frames held: the window's next change waits for one, and with
    // the window destroyed, for none.
    let _answered = hold_a_frame(&mut world, &window);
    let buffer = world.buffer(40, 30, 0xff00_ff00);
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.damage_buffer(0, 0, 40, 30);
    window.surface.commit();
    world.until_session(
        |session| session.desktop().attribution_waiting() == 1,
        "the change waiting for a frame",
    );
    window.toplevel.destroy();
    window.xdg_surface.destroy();
    window.surface.destroy();
    world.until_session(
        |session| session.desktop().attribution_waiting() == 0,
        "nothing waiting for the window destroyed",
    );
}

#[test]
fn a_motion_counts_the_frames_of_the_monitors_that_show_it_alone() {
    // Requirement (the counters of the motions, the brief's item 5; the
    // review of this block, finding 2): a monitor's frame counts as drawn
    // for a motion only where it shows the motion's window. Technique: a
    // pulse on the left monitor, the right one kept drawing by a window of
    // its own. Oracle: the frames each monitor drew.
    let mut world = pair();
    world.point(100.0, 100.0);
    let pulsing = world.shown(40, 30, 0xffff_ffff);
    world.point(480.0, 100.0);
    let other = world.shown(40, 30, 0xff00_00ff);
    let layer = world.layer(&pulsing.surface, (5, 5), (10, 10), BLACK);
    let _pulse = world.run(
        &layer.surface,
        atomos_motion_manager_v1::Motion::Pulse,
        (0, 0),
    );
    layer.surface.commit();
    world.pump();
    let frames = world.session.statistics().motion_frames();
    let drawn = world.session.screen().drawn;
    for blue in 0..30_u32 {
        world.show(&other.surface, 40, 30, 0xff00_0000 | blue);
    }
    let counted = world.session.statistics().motion_frames() - frames;
    let after = world.session.screen().drawn;
    let (left, right) = (after[0] - drawn[0], after[1] - drawn[1]);
    assert!(right >= 30, "{drawn:?} then {after:?}");
    assert!(
        counted > 0 && counted <= u64::try_from(left).expect("a count"),
        "{counted} counted, {left} drawn on the left, {right} on the right"
    );
}

#[test]
fn a_window_opens_on_the_monitor_the_pointer_is_on() {
    let mut world = pair();
    world.point(480.0, 100.0);
    let _window = world.shown(40, 30, 0xff00_00ff);
    // Centred on the right monitor: 320 + (320 - 40) / 2, (240 - 30) / 2.
    assert_eq!(first_window(&world).location, Point::new(460, 105));
    assert_eq!(world.told.bounds, Some((320, 240)));
}

/// The workspaces are the primary monitor's alone: a window on the
/// second shows whichever workspace is shown, there and in what the shell
/// is told, while the primary's windows stay on theirs.
///
/// Verifies: M22.7. Technique: state transition. Oracle: GNOME's present
/// default, `workspaces-only-on-primary` (gnome-shell 51.0
/// `data/00_org.gnome.shell.gschema.override:5`).
#[test]
fn a_window_on_the_second_monitor_shows_on_every_workspace() {
    let mut world = pair();
    world.point(100.0, 100.0);
    let _left = world.shown(40, 30, 0xffff_0000);
    world.point(480.0, 100.0);
    let _right = world.shown(40, 30, 0xff00_00ff);
    let workspace_of =
        |world: &World<Pair>, index: usize| world.session.desktop().windows()[index].workspace;
    let workspaces = |world: &World<Pair>| {
        let workspaces = world.session.desktop().workspaces();
        (workspaces.count(), workspaces.active())
    };
    world.session.desktop_mut().show_workspace(1);
    common::desktop::settled(&mut world);
    assert_eq!((workspace_of(&world, 0), workspace_of(&world, 1)), (0, 1));
    // The second monitor's window holds no workspace: the one shown is
    // as empty as before, and no new one follows it.
    assert_eq!(workspaces(&world), (2, 1));
    world.session.desktop_mut().show_workspace(0);
    common::desktop::settled(&mut world);
    assert_eq!((workspace_of(&world, 0), workspace_of(&world, 1)), (0, 0));
    assert_eq!(workspaces(&world), (2, 0));
}

/// The desktop's window of the surface numbered `protocol_id`.
fn window_of_surface(world: &World<Pair>, protocol_id: u32) -> &atomos_compositor::desktop::Window {
    use atomos_wayland_server::Resource as _;
    world
        .session
        .desktop()
        .windows()
        .iter()
        .find(|window| window.toplevel.wl_surface().id().protocol_id() == protocol_id)
        .expect("the window of the surface")
}

/// A window given back on the second monitor, kept on a workspace the
/// primary does not show, shows the one shown there and switches none as
/// it takes the focus; moved to another workspace by the shell, it stays
/// shown; moved by the person and followed, it is shown with the
/// workspace it was moved to. The workspaces are the primary's alone
/// (`workspaces-only-on-primary`, as above).
#[test]
fn a_window_given_back_or_moved_on_the_second_monitor_shows_the_workspace_shown() {
    use atomos_compositor::restoration::{Arrangement, Display, Identity, Layout, Record};
    use atomos_wayland_protocols::xdg_shell::client::xdg_wm_base;
    use atomos_wayland_server::Resource as _;
    use wayland_client::protocol::wl_compositor;

    let mut world = pair();
    let workspaces = |world: &World<Pair>| {
        let workspaces = world.session.desktop().workspaces();
        (workspaces.count(), workspaces.active())
    };
    // The primary's first two workspaces hold a window each: three.
    world.point(100.0, 100.0);
    let _first = world.shown(40, 30, 0xffff_0000);
    let _second = world.shown(40, 30, 0xff00_ff00);
    let second = world.session.desktop().windows()[1]
        .toplevel
        .wl_surface()
        .id();
    world.session.desktop_mut().carry_to_workspace(&second, 1);
    world.session.desktop_mut().show_workspace(0);
    common::desktop::settled(&mut world);
    assert_eq!(workspaces(&world), (3, 0));
    let notes = Identity::application("org.example.Notes", None).expect("an identity");
    let mut record = Record::default();
    let on_the_right = Layout {
        display: Display {
            connector: "RIGHT-1".to_owned(),
            make: "atomos".to_owned(),
            model: atomos_compositor::headless::NAME.to_owned(),
        },
        x: 30,
        y: 20,
        width: 100,
        height: 80,
        arrangement: Arrangement::Floating,
        fullscreen: false,
        workspace: 2,
    };
    assert!(record.keep(&notes, 0, on_the_right));
    world.session.desktop_mut().restore_from(record);
    let compositor: wl_compositor::WlCompositor = world.bind(
        "wl_compositor",
        atomos_wayland::compositor::COMPOSITOR_VERSION,
    );
    let wm_base: xdg_wm_base::XdgWmBase = world.bind("xdg_wm_base", 6);
    let handle = world.handle();
    let surface = compositor.create_surface(&handle, ());
    let xdg_surface = wm_base.get_xdg_surface(&surface, &handle, ());
    let toplevel = xdg_surface.get_toplevel(&handle, ());
    toplevel.set_app_id(common::wire("org.example.Notes"));
    world.told.configure = None;
    surface.commit();
    world.until(|told| told.configure.is_some(), "the first configure");
    let serial = world.told.configure.take().expect("a serial");
    xdg_surface.ack_configure(serial);
    world.show(&surface, 100, 80, 0xff00_00ff);
    common::desktop::settled(&mut world);
    let protocol_id = id(&surface);
    assert!(
        window_of_surface(&world, protocol_id)
            .location
            .is_some_and(|at| at.x >= 320)
    );
    assert_eq!(window_of_surface(&world, protocol_id).workspace, 0);
    assert_eq!(workspaces(&world), (3, 0));
    // Moved by the shell to the second workspace: it shows the first still.
    let (number, right) = (
        window_of_surface(&world, protocol_id).number,
        window_of_surface(&world, protocol_id)
            .toplevel
            .wl_surface()
            .id(),
    );
    world
        .session
        .desktop_mut()
        .move_window_to_workspace(number, 1)
        .expect("a workspace there is");
    common::desktop::settled(&mut world);
    assert_eq!(window_of_surface(&world, protocol_id).workspace, 0);
    assert_eq!(workspaces(&world), (3, 0));
    // Moved by the person, followed: the second shown, and it with it.
    world.session.desktop_mut().carry_to_workspace(&right, 1);
    common::desktop::settled(&mut world);
    assert_eq!(workspaces(&world), (3, 1));
    assert_eq!(window_of_surface(&world, protocol_id).workspace, 1);
}

/// A window of the second monitor, dragged in the overview onto a
/// workspace of the strip, goes there on the primary, whose workspaces
/// they are: left on the second monitor it would show on every one.
///
/// Verifies: M22.7. Technique: state transition. Oracle: gnome-shell 51.0
/// `ThumbnailsBox.acceptDrop`, `moveWindowToMonitorAndWorkspace`.
#[test]
fn a_window_of_the_second_monitor_dragged_onto_a_workspace_goes_there_on_the_primary() {
    use atomos_wayland_server::Resource as _;

    let mut world = pair();
    world.point(100.0, 100.0);
    let _left = world.shown(40, 30, 0xffff_0000);
    world.point(480.0, 100.0);
    let right = world.shown(40, 30, 0xff00_00ff);
    let protocol_id = id(&right.surface);
    let thumbnails = common::desktop::overview_with_a_strip(&mut world);
    assert_eq!(thumbnails.len(), 2);
    let window = window_of_surface(&world, protocol_id)
        .toplevel
        .wl_surface()
        .id();
    let slot = world
        .session
        .desktop()
        .overview_slot(&window)
        .expect("a slot on the primary");
    let (x, y) = common::desktop::middle(slot);
    world.point(x, y);
    world.button(BTN_LEFT, true);
    let (x, y) = common::desktop::middle(thumbnails[1]);
    world.point(x, y);
    assert!(world.session.desktop().is_window_dragged());
    world.button(BTN_LEFT, false);
    let moved = window_of_surface(&world, protocol_id);
    assert_eq!(moved.workspace, 1);
    assert!(
        moved.location.is_some_and(|at| at.x + 40 <= 320),
        "{:?}",
        moved.location
    );
}

/// A window shown on the second monitor, lit, is seen there though the
/// primary shows nothing of it: never hidden, never suspended.
#[test]
fn a_window_shown_on_a_second_lit_monitor_stays_unsuspended() {
    use atomos_wayland_server::Resource as _;
    let mut world = pair();
    world.point(480.0, 100.0);
    let _window = world.shown(40, 30, 0xff00_00ff);
    assert_eq!(first_window(&world).location, Point::new(460, 105));
    let id = world.session.desktop().windows()[0]
        .toplevel
        .wl_surface()
        .id();
    world.until_session(
        |session| session.desktop().is_exposed(&id),
        "the window seen on the second monitor",
    );
    // Twice the delay a hidden window is suspended after, the session
    // driven at each time it names.
    let until_us = world.now_us() + 2 * SUSPEND_AFTER_US;
    loop {
        world.pump();
        assert_eq!(
            world.session.desktop().windows()[0].suspension,
            Suspension::Active
        );
        let now = world.now_us();
        if now >= until_us {
            break;
        }
        let next = world
            .session
            .deadline()
            .map_or(until_us, |due| due.min(until_us));
        world.reach(next);
    }
    assert!(world.session.desktop().is_exposed(&id));
}

#[test]
fn a_picture_of_the_screen_holds_every_monitor_side_by_side() {
    let mut world = pair();
    world.point(480.0, 100.0);
    let _window = world.shown(40, 30, 0xff00_00ff);
    assert_eq!(first_window(&world).location, Point::new(460, 105));
    let now = world.now_us();
    // The whole screen: both monitors, 320 wide each, side by side.
    let whole = taken_picture(
        &mut world,
        Asked {
            area: None,
            cursor: false,
        },
        now,
    );
    assert_eq!((whole.width, whole.height), (640, 240));
    assert_eq!(whole.pixels.len(), 640 * 240 * 4);
    // The window on the right monitor, where the desktop placed it, and
    // nothing of it on the left one.
    let blue = |[red, green, blue, _]: [u8; 4]| red < 0x10 && green < 0x10 && blue > 0xf0;
    assert!(
        blue(pixel_of(&whole, 470, 110)),
        "{:?}",
        pixel_of(&whole, 470, 110)
    );
    assert!(
        !blue(pixel_of(&whole, 150, 110)),
        "{:?}",
        pixel_of(&whole, 150, 110)
    );
    // An area of the right monitor is told in the screen's logical pixels, once
    // the first picture's flash has ended.
    let after = flash_out(&mut world, now);
    let area = taken_picture(
        &mut world,
        Asked {
            area: Some(Rectangle::new(Point::new(460, 105), Size::new(40, 30))),
            cursor: false,
        },
        after,
    );
    assert_eq!((area.width, area.height), (40, 30));
    assert!(blue(pixel_of(&area, 0, 0)), "{:?}", pixel_of(&area, 0, 0));
    assert!(
        blue(pixel_of(&area, 39, 29)),
        "{:?}",
        pixel_of(&area, 39, 29)
    );
    // An area reaching past the right monitor's edge holds no pixel there.
    assert!(matches!(
        world.session.capture(
            Asked {
                area: Some(Rectangle::new(Point::new(620, 0), Size::new(40, 30))),
                cursor: false,
            },
            after,
            Delivery {
                to: mpsc::channel().0,
                wake: None,
            },
        ),
        Err(capture::Error::Outside { .. })
    ));
}

#[test]
fn a_window_dragged_to_an_edge_is_tiled_on_the_monitor_the_pointer_is_on() {
    let mut world = pair();
    world.point(100.0, 100.0);
    let window = world.shown(300, 80, 0xff00_00ff);
    assert_eq!(first_window(&world).location, Point::new(10, 80));
    // Taken near its left edge and dragged until its middle is on the right
    // monitor, the pointer far from every edge of the left one: no tile.
    world.point(15.0, 100.0);
    world.key(KEY_LEFTMETA, true);
    world.button(BTN_LEFT, true);
    world.point(180.0, 100.0);
    assert_eq!(first_window(&world).location, Point::new(175, 80));
    assert_eq!(world.session.desktop().snap(), None);
    // At the left monitor's right edge, its middle still on the right one:
    // tiled to the right of the left monitor, where the pointer is.
    world.point(300.0, 100.0);
    assert_eq!(
        world.session.desktop().snap(),
        Some(Snap::Tile(Side::Right))
    );
    let before = world.told.toplevel.len();
    world.button(BTN_LEFT, false);
    world.key(KEY_LEFTMETA, false);
    world.until(|told| told.toplevel.len() > before, "a configure");
    let (width, height, _) = world.told.toplevel.last().cloned().expect("a configure");
    assert_eq!((width, height), (160, 240));
    let serial = world.told.configure.take().expect("a configure to answer");
    window.xdg_surface.ack_configure(serial);
    world.show(&window.surface, width, height, 0xff00_00ff);
    assert_eq!(first_window(&world).location, Point::new(160, 0));
}

#[test]
fn a_window_dragged_onto_a_denser_monitor_enters_it_and_takes_its_scale() {
    // Requirement (M22.9, porting record D-40 and D-41): each surface is
    // told the outputs it is on, and drawn at the scale of the one it lies
    // mostly on. Technique: state transition -- on the primary, across
    // both, mostly on the second, wholly on it. Oracle: the protocols'
    // texts -- wl_surface.enter and leave once per change, the preferred
    // scale in 120ths and its ceiling as the buffer scale -- and the
    // layout: the second monitor's 320x240 pixels at 2 are 160x120 logical
    // pixels to the right of the first.
    let mut pair = Pair::new();
    pair.wiring.right_scale = Scale::from_120ths(240).expect("a scale");
    pair.seen = pair.wiring;
    let clock = pair.clock.clone();
    let session = Session::new(pair, us(), None).expect("a session");
    let mut world = World::serving_stepped(session, clock);
    world.until(|told| outputs(told) == 2, "both outputs");
    assert_eq!(
        world.session.desktop().areas(),
        [
            Rectangle::new(Point::new(0, 0), Size::new(320, 240)),
            Rectangle::new(Point::new(320, 0), Size::new(160, 120)),
        ]
    );
    // The client binds both outputs: the first by itself, the second here.
    let (right_name, _) = output_globals(&world.told)[1];
    let right: wl_output::WlOutput = world.bind_name(right_name, 4);
    world.pump();
    let right = right.id().protocol_id();
    let manager: wp_fractional_scale_manager_v1::WpFractionalScaleManagerV1 =
        world.bind("wp_fractional_scale_manager_v1", 1);
    world.point(100.0, 100.0);
    let window = world.window();
    let _scale = manager.get_fractional_scale(&window.surface, &world.handle(), ());
    world.show(&window.surface, 40, 30, 0xff00_00ff);
    assert_eq!(first_window(&world).location, Point::new(140, 105));
    let surface = id(&window.surface);
    let told = |world: &mut World<Pair>| std::mem::take(&mut world.told.surfaces);
    let entered = told(&mut world);
    let left = entered
        .iter()
        .find_map(|line| line.strip_prefix(&format!("enter {surface} ")))
        .and_then(|output| output.parse::<u32>().ok())
        .expect("the window entered the first output");
    assert_ne!(left, right);
    assert_eq!(
        entered,
        [
            format!("buffer scale {surface} 1"),
            format!("enter {surface} {left}")
        ]
    );
    assert_eq!(world.told.preferred_scale, Some(120));
    // Dragged until it straddles both, most of it on the first -- 30 by 30
    // there, 10 by 15 on the second -- on both, at the first's scale.
    world.point(150.0, 110.0);
    world.key(KEY_LEFTMETA, true);
    world.button(BTN_LEFT, true);
    world.point(300.0, 110.0);
    world.show(&window.surface, 40, 30, 0xff00_00ff);
    assert_eq!(first_window(&world).location, Point::new(290, 105));
    assert_eq!(told(&mut world), [format!("enter {surface} {right}")]);
    assert_eq!(world.told.preferred_scale, Some(120));
    // Most of it on the second -- 10 by 30 on the first, 30 by 30 there:
    // the second's scale, 2.
    world.point(320.0, 60.0);
    world.show(&window.surface, 40, 30, 0xff00_00ff);
    assert_eq!(first_window(&world).location, Point::new(310, 55));
    world.until(
        |told| told.preferred_scale == Some(240),
        "the second's scale",
    );
    assert_eq!(told(&mut world), [format!("buffer scale {surface} 2")]);
    // Wholly on it, away from its edges: the first left.
    world.point(400.0, 60.0);
    world.button(BTN_LEFT, false);
    world.key(KEY_LEFTMETA, false);
    world.show(&window.surface, 40, 30, 0xff00_00ff);
    assert_eq!(first_window(&world).location, Point::new(390, 55));
    assert_eq!(told(&mut world), [format!("leave {surface} {left}")]);
    assert_eq!(world.told.preferred_scale, Some(240));
    pictured_at_the_highest_scale(&mut world);
    // The second monitor unplugged: the window on the first again, told
    // it left the second and entered the first, and the first's scale.
    world.session.screen().wiring.plugged = false;
    let now = world.now_us();
    world
        .session
        .hotplugged(now)
        .expect("the monitors read again");
    world.until(|told| outputs(told) == 1, "the second's global gone");
    world.until(
        |told| told.preferred_scale == Some(120),
        "the first's scale",
    );
    let mut lines = told(&mut world);
    lines.sort();
    assert_eq!(
        lines,
        [
            format!("buffer scale {surface} 1"),
            format!("enter {surface} {left}"),
            format!("leave {surface} {right}"),
        ]
    );
}

/// Pictures of `world`'s screen -- a 40x30 window at (390, 55) wholly on
/// the second monitor at 2, the first at 1 -- each at the highest scale of
/// the monitors it shows.
fn pictured_at_the_highest_scale(world: &mut World<Pair>) {
    // A picture of the window has the second's pixels: 40x30 logical at 2;
    // one of the first alone, the first's; one of the screen, every
    // monitor at the highest scale, as gnome-shell's.
    let blue = |[red, green, blue, _]: [u8; 4]| red < 0x10 && green < 0x10 && blue > 0xf0;
    // The session's own clock, which its screen presents on: a time of
    // another clock lies ahead of every presentation, so that each frame
    // the flash asks for is presented within the same turn, and the turn
    // draws on without end.
    let now = world.now_us();
    let window_area = Some(Rectangle::new(Point::new(390, 55), Size::new(40, 30)));
    let picture = |world: &mut World<Pair>, area, at_us| {
        taken_picture(
            world,
            Asked {
                area,
                cursor: false,
            },
            at_us,
        )
    };
    let window_picture = picture(world, window_area, now);
    assert_eq!((window_picture.width, window_picture.height), (80, 60));
    for (x, y) in [(0, 0), (79, 59)] {
        let shown = pixel_of(&window_picture, x, y);
        assert!(blue(shown), "{shown:?} at ({x}, {y})");
    }
    let after = flash_out(world, now);
    let first = Some(Rectangle::new(Point::new(10, 10), Size::new(20, 20)));
    let first_picture = picture(world, first, after);
    assert_eq!((first_picture.width, first_picture.height), (20, 20));
    let after = flash_out(world, after);
    let whole = picture(world, None, after);
    assert_eq!((whole.width, whole.height), (960, 480));
    let corner = pixel_of(&whole, 780, 110);
    assert!(blue(corner), "{corner:?}");
}

#[test]
fn an_area_beside_a_wide_monitor_is_drawn_in_a_framebuffer_of_its_own_size() {
    // Requirement (M22.9, M22.10): a capture of an area draws the area
    // alone, at the highest scale of the outputs it shows. Technique:
    // boundary -- a screen whose whole logical space at that scale, 9160
    // by 2 = 18320 pixels wide, is past what the renderer can draw into
    // (llvmpipe's and i915's 16384), and an area of 10x10 on its denser
    // monitor. Oracle: the picture is 20x20, the background's.
    let mut pair = Pair::new();
    pair.wiring.left_width = 9000;
    pair.wiring.right_scale = Scale::from_120ths(240).expect("a scale");
    pair.seen = pair.wiring;
    let clock = pair.clock.clone();
    let session = Session::new(pair, us(), None).expect("a session");
    let mut world = World::serving_stepped(session, clock);
    world.until(|told| outputs(told) == 2, "both outputs");
    assert_eq!(
        world.session.desktop().areas()[1].location,
        Point::new(9000, 0)
    );
    let now = world.now_us();
    let picture = taken_picture(
        &mut world,
        Asked {
            area: Some(Rectangle::new(Point::new(9010, 10), Size::new(10, 10))),
            cursor: false,
        },
        now,
    );

    assert_eq!((picture.width, picture.height), (20, 20));
    for (x, y) in [(0, 0), (19, 19)] {
        let shown = pixel_of(&picture, x, y);
        assert!(near(shown, background()), "{shown:?} at ({x}, {y})");
    }
}

#[test]
fn an_absolute_pointer_reaches_every_monitor() {
    let bus = Bus::start("compositor-logind");
    let _stand_in = LogindStandIn::start(&bus, Keeping::default());
    let devices = FakeDevices::holding(vec![Queued::Event(Event::Position {
        time_us: START_US,
        x: 600.0,
        y: 100.0,
    })]);
    let played = Rc::clone(&devices.played);
    let pair = Pair::new();
    let clock = pair.clock.clone();
    let session = Session::new(pair, us(), Some(seat_with(&bus, devices))).expect("a session");
    let mut world = World::serving_stepped(session, clock);
    world
        .session
        .read_devices(world.now_us())
        .expect("the devices read");
    // Counted on both monitors side by side, as Mutter maps a tablet to the
    // whole stage: the point is on the right one.
    assert_eq!(played.borrow().spans.last(), Some(&(640, 240)));
    assert_eq!(world.session.desktop().pointer_position(), (600.0, 100.0));
}

/// Opens the overview with a window opened where the pointer was, at
/// `(x, y)`, the pointer then moved to `(to_x, to_y)`, on two monitors on
/// a stepped clock, and drives the session as its own loop does, at the
/// times it names, with no client read ([`World::step`]), until it names
/// none; answers the predicted
/// presentation of each frame each monitor drew from the key on, and the
/// overview's progress in each one's last.
fn passage_drawn(at: (f64, f64), to: (f64, f64)) -> ([Vec<i64>; 2], [f64; 2]) {
    let mut world = pair();
    world.point(at.0, at.1);
    // The passage takes every window shown, focused or not.
    let _window = world.unasked(40, 30, 0xff00_00ff);
    world.point(to.0, to.1);
    let at_us = world.now_us();
    for pressed in [true, false] {
        world.session.input(
            Event::Key {
                time_us: at_us,
                code: KEY_LEFTMETA,
                pressed,
            },
            at_us,
        );
    }
    assert!(world.session.desktop().is_overview_shown());
    let before = world
        .session
        .screen()
        .times
        .clone()
        .map(|times| times.len());
    // Until it names no time, every monitor having drawn what it was
    // asked: ten passages' time at the most. The key asked the window's
    // client whether it answers, and no client is read here: the bound of
    // that question, past the passage, is no time of the passage's.
    let until_us = world.now_us() + 10 * ANIMATION_US;
    while world
        .session
        .deadline()
        .is_some_and(|deadline| deadline < until_us)
        && world.step()
    {}
    let screen = world.session.screen();
    let times = [0, 1].map(|head| screen.times[head][before[head]..].to_vec());
    (times, screen.progress)
}

/// The refresh interval of a monitor at `refresh_millihertz`, in
/// microseconds, as the frame clock rounds it.
const fn refresh_us(refresh_millihertz: i64) -> i64 {
    (1_000_000_000 + refresh_millihertz / 2) / refresh_millihertz
}

/// Whether each of `times` is one refresh at `refresh_millihertz` after the
/// one before.
fn at_its_rate(times: &[i64], refresh_millihertz: i64) -> bool {
    times
        .windows(2)
        .all(|pair| pair[1] - pair[0] == refresh_us(refresh_millihertz))
}

#[test]
fn the_overview_s_passage_is_drawn_on_the_primary_alone_where_nothing_else_moves() {
    // The window on the primary, the pointer on the other monitor: the
    // passage's every frame asks the primary for its next, at its 60 Hz,
    // from its start to its end; the other draws the key's frame and
    // nothing of the passage, which changes nothing it shows.
    let (times, progress) = passage_drawn((100.0, 100.0), (480.0, 100.0));
    // Its start, one at each refresh of its duration, and its end.
    let refresh = refresh_us(60_000);
    let frames = usize::try_from((ANIMATION_US + refresh - 1) / refresh + 1).expect("a count");
    assert_eq!(times[0].len(), frames, "{times:?}");
    assert!(at_its_rate(&times[0], 60_000), "{times:?}");
    assert_eq!(times[1].len(), 1, "{times:?}");
    assert_eq!(progress[0], 1.0);
}

#[test]
fn the_overview_s_passage_is_drawn_on_a_monitor_a_window_leaves_for_its_slot() {
    // The window on the other monitor goes to its slot on the primary:
    // both show it on its way, each at its own rate, the 60 Hz and the
    // 75 Hz one alike, through the passage's duration to its end.
    let (times, progress) = passage_drawn((480.0, 100.0), (480.0, 100.0));
    println!("the frames of each monitor: {times:?}");
    assert!(at_its_rate(&times[0], 60_000), "{times:?}");
    assert!(at_its_rate(&times[1], 75_000), "{times:?}");
    // The other monitor from its first refresh after the passage's start
    // to its first at or after the end, which it shows.
    let (primary, other) = (&times[0], &times[1]);
    assert!(
        (0..refresh_us(75_000)).contains(&(other[0] - primary[0])),
        "{times:?}"
    );
    let end = *primary.last().expect("frames");
    assert!(
        (end..end + refresh_us(75_000)).contains(other.last().expect("frames")),
        "{times:?}"
    );
    assert_eq!(progress, [1.0, 1.0]);
}

#[test]
fn frames_that_change_nothing_ask_for_no_more_while_the_overview_moves() {
    // No window: the overview's passage changes nothing either head shows.
    let mut session = Session::new(Pair::new(), us(), None).expect("a session");
    let start = session.now_us().expect("the clock");
    session.dispatch_clients(start).expect("no clients");
    session.advance(start).expect("the first frames");
    let at_us = session.now_us().expect("the clock");
    for pressed in [true, false] {
        session.input(
            Event::Key {
                time_us: at_us,
                code: KEY_LEFTMETA,
                pressed,
            },
            at_us,
        );
    }
    assert!(session.desktop().is_damaged());
    let drawn = session.screen().drawn;
    // Late, so that every frame's answer is due at once: each head draws
    // its frame, unchanged, and the turn ends -- no head asks the other
    // for another frame of the same time, without end.
    session.advance(at_us + 1_000_000).expect("the frames");
    let screen = session.screen();
    assert!(
        screen.drawn[0] <= drawn[0] + 2 && screen.drawn[1] <= drawn[1] + 2,
        "{drawn:?} then {:?}",
        screen.drawn
    );
}

#[test]
fn a_dialog_opens_over_its_parent_on_the_parent_s_monitor() {
    let mut world = pair();
    world.point(480.0, 100.0);
    let parent = world.shown(200, 150, 0xffff_0000);
    assert_eq!(first_window(&world).location, Point::new(380, 45));
    // The pointer gone to the left monitor, a dialog of the parent on the
    // right one is centred over it a third down, as Mutter places it.
    world.point(100.0, 100.0);
    let child = world.window();
    child.toplevel.set_parent(Some(&parent.toplevel));
    world.show(&child.surface, 100, 60, 0xff00_ff00);
    let places: Vec<Option<Point<Logical>>> = world
        .session
        .desktop()
        .windows()
        .iter()
        .map(|window| window.location)
        .collect();
    assert_eq!(
        places,
        [Some(Point::new(380, 45)), Some(Point::new(430, 75))]
    );
}

#[test]
fn the_pointer_is_held_to_the_monitors() {
    let mut world = pair();
    world.point(1000.0, -50.0);
    assert_eq!(world.session.desktop().pointer_position(), (639.0, 0.0));
    world.point(330.5, 100.0);
    assert_eq!(world.session.desktop().pointer_position(), (330.5, 100.0));
}

#[test]
fn a_monitor_unplugged_takes_its_output_and_brings_its_windows_onto_the_primary() {
    let mut world = pair();
    world.point(480.0, 100.0);
    let _right = world.shown(40, 30, 0xff00_00ff);
    world.point(100.0, 100.0);
    world.session.screen().wiring.plugged = false;
    let now = world.now_us();
    world
        .session
        .hotplugged(now)
        .expect("the monitors read again");
    world.until(|told| outputs(told) == 1, "the output's global gone");
    let desktop = world.session.desktop();
    assert_eq!(desktop.output_names(), ["LEFT-1"]);
    // The window, on no monitor now, is centred on the primary.
    assert_eq!(first_window(&world).location, Point::new(140, 105));
    assert!(world.session.clock_of("RIGHT-1").is_none());
    let said = common::named(world.session.take_said());
    assert!(
        said.contains(&(
            Priority::Notice,
            COMPOSITOR_MONITORS_LAID_OUT.id,
            String::from("the monitors are LEFT-1")
        )),
        "{said:?}"
    );
    // Plugged in again: an output of its own once more, the global of the
    // one gone removed.
    world.session.screen().wiring.plugged = true;
    let now = world.now_us();
    world
        .session
        .hotplugged(now)
        .expect("the monitors read again");
    world.until(|told| outputs(told) == 2, "the output back");
    // A rescan that finds nothing changed changes nothing.
    let before = world.session.desktop().areas();
    world
        .session
        .hotplugged(world.now_us())
        .expect("nothing to read again");
    assert_eq!(world.session.desktop().areas(), before);
}

/// Pumps `world` until the second monitor drew more than `drawn` frames,
/// within the harness's patience -- its frames on their way released
/// where `releasing`, for its clock draws no frame while two wait.
#[track_caller]
fn until_right_drew(world: &mut World<Pair>, drawn: usize, releasing: bool) {
    let started = std::time::Instant::now();
    loop {
        if releasing {
            world.session.screen().released.push(1);
            world
                .session
                .flipped(world.now_us())
                .expect("the flip read");
        }
        world.pump();
        if world.session.screen().drawn[1] > drawn {
            return;
        }
        assert!(
            started.elapsed() < Timeout::Answer.duration(),
            "the second monitor never drew: {:?}",
            world.session.clock_of("RIGHT-1")
        );
        world.rest(started + Timeout::Answer.duration());
    }
}

/// Verifies: FL-15. Technique: state-transition -- a monitor unplugged
/// with a frame on its way and plugged in again on the same CRTC, its
/// frame clock counting from the start again. Oracle: the frames the test
/// released, by their dispatch.
///
/// Each frame's record says its own frame's presentation (decision 0256
/// amended).
#[test]
fn a_frame_on_its_way_as_its_monitor_goes_is_never_taken_for_a_frame_of_the_monitor_set_anew() {
    let mut world = pair();
    world.until(|told| outputs(told) == 2, "both outputs");
    world.session.set_debug_detail(true);
    // A window on the second monitor, whose frames wait for flips the test
    // releases.
    world.session.screen().held_right = true;
    world.point(480.0, 100.0);
    let drawn = world.session.screen().drawn[1];
    let _window = world.shown(40, 30, 0xff00_00ff);
    until_right_drew(&mut world, drawn, false);
    // Unplugged with its frame on its way, and plugged in again.
    world.session.screen().wiring.plugged = false;
    let unplugged_us = world.now_us();
    world.session.hotplugged(unplugged_us).expect("read again");
    world.until(|told| outputs(told) == 1, "the output gone");
    world.session.screen().wiring.plugged = true;
    let plugged_us = world.now_us();
    world.session.hotplugged(plugged_us).expect("read again");
    world.until(|told| outputs(told) == 2, "the output back");
    // The window went onto the primary; one mapped where the pointer is,
    // on the monitor set anew, draws there.
    world.point(480.0, 100.0);
    let window = world.shown(40, 30, 0xff00_ff00);
    // The monitor set anew draws, a frame each round, each released once
    // drawn, until its clock has counted past the frame its predecessor
    // left on its way.
    for pixel in 0..12 {
        let drawn = world.session.screen().drawn[1];
        let buffer = world.buffer(40, 30, 0xff00_0000 | pixel);
        window.surface.attach(Some(&buffer), 0, 0);
        window.surface.damage_buffer(0, 0, 40, 30);
        window.surface.commit();
        until_right_drew(&mut world, drawn, true);
    }
    // The last frames released too.
    for _ in 0..2 {
        world.session.screen().released.push(1);
    }
    world
        .session
        .flipped(world.now_us())
        .expect("the flip read");
    world.session.set_debug_detail(false);
    let records: Vec<atomos_compositor_interface::frame_record::Record> = world
        .session
        .take_frame_records()
        .into_iter()
        .flat_map(|lines| atomos_compositor_interface::frame_record::read(&lines).expect("records"))
        .filter(|record| record.output == 1 && record.submit_us.is_some())
        .collect();
    let (before, after): (Vec<_>, Vec<_>) = records
        .iter()
        .partition(|record| record.dispatch_us < unplugged_us);
    // The frame the unplugged monitor left on its way was never shown.
    let left = before.last().expect("the frame left on its way");
    assert_eq!(left.presented, None, "{records:?}");
    // The frame of the monitor set anew of the same count was released,
    // and is shown as its own.
    let anew = after
        .iter()
        .find(|record| record.dispatch_us >= plugged_us && record.frame == left.frame)
        .unwrap_or_else(|| panic!("{records:?}"));
    assert!(anew.presented.is_some(), "{records:?}");
}

#[test]
fn a_window_floating_again_on_a_monitor_unplugged_before_its_answer_lands_on_the_primary() {
    use atomos_wayland_server::Resource as _;
    let mut world = pair();
    world.point(480.0, 100.0);
    let window = world.shown(40, 30, 0xff00_00ff);
    let id = world.session.desktop().windows()[0]
        .toplevel
        .wl_surface()
        .id();
    // Maximised on the right monitor, and answered.
    let before = world.told.toplevel.len();
    assert!(world.session.desktop_mut().set_mode(&id, Mode::Maximised));
    world.until(|told| told.toplevel.len() > before, "a configure");
    let answer = |world: &mut World<Pair>| {
        let (width, height, _) = world.told.toplevel.last().cloned().expect("a configure");
        let serial = world.told.configure.take().expect("a configure to answer");
        window.xdg_surface.ack_configure(serial);
        world.show(&window.surface, width, height, 0xff00_00ff);
    };
    answer(&mut world);
    assert_eq!(first_window(&world).location, Point::new(320, 0));
    // Floating again, its place on the right monitor -- which is unplugged
    // before the client answers: the place it takes is on the primary.
    let before = world.told.toplevel.len();
    assert!(world.session.desktop_mut().set_mode(&id, Mode::Floating));
    world.until(|told| told.toplevel.len() > before, "a configure");
    world.session.screen().wiring.plugged = false;
    world
        .session
        .hotplugged(world.now_us())
        .expect("the monitors read again");
    world.until(|told| outputs(told) == 1, "the output's global gone");
    answer(&mut world);
    assert_eq!(first_window(&world).location, Point::new(140, 105));
}

#[test]
fn a_window_waiting_for_its_answer_on_the_primary_keeps_its_place_when_another_monitor_goes() {
    use atomos_wayland_server::Resource as _;
    let mut world = pair();
    world.point(100.0, 100.0);
    let window = world.shown(40, 30, 0xff00_00ff);
    let id = world.session.desktop().windows()[0]
        .toplevel
        .wl_surface()
        .id();
    // Maximised on the primary, and not answered yet when the right
    // monitor goes: the place it takes once answered is the primary's.
    let before = world.told.toplevel.len();
    assert!(world.session.desktop_mut().set_mode(&id, Mode::Maximised));
    world.until(|told| told.toplevel.len() > before, "a configure");
    world.session.screen().wiring.plugged = false;
    world
        .session
        .hotplugged(world.now_us())
        .expect("the monitors read again");
    world.until(|told| outputs(told) == 1, "the output's global gone");
    let (width, height, _) = world.told.toplevel.last().cloned().expect("a configure");
    assert_eq!((width, height), (320, 240));
    let serial = world.told.configure.take().expect("a configure to answer");
    window.xdg_surface.ack_configure(serial);
    world.show(&window.surface, width, height, 0xff00_00ff);
    assert_eq!(first_window(&world).location, Point::new(0, 0));
}

#[test]
fn a_window_on_the_primary_stays_where_it_is_when_another_monitor_goes() {
    let mut world = pair();
    let _left = world.shown(40, 30, 0xff00_ff00);
    let placed = first_window(&world).location;
    world.session.screen().wiring.plugged = false;
    world
        .session
        .hotplugged(world.now_us())
        .expect("the monitors read again");
    assert_eq!(first_window(&world).location, placed);
}

#[test]
fn a_screen_without_hot_plug_says_none_and_a_failure_is_said_whole() {
    let mut world = pair();
    assert!(!world.session.read_hot_plugs());
    let failure = Error::Io(std::io::Error::other("the card is gone"));
    world
        .session
        .say_failure("the monitors could not be read", &failure);
    let said = common::named(world.session.take_said());
    assert_eq!(
        said.last(),
        Some(&(
            Priority::Warning,
            COMPOSITOR_SCREEN_FAILURE.id,
            String::from(
                "the monitors could not be read: the display's file descriptor failed: the card is gone"
            )
        ))
    );
}

#[test]
fn a_monitor_set_anew_on_the_primary_s_connector_answers_the_frames_on_their_way() {
    let mut world = pair();
    let window = world.shown(40, 30, 0xff00_ff00);
    // A frame drawn whose flip never comes: its callback waits.
    let frames = hold_a_frame(&mut world, &window);
    // The primary's connector set anew: its frames are answered now, and
    // it starts on a clock of its own.
    let screen = world.session.screen();
    screen.wiring.serials[0] = 5;
    screen.held = false;
    world
        .session
        .hotplugged(world.now_us())
        .expect("the monitors read again");
    world.until(|told| told.done.len() > frames, "the frame answered");
}

#[test]
fn a_configuration_the_screen_cannot_show_whole_gives_up_a_monitor() {
    let mut world = pair();
    world.until(|told| outputs(told) == 2, "both outputs");
    world.session.screen().crowded = Crowded::AtNextFrame;
    let _window = world.shown(40, 30, 0xff00_ff00);
    world.until(|told| outputs(told) == 1, "the output's global gone");
    assert_eq!(world.session.desktop().output_names(), ["LEFT-1"]);
    assert!(world.session.clock_of("RIGHT-1").is_none());
}

#[test]
fn a_monitor_that_grows_moves_the_one_beside_it_and_an_unplaced_window_waits() {
    let mut world = pair();
    // A window not yet drawn has no place to be brought to.
    let window = world.window();
    world.session.screen().wiring.left_width = 400;
    world
        .session
        .hotplugged(world.now_us())
        .expect("the monitors read again");
    world.pump();
    assert_eq!(
        world.session.desktop().areas(),
        [
            Rectangle::new(Point::new(0, 0), Size::new(400, 240)),
            Rectangle::new(Point::new(400, 0), Size::new(320, 240)),
        ]
    );
    assert_eq!(world.session.desktop().windows()[0].location, None);
    world.show(&window.surface, 40, 30, 0xff00_ff00);
    // A point between the monitors and below them is the nearest's.
    world.point(1000.0, 500.0);
    assert_eq!(world.session.desktop().pointer_position(), (719.0, 239.0));
}

#[test]
fn a_screen_of_one_head_that_cannot_be_plugged_reads_nothing_anew() {
    let headless = Headless::new(
        atomos_graphics::Size {
            width: 320,
            height: 240,
        },
        Scale::ONE,
        60_000,
        Monotonic,
    )
    .expect("a headless screen");
    let mut session = Session::new(headless, us(), None).expect("a session");
    let before = session.desktop().areas();
    session
        .hotplugged(now_us().expect("the clock"))
        .expect("nothing to read again");
    assert_eq!(session.desktop().areas(), before);
    assert!(
        !session
            .take_said()
            .iter()
            .any(|(_, message, _)| *message == &COMPOSITOR_MONITORS_LAID_OUT),
    );
}

#[test]
fn the_global_of_a_monitor_gone_may_be_bound_until_its_time_is_up() {
    let mut world = pair();
    world.until(|told| outputs(told) == 2, "both outputs");
    let (right, version) = output_globals(&world.told)[1];
    world.session.screen().wiring.plugged = false;
    let unplugged = world.now_us();
    world
        .session
        .hotplugged(unplugged)
        .expect("the monitors read again");
    world.until(|told| outputs(told) == 1, "the output's global gone");
    // Another change before the client read that one: the global stays.
    world.session.screen().wiring.left_width = 400;
    world
        .session
        .hotplugged(world.now_us())
        .expect("the monitors read again");
    world.pump();
    // A client that had not read of it binds it late, and lives: the
    // output, gone, is still told of.
    world.told.mode = None;
    let _late: wl_output::WlOutput = world.bind_name(right, version);
    world.until(
        |told| told.mode.is_some() || told.ended,
        "the late output told",
    );
    assert!(!world.told.ended, "a late bind ended the client");
    // Removed in its time, which the session wakes up for.
    let due = world
        .session
        .desktop()
        .retired_deadline()
        .expect("a global waiting to be removed");
    assert!(
        (unplugged + RETIRED_FOR..=world.now_us() + RETIRED_FOR).contains(&due),
        "{due}"
    );
    assert!(world.session.deadline().is_some_and(|at| at <= due));
    world.session.advance(due - 1).expect("the session's frame");
    assert_eq!(world.session.desktop().retired_deadline(), Some(due));
    world.session.advance(due).expect("the session's frame");
    assert_eq!(world.session.desktop().retired_deadline(), None);
    // A bind of it now is the protocol error it was spared.
    let _gone: wl_output::WlOutput = world.bind_name(right, version);
    world.until(|told| told.ended, "the client ended");
}

/// The session sent away from the front by `stand_in` and back to it; what
/// it said meanwhile.
fn away_and_back(
    world: &mut World<Pair>,
    stand_in: &LogindStandIn,
) -> Vec<(Priority, &'static str, String)> {
    let mut heard = Vec::new();
    for (active, said) in [
        (false, COMPOSITOR_SESSION_AWAY.id),
        (true, COMPOSITOR_SESSION_IN_FRONT.id),
    ] {
        stand_in.say(Say::Active(active, !active));
        let started = std::time::Instant::now();
        loop {
            world
                .session
                .read_logind(world.now_us())
                .expect("logind read");
            let lines = common::named(world.session.take_said());
            let done = lines.iter().any(|(_, message, _)| *message == said);
            heard.extend(lines);
            if done {
                break;
            }
            assert!(started.elapsed() < Timeout::Answer.duration(), "{said}");
        }
    }
    heard
}

#[test]
fn a_monitor_plugged_while_the_session_was_away_is_shown_when_it_comes_back() {
    let bus = Bus::start("compositor-logind");
    let stand_in = LogindStandIn::start(&bus, Keeping::default());
    let mut pair = Pair::new();
    pair.wiring.plugged = false;
    pair.seen.plugged = false;
    let clock = pair.clock.clone();
    let session = Session::new(pair, us(), Some(seat(&bus))).expect("a session");
    let mut world = World::serving_stepped(session, clock);
    assert_eq!(world.session.desktop().output_names(), ["LEFT-1"]);
    // Plugged in while away, when the session could not probe the card,
    // and the card not to be read on coming back: said, and nothing more.
    let screen = world.session.screen();
    screen.wiring.plugged = true;
    screen.unreadable = true;
    let said = away_and_back(&mut world, &stand_in);
    assert!(
        said.contains(&(
            Priority::Warning,
            COMPOSITOR_SCREEN_FAILURE.id,
            String::from(
                "the monitors could not be read again: the display's file descriptor failed: the card is gone"
            )
        )),
        "{said:?}"
    );
    assert_eq!(world.session.desktop().output_names(), ["LEFT-1"]);
    // Read on coming back: shown.
    world.session.screen().unreadable = false;
    away_and_back(&mut world, &stand_in);
    assert_eq!(
        world.session.desktop().output_names(),
        ["LEFT-1", "RIGHT-1"]
    );
    world.until(|told| outputs(told) == 2, "the output plugged away");
}

/// A world on two monitors whose session marks, once every monitor on
/// showed its first frame ([`Session::once_shown`]), that it did: every
/// frame held for a flip while `held`, the second's while `held_right`,
/// the second plugged while `plugged`.
fn waiting_for_first_frames(
    held: bool,
    held_right: bool,
    plugged: bool,
) -> (World<Pair>, Rc<std::cell::Cell<bool>>) {
    let mut pair = Pair::new();
    pair.held = held;
    pair.held_right = held_right;
    pair.wiring.plugged = plugged;
    pair.seen.plugged = plugged;
    let clock = pair.clock.clone();
    let mut session = Session::new(pair, us(), None).expect("a session");
    let shown = Rc::new(std::cell::Cell::new(false));
    let marked = Rc::clone(&shown);
    session.once_shown(move || marked.set(true));
    (World::serving_stepped(session, clock), shown)
}

/// `world` turned for thirty of its deadlines: every frame its screen lets
/// it show drawn and shown.
fn turned(world: &mut World<Pair>) {
    for _ in 0..30 {
        world.pump();
        world.rest(std::time::Instant::now());
    }
}

/// Verifies: M0.203. Technique: state-transition. Oracle: specification --
/// what waits for the first frames (the session's target) is done once
/// every monitor presented one, and not while one has only drawn it.
#[test]
fn what_waits_for_the_first_frames_is_done_once_every_monitor_presented_one() {
    let (mut world, shown) = waiting_for_first_frames(false, true, true);
    turned(&mut world);
    let drawn = world.session.screen().drawn;
    assert!(drawn[0] > 0 && drawn[1] > 0, "{drawn:?}");
    assert!(!shown.get(), "done before the second monitor's flip");
    // Its flip comes: every monitor shows its first frame.
    world.session.screen().held_right = false;
    world.session.screen().released.push(1);
    let now = world.now_us();
    world.session.flipped(now).expect("the flip read");
    turned(&mut world);
    assert!(shown.get(), "not done once both monitors showed a frame");
}

/// Verifies: M0.203. Technique: state-transition. Oracle: specification --
/// a monitor gone before it presented a frame is waited for no longer.
#[test]
fn a_monitor_gone_before_its_first_frame_is_waited_for_no_longer() {
    let (mut world, shown) = waiting_for_first_frames(false, true, true);
    turned(&mut world);
    assert!(!shown.get(), "done before the second monitor's flip");
    world.session.screen().wiring.plugged = false;
    let now = world.now_us();
    world
        .session
        .hotplugged(now)
        .expect("the monitors read again");
    assert!(shown.get(), "the monitor gone is still waited for");
}

/// Verifies: M0.203. Technique: state-transition. Oracle: specification --
/// a monitor that joins while the first frames are waited for delays
/// nothing: the monitors on when the wait began are its whole.
#[test]
fn a_monitor_joining_while_the_first_frames_are_waited_for_delays_nothing() {
    let (mut world, shown) = waiting_for_first_frames(true, true, false);
    turned(&mut world);
    assert!(world.session.screen().drawn[0] > 0);
    assert!(!shown.get(), "done before the first monitor's flip");
    // The second monitor joins, its frames held for flips that never come.
    world.session.screen().wiring.plugged = true;
    let now = world.now_us();
    world
        .session
        .hotplugged(now)
        .expect("the monitors read again");
    world.session.screen().held = false;
    turned(&mut world);
    assert!(world.session.screen().drawn[1] > 0);
    assert!(!shown.get(), "done before the first monitor's flip");
    // The first monitor's flip: done, the second's still to come.
    world.session.screen().released.push(0);
    let now = world.now_us();
    world.session.flipped(now).expect("the flip read");
    turned(&mut world);
    assert!(shown.get(), "the monitor that joined delays it");
}

#[test]
fn a_lock_is_told_locked_once_every_monitor_shows_it_each_lock_surface_on_its_own() {
    let mut world = pair();
    world.until(|told| outputs(told) == 2, "both outputs");
    // A window on the second monitor: its frame for the lock draws over it.
    world.point(480.0, 100.0);
    let _window = world.shown(40, 30, 0xff00_ff00);
    // The second monitor's frames wait for flips that do not come yet.
    world.session.screen().held_right = true;
    let drawn = world.session.screen().drawn;
    let mut locker = world.shell(ShellRole::Lock);
    let right = output_globals(&world.told)[1].0;
    world.as_guest(&mut locker, |world| {
        let lock = world.lock();
        world.until_session(|session| session.desktop().is_locked(), "the lock accepted");
        // Both monitors drew a frame for the lock: the primary's, which
        // changed nothing on it, is shown within a refresh, the second's
        // waits for its flip.
        for _ in 0..200 {
            world.pump();
            let screen = world.session.screen();
            if screen.drawn[0] > drawn[0] && screen.drawn[1] > drawn[1] {
                break;
            }
            world.rest(std::time::Instant::now());
        }
        let screen = world.session.screen();
        assert!(
            screen.drawn[0] > drawn[0] && screen.drawn[1] > drawn[1],
            "{:?}",
            screen.drawn
        );
        for _ in 0..10 {
            world.pump();
            world.rest(std::time::Instant::now());
        }
        // The second monitor still shows what it showed before: no
        // `locked` yet (SE-20).
        world.pump();
        assert_eq!(world.told.lock, Vec::<&str>::new());
        assert!(world.session.desktop().awaits_lock_frame());
        // Its flip comes: every monitor shows the lock.
        world.session.screen().held_right = false;
        world.session.screen().released.push(1);
        world
            .session
            .flipped(world.now_us())
            .expect("the flip read");
        world.until(|told| told.lock == ["locked"], "the lock told locked");
        // A lock surface on the second monitor is over that monitor.
        let output: wl_output::WlOutput = world.bind_name(right, 4);
        let surface = world.bare();
        let role = lock.get_lock_surface(&surface, &output, &world.handle(), ());
        world.until(
            |told| !told.lock_configures.is_empty(),
            "the lock surface's configure",
        );
        let (serial, width, height) = world.told.lock_configures[0];
        assert_eq!((width, height), (320, 240));
        role.ack_configure(serial);
        world.show(&surface, 320, 240, 0xff00_00ff);
    });
    let area = Rectangle::new(Point::new(320, 0), Size::new(320, 240));
    let places: Vec<Rectangle<Logical>> = world
        .session
        .desktop()
        .visible(area)
        .filter_map(|drawn| match drawn {
            Drawn::Texture { place, .. } => Some(place),
            Drawn::Fill { .. } => None,
        })
        .collect();
    assert!(places.contains(&area), "{places:?}");
}

/// Verifies: R22.48. Technique: state-transition. Oracle: specification.
///
/// L7 on two monitors: the session's own lock lets logind's sleep go and
/// tells it `LockedHint` only once each monitor presented a frame of the
/// lock, and frames that drew nothing new on the first monitor meanwhile --
/// a hidden window's callbacks answered -- leave its mark: the monitor
/// still shows the lock. Breakers: the inhibitor let go at the first
/// monitor's frame turns the first look red, a mark taken away by a frame
/// that drew nothing the last.
#[test]
fn the_session_s_own_lock_lets_sleep_go_once_every_monitor_shows_it() {
    let bus = system_bus();
    let stand_in = LogindStandIn::start(&bus, Keeping::default());
    let pair = Pair::new();
    let clock = pair.clock.clone();
    let session = Session::new(pair, us(), Some(seat(&bus))).expect("a session");
    let mut world = World::serving_stepped(session, clock);
    world.session.grant_lock_role();
    world.session.keep_lock(Record::default());
    world.until(|told| outputs(told) == 2, "both outputs");
    let window = world.shown(40, 30, 0xff00_ff00);
    assert_eq!(stand_in.inhibitors(), (1, 1));
    // The second monitor's frames wait for flips that do not come yet.
    world.session.screen().held_right = true;
    let drawn = world.session.screen().drawn;
    stand_in.say(Say::Lock);
    let _said = said_by_logind_until(&mut world.session, &COMPOSITOR_SCREEN_LOCKED);
    assert!(world.session.desktop().is_locked());
    for _ in 0..200 {
        world.pump();
        let screen = world.session.screen();
        if screen.drawn[0] > drawn[0] && screen.drawn[1] > drawn[1] {
            break;
        }
        world.rest(std::time::Instant::now());
    }
    let screen = world.session.screen();
    assert!(
        screen.drawn[0] > drawn[0] && screen.drawn[1] > drawn[1],
        "{:?}",
        screen.drawn
    );
    // The window asks for frames: the first monitor answers them with
    // frames that draw nothing new, the second still waits.
    let done = world.told.done.len();
    for _ in 0..3 {
        let _frame = window.surface.frame(&world.handle(), ());
        window.surface.commit();
        for _ in 0..10 {
            world.pump();
            world.rest(std::time::Instant::now());
        }
    }
    assert!(world.told.done.len() > done, "the window's frames answered");
    assert_eq!(stand_in.inhibitors(), (1, 1));
    assert!(!stand_in.locked_hint());
    assert!(world.session.desktop().awaits_lock_frame());
    // The second monitor's flip comes: every monitor shows the lock.
    world.session.screen().held_right = false;
    world.session.screen().released.push(1);
    world
        .session
        .flipped(world.now_us())
        .expect("the flip read");
    world.until_session(|_| stand_in.inhibitors() == (1, 0), "sleep let go");
    assert!(stand_in.locked_hint());
}

/// A kiosk's session on two monitors, blanked after `blank_after_us`
/// without input, and its program's client.
fn kiosk_pair(blank_after_us: Option<i64>) -> World<Pair> {
    let pair = Pair::new();
    let clock = pair.clock.clone();
    let session = Session::new(pair, us(), None).expect("a session");
    World::kiosk_stepped(
        session,
        Kiosk {
            administrator_key: None,
            blank_after_us,
        },
        clock,
    )
}

/// The monitors read again after `wiring` changed them, and the configure
/// that follows answered, if one came, with a buffer of its size.
fn replugged(world: &mut World<Pair>, window: &Window, wiring: impl FnOnce(&mut Wiring)) {
    wiring(&mut world.session.screen().wiring);
    let before = world.told.toplevel.len();
    world
        .session
        .hotplugged(world.now_us())
        .expect("the monitors read again");
    world.pump();
    if world.told.toplevel.len() > before {
        let serial = world.told.configure.take().expect("a configure to answer");
        window.xdg_surface.ack_configure(serial);
        let (width, height, _) = last_configure(world);
        world.show(&window.surface, width, height, 0xff00_ff00);
    }
}

#[test]
fn a_kiosk_s_program_fills_the_primary_monitor_and_the_other_shows_the_background() {
    let mut world = kiosk_pair(None);
    world.until(|told| outputs(told) == 2, "both outputs");
    // The pointer on the other monitor: the program opens on the primary
    // all the same, as gnome-kiosk lays it out there.
    world.point(480.0, 100.0);
    let window = world.window();
    assert_eq!(last_configure(&world), (320, 240, true));
    world.show(&window.surface, 320, 240, 0xff00_ff00);
    assert_eq!(
        world.session.desktop().windows()[0].location,
        Some(Point::new(0, 0))
    );
    let at_us = world.now_us();
    let whole = taken_picture(
        &mut world,
        Asked {
            area: None,
            cursor: false,
        },
        at_us,
    );
    let green = |[red, green, blue, _]: [u8; 4]| red < 0x10 && green > 0xf0 && blue < 0x10;
    assert!(
        green(pixel_of(&whole, 160, 120)),
        "{:?}",
        pixel_of(&whole, 160, 120)
    );
    assert!(
        green(pixel_of(&whole, 319, 239)),
        "{:?}",
        pixel_of(&whole, 319, 239)
    );
    // Nothing of it on the other monitor: the background there.
    assert!(
        !green(pixel_of(&whole, 320, 0)),
        "{:?}",
        pixel_of(&whole, 320, 0)
    );
    assert!(
        !green(pixel_of(&whole, 480, 120)),
        "{:?}",
        pixel_of(&whole, 480, 120)
    );
}

#[test]
fn a_kiosk_s_program_stays_on_the_primary_as_monitors_are_plugged_unplugged_and_replaced() {
    let mut world = kiosk_pair(None);
    world.session.screen().wiring.plugged = false;
    world
        .session
        .hotplugged(world.now_us())
        .expect("the monitors read again");
    world.until(|told| outputs(told) == 1, "one output");
    let window = world.window();
    assert_eq!(last_configure(&world), (320, 240, true));
    world.show(&window.surface, 320, 240, 0xff00_ff00);
    let place = |world: &World<Pair>| world.session.desktop().windows()[0].location;
    // A second monitor plugged in later: laid out beside the primary, the
    // program kept full screen on the primary at its size.
    replugged(&mut world, &window, |wiring| wiring.plugged = true);
    world.until(|told| outputs(told) == 2, "the second output");
    assert_eq!(last_configure(&world), (320, 240, true));
    assert_eq!(place(&world), Some(Point::new(0, 0)));
    // Unplugged, and plugged again: the program stays where it is.
    replugged(&mut world, &window, |wiring| wiring.plugged = false);
    world.until(|told| outputs(told) == 1, "the second output gone");
    assert_eq!(last_configure(&world), (320, 240, true));
    assert_eq!(place(&world), Some(Point::new(0, 0)));
    replugged(&mut world, &window, |wiring| wiring.plugged = true);
    world.until(|told| outputs(told) == 2, "the second output back");
    assert_eq!(last_configure(&world), (320, 240, true));
    assert_eq!(place(&world), Some(Point::new(0, 0)));
    // The primary replaced by a wider monitor: the program is configured
    // anew to fill it, full screen still, and the other moves aside.
    replugged(&mut world, &window, |wiring| {
        wiring.serials[0] = 5;
        wiring.left_width = 400;
    });
    assert_eq!(last_configure(&world), (400, 240, true));
    assert_eq!(place(&world), Some(Point::new(0, 0)));
    assert_eq!(
        world.session.desktop().areas(),
        [
            Rectangle::new(Point::new(0, 0), Size::new(400, 240)),
            Rectangle::new(Point::new(400, 0), Size::new(320, 240)),
        ]
    );
}

#[test]
fn a_kiosk_s_monitors_blank_together_and_one_plugged_while_off_stays_off_until_input() {
    let mut world = kiosk_pair(Some(1_000_000));
    world.session.screen().wiring.plugged = false;
    world
        .session
        .hotplugged(world.now_us())
        .expect("the monitors read again");
    // One output, whether the hot plug was read before the time without
    // input ran out or after: no window is needed for either.
    world.until(|told| outputs(told) == 1, "one output");
    world.until_session(Session::is_blanked, "the screen off");
    assert!(world.session.screen().inner.is_blanked());
    // A monitor plugged while they are off: laid out, and kept off with
    // the rest -- nothing is drawn on either.
    world.session.screen().wiring.plugged = true;
    world
        .session
        .hotplugged(world.now_us())
        .expect("the monitors read again");
    world.until(|told| outputs(told) == 2, "the second output");
    let drawn = world.session.screen().drawn;
    for _ in 0..20 {
        world.pump();
        world.rest(std::time::Instant::now());
    }
    assert!(world.session.is_blanked());
    assert!(world.session.screen().is_busy(0) && world.session.screen().is_busy(1));
    assert_eq!(
        world.session.screen().drawn,
        drawn,
        "nothing drawn while off"
    );
    // Input turns every monitor on: each drawn whole, the new one too.
    world.session.take_said();
    world.tap(KEY_A);
    assert!(!world.session.is_blanked());
    assert!(common::named(world.session.take_said()).contains(&(
        Priority::Info,
        COMPOSITOR_SCREEN_ON.id,
        "the screen is on again: input woke it".to_owned()
    )));
    let until = std::time::Instant::now() + Timeout::Answer.duration();
    loop {
        world.pump();
        let now = world.session.screen().drawn;
        if now[0] > drawn[0] && now[1] > drawn[1] {
            break;
        }
        assert!(
            std::time::Instant::now() < until,
            "{drawn:?} then {now:?}: both monitors never drawn"
        );
        world.rest(until);
    }
}

#[test]
fn a_kiosk_s_program_configured_before_the_primary_changed_fills_it_as_it_shows() {
    let mut world = kiosk_pair(None);
    let window = world.window();
    assert_eq!(last_configure(&world), (320, 240, true));
    // The primary replaced by a wider monitor before the program's first
    // buffer: no layout reaches a window not yet shown.
    let screen = world.session.screen();
    screen.wiring.serials[0] = 5;
    screen.wiring.left_width = 400;
    world
        .session
        .hotplugged(world.now_us())
        .expect("the monitors read again");
    let before = world.told.toplevel.len();
    world.show(&window.surface, 320, 240, 0xff00_ff00);
    // Shown at the size it was told: configured anew at once to fill the
    // primary as it is now, and placed on it.
    world.until(|told| told.toplevel.len() > before, "a configure");
    assert_eq!(last_configure(&world), (400, 240, true));
    let serial = world.told.configure.take().expect("a configure to answer");
    window.xdg_surface.ack_configure(serial);
    world.show(&window.surface, 400, 240, 0xff00_ff00);
    assert_eq!(
        world.session.desktop().windows()[0].location,
        Some(Point::new(0, 0))
    );
}

/// Verifies: REQ-DISPLAY-13. Technique: state-transition. Oracle: specification.
/// A monitor whose colours the screen maps anew at a frame of another
/// monitor -- a mode set that refused its CRTC's colour pipeline -- is drawn
/// again though nothing on it changed: a change on the first monitor asks a
/// frame of each, in the order their clocks fall due; the second's maps the
/// first's colours anew, and the session asks the first for another after
/// it.
#[test]
fn a_monitor_mapped_anew_at_another_s_frame_is_drawn_again() {
    let mut world = pair();
    let window = world.shown(40, 30, 0xff00_ff00);
    for _ in 0..20 {
        world.pump();
        world.rest(std::time::Instant::now());
    }
    world.session.screen().asked.clear();
    world.session.screen().recolour_at_right = Some(0);
    let buffer = world.buffer(40, 30, 0xff00_00ff);
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.damage_buffer(0, 0, 40, 30);
    window.surface.commit();
    for _ in 0..200 {
        world.pump();
        let asked = &world.session.screen().asked;
        if let Some(at) = asked.iter().position(|&head| head == 1)
            && asked[at..].contains(&0)
        {
            break;
        }
        world.rest(std::time::Instant::now());
    }
    let asked = world.session.screen().asked.clone();
    let at = asked
        .iter()
        .position(|&head| head == 1)
        .unwrap_or_else(|| panic!("the second monitor drawn: {asked:?}"));
    assert!(
        asked[at..].contains(&0),
        "the first monitor, mapped anew, drawn again: {asked:?}"
    );
    assert_eq!(world.session.screen().recoloured, Vec::<usize>::new());
}
