// SPDX-License-Identifier: GPL-3.0-or-later

//! A client that stops answering: pinged where the person reaches it, never
//! on an idle timer (R22.5), marked at the bound, darkened and named to the
//! close dialog, which waits for it or ends it -- its app's whole unit, by
//! the control group the kernel names for the process its connection
//! names, or that process alone where its unit holds more than the app --
//! and a client that answers within the bound, however late, never marked.
//! What is recorded of an answer owed (R16.4) is read from the same wait:
//! one ping, recorded at the quarter second and marked at the bound --
//! whether the person pressed, scrolled, laid a window out anew or asked
//! it to close. The processes are the test's own, placed in units by
//! files of the test's own ([`Places`]): nothing of the machine's manager
//! is reached.

mod common;

use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use atomos_compositor::desktop::responsiveness::Outcome;
use atomos_compositor::desktop::{ANSWER_BOUND_US, Ground};
use atomos_compositor::input::Event;
use atomos_compositor::shell::HandedRole;
use atomos_journal::entry::Entry;
use atomos_journal::message::compositor::{
    COMPOSITOR_CLIENT_ENDED, COMPOSITOR_CLIENT_NOT_RESPONDING, COMPOSITOR_CLIENT_RESPONDING,
    COMPOSITOR_CLIENT_WAITED_FOR, COMPOSITOR_SHELL_PART_ENDED,
};
use atomos_journal::{Priority, Recording};
use atomos_syscall::process::PidfdFlags;
use atomos_syscall_process::process::Pid;
use atomos_testkit::timeout::Timeout;
use atomos_wayland::seat::{AxisFrame, AxisValue};
use atomos_wayland::socket::Accepted;
use atomos_wayland_protocols::desktop_shell::client::atomos_desktop_shell_v1;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::wayland::server::wl_pointer::AxisSource;
use atomos_wayland_protocols::xdg_shell::client::{xdg_toplevel, xdg_wm_base};

use common::named;
use common::world::{Guest, Window, World, heard_by, location, stepped_headless, told_shell};

/// The key the person presses: `KEY_A`.
const KEY_A: u32 = 30;

/// Super, which alone opens the overview: `KEY_LEFTMETA`.
const KEY_LEFTMETA: u32 = 125;

/// Up, which with Super maximises the window with the focus: `KEY_UP`.
const KEY_UP: u32 = 103;

/// xdg-shell's state of a maximised toplevel: `maximized`.
const MAXIMIZED: u32 = 1;

/// The left button: `BTN_LEFT`.
const BTN_LEFT: u32 = 0x110;

/// The application's colour: white, so that darkening reads plainly.
const WHITE: u32 = 0xffff_ffff;

/// The close dialog's colour.
const GREEN: u32 = 0xff00_ff00;

/// How a line names an app that claims no application id: by its empty
/// claim alone, never by its window's title, which is a person's content
/// (CONTRIBUTING §12d).
const UNIDENTIFIED: &str = r#"claimed="""#;

/// Set in the environment of the test binary started again as the
/// application's process.
const CHILD: &str = "ATOMOS_LIVENESS_CHILD";

/// The application's window, 100 x 80 and white, with a keyboard, on the
/// world's own client.
fn application(world: &mut World) -> Window {
    let _seat = world.seat();
    world.shown(100, 80, WHITE)
}

/// The close dialog's component, with a keyboard and its
/// `atomos_desktop_shell_v1`, its window not shown yet.
fn close_dialog_bound(world: &mut World) -> (Guest, atomos_desktop_shell_v1::AtomosDesktopShellV1) {
    let mut guest = world.shell(ShellRole::CloseDialog);
    let shell = world.as_guest(&mut guest, |world| {
        let _seat = world.seat();
        world.bind::<atomos_desktop_shell_v1::AtomosDesktopShellV1>("atomos_desktop_shell_v1", 1)
    });
    (guest, shell)
}

/// The close dialog's window shown by its component: 40 x 20 and green.
fn dialog_shown(world: &mut World, dialog: &mut Guest) -> Window {
    world.as_guest(dialog, |world| {
        let window = world.window();
        // Seen by nobody while the compositor names no window, and its frame
        // callback waits until it is.
        world.committed(&window.surface, 40, 20, GREEN);
        window
    })
}

/// The close dialog's component, its window shown at once, and its
/// `atomos_desktop_shell_v1`.
fn close_dialog(
    world: &mut World,
) -> (Guest, Window, atomos_desktop_shell_v1::AtomosDesktopShellV1) {
    let (mut guest, shell) = close_dialog_bound(world);
    let window = dialog_shown(world, &mut guest);
    (guest, window, shell)
}

/// The person presses a key in the window with the focus; the ping that
/// press asks for, its serial, and when it reaches the bound -- read
/// between the session's clock before and after, as the session stamps it.
fn pressed(world: &mut World) -> (u32, i64) {
    let pings = world.told.pings.len();
    let before = world.now_us();
    world.tap(KEY_A);
    world.until(|told| told.pings.len() > pings, "the ping");
    let after = world.now_us();
    assert_eq!(world.told.pings.len(), pings + 1, "one ping a press");
    let serial = world.told.pings[pings].1;
    let due = world
        .session
        .desktop()
        .answer_deadline()
        .expect("a ping out");
    assert!(
        (before + ANSWER_BOUND_US..=after + ANSWER_BOUND_US).contains(&due),
        "{due}"
    );
    (serial, due)
}

/// The number of the window active, the application's.
fn active_number(world: &World) -> u32 {
    world
        .session
        .desktop()
        .active_window()
        .expect("the application's window active")
        .number
        .0
}

/// The session at `time_us`: its stepped clock moved on there, and what is
/// due then done, as its loop does where it wakes then.
fn reached(world: &mut World, time_us: i64) {
    world.reach(time_us);
    world.session.advance(time_us).expect("the session's frame");
}

/// The session's entries of who answers: a program not responding, one
/// responding again, one the person waits for or ended.
fn liveness_said(world: &mut World) -> Vec<(Priority, &'static str, String)> {
    let liveness = [
        COMPOSITOR_CLIENT_NOT_RESPONDING.id,
        COMPOSITOR_CLIENT_RESPONDING.id,
        COMPOSITOR_CLIENT_WAITED_FOR.id,
        COMPOSITOR_CLIENT_ENDED.id,
    ];
    named(world.session.take_said())
        .into_iter()
        .filter(|(_, message, _)| liveness.contains(message))
        .collect()
}

/// Whether a pixel read is the application's white darkened by a third.
fn darkened(pixel: [u8; 4]) -> bool {
    pixel[..3]
        .iter()
        .all(|channel| (176..=180).contains(channel))
        && pixel[3] == u8::MAX
}

#[test]
fn a_client_that_answers_within_the_bound_however_late_is_never_marked() {
    // Boundary values of the bound (xdg-shell: a client answers each ping
    // with a pong of its serial). Breaker: a client that answers late but
    // within the bound is never shown as not responding.
    let mut world = World::new(60_000);
    let window = application(&mut world);
    world.told.silent = true;
    let (serial, due) = pressed(&mut world);
    // Pressed again while the ping is out: no second ping.
    world.tap(KEY_A);
    assert_eq!(world.told.pings.len(), 1);
    // A moment before the bound, not marked.
    reached(&mut world, due - 1);
    assert_eq!(world.session.desktop().close_dialog_window(), None);
    // Answered then, it is never marked: not at the bound, nor after.
    let wm_base = world.told.pings[0].0.clone();
    wm_base.pong(serial);
    world.pump();
    assert_eq!(world.session.desktop().answer_deadline(), None);
    reached(&mut world, due);
    reached(&mut world, due + ANSWER_BOUND_US);
    assert_eq!(world.session.desktop().close_dialog_window(), None);
    let (x, y) = location(&world, &window).expect("placed");
    let [x, y] = [x, y].map(|at| u32::try_from(at + 2).expect("on the screen"));
    assert_eq!(world.pixel(x, y), [u8::MAX; 4]);
    assert_eq!(liveness_said(&mut world), []);
    // Answered, it is asked again at the next press.
    let _next = pressed(&mut world);
}

#[test]
fn an_application_that_does_not_answer_is_darkened_and_named_to_the_close_dialog_until_it_answers()
{
    // State transitions of a client's ping (xdg-shell ping and pong;
    // R22.5): pinged at a press, marked at the bound and shown with the
    // close dialog over its window -- shown by its component once told, as
    // GTK shows a window, and then given the keyboard and asked whether it
    // answers --; recovered by its late answer alone, with no new input.
    let mut world = World::new(60_000);
    // Two windows of the app: the dialog over the one with the focus, the
    // newer, and both darkened.
    let _seat = world.seat();
    let other = world.shown(240, 180, WHITE);
    let window = world.shown(100, 80, WHITE);
    world.told.silent = true;
    let (mut dialog, _shell) = close_dialog_bound(&mut world);
    let number = active_number(&world);
    let told = told_shell(&mut world, &mut dialog);
    assert!(told.contains(&"close dialog 0".to_owned()), "{told:?}");
    // The dialog's window, the component's, is hidden while it is over
    // none.
    let (x, y) = location(&world, &window).expect("placed");
    let corner = [x + 2, y + 2].map(|at| u32::try_from(at).expect("on the screen"));
    let centre = [x + 50, y + 40].map(|at| u32::try_from(at).expect("on the screen"));
    assert_eq!(world.pixel(centre[0], centre[1]), [u8::MAX; 4]);
    let (serial, _due) = pressed(&mut world);
    // Waited for by the clock, as the session waits: the frames go on.
    world.until_session(
        |session| session.desktop().close_dialog_window().is_some(),
        "the application marked",
    );
    assert_eq!(
        world.session.desktop().close_dialog_window().map(|n| n.0),
        Some(number)
    );
    let said = liveness_said(&mut world);
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(
        (said[0].0, said[0].1),
        (Priority::Warning, COMPOSITOR_CLIENT_NOT_RESPONDING.id)
    );
    // The client is named by its first window, in this entry and the next.
    let client = said[0]
        .2
        .strip_suffix(" did not answer a ping within 5000 ms: shown as not responding")
        .expect("said as not responding")
        .to_owned();
    assert_eq!(client, format!("{UNIDENTIFIED} (window 1)"));
    // Told the component, which shows its window: the keyboard is the
    // dialog's, and its component is asked whether it answers.
    let told = told_shell(&mut world, &mut dialog);
    assert!(told.contains(&format!("close dialog {number}")), "{told:?}");
    let dialog_window = dialog_shown(&mut world, &mut dialog);
    let heard = heard_by(&mut world, &mut dialog);
    let dialog_id = common::world::id(&dialog_window.surface);
    assert!(
        heard
            .iter()
            .any(|line| line.starts_with(&format!("keyboard enter {dialog_id} "))),
        "{heard:?}"
    );
    assert_eq!(dialog.told.pings.len(), 1, "the dialog's component asked");
    // Darkened by a third of black, the dialog centred above it, and the
    // other window darkened with no dialog.
    assert!(darkened(world.pixel(corner[0], corner[1])));
    let (other_x, other_y) = location(&world, &other).expect("placed");
    let (x0, y0) = location(&world, &window).expect("placed");
    let inside = |x: i32, y: i32| (x0..x0 + 100).contains(&x) && (y0..y0 + 80).contains(&y);
    let (x, y) = [
        (other_x + 2, other_y + 2),
        (other_x + 237, other_y + 2),
        (other_x + 2, other_y + 177),
        (other_x + 237, other_y + 177),
    ]
    .into_iter()
    .find(|(x, y)| !inside(*x, *y))
    .expect("a corner of the other window uncovered");
    let [x, y] = [x, y].map(|at| u32::try_from(at).expect("on the screen"));
    assert!(darkened(world.pixel(x, y)));
    assert_eq!(world.pixel(centre[0], centre[1]), [0, u8::MAX, 0, u8::MAX]);
    // A key now is the dialog's, and asks the application nothing.
    let pings = world.told.pings.len();
    world.tap(KEY_A);
    assert_eq!(world.told.pings.len(), pings);
    // Its late answer recovers it.
    let wm_base = world.told.pings[0].0.clone();
    wm_base.pong(serial);
    world.pump();
    assert_eq!(world.session.desktop().close_dialog_window(), None);
    let told = told_shell(&mut world, &mut dialog);
    assert!(told.contains(&"close dialog 0".to_owned()), "{told:?}");
    let said = liveness_said(&mut world);
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(
        (said[0].0, said[0].1),
        (Priority::Notice, COMPOSITOR_CLIENT_RESPONDING.id)
    );
    assert!(
        said[0].2.starts_with(&format!("{client} answers again, "))
            && said[0].2.ends_with(" ms after its ping"),
        "{said:?}"
    );
}

/// Verifies: REQ-COMPOSITOR-4. Technique: state-transition (an
/// application's menu holding the keyboard as the application stops
/// answering and the close dialog shows). Oracle: specification (the
/// close dialog takes the keys the unanswered window would have had).
///
/// The menu is dismissed as the dialog shows -- `popup_done`, the
/// keyboard's `leave` -- and the keys are the dialog's: a client that does
/// not answer reads none, and Wait and Force Quit are the person's way out.
#[test]
fn the_close_dialog_shown_dismisses_the_unanswered_client_s_menu_and_takes_the_keys() {
    let mut world = World::new(60_000);
    let (seat, _keyboard, _pointer) = world.seat();
    let window = world.shown(100, 80, WHITE);
    let (mut dialog, _shell) = close_dialog_bound(&mut world);
    world.told.silent = true;
    world.told.pressed = None;
    world.tap(KEY_A);
    world.until(|told| told.pressed.is_some(), "the press told");
    let serial = world.told.pressed.expect("the press told");
    let menu = common::menu::menu_grabbing(
        &mut world,
        &window.xdg_surface,
        &seat,
        serial,
        (20, 10),
        GREEN,
    );
    assert!(
        world
            .session
            .desktop()
            .popups()
            .iter()
            .any(|popup| popup.grab.is_some())
    );
    world.until_session(
        |session| session.desktop().close_dialog_window().is_some(),
        "the application marked",
    );
    world.told.popups_done = 0;
    world.told.take_heard();
    let dialog_window = dialog_shown(&mut world, &mut dialog);
    world.pump();
    assert_eq!(world.told.popups_done, 1);
    assert!(
        world
            .session
            .desktop()
            .popups()
            .iter()
            .all(|popup| popup.grab.is_none())
    );
    let heard = world.told.take_heard();
    assert!(
        heard.contains(&format!(
            "keyboard leave {}",
            common::world::id(&menu.surface)
        )),
        "{heard:?}"
    );
    heard_by(&mut world, &mut dialog);
    world.tap(KEY_A);
    let heard = heard_by(&mut world, &mut dialog);
    assert!(
        heard.contains(&"key 30 pressed".to_owned()),
        "{heard:?} of {}",
        common::world::id(&dialog_window.surface)
    );
    world.pump();
    let heard = world.told.take_heard();
    assert!(
        heard.iter().all(|line| !line.starts_with("key ")),
        "{heard:?}"
    );
}

/// An application's window, its ping out at a press and unanswered past
/// the bound: the warning said of it, the serial it is to answer, and the
/// world's `xdg_wm_base` it answers on.
fn ping_unanswered(world: &mut World) -> (String, u32, xdg_wm_base::XdgWmBase) {
    world.told.silent = true;
    let (serial, due) = pressed(world);
    reached(world, due + 1);
    let said = liveness_said(world);
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(
        (said[0].0, said[0].1),
        (Priority::Warning, COMPOSITOR_CLIENT_NOT_RESPONDING.id)
    );
    (said[0].2.clone(), serial, world.told.pings[0].0.clone())
}

/// Verifies: REQ-COMPOSITOR-4. Technique: boundary (an application id at
/// the protocol's quota and one past it, `quota::APP_ID_BYTES`). Oracle:
/// specification (the bound is the protocol's, held where the id enters:
/// one at it is named whole, one past it is not kept and claims nothing).
#[test]
fn an_app_id_at_the_quota_names_its_window_whole_and_one_past_it_claims_nothing() {
    let at = "a".repeat(atomos_wayland::quota::APP_ID_BYTES);
    let past = format!("{at}b");
    for (app_id, client) in [
        (at.as_str(), format!("claimed=\"{at}\" (window 1)")),
        (past.as_str(), r#"claimed="" (window 1)"#.to_owned()),
    ] {
        let mut world = World::new(60_000);
        let window = application(&mut world);
        window.toplevel.set_app_id(common::wire(app_id));
        world.pump();
        let (said, _, _) = ping_unanswered(&mut world);
        assert_eq!(
            said,
            format!("{client} did not answer a ping within 5000 ms: shown as not responding"),
            "{} bytes",
            app_id.len()
        );
    }
}

/// Verifies: REQ-COMPOSITOR-4. Technique: state transition (unanswered
/// with a window; its window closed; its late answer). Oracle:
/// specification (a client with no window is named by who it is, as any
/// line names it, never by words of the line's own).
#[test]
fn an_app_that_answers_after_its_window_closed_is_named_by_who_it_is() {
    let mut world = World::new(60_000);
    let window = application(&mut world);
    window
        .toplevel
        .set_app_id(common::wire("org.example.Closing"));
    world.pump();
    let (said, serial, wm_base) = ping_unanswered(&mut world);
    assert!(
        said.starts_with(r#"claimed="org.example.Closing" (window 1) did not answer"#),
        "{said}"
    );
    window.toplevel.destroy();
    window.xdg_surface.destroy();
    window.surface.destroy();
    world.pump();
    wm_base.pong(serial);
    world.pump();
    let said = liveness_said(&mut world);
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(
        (said[0].0, said[0].1),
        (Priority::Notice, COMPOSITOR_CLIENT_RESPONDING.id)
    );
    assert!(
        said[0]
            .2
            .starts_with(r#"claimed="" (no window) answers again, "#)
            && said[0].2.ends_with(" ms after its ping"),
        "{said:?}"
    );
}

/// Another component than the close dialog's asking to end the window
/// numbered `number`: a protocol error of its own, which ends nothing.
fn another_component_ends_nothing(world: &mut World, number: u32) {
    let mut panel = world.shell(ShellRole::Panel);
    world.as_guest(&mut panel, |world| {
        let shell = world
            .bind::<atomos_desktop_shell_v1::AtomosDesktopShellV1>("atomos_desktop_shell_v1", 1);
        shell.force_quit_window(number);
        world.until(|told| told.ended, "the panel ended");
    });
    assert_eq!(
        world.session.desktop().close_dialog_window().map(|n| n.0),
        Some(number)
    );
}

/// The test `test` started again as a process that holds still until its
/// standard input is closed ([`held_still`]), which the test connects in
/// its name, and its pidfd.
fn a_process(test: &str) -> (std::process::Child, Arc<OwnedFd>) {
    let child = atomos_testkit::run::orphanless(std::env::current_exe().expect("the test binary"))
        .args(["--exact", test])
        .env(CHILD, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .expect("the test binary started again");
    let pid =
        Pid::from_raw(i32::try_from(child.id()).expect("a process number")).expect("not zero");
    let pidfd = atomos_syscall::process::pidfd_open(pid, PidfdFlags::empty()).expect("a pidfd");
    (child, Arc::new(pidfd))
}

/// Whether this run is a test's process of [`a_process`]: then it held
/// still until its standard input was closed, and the test returns.
fn held_still() -> bool {
    if std::env::var_os(CHILD).is_none() {
        return false;
    }
    let mut all = Vec::new();
    let _read = std::io::stdin().read_to_end(&mut all);
    true
}

/// Whether `child` ended by `SIGKILL`, waited for within an answer's
/// bound.
fn killed(child: &mut std::process::Child) -> bool {
    atomos_testkit::run::ended(child, Timeout::Answer).expect("waited")
        && child.wait().expect("its status").signal() == Some(9)
}

/// Where the session places its clients' processes and ends their apps'
/// units: files of the test's own, never the machine's (CONTRIBUTING
/// §7) -- each process's `cgroup` as the kernel writes it under `/proc`,
/// and each unit's group a directory with its `cgroup.kill`, as the
/// unified hierarchy has it. What only a running machine shows, the
/// kernel's end of a whole group, is the desktop's QEMU test's
/// (`desktop_force_quit`).
struct Places {
    processes: tempfile::TempDir,
    groups: tempfile::TempDir,
}

impl Places {
    /// Empty places, handed to the session of `world`.
    fn of(world: &mut World) -> Self {
        let places = Self {
            processes: tempfile::tempdir().expect("a directory of processes"),
            groups: tempfile::tempdir().expect("a directory of groups"),
        };
        world
            .session
            .desktop_mut()
            .place_units_under(atomos_compositor::desktop::Placing {
                processes: places.processes.path().to_owned(),
                groups: places.groups.path().to_owned(),
            });
        places
    }

    /// The group of `unit`, in the apps' slice of the person's manager,
    /// made, with its `cgroup.kill` where `killable`; the file, written by
    /// nobody yet.
    fn group(&self, unit: &str, killable: bool) -> PathBuf {
        let group = self
            .groups
            .path()
            .join(unit_group(unit).trim_start_matches('/'));
        std::fs::create_dir_all(&group).expect("the unit's group");
        let kill = group.join("cgroup.kill");
        if killable {
            std::fs::write(&kill, "").expect("its file");
        }
        kill
    }

    /// The process `child` placed in `unit`, as the kernel says it is.
    fn place(&self, child: &std::process::Child, unit: &str) {
        atomos_testkit::peers::placed(self.processes.path(), child.id(), &unit_group(unit));
    }
}

/// The control group of `unit`, in the apps' slice of the person's
/// manager -- the test's own user's, as the session's.
fn unit_group(unit: &str) -> String {
    atomos_peer::group_of(
        atomos_testkit::peers::own_uid(),
        &atomos_peer::UserUnit {
            slice: atomos_peer::unit::APP_SLICE,
            name: unit,
        },
    )
}

/// What a group's `cgroup.kill` holds: `1` once killed, nothing before.
fn written(kill: &Path) -> String {
    std::fs::read_to_string(kill).expect("the group's file")
}

/// What an application's window says it is.
#[derive(Clone, Copy)]
enum WindowSays<'a> {
    /// An app ID.
    AppId(&'a str),
    /// A title alone, as a program started in a terminal may say.
    Title(&'a str),
}

/// An application whose process is `process`, connected on a socket pair
/// of the test's own, its window 100 x 80 and white, saying what `says` says,
/// left silent.
fn application_of(world: &mut World, process: OwnedFd, says: WindowSays<'_>) -> Guest {
    let (near, far) = UnixStream::pair().expect("a socket pair");
    world.session.accept(Accepted::Client {
        stream: far,
        process: Some(process),
    });
    let mut app = world.guest_on(near);
    world.as_guest(&mut app, |world| {
        let _seat = world.seat();
        let window = world.window();
        match says {
            WindowSays::AppId(app_id) => window.toplevel.set_app_id(common::wire(app_id)),
            WindowSays::Title(title) => window.toplevel.set_title(common::wire(title)),
        }
        // Started as the person starts an app, with the launcher's token:
        // focused as it shows (R22.88).
        world.launch(&window.surface);
        world.show(&window.surface, 100, 80, WHITE);
    });
    app.told.silent = true;
    app
}

/// The close dialog shown over `app`'s window: the dialog's component
/// connected, a key pressed to the app and its ping unanswered to the
/// bound. The component, its window, its `atomos_desktop_shell_v1`, and the
/// number of the app's window.
fn unanswered(
    world: &mut World,
    app: &mut Guest,
) -> (
    Guest,
    Window,
    atomos_desktop_shell_v1::AtomosDesktopShellV1,
    u32,
) {
    let (mut dialog, dialog_window, shell) = close_dialog(world);
    let number = world
        .session
        .desktop()
        .active_window()
        .expect("the application's window active")
        .number
        .0;
    let (_serial, due) = world.as_guest(app, pressed);
    reached(world, due);
    let told = told_shell(world, &mut dialog);
    assert!(told.contains(&format!("close dialog {number}")), "{told:?}");
    let _said = world.session.take_said();
    (dialog, dialog_window, shell, number)
}

/// The window numbered `number` gone with its connection, and the close
/// dialog with it.
fn gone_with_its_connection(world: &mut World, dialog: &mut Guest, app: &mut Guest, number: u32) {
    let told = told_shell(world, dialog);
    assert!(
        told.contains(&format!("closed {number}")) && told.contains(&"close dialog 0".to_owned()),
        "{told:?}"
    );
    world.as_guest(app, |world| {
        world.until(|told| told.ended, "the connection closed");
    });
    world.until_session(
        |session| {
            session
                .desktop()
                .windows()
                .iter()
                .all(|held| held.number.0 != number)
        },
        "the window gone",
    );
}

/// Force Quit chosen for the window numbered `number` of `app`, shown
/// with the close dialog `dialog` and its `shell`: its window gone with
/// its connection; the line the session said.
fn force_quit(
    world: &mut World,
    (dialog, shell): (&mut Guest, &atomos_desktop_shell_v1::AtomosDesktopShellV1),
    app: &mut Guest,
    number: u32,
) -> Vec<(Priority, &'static str, String)> {
    shell.force_quit_window(number);
    gone_with_its_connection(world, dialog, app, number);
    liveness_said(world)
}

/// A window's title of a person's words -- a document's name -- that would
/// break a journal line said as it came, too: a line break, a control
/// sequence and a bidirectional mark.
const BREAKING_TITLE: &str = "quillwort notes\n\x1b[2J\u{202e}";

/// Verifies: REQ-COMPOSITOR-4, REQ-SEC-250. Technique: state-transition,
/// the app's window titled with a person's words, a line break, a control
/// sequence and a bidirectional mark. Oracle: specification (the window
/// named by its client's empty claim alone in each line, never by its
/// title, which is a person's content: CONTRIBUTING §12d).
#[test]
fn the_person_waits_for_an_application_or_ends_its_process_alone_where_its_unit_is_no_app_s() {
    const TEST: &str =
        "the_person_waits_for_an_application_or_ends_its_process_alone_where_its_unit_is_no_app_s";
    if held_still() {
        return;
    }
    // State transitions of the close dialog's choices (atomos-desktop-shell-v1.xml:
    // wait_for_window, force_quit_window): Wait hides the dialog and asks
    // again; Force Quit ends the app. A number not the dialog's, or a
    // choice from another component, ends nothing. Its process runs in a
    // unit of the person's manager named as no app's (systemd's "XDG Unit
    // Naming Convention for Apps"): Force Quit sends its process alone
    // SIGKILL through the pidfd the kernel named at the connection, and
    // closes the connection; its unit's group is not killed -- the breaker
    // of the whole unit's end, the same group judged by the same reading.
    let mut world = World::new(60_000);
    let places = Places::of(&mut world);
    let named = "atomos-liveness.scope";
    let kill = places.group(named, true);
    let (mut process, pidfd) = a_process(TEST);
    places.place(&process, named);
    let mut app = application_of(
        &mut world,
        Arc::into_inner(pidfd).expect("the one pidfd"),
        WindowSays::Title(BREAKING_TITLE),
    );
    let (mut dialog, _dialog_window, shell, number) = unanswered(&mut world, &mut app);
    // A number other than the dialog's is ignored.
    shell.wait_for_window(number + 1);
    shell.force_quit_window(number + 1);
    let _told = told_shell(&mut world, &mut dialog);
    assert_eq!(
        world.session.desktop().close_dialog_window().map(|n| n.0),
        Some(number)
    );
    assert_eq!(liveness_said(&mut world), []);
    // Wait: hidden, and asked again.
    let pings = app.told.pings.len();
    shell.wait_for_window(number);
    let told = told_shell(&mut world, &mut dialog);
    assert!(told.contains(&"close dialog 0".to_owned()), "{told:?}");
    world.as_guest(&mut app, World::pump);
    assert_eq!(app.told.pings.len(), pings + 1);
    assert_eq!(
        liveness_said(&mut world),
        [(
            Priority::Info,
            COMPOSITOR_CLIENT_WAITED_FOR.id,
            format!("the person waits for {UNIDENTIFIED} (window {number}): it is asked again")
        )]
    );
    // Waited for, it is not ended: the dialog no longer names it.
    shell.force_quit_window(number);
    let _told = told_shell(&mut world, &mut dialog);
    assert_eq!(liveness_said(&mut world), []);
    // Unanswered again at the new bound.
    let due = world
        .session
        .desktop()
        .answer_deadline()
        .expect("the ping out");
    reached(&mut world, due);
    let told = told_shell(&mut world, &mut dialog);
    assert!(told.contains(&format!("close dialog {number}")), "{told:?}");
    let _said = world.session.take_said();
    another_component_ends_nothing(&mut world, number);
    assert!(
        process.try_wait().expect("its state").is_none(),
        "the process ended"
    );
    // Force Quit: SIGKILL through its pidfd to its process alone, and the
    // connection closed -- its window gone with it, and the dialog with
    // the window.
    assert_eq!(
        force_quit(&mut world, (&mut dialog, &shell), &mut app, number),
        [(
            Priority::Notice,
            COMPOSITOR_CLIENT_ENDED.id,
            format!(
                "the person ended {UNIDENTIFIED} (window {number}): its process alone, \
                 as its unit app.slice/{named} is no app's own: SIGKILL sent through the pidfd \
                 of its process, and its connection closed"
            )
        )]
    );
    assert!(killed(&mut process), "not ended by SIGKILL");
    assert_eq!(written(&kill), "");
}

#[test]
fn force_quit_ends_an_app_s_whole_unit_by_its_group_and_nothing_beside_it() {
    const TEST: &str = "force_quit_ends_an_app_s_whole_unit_by_its_group_and_nothing_beside_it";
    if held_still() {
        return;
    }
    // Requirement: Force Quit ends the app's whole unit, in one write to
    // its group's `cgroup.kill`, read from the control group the kernel
    // names for the client's process, never from what the client says:
    // its window says it is another app, whose unit beside it is not
    // touched. Technique: the client's process placed in an app's unit by
    // its `cgroup` file, the other app's group beside it. Oracle: the
    // groups' files -- the kernel kills a group so written, every process
    // of it and of the groups below it (cgroups(7); a thousand, flooded,
    // measurement 0423; the desktop's QEMU test) -- and the client's
    // process ended by `SIGKILL`.
    let mut world = World::new(60_000);
    let places = Places::of(&mut world);
    let own = "app-de.ts13.atomos.Storm-4c1d.scope";
    let beside = "app-de.ts13.atomos.Neighbour.service";
    let [kill, neighbours] = [own, beside].map(|unit| places.group(unit, true));
    let (mut process, pidfd) = a_process(TEST);
    places.place(&process, own);
    let mut app = application_of(
        &mut world,
        Arc::into_inner(pidfd).expect("the one pidfd"),
        WindowSays::AppId("de.ts13.atomos.Neighbour"),
    );
    let (mut dialog, _dialog_window, shell, number) = unanswered(&mut world, &mut app);
    assert_eq!(
        force_quit(&mut world, (&mut dialog, &shell), &mut app, number),
        [(
            Priority::Notice,
            COMPOSITOR_CLIENT_ENDED.id,
            format!(
                "the person ended claimed=\"de.ts13.atomos.Neighbour\" \
                 (window {number}): its app's unit \
                 {own} killed whole through its control group; SIGKILL sent through the pidfd \
                 of its process, and its connection closed"
            )
        )]
    );
    assert_eq!(written(&kill), "1");
    assert!(killed(&mut process), "not ended by SIGKILL");
    // Nothing beside it: the app it said it is.
    assert_eq!(written(&neighbours), "");
}

#[test]
fn force_quit_of_an_app_whose_group_cannot_be_killed_ends_its_process_and_says_an_error() {
    const TEST: &str =
        "force_quit_of_an_app_whose_group_cannot_be_killed_ends_its_process_and_says_an_error";
    if held_still() {
        return;
    }
    // Breaker of the whole unit's end: its group's `cgroup.kill` is not
    // there to write -- a hierarchy not bound into the compositor's
    // namespace, the person's manager started anew under it. Requirement:
    // its process still ends, alone, and the journal says, as an error,
    // that the unit could not be killed. Oracle: the group's file, never
    // made, and the process ended by `SIGKILL`.
    let mut world = World::new(60_000);
    let places = Places::of(&mut world);
    let own = "app-de.ts13.atomos.Storm.service";
    let kill = places.group(own, false);
    let (mut process, pidfd) = a_process(TEST);
    places.place(&process, own);
    let mut app = application_of(
        &mut world,
        Arc::into_inner(pidfd).expect("the one pidfd"),
        WindowSays::AppId("de.ts13.atomos.Storm"),
    );
    let (mut dialog, _dialog_window, shell, number) = unanswered(&mut world, &mut app);
    let said = force_quit(&mut world, (&mut dialog, &shell), &mut app, number);
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(
        (said[0].0, said[0].1),
        (Priority::Error, COMPOSITOR_CLIENT_ENDED.id)
    );
    assert!(
        said[0].2.starts_with(&format!(
            "the person ended claimed=\"de.ts13.atomos.Storm\" \
             (window {number}): its app's unit {own} \
             could not be killed through its control group: "
        )) && said[0].2.ends_with(
            "; its process alone: SIGKILL sent through the pidfd of its process, and its \
             connection closed"
        ),
        "{said:?}"
    );
    assert!(killed(&mut process), "not ended by SIGKILL");
    assert!(!kill.exists());
}

#[test]
fn force_quit_ends_the_whole_unit_of_a_client_whose_connecting_process_forked_and_ended() {
    const TEST: &str =
        "force_quit_ends_the_whole_unit_of_a_client_whose_connecting_process_forked_and_ended";
    if held_still() {
        return;
    }
    // Requirement: an app whose process connected, handed its connection
    // to a process it forked and ended (mutter#1822) is still ended whole:
    // the unit it ran in is read once, as it connected, and its run is
    // killed at Force Quit, though no process of the connection's is left
    // to read. Technique: the client's process placed in an app's unit,
    // ended once connected, its connection held on -- by the test, as by
    // a forked child. Oracle: the group's `cgroup.kill` written, and the
    // signal said to find its process ended already.
    let mut world = World::new(60_000);
    let places = Places::of(&mut world);
    let own = "app-de.ts13.atomos.Forking.service";
    let kill = places.group(own, true);
    let (mut process, pidfd) = a_process(TEST);
    places.place(&process, own);
    let mut app = application_of(
        &mut world,
        Arc::into_inner(pidfd).expect("the one pidfd"),
        WindowSays::AppId("de.ts13.atomos.Forking"),
    );
    // The process that connected ends; its connection lives on.
    drop(process.stdin.take());
    assert!(
        atomos_testkit::run::ended(&process, Timeout::Answer).expect("waited")
            && process.wait().expect("its status").success(),
        "the connecting process did not end by itself"
    );
    let (mut dialog, _dialog_window, shell, number) = unanswered(&mut world, &mut app);
    assert_eq!(
        force_quit(&mut world, (&mut dialog, &shell), &mut app, number),
        [(
            Priority::Notice,
            COMPOSITOR_CLIENT_ENDED.id,
            format!(
                "the person ended claimed=\"de.ts13.atomos.Forking\" \
                 (window {number}): its app's unit {own} \
                 killed whole through its control group; its process had ended already, and its \
                 connection closed"
            )
        )]
    );
    assert_eq!(written(&kill), "1");
}

#[test]
fn a_program_of_a_terminal_ends_alone_and_its_shell_stays() {
    const TEST: &str = "a_program_of_a_terminal_ends_alone_and_its_shell_stays";
    if held_still() {
        return;
    }
    // Requirement: a program started from a terminal runs in its shell's
    // unit, which other programs share: Force Quit ends the program's
    // process alone, and the shell and its unit run on. Technique: the
    // program and its shell placed in a unit named as the Console's host
    // names a shell's (`atomos_peer::unit::TERMINAL_PREFIX`). Oracle: the
    // program ended by `SIGKILL`, the shell running, and the unit's
    // `cgroup.kill` unwritten.
    let mut world = World::new(60_000);
    let places = Places::of(&mut world);
    let named = format!("{}{:032x}.service", atomos_peer::unit::TERMINAL_PREFIX, 7);
    let kill = places.group(&named, true);
    let (mut shell_process, _shells) = a_process(TEST);
    let (mut program, pidfd) = a_process(TEST);
    places.place(&shell_process, &named);
    places.place(&program, &named);
    let mut app = application_of(
        &mut world,
        Arc::into_inner(pidfd).expect("the one pidfd"),
        WindowSays::Title("vim"),
    );
    let (mut dialog, _dialog_window, shell, number) = unanswered(&mut world, &mut app);
    // A program of no app (the rulebook's R22.88), Force Quit by its
    // window's number all the same.
    let shown = world
        .session
        .desktop()
        .windows()
        .iter()
        .find(|shown| shown.number.0 == number)
        .expect("the program's window");
    assert!(shown.app.is_none() && shown.program != 0);
    assert_eq!(
        force_quit(&mut world, (&mut dialog, &shell), &mut app, number),
        [(
            Priority::Notice,
            COMPOSITOR_CLIENT_ENDED.id,
            format!(
                "the person ended {UNIDENTIFIED} (window {number}): its process alone, as its \
                 unit {named} is a terminal's shell, which other programs share: SIGKILL sent \
                 through the pidfd of its process, and its connection closed"
            )
        )]
    );
    assert!(killed(&mut program), "not ended by SIGKILL");
    // Its shell runs on, and its unit is not killed.
    assert!(
        shell_process.try_wait().expect("its state").is_none(),
        "the shell ended"
    );
    assert_eq!(written(&kill), "");
    drop(shell_process.stdin.take());
    assert!(
        atomos_testkit::run::ended(&shell_process, Timeout::Answer).expect("waited"),
        "the shell did not end with its input"
    );
}

/// A component of the shell in `role` with a window of 100 x 30, connected
/// as the supervisor connects one it started by `process`, left silent.
fn silent_component(world: &mut World, role: ShellRole, process: Option<Arc<OwnedFd>>) -> Guest {
    let (near, far) = UnixStream::pair().expect("a socket pair");
    world
        .session
        .insert_shell_client(
            far,
            HandedRole::of(role).expect("a role the compositor grants"),
            process,
        )
        .expect("the component served");
    let mut component = world.guest_on(near);
    world.as_guest(&mut component, |world| {
        let _seat = world.seat();
        let window = world.window();
        // A part not shown yet -- the overview's -- is seen by nobody, and
        // its frame callback waits until it is.
        world.committed(&window.surface, 100, 30, GREEN);
    });
    component.told.silent = true;
    component
}

/// The session's entries of the components it ended.
fn parts_said(world: &mut World) -> Vec<(Priority, &'static str, String)> {
    named(world.session.take_said())
        .into_iter()
        .filter(|(_, message, _)| *message == COMPOSITOR_SHELL_PART_ENDED.id)
        .collect()
}

#[test]
fn a_component_of_the_shell_that_does_not_answer_is_ended_through_its_pidfd() {
    // State transitions (R22.5, R22.38): a component is asked as its
    // surface is due to show -- the overview's as it opens -- or as it is
    // pressed -- the top bar's --, and one that does not answer within the
    // bound is ended at once through the pidfd it was started by, its
    // connection closed; its supervisor's reaping starts it again. Breaker:
    // not a moment before the bound. Each way of ending is said: a process
    // signalled, one already gone, and a connection the compositor knows no
    // process of.
    if held_still() {
        return;
    }
    let test = "a_component_of_the_shell_that_does_not_answer_is_ended_through_its_pidfd";
    let mut world = World::new(60_000);
    let _window = application(&mut world);
    let (mut overview_process, pidfd) = a_process(test);
    let mut overview = silent_component(&mut world, ShellRole::Overview, Some(pidfd));
    world.tap(KEY_LEFTMETA);
    world.as_guest(&mut overview, |world| {
        world.until(
            |told| !told.pings.is_empty(),
            "the overview's component asked",
        );
    });
    assert!(world.session.desktop().is_overview_shown());
    let due = world
        .session
        .desktop()
        .answer_deadline()
        .expect("the ping out");
    reached(&mut world, due - 1);
    assert_eq!(parts_said(&mut world), []);
    reached(&mut world, due);
    assert_eq!(
        parts_said(&mut world),
        [(
            Priority::Warning,
            COMPOSITOR_SHELL_PART_ENDED.id,
            "the desktop shell's overview did not answer a ping within 5000 ms: SIGKILL sent \
             through the pidfd of its process, and its connection closed"
                .to_owned()
        )]
    );
    assert!(killed(&mut overview_process), "not ended by SIGKILL");
    world.as_guest(&mut overview, |world| {
        world.until(|told| told.ended, "the connection closed");
    });
    world.tap(KEY_LEFTMETA);
    // The top bar's process gone before it is asked: the kernel answers
    // the signal with ESRCH, which is no failure -- the part is gone, and
    // its unit starts it again --; its connection is closed all the same.
    let (mut gone, pidfd) = a_process(test);
    gone.kill().expect("killed");
    let _status = gone.wait().expect("reaped");
    let mut panel = silent_component(&mut world, ShellRole::Panel, Some(pidfd));
    world.point(10.0, 10.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    world.as_guest(&mut panel, |world| {
        world.until(|told| !told.pings.is_empty(), "the top bar asked");
    });
    let due = world
        .session
        .desktop()
        .answer_deadline()
        .expect("the ping out");
    reached(&mut world, due);
    assert_eq!(
        parts_said(&mut world),
        [(
            Priority::Warning,
            COMPOSITOR_SHELL_PART_ENDED.id,
            "the desktop shell's panel did not answer a ping within 5000 ms: its process had ended \
             already, and its connection closed"
                .to_owned()
        )]
    );
    world.as_guest(&mut panel, |world| {
        world.until(|told| told.ended, "the connection closed");
    });
    // A component connected with no process named: its connection alone.
    let mut again = silent_component(&mut world, ShellRole::Panel, None);
    world.point(12.0, 10.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    world.as_guest(&mut again, |world| {
        world.until(|told| !told.pings.is_empty(), "the top bar asked");
    });
    let due = world
        .session
        .desktop()
        .answer_deadline()
        .expect("the ping out");
    reached(&mut world, due);
    assert_eq!(
        parts_said(&mut world),
        [(
            Priority::Warning,
            COMPOSITOR_SHELL_PART_ENDED.id,
            "the desktop shell's panel did not answer a ping within 5000 ms: no process was named \
             for it, so none is signalled, and its connection closed"
                .to_owned()
        )]
    );
    world.as_guest(&mut again, |world| {
        world.until(|told| told.ended, "the connection closed");
    });
}

/// A component of the shell in `role`, connected with `process`, hidden
/// until it is told to show -- as the shell's GTK components are, a hidden
/// GTK window holding no toplevel -- and answering no ping: it bound its
/// seat, `atomos_desktop_shell_v1` and `xdg_wm_base`, and shows no window.
fn hidden_component(world: &mut World, role: ShellRole, process: Option<Arc<OwnedFd>>) -> Guest {
    let (near, far) = UnixStream::pair().expect("a socket pair");
    world
        .session
        .insert_shell_client(
            far,
            HandedRole::of(role).expect("a role the compositor grants"),
            process,
        )
        .expect("the component served");
    let mut component = world.guest_on(near);
    world.as_guest(&mut component, |world| {
        let _seat = world.seat();
        let _shell = world
            .bind::<atomos_desktop_shell_v1::AtomosDesktopShellV1>("atomos_desktop_shell_v1", 1);
        let _wm_base = world.bind::<xdg_wm_base::XdgWmBase>("xdg_wm_base", 6);
        world.pump();
    });
    component.told.silent = true;
    component
}

/// The `component` was asked whether it answers; when that question
/// reaches the bound.
fn asked(world: &mut World, component: &mut Guest, what: &str) -> i64 {
    world.as_guest(component, |world| {
        world.until(|told| !told.pings.is_empty(), what);
    });
    world
        .session
        .desktop()
        .answer_deadline()
        .expect("the ping out")
}

#[test]
fn a_hidden_component_is_asked_as_it_is_due_to_show_and_ended_where_it_does_not_answer() {
    // State transitions (R22.5, R22.38): the shell's components show no
    // window until they are told to, so a component is asked on the
    // xdg_wm_base its connection bound, not on a window -- the overview's
    // as it opens, the close dialog's as it is told a window --, and one
    // that does not answer is ended through its pidfd, its connection
    // closed with no window of its own to name the display.
    if held_still() {
        return;
    }
    let test =
        "a_hidden_component_is_asked_as_it_is_due_to_show_and_ended_where_it_does_not_answer";
    let mut world = World::new(60_000);
    let _window = application(&mut world);
    let (mut overview_process, pidfd) = a_process(test);
    let mut overview = hidden_component(&mut world, ShellRole::Overview, Some(pidfd));
    world.tap(KEY_LEFTMETA);
    assert!(world.session.desktop().is_overview_shown());
    let due = asked(&mut world, &mut overview, "the hidden overview asked");
    reached(&mut world, due);
    assert_eq!(
        parts_said(&mut world),
        [(
            Priority::Warning,
            COMPOSITOR_SHELL_PART_ENDED.id,
            "the desktop shell's overview did not answer a ping within 5000 ms: SIGKILL sent \
             through the pidfd of its process, and its connection closed"
                .to_owned()
        )]
    );
    assert!(killed(&mut overview_process), "not ended by SIGKILL");
    world.as_guest(&mut overview, |world| {
        world.until(|told| told.ended, "the connection closed");
    });
    world.tap(KEY_LEFTMETA);
    // The close dialog's component, hidden until told, asked as it is told
    // the window of an application that does not answer.
    let (mut dialog_process, pidfd) = a_process(test);
    let mut dialog = hidden_component(&mut world, ShellRole::CloseDialog, Some(pidfd));
    world.told.silent = true;
    let (_serial, due) = pressed(&mut world);
    reached(&mut world, due);
    let said = liveness_said(&mut world);
    assert_eq!(said.len(), 1, "{said:?}");
    let due = asked(&mut world, &mut dialog, "the hidden close dialog asked");
    reached(&mut world, due);
    assert_eq!(
        parts_said(&mut world),
        [(
            Priority::Warning,
            COMPOSITOR_SHELL_PART_ENDED.id,
            "the desktop shell's close-dialog did not answer a ping within 5000 ms: SIGKILL sent \
             through the pidfd of its process, and its connection closed"
                .to_owned()
        )]
    );
    assert!(killed(&mut dialog_process), "not ended by SIGKILL");
    world.as_guest(&mut dialog, |world| {
        world.until(|told| told.ended, "the connection closed");
    });
}

#[test]
fn a_privileged_client_or_a_kiosk_s_program_that_does_not_answer_is_said_alone() {
    // Partition of who does not answer, beside an application and a part of
    // the shell: a privileged client -- the greeter, and the banners'
    // component, which no one starts again -- is said and asked again at
    // its next input; a kiosk's program is said and shown as it
    // is. Neither is darkened, nor named to a close dialog.
    let mut world = World::new(60_000);
    let mut greeter = world.shell(ShellRole::Greeter);
    world.as_guest(&mut greeter, |world| {
        let _window = application(world);
        world.told.silent = true;
        let (_serial, due) = pressed(world);
        reached(world, due);
    });
    assert_eq!(
        named(world.session.take_said()),
        [(
            Priority::Warning,
            COMPOSITOR_CLIENT_NOT_RESPONDING.id,
            "the greeter did not answer a ping within 5000 ms; it is asked again at its next \
             input"
                .to_owned()
        )]
    );
    assert_eq!(world.session.desktop().close_dialog_window(), None);
    world.as_guest(&mut greeter, |world| {
        let _again = pressed(world);
    });
    // The banners' component, which nothing starts again yet: said as the
    // greeter is, never ended -- in a session of its own, with no greeter
    // over it.
    let mut world = World::new(60_000);
    let mut banners = world.shell(ShellRole::Notifications);
    let banner = world.as_guest(&mut banners, |world| {
        let _seat = world.seat();
        world.shown(100, 30, GREEN)
    });
    banners.told.silent = true;
    let (x, y) = location(&world, &banner).expect("placed");
    world.point(f64::from(x + 5), f64::from(y + 5));
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    let due = asked(&mut world, &mut banners, "the banners asked");
    reached(&mut world, due);
    assert_eq!(
        liveness_said(&mut world),
        [(
            Priority::Warning,
            COMPOSITOR_CLIENT_NOT_RESPONDING.id,
            "the notifications did not answer a ping within 5000 ms; it is asked again at its \
             next input"
                .to_owned()
        )]
    );
    world.as_guest(&mut banners, |world| {
        world.pump();
        assert!(!world.told.ended, "the banners' component ended");
    });

    let (screen, clock) = stepped_headless(common::world::WIDTH, common::world::HEIGHT, 60_000);
    let session = atomos_compositor::session::Session::new(screen, common::keyboard::us(), None)
        .expect("a session");
    let mut kiosk =
        World::kiosk_stepped(session, atomos_compositor::kiosk::Kiosk::default(), clock);
    let window = application(&mut kiosk);
    window
        .toplevel
        .set_app_id(common::wire("org.example.Kiosk"));
    kiosk.pump();
    kiosk.told.silent = true;
    let (_serial, due) = pressed(&mut kiosk);
    reached(&mut kiosk, due);
    let said = liveness_said(&mut kiosk);
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].1, COMPOSITOR_CLIENT_NOT_RESPONDING.id);
    assert_eq!(
        said[0].2,
        "claimed=\"org.example.Kiosk\" (window 1) did not answer a ping within 5000 ms; \
         a kiosk shows its \
         program as it is",
    );
    assert_eq!(kiosk.session.desktop().close_dialog_window(), None);
    let (x, y) = location(&kiosk, &window).expect("placed");
    let [x, y] = [x, y].map(|at| u32::try_from(at + 2).expect("on the screen"));
    assert_eq!(kiosk.pixel(x, y), [u8::MAX; 4]);
}

/// What the session recorded of the answers owed since the last call,
/// taken (R16.4): each one's outcome, its milliseconds owed, what it was
/// asked for and whether its window was shown.
fn overdue(world: &mut World) -> Vec<(Outcome, u128, String, bool)> {
    world
        .session
        .desktop_mut()
        .take_overdue()
        .into_iter()
        .map(|said| {
            (
                said.outcome,
                said.unanswered.as_millis(),
                said.awaits.to_string(),
                said.visible,
            )
        })
        .collect()
}

/// The quarter second from which an answer owed is recorded, in
/// microseconds (R16.4; `atomos_journal::message::desktop::UNANSWERED`).
const QUARTER_US: i64 = 250_000;

/// Verifies: R16.4, R22.5. Technique: state-transition. Oracle: specification.
#[test]
fn a_client_is_asked_once_an_event_with_the_answer_both_recorded_and_awaited() {
    // One asker (the coordinator's ruling of 2026-12-26): with the record
    // and liveness both present, a press of a key, a press of a button and
    // a request to close each ask a client that owes no answer once -- one
    // ping, counted at the client --, and while it owes one, none asks
    // again, each added to its record instead (xdg-shell's ping, one per
    // wait).
    let mut world = World::new(60_000);
    let window = application(&mut world);
    world.told.silent = true;
    let (serial, due) = pressed(&mut world);
    let asked_us = due - ANSWER_BOUND_US;
    // A button pressed over it and a request to close it, while it owes the
    // answer: no ping.
    let (x, y) = location(&world, &window).expect("placed");
    world.point(f64::from(x + 5), f64::from(y + 5));
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    let id = {
        use atomos_wayland_server::Resource as _;
        world.session.desktop().windows()[0]
            .toplevel
            .wl_surface()
            .id()
    };
    world.session.desktop_mut().close(&id);
    world.pump();
    assert_eq!(world.told.pings.len(), 1, "one ping a wait");
    // Answered 300 ms after its ping: recorded open at the quarter second,
    // and late at its answer, with all it was asked for.
    reached(&mut world, asked_us + QUARTER_US);
    reached(&mut world, asked_us + 300_000);
    world.told.pings[0].0.pong(serial);
    world.pump();
    assert_eq!(
        overdue(&mut world),
        [
            (Outcome::Pending, 250, "press close".to_owned(), true),
            (Outcome::Late, 300, "press close".to_owned(), true),
        ]
    );
    // Its answer read: each event asks once again, and only once.
    let pings = world.told.pings.len();
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    assert_eq!(world.told.pings.len(), pings + 1, "a button, one ping");
    let (wm_base, serial) = world.told.pings[pings].clone();
    wm_base.pong(serial);
    world.pump();
    world.session.desktop_mut().close(&id);
    world.pump();
    assert_eq!(world.told.pings.len(), pings + 2, "a close, one ping");
    let (wm_base, serial) = world.told.pings[pings + 1].clone();
    wm_base.pong(serial);
    world.pump();
    let _next = pressed(&mut world);
    assert_eq!(world.told.pings.len(), pings + 3, "a key, one ping");
    assert_eq!(overdue(&mut world), [], "answered at once");
}

/// Verifies: R16.4, R22.5. Technique: state-transition, boundary. Oracle: specification.
#[test]
fn a_stalled_client_is_recorded_and_marked_from_the_same_wait() {
    // A client that stops answering is recorded open a quarter second
    // after the ping liveness sent, marked unanswered at the bound of that
    // same ping, and, answering at last, recorded late for exactly as long
    // as liveness says it was waited for -- one wait, one ping, two
    // readings, on the session's stepped clock. Breaker: not a microsecond
    // before the quarter second.
    let mut world = World::new(60_000);
    let _window = application(&mut world);
    world.told.silent = true;
    let (serial, due) = pressed(&mut world);
    let asked_us = due - ANSWER_BOUND_US;
    assert_eq!(
        world.session.desktop().record_deadline(),
        Some(asked_us + QUARTER_US)
    );
    reached(&mut world, asked_us + QUARTER_US - 1);
    assert_eq!(overdue(&mut world), []);
    reached(&mut world, asked_us + QUARTER_US);
    assert_eq!(
        overdue(&mut world),
        [(Outcome::Pending, 250, "press".to_owned(), true)]
    );
    assert_eq!(world.session.desktop().record_deadline(), None, "once");
    assert_eq!(world.session.desktop().close_dialog_window(), None);
    reached(&mut world, due);
    assert!(world.session.desktop().close_dialog_window().is_some());
    let said = liveness_said(&mut world);
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(overdue(&mut world), [], "marked, not recorded again");
    // It answers a second after the bound.
    reached(&mut world, due + 1_000_000);
    world.told.pings[0].0.pong(serial);
    world.pump();
    let said = liveness_said(&mut world);
    assert_eq!(said.len(), 1, "{said:?}");
    let waited_ms: u128 = said[0]
        .2
        .rsplit_once(", ")
        .and_then(|(_, rest)| rest.strip_suffix(" ms after its ping"))
        .and_then(|ms| ms.parse().ok())
        .unwrap_or_else(|| panic!("{said:?}"));
    assert_eq!(waited_ms, 6000);
    assert_eq!(
        overdue(&mut world),
        [(Outcome::Late, waited_ms, "press".to_owned(), true)]
    );
    // Said, a record is the journal's entry of the catalogue, never a plain
    // line of the session's: taken as the session says its lines, and none
    // of them.
    let (_serial, due) = pressed(&mut world);
    reached(&mut world, due - ANSWER_BOUND_US + QUARTER_US);
    assert_eq!(
        world.session.desktop().record_deadline(),
        None,
        "recorded open, to be said"
    );
    let _earlier = world.session.take_said();
    let _presented = world.session.take_presented();
    let mut lines = Vec::new();
    let mut detail = Recording::default();
    world.session.say_said(
        &mut |entry: &Entry<'_>| lines.push(entry.text()),
        &mut detail,
    );
    assert!(lines.is_empty(), "{lines:?}");
    assert_eq!(overdue(&mut world), [], "said to the journal, taken");
}

/// Verifies: R16.4, R22.38. Technique: state-transition. Oracle: specification.
#[test]
fn a_part_ended_for_not_answering_is_recorded_as_never_answering() {
    // A part of the shell asked as its surface is due to show -- the
    // overview's, hidden -- and ended at the bound is recorded open at the
    // quarter second, and, its connection closed, as never answering for
    // the whole bound, asked to show, with no window shown.
    let mut world = World::new(60_000);
    let _window = application(&mut world);
    let mut overview = hidden_component(&mut world, ShellRole::Overview, None);
    world.tap(KEY_LEFTMETA);
    let due = asked(&mut world, &mut overview, "the hidden overview asked");
    reached(&mut world, due - ANSWER_BOUND_US + QUARTER_US);
    assert_eq!(
        overdue(&mut world),
        [(Outcome::Pending, 250, "show".to_owned(), false)]
    );
    reached(&mut world, due);
    assert_eq!(parts_said(&mut world).len(), 1);
    world.as_guest(&mut overview, |world| {
        world.until(|told| told.ended, "the connection closed");
    });
    // Recorded in the turn that reads the connection closed: the bound and
    // the few frames' deadlines the wait for the close stepped on to.
    reached(&mut world, due + 1);
    let gone = overdue(&mut world);
    assert_eq!(gone.len(), 1, "{gone:?}");
    let (outcome, owed_ms, awaits, visible) = gone[0].clone();
    assert_eq!(
        (outcome, awaits, visible),
        (Outcome::Never, "show".to_owned(), false)
    );
    assert!((5000..5100).contains(&owed_ms), "{owed_ms} ms");
}

/// A frame of scrolling from `source`, down, sent to the surface under the
/// pointer: a wheel's click (120ths), or a finger's or a continuous
/// source's glide of ten pixels.
fn scrolled(world: &mut World, source: AxisSource) {
    let vertical = if source == AxisSource::Wheel {
        AxisValue {
            value: 15.0,
            value120: 120,
            stop: false,
            inverted: false,
        }
    } else {
        AxisValue {
            value: 10.0,
            value120: 0,
            stop: false,
            inverted: false,
        }
    };
    world.input(Event::Scroll {
        time_us: world.now_us(),
        axes: AxisFrame {
            source: Some(source),
            vertical,
            horizontal: AxisValue::default(),
        },
    });
}

/// The application's window, its pointer over it: what a frame of
/// scrolling reaches.
fn pointed_at(world: &mut World) -> Window {
    let window = application(world);
    let (x, y) = location(world, &window).expect("placed");
    world.point(f64::from(x + 5), f64::from(y + 5));
    window
}

/// The pings told so far, each answered where the client answers, and the
/// answers read by the session: no ping is out once a client that answers
/// was pumped.
fn answers_read(world: &mut World) {
    world.pump();
    world.pump();
}

/// One refresh of the world's output, 60 Hz, in microseconds: what a
/// scroll's and a resize's asks are paced to.
const REFRESH_US: i64 = 1_000_000_000 / 60_000;

/// The session a refresh on: a scroll or a resize asks a client that
/// answered again from here.
fn a_refresh_on(world: &mut World) {
    let now_us = world.now_us();
    reached(world, now_us + REFRESH_US);
}

/// Verifies: R16.4, R22.5. Technique: state-transition. Oracle: specification.
#[test]
fn a_client_held_while_it_scrolls_is_recorded_once_from_the_frame_that_asked() {
    // A scroll asks (the coordinator's brief livenessscroll, 2026-12-26,
    // and its ruling on the review: at most once a refresh since the last
    // answer): a frame of scrolling told to a client that owes no answer
    // pings it; a client that answers leaves nothing; one held asks once
    // for the whole scroll, every frame after added to that one wait,
    // recorded open at the quarter second and late at its answer -- once
    // each, from the frame that asked; answered, a frame within a refresh
    // asks nothing, and the first a refresh on asks again.
    let mut world = World::new(60_000);
    let _window = pointed_at(&mut world);
    scrolled(&mut world, AxisSource::Finger);
    world.until(|told| told.pings.len() == 1, "the frame's ping");
    answers_read(&mut world);
    assert_eq!(world.session.desktop().answer_deadline(), None, "answered");
    assert_eq!(world.session.desktop().record_deadline(), None);
    world.told.silent = true;
    a_refresh_on(&mut world);
    scrolled(&mut world, AxisSource::Finger);
    world.until(|told| told.pings.len() == 2, "the held frame's ping");
    let due = world
        .session
        .desktop()
        .answer_deadline()
        .expect("the ping out");
    let asked_us = due - ANSWER_BOUND_US;
    // A touchpad's frames, 8 ms apart, for the rest of the quarter second:
    // none asks again.
    for frame in 1..31 {
        reached(&mut world, asked_us + frame * 8_000);
        scrolled(&mut world, AxisSource::Finger);
    }
    assert_eq!(world.told.pings.len(), 2, "one ping a wait");
    reached(&mut world, asked_us + QUARTER_US);
    assert_eq!(
        overdue(&mut world),
        [(Outcome::Pending, 250, "scroll".to_owned(), true)]
    );
    reached(&mut world, asked_us + 400_000);
    let (wm_base, serial) = world.told.pings[1].clone();
    wm_base.pong(serial);
    world.pump();
    assert_eq!(
        overdue(&mut world),
        [(Outcome::Late, 400, "scroll".to_owned(), true)]
    );
    assert_eq!(world.session.desktop().close_dialog_window(), None);
    // Answered: a frame within the refresh asks nothing, the next a refresh
    // on asks again.
    scrolled(&mut world, AxisSource::Wheel);
    answers_read(&mut world);
    assert_eq!(world.told.pings.len(), 2, "paced to the refresh");
    a_refresh_on(&mut world);
    scrolled(&mut world, AxisSource::Wheel);
    world.until(|told| told.pings.len() == 3, "the next frame's ping");
}

/// Verifies: R16.4, R22.5. Technique: state-transition. Oracle: specification.
#[test]
fn a_client_held_at_super_up_is_recorded_once_from_the_configure_that_asked() {
    // A configure of a window the person laid out anew asks its client (the
    // coordinator's brief livenessscroll; hangmeasure2's QEMU step, the
    // Calculator held as it is maximised): Super and Up configure the
    // window maximised, and the configure, not the keys -- which are the
    // compositor's --, pings its client; held, it is recorded open at the
    // quarter second and late at its answer, given the configure. The same
    // keys on a window maximised already lay out nothing and ask nothing.
    let mut world = World::new(60_000);
    let _window = application(&mut world);
    world.key(KEY_LEFTMETA, true);
    answers_read(&mut world);
    assert_eq!(world.session.desktop().answer_deadline(), None);
    a_refresh_on(&mut world);
    world.told.silent = true;
    let (pings, configures) = (world.told.pings.len(), world.told.toplevel.len());
    world.key(KEY_UP, true);
    world.until(|told| told.pings.len() > pings, "the configure's ping");
    world.key(KEY_UP, false);
    world.key(KEY_LEFTMETA, false);
    assert_eq!(world.told.toplevel.len(), configures + 1, "maximised");
    let (_, _, states) = world.told.toplevel.last().expect("the configure");
    assert!(
        states
            .as_chunks::<4>()
            .0
            .iter()
            .any(|state| u32::from_ne_bytes(*state) == MAXIMIZED),
        "{states:?}"
    );
    assert_eq!(world.told.pings.len(), pings + 1, "one ping");
    let due = world
        .session
        .desktop()
        .answer_deadline()
        .expect("the ping out");
    let asked_us = due - ANSWER_BOUND_US;
    reached(&mut world, asked_us + QUARTER_US);
    assert_eq!(
        overdue(&mut world),
        [(Outcome::Pending, 250, "configure".to_owned(), true)]
    );
    reached(&mut world, asked_us + 600_000);
    let (wm_base, serial) = world.told.pings[pings].clone();
    wm_base.pong(serial);
    world.pump();
    assert_eq!(
        overdue(&mut world),
        [(Outcome::Late, 600, "configure".to_owned(), true)]
    );
    // Super and Up again, the window maximised already: laid out the same,
    // configured nothing, asked nothing -- of a client that answers, so
    // that an ask would show as a ping.
    world.told.silent = false;
    world.key(KEY_LEFTMETA, true);
    answers_read(&mut world);
    let (pings, configures) = (world.told.pings.len(), world.told.toplevel.len());
    world.key(KEY_UP, true);
    world.key(KEY_UP, false);
    answers_read(&mut world);
    world.key(KEY_LEFTMETA, false);
    assert_eq!(world.told.toplevel.len(), configures, "configured nothing");
    assert_eq!(world.told.pings.len(), pings, "asked nothing");
}

/// Verifies: R16.4, R22.5. Technique: state-transition. Oracle: specification.
#[test]
fn a_client_held_as_the_pointer_resizes_its_window_is_asked_once_for_the_whole_resize() {
    // An interactive resize configures the window at each size the pointer
    // reaches, and its end once more: each configure asks, one ping a wait
    // and at most one a refresh -- a client that answers is asked at each
    // size a refresh after its last answer, and not at one sooner; one held
    // once for the whole resize, recorded given the configure, open at the
    // quarter second and late at its answer.
    let mut world = World::new(60_000);
    let (seat, _keyboard, _pointer) = world.seat();
    let window = world.shown(100, 80, WHITE);
    let (x, y) = location(&world, &window).expect("placed");
    let corner = (f64::from(x + 99), f64::from(y + 79));
    world.point(corner.0, corner.1);
    world.button(BTN_LEFT, true);
    let serial = world.told.pressed.expect("the press told");
    window
        .toplevel
        .resize(&seat, serial, xdg_toplevel::ResizeEdge::BottomRight);
    answers_read(&mut world);
    let pings = world.told.pings.len();
    // Answering, each size a refresh on asks once.
    for step in 1..=3 {
        a_refresh_on(&mut world);
        world.point(corner.0 + f64::from(step * 4), corner.1);
        answers_read(&mut world);
    }
    assert_eq!(world.told.pings.len(), pings + 3, "a size, a ping");
    // A size within the refresh asks nothing.
    world.point(corner.0 + 14.0, corner.1);
    answers_read(&mut world);
    assert_eq!(world.told.pings.len(), pings + 3, "paced to the refresh");
    // Held, the first size asks and the others and the end none.
    a_refresh_on(&mut world);
    world.told.silent = true;
    let configures = world.told.toplevel.len();
    for step in 4..=10 {
        world.point(corner.0 + f64::from(step * 4), corner.1);
    }
    world.button(BTN_LEFT, false);
    world.pump();
    assert_eq!(
        world.told.toplevel.len(),
        configures + 8,
        "seven sizes, an end"
    );
    assert_eq!(world.told.pings.len(), pings + 4, "one ping a wait");
    let due = world
        .session
        .desktop()
        .answer_deadline()
        .expect("the ping out");
    let asked_us = due - ANSWER_BOUND_US;
    reached(&mut world, asked_us + QUARTER_US);
    assert_eq!(
        overdue(&mut world),
        [(Outcome::Pending, 250, "configure".to_owned(), true)]
    );
    reached(&mut world, asked_us + 500_000);
    let (wm_base, serial) = world.told.pings[pings + 3].clone();
    wm_base.pong(serial);
    world.pump();
    assert_eq!(
        overdue(&mut world),
        [(Outcome::Late, 500, "configure".to_owned(), true)]
    );
}

/// Verifies: R16.4, R22.5. Technique: partition. Oracle: specification.
#[test]
fn a_window_shown_and_one_focused_ask_nothing() {
    // Mutter MR !1182, R22.5: a window's mapping and its first configure,
    // and a change of focus, which configures a window activated, are no
    // wait of the person's: neither pings.
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let first = world.shown(100, 80, WHITE);
    let _second = world.shown(100, 80, WHITE);
    answers_read(&mut world);
    assert_eq!(world.told.pings.len(), 0, "shown");
    let configures = world.told.toplevel.len();
    let first_id = {
        use atomos_wayland_server::Resource as _;
        use wayland_client::Proxy as _;
        let id = first.surface.id().protocol_id();
        world
            .session
            .desktop()
            .windows()
            .iter()
            .map(|held| held.toplevel.wl_surface().id())
            .find(|held| held.protocol_id() == id)
            .expect("the first window held")
    };
    world.session.desktop_mut().focus(&first_id, Ground::Input);
    answers_read(&mut world);
    assert!(
        world.told.toplevel.len() > configures,
        "told it is activated"
    );
    assert_eq!(world.told.pings.len(), 0, "focused");
}

/// Verifies: R16.4, R22.5. Technique: partition. Oracle: specification.
#[test]
fn a_window_laid_out_by_its_client_as_it_maps_or_by_the_session_asks_nothing() {
    // Only a layout the person makes asks (the coordinator's brief
    // livenessscroll; mutter MR !1182): a window maximised as it first
    // shows, covering most of the work area; one whose client asks to be
    // maximised before it shows, and again once shown -- its own request,
    // which may come as it loads --; and a resize the session ends as the
    // devices are taken, configure each, and none pings.
    let mut world = World::new(60_000);
    let (seat, _keyboard, _pointer) = world.seat();
    let _large = world.shown(
        i32::try_from(common::world::WIDTH).unwrap_or(i32::MAX),
        i32::try_from(common::world::HEIGHT).unwrap_or(i32::MAX),
        WHITE,
    );
    let early = world.window();
    early.toplevel.set_maximized();
    world.pump();
    world.show(&early.surface, 100, 80, WHITE);
    let configures = world.told.toplevel.len();
    early.toplevel.unset_maximized();
    answers_read(&mut world);
    assert!(world.told.toplevel.len() > configures, "restored");
    let window = world.shown(100, 80, WHITE);
    window.toplevel.set_maximized();
    answers_read(&mut world);
    assert!(world.told.toplevel.len() > configures + 1, "maximised");
    window.toplevel.unset_maximized();
    answers_read(&mut world);
    assert_eq!(world.told.pings.len(), 0, "laid out by its client");
    // A resize the person began, ended by the session: the press asks,
    // the end does not.
    let (x, y) = location(&world, &window).expect("placed");
    world.point(f64::from(x + 99), f64::from(y + 79));
    world.button(BTN_LEFT, true);
    let serial = world.told.pressed.expect("the press told");
    window
        .toplevel
        .resize(&seat, serial, xdg_toplevel::ResizeEdge::BottomRight);
    answers_read(&mut world);
    assert_eq!(world.told.pings.len(), 1, "the press");
    let configures = world.told.toplevel.len();
    let now_us = world.now_us();
    world
        .session
        .desktop_mut()
        .set_in_front(false, u32::try_from(now_us / 1000).unwrap_or_default());
    world.session.desktop_mut().send_pings(now_us);
    answers_read(&mut world);
    assert!(
        world.told.toplevel.len() > configures,
        "told it is resized no more"
    );
    assert_eq!(world.told.pings.len(), 1, "ended by the session");
}

/// A second of events at `hertz` a second, each made by `event` of its
/// number and its time, and each followed by the session reading what the
/// client sent: the pings told, and the session's own time an event -- the
/// event handed over, its ping sent, and the client's answer read -- in
/// nanoseconds.
fn a_second_of(world: &mut World, hertz: i64, event: impl Fn(i64, i64) -> Event) -> (usize, u128) {
    let pings = world.told.pings.len();
    let start_us = world.now_us();
    let mut spent = Duration::ZERO;
    for number in 0..hertz {
        reached(world, start_us + number * 1_000_000 / hertz);
        let now_us = world.now_us();
        let started = Instant::now();
        world.session.input(event(number, now_us), now_us);
        spent += started.elapsed();
        // The ping told, and answered where the client answers.
        world.pump();
        let started = Instant::now();
        world
            .session
            .dispatch_clients(world.now_us())
            .expect("the clients read");
        spent += started.elapsed();
    }
    let events = u128::try_from(hertz).unwrap_or(1);
    (world.told.pings.len() - pings, spent.as_nanos() / events)
}

/// A frame of scrolling from `source` at `time_us`: a high-resolution
/// wheel's fifteenth of a click, or a finger's pixel.
fn scroll_frame(source: AxisSource, time_us: i64) -> Event {
    Event::Scroll {
        time_us,
        axes: AxisFrame {
            source: Some(source),
            vertical: AxisValue {
                value: 1.0,
                value120: if source == AxisSource::Wheel { 8 } else { 0 },
                stop: false,
                inverted: false,
            },
            horizontal: AxisValue::default(),
        },
    }
}

/// The pings a client that answers each at once is told in a second of
/// `hertz` events from the first, by the rule (the oracle): an event asks
/// where it is a whole refresh or more after the last answer, the first
/// at once.
fn paced_pings(hertz: i64) -> usize {
    let mut answered: Option<i64> = None;
    let mut pings = 0;
    for number in 0..hertz {
        let now_us = number * 1_000_000 / hertz;
        if answered.is_none_or(|at| now_us - at >= REFRESH_US) {
            answered = Some(now_us);
            pings += 1;
        }
    }
    pings
}

/// Verifies: R16.4, R22.5. Technique: boundary. Oracle: specification.
///
/// Said, never judged by time: the rates and the time an event go into the
/// roadmap's row.
#[test]
fn a_scroll_or_a_resize_asks_a_client_at_most_once_a_refresh_and_once_a_wait() {
    // The ping rate's bound (the coordinator's ruling on livenessscroll's
    // review: at most one question a client a refresh since its last
    // answer): at the fastest rates of a high-resolution wheel and of a
    // pointer resizing a window (1000 reports a second, a USB mouse's
    // polling) and of a touchpad (125), a client that answers each ping at
    // once is pinged at most once a refresh of its 60 Hz output -- as the
    // rule counts them --, and one held once for the whole second; nothing
    // is recorded of the one that answers.
    for (source, hertz) in [(AxisSource::Wheel, 1000), (AxisSource::Finger, 125)] {
        let mut world = World::new(60_000);
        let _window = pointed_at(&mut world);
        let (answered, answered_ns) =
            a_second_of(&mut world, hertz, |_, now_us| scroll_frame(source, now_us));
        assert_eq!(answered, paced_pings(hertz));
        assert!(answered <= 60, "{answered} pings, beyond the refresh's 60");
        assert_eq!(overdue(&mut world), [], "answered at once");
        world.told.silent = true;
        let (held, held_ns) =
            a_second_of(&mut world, hertz, |_, now_us| scroll_frame(source, now_us));
        assert_eq!(held, 1, "one ping a wait");
        println!(
            "{source:?} scrolled, {hertz} frames a second: answering, {answered} pings, \
             {answered_ns} ns of the session's an event; held, {held} ping, {held_ns} ns"
        );
    }
    // A resize at the pointer's 1000 motions a second, each a size anew.
    let mut world = World::new(60_000);
    let (seat, _keyboard, _pointer) = world.seat();
    let window = world.shown(100, 80, WHITE);
    let (x, y) = location(&world, &window).expect("placed");
    let corner = (f64::from(x + 99), f64::from(y + 79));
    world.point(corner.0, corner.1);
    world.button(BTN_LEFT, true);
    let serial = world.told.pressed.expect("the press told");
    window
        .toplevel
        .resize(&seat, serial, xdg_toplevel::ResizeEdge::BottomRight);
    answers_read(&mut world);
    a_refresh_on(&mut world);
    let configures = world.told.toplevel.len();
    // Each motion a pixel right of the last or back: a size anew, a
    // configure.
    let moved = |number: i64, time_us: i64| Event::Position {
        time_us,
        x: corner.0 + if number % 2 == 0 { 1.0 } else { 2.0 },
        y: corner.1,
    };
    let (answered, answered_ns) = a_second_of(&mut world, 1000, moved);
    assert_eq!(
        world.told.toplevel.len(),
        configures + 1000,
        "a configure a motion"
    );
    assert_eq!(answered, paced_pings(1000));
    assert_eq!(overdue(&mut world), [], "answered at once");
    world.told.silent = true;
    let (held, held_ns) = a_second_of(&mut world, 1000, moved);
    assert_eq!(held, 1, "one ping a wait");
    println!(
        "resized, 1000 motions a second: answering, {answered} pings, {answered_ns} ns of the \
         session's an event; held, {held} ping, {held_ns} ns"
    );
    world.button(BTN_LEFT, false);
}
