// SPDX-License-Identifier: GPL-3.0-or-later

//! A client that stops answering: pinged where the person reaches it, never
//! on an idle timer (R22.5), marked at the bound, darkened and named to the
//! close dialog, which waits for it or ends it through the pidfd its
//! connection names -- and a client that answers within the bound, however
//! late, never marked.

mod common;

use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt as _;
use std::process::Stdio;
use std::sync::Arc;

use atomos_compositor::desktop::ANSWER_BOUND_US;
use atomos_compositor::shell::HandedRole;
use atomos_journal::Priority;
use atomos_journal::message::compositor::{
    COMPOSITOR_CLIENT_ENDED, COMPOSITOR_CLIENT_NOT_RESPONDING, COMPOSITOR_CLIENT_RESPONDING,
    COMPOSITOR_CLIENT_WAITED_FOR, COMPOSITOR_SHELL_PART_ENDED,
};
use atomos_syscall::process::PidfdFlags;
use atomos_syscall_process::process::Pid;
use atomos_testkit::timeout::Timeout;
use atomos_wayland::socket::Accepted;
use atomos_wayland_protocols::desktop_shell::client::atomos_desktop_shell_v1;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::xdg_shell::client::xdg_wm_base;

use common::named;
use common::world::{Guest, Window, World, heard_by, location, stepped_headless, told_shell};

/// The key the person presses: `KEY_A`.
const KEY_A: u32 = 30;

/// Super, which alone opens the overview: `KEY_LEFTMETA`.
const KEY_LEFTMETA: u32 = 125;

/// The left button: `BTN_LEFT`.
const BTN_LEFT: u32 = 0x110;

/// The application's colour: white, so that darkening reads plainly.
const WHITE: u32 = 0xffff_ffff;

/// The close dialog's colour.
const GREEN: u32 = 0xff00_ff00;

/// Set in the environment of the test binary started again as the
/// application's process.
const CHILD: &str = "ATOMOS_LIVENESS_CHILD";

/// The application's window, 100 x 80 and white, with a keyboard, on the
/// world's own client.
fn application(world: &mut World) -> Window {
    let _seat = world.seat();
    world.shown(100, 80, WHITE)
}

/// [`application`]'s window, titled `title` and no identifier set: named by
/// its empty claim and its title, quoted (`atomos_wayland::naming`), as
/// a title is the app's own words.
fn application_titled(world: &mut World, title: &str) -> Window {
    let window = application(world);
    window.toplevel.set_title(common::wire(title));
    world.pump();
    window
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
        COMPOSITOR_CLIENT_NOT_RESPONDING.name,
        COMPOSITOR_CLIENT_RESPONDING.name,
        COMPOSITOR_CLIENT_WAITED_FOR.name,
        COMPOSITOR_CLIENT_ENDED.name,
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
        (Priority::Warning, COMPOSITOR_CLIENT_NOT_RESPONDING.name)
    );
    // The client is named by its first window, in this entry and the next.
    let client = said[0]
        .2
        .strip_suffix(" did not answer a ping within 5000 ms: shown as not responding")
        .expect("said as not responding")
        .to_owned();
    assert_eq!(client, r#"claimed="" (window 1)"#);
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
        (Priority::Notice, COMPOSITOR_CLIENT_RESPONDING.name)
    );
    assert!(
        said[0].2.starts_with(&format!("{client} answers again, "))
            && said[0].2.ends_with(" ms after its ping"),
        "{said:?}"
    );
}

/// An application's window, its ping out at a press and unanswered past
/// the bound: the warning said of it, the serial it is to answer, and the
/// world's `xdg_wm_base` it answers on.
fn unanswered(world: &mut World) -> (String, u32, xdg_wm_base::XdgWmBase) {
    world.told.silent = true;
    let (serial, due) = pressed(world);
    reached(world, due + 1);
    let said = liveness_said(world);
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(
        (said[0].0, said[0].1),
        (Priority::Warning, COMPOSITOR_CLIENT_NOT_RESPONDING.name)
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
        let (said, _, _) = unanswered(&mut world);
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
    let (said, serial, wm_base) = unanswered(&mut world);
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
        (Priority::Notice, COMPOSITOR_CLIENT_RESPONDING.name)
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
fn killed(mut child: std::process::Child) -> bool {
    atomos_testkit::run::ended(&child, Timeout::Answer).expect("waited")
        && child.wait().expect("its status").signal() == Some(9)
}

/// A window's title that would break a journal line said as it came: a line
/// break, a control sequence and a bidirectional mark.
const BREAKING_TITLE: &str = "Notes\n\x1b[2J\u{202e}";

/// Verifies: REQ-COMPOSITOR-4. Technique: state-transition, the app's window
/// titled with a line break, a control sequence and a bidirectional mark.
/// Oracle: specification (the window named by its client's empty claim and
/// its title, quoted, in each line).
#[test]
fn the_person_waits_for_an_application_or_ends_it_through_the_pidfd_its_connection_names() {
    if held_still() {
        return;
    }
    // State transitions of the close dialog's choices (atomos-desktop-shell-v1.xml:
    // wait_for_window, force_quit_window): Wait hides the dialog and asks
    // again; Force Quit sends SIGKILL through the pidfd the kernel named
    // at the connection, and closes the connection. A number not the
    // dialog's, or a choice from another component, ends nothing.
    let mut world = World::new(60_000);
    let (mut process, pidfd) = a_process(
        "the_person_waits_for_an_application_or_ends_it_through_the_pidfd_its_connection_names",
    );
    let (near, far) = UnixStream::pair().expect("a socket pair");
    world.session.accept(Accepted::Client {
        stream: far,
        process: Some(Arc::into_inner(pidfd).expect("the one pidfd")),
    });
    let mut app = world.guest_on(near);
    let _window = world.as_guest(&mut app, |world| application_titled(world, BREAKING_TITLE));
    app.told.silent = true;
    let (mut dialog, _dialog_window, shell) = close_dialog(&mut world);
    let number = active_number(&world);
    let (_serial, due) = world.as_guest(&mut app, pressed);
    reached(&mut world, due);
    let told = told_shell(&mut world, &mut dialog);
    assert!(told.contains(&format!("close dialog {number}")), "{told:?}");
    let _said = world.session.take_said();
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
            COMPOSITOR_CLIENT_WAITED_FOR.name,
            format!(
                "the person waits for claimed=\"\" titled \"Notes\\n\\x1b[2J\\u{{202e}}\" \
                 (window {number}): it is asked again"
            )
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
    // Force Quit: SIGKILL through its pidfd, and the connection closed --
    // its window gone with it, and the dialog with the window.
    shell.force_quit_window(number);
    let told = told_shell(&mut world, &mut dialog);
    assert!(
        told.contains(&format!("closed {number}")) && told.contains(&"close dialog 0".to_owned()),
        "{told:?}"
    );
    assert_eq!(
        liveness_said(&mut world),
        [(
            Priority::Notice,
            COMPOSITOR_CLIENT_ENDED.name,
            format!(
                "the person ended claimed=\"\" titled \"Notes\\n\\x1b[2J\\u{{202e}}\" \
                 (window {number}): SIGKILL sent through the pidfd of its process, and its \
                 connection closed"
            )
        )]
    );
    assert!(killed(process), "not ended by SIGKILL");
    world.as_guest(&mut app, |world| {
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
        .filter(|(_, message, _)| *message == COMPOSITOR_SHELL_PART_ENDED.name)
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
    let (overview_process, pidfd) = a_process(test);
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
            COMPOSITOR_SHELL_PART_ENDED.name,
            "the desktop shell's overview did not answer a ping within 5000 ms: SIGKILL sent \
             through the pidfd of its process, and its connection closed"
                .to_owned()
        )]
    );
    assert!(killed(overview_process), "not ended by SIGKILL");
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
            COMPOSITOR_SHELL_PART_ENDED.name,
            "the desktop shell's panel did not answer a ping within 5000 ms: its connection \
             closed; its process had ended already"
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
            COMPOSITOR_SHELL_PART_ENDED.name,
            "the desktop shell's panel did not answer a ping within 5000 ms: its connection \
             closed; no process was named for it, so none is signalled"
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
    let (overview_process, pidfd) = a_process(test);
    let mut overview = hidden_component(&mut world, ShellRole::Overview, Some(pidfd));
    world.tap(KEY_LEFTMETA);
    assert!(world.session.desktop().is_overview_shown());
    let due = asked(&mut world, &mut overview, "the hidden overview asked");
    reached(&mut world, due);
    assert_eq!(
        parts_said(&mut world),
        [(
            Priority::Warning,
            COMPOSITOR_SHELL_PART_ENDED.name,
            "the desktop shell's overview did not answer a ping within 5000 ms: SIGKILL sent \
             through the pidfd of its process, and its connection closed"
                .to_owned()
        )]
    );
    assert!(killed(overview_process), "not ended by SIGKILL");
    world.as_guest(&mut overview, |world| {
        world.until(|told| told.ended, "the connection closed");
    });
    world.tap(KEY_LEFTMETA);
    // The close dialog's component, hidden until told, asked as it is told
    // the window of an application that does not answer.
    let (dialog_process, pidfd) = a_process(test);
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
            COMPOSITOR_SHELL_PART_ENDED.name,
            "the desktop shell's close-dialog did not answer a ping within 5000 ms: SIGKILL sent \
             through the pidfd of its process, and its connection closed"
                .to_owned()
        )]
    );
    assert!(killed(dialog_process), "not ended by SIGKILL");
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
            COMPOSITOR_CLIENT_NOT_RESPONDING.name,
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
            COMPOSITOR_CLIENT_NOT_RESPONDING.name,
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
    assert_eq!(said[0].1, COMPOSITOR_CLIENT_NOT_RESPONDING.name);
    assert_eq!(
        said[0].2,
        "claimed=\"org.example.Kiosk\" (window 1) did not answer a ping within 5000 ms; a \
         kiosk shows its program as it is",
    );
    assert_eq!(kiosk.session.desktop().close_dialog_window(), None);
    let (x, y) = location(&kiosk, &window).expect("placed");
    let [x, y] = [x, y].map(|at| u32::try_from(at + 2).expect("on the screen"));
    assert_eq!(kiosk.pixel(x, y), [u8::MAX; 4]);
}
