// SPDX-License-Identifier: GPL-3.0-or-later

//! A GTK 4 window on the compositor: the test starts a headless session,
//! starts itself again as a GTK client of it, with the environment the
//! desktop's window tests draw in (`atomos-desktop-testkit`), and reads the
//! window back from the screen, and what the client says it was typed,
//! clicked, pinched and held.

mod common;

use std::cell::Cell;
use std::fs::File;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::{Child, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use atomos_compositor::desktop::Popup;
use atomos_compositor::headless::Headless;
use atomos_compositor::input::Event;
use atomos_compositor::session::Session;
use atomos_compositor::shell::HandedRole;
use atomos_compositor::time::{Monotonic, now_us};
use atomos_display_scale::Scale;
use atomos_testkit::timeout::Timeout;
use atomos_wayland::seat::{AxisFrame, AxisValue, Gesture, GestureUpdate};
use atomos_wayland_protocols::wayland::server::wl_pointer::AxisSource;
use gtk::prelude::{
    AdjustmentExt as _, BoxExt as _, ButtonExt as _, EditableExt as _, EventControllerExt as _,
    GtkWindowExt as _, IsA, PopoverExt as _, WidgetExt as _, WidgetExtManual as _,
};

use common::input_method::{Deactivated, J, JAPANESE, Told};
use common::keyboard::{de, us};
use common::world::at_scale;

/// Set in the client process.
const CLIENT: &str = "ATOMOS_COMPOSITOR_TEST_CLIENT";

/// The window's colour: GNOME's red 3, `#c01c28`.
const RED: [u8; 4] = [0xc0, 0x1c, 0x28, 0xff];

/// The longest the test waits for the window: a program it starts, GTK,
/// shows it.
const PATIENCE: Duration = Timeout::Start.duration();

/// The client: a plain GTK window, undecorated, of one colour, shown until
/// the test ends it.
fn client() {
    gtk::init().expect("GTK on the compositor's display");
    let provider = gtk::CssProvider::new();
    provider.load_from_string("window { background: #c01c28; }");
    gtk::style_context_add_provider_for_display(
        &gtk::gdk::Display::default().expect("a display"),
        &provider,
        gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
    );
    let window = gtk::Window::builder()
        .title("atomos")
        .default_width(200)
        .default_height(120)
        .decorated(false)
        .build();
    window.present();
    let main = gtk::glib::MainLoop::new(None, false);
    let quit = main.clone();
    // The test kills the client; this ends it should the test not.
    gtk::glib::timeout_add_local_once(PATIENCE, move || quit.quit());
    main.run();
    assert!(window.is_visible());
}

/// A runtime directory with the display's socket listening in it.
fn listening() -> (tempfile::TempDir, UnixListener) {
    // Shallow (§5d rule 31): GTK connects to the display's socket by its
    // path.
    let runtime = atomos_testkit::shallow::directory("compositor").expect("a runtime directory");
    let listener = UnixListener::bind(runtime.path().join("wayland-0")).expect("the socket bound");
    listener
        .set_nonblocking(true)
        .expect("a non-blocking socket");
    (runtime, listener)
}

/// A headless session of 320x240 whose keys `keyboard` reads.
fn small_session(keyboard: atomos_compositor::input::keyboard::Keyboard) -> Session<Headless> {
    let screen = Headless::new(
        atomos_graphics::Size {
            width: 320,
            height: 240,
        },
        Scale::ONE,
        60_000,
        Monotonic,
    )
    .expect("a headless screen");
    Session::new(screen, keyboard, None).expect("a session")
}

/// The test binary started again as the client of the test `test`, on the
/// display in `runtime`.
fn client_started(runtime: &tempfile::TempDir, test: &str) -> Child {
    rerun_as_client(
        runtime,
        &runtime.path().join("wayland-0"),
        test,
        (CLIENT, "1"),
    )
}

/// The test binary started again as the client of the test `test`, on the
/// display at `display`, with `runtime` its runtime directory and the
/// variable `told` telling it which client it is.
fn rerun_as_client(
    runtime: &tempfile::TempDir,
    display: &std::path::Path,
    test: &str,
    told: (&str, &str),
) -> Child {
    let home = runtime.path().join("home");
    std::fs::create_dir(&home).expect("a home");
    // Both buses at the testkit's closed address: what GTK asks of either
    // is refused at once, never put to the machine's systemd, polkit or
    // session services (CONTRIBUTING §7).
    let mut client =
        atomos_testkit::run::cleared(std::env::current_exe().expect("the test binary"));
    // Where coverage writes its profile, as the desktop's harness passes it
    // on: the client is this binary, and what it runs of the libraries --
    // the kit's stopper of GTK's own motion -- is covered by it.
    if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
        client.env("LLVM_PROFILE_FILE", profile);
    }
    client
        .args(["--exact", test, "--nocapture"])
        .env(told.0, told.1)
        .env("XDG_RUNTIME_DIR", runtime.path())
        .env("WAYLAND_DISPLAY", display)
        .env("GDK_BACKEND", "wayland")
        .env("GSK_RENDERER", "cairo")
        .env("GTK_A11Y", "test")
        .env("GSETTINGS_BACKEND", "memory")
        .env("GIO_USE_VFS", "local")
        .env("LANG", "C.UTF-8")
        .env("HOME", &home)
        .env("XDG_DATA_DIRS", "/usr/share")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the client started")
}

/// One turn of `session`: a client `listener` brought served, the
/// clients' requests read, the frame due drawn.
fn turn(session: &mut Session<Headless>, listener: &UnixListener) {
    if let Ok((stream, _)) = listener.accept() {
        session.insert_client(stream).expect("the client served");
    }
    session
        .dispatch_clients(now_us().expect("the clock"))
        .expect("the clients read");
    session
        .advance(now_us().expect("the clock"))
        .expect("the session's frame");
}

#[test]
fn a_gtk_window_is_shown_on_the_headless_screen() {
    if std::env::var_os(CLIENT).is_some() {
        client();
        return;
    }
    let (runtime, listener) = listening();
    let mut session = small_session(us());
    let mut child = client_started(&runtime, "a_gtk_window_is_shown_on_the_headless_screen");
    let start = Instant::now();
    let mut centre = [0; 4];
    while start.elapsed() < PATIENCE {
        turn(&mut session, &listener);
        let mapped = session
            .desktop()
            .windows()
            .iter()
            .any(|window| window.location.is_some());
        if mapped {
            let pixels = session.screen().read().expect("the screen read back");
            let at = (120 * 320 + 160) * 4;
            centre = pixels[at..at + 4].try_into().expect("four bytes");
            if centre == RED {
                break;
            }
        }
        if child.try_wait().expect("the client's state").is_some() {
            break;
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the GTK client's requests and the session's frames, pumped for every 2 ms; the event would be the client's socket or the listener readable, or the session's deadline, in the session's own loop"
        )]
        thread::sleep(Duration::from_millis(2));
    }
    let _killed = child.kill();
    let status = child.wait();
    let mut said = String::new();
    if let Some(mut stderr) = child.stderr.take() {
        let _read = stderr.read_to_string(&mut said);
    }
    if let Some(mut stdout) = child.stdout.take() {
        let _read = stdout.read_to_string(&mut said);
    }
    assert_eq!(
        centre, RED,
        "the window's colour at the screen's centre; the client ended {status:?} and said:\n{said}"
    );
    let windows = session.desktop().windows();
    assert_eq!(windows.len(), 1);
    assert_eq!(
        windows[0].toplevel.title().map(String::from).as_deref(),
        Some("atomos")
    );
}

/// The text the typing test types on the German layout: Y's key gives z,
/// Shift with 2 a double quote, Z's key y.
const TYPED: &str = "z\"y";

/// The client of the typing test: a window of an entry above a button,
/// saying `ready` once the entry has the keyboard, `typed TEXT` once the
/// entry holds [`TYPED`], and `clicked` when the button is, then ending.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn typing_client() {
    gtk::init().expect("GTK on the compositor's display");
    let entry = gtk::Entry::builder().vexpand(true).build();
    let button = gtk::Button::builder().vexpand(true).build();
    let column = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .homogeneous(true)
        .build();
    column.append(&entry);
    column.append(&button);
    let window = gtk::Window::builder()
        .title("atomos")
        .default_width(200)
        .default_height(120)
        .decorated(false)
        .child(&column)
        .build();
    let main = gtk::glib::MainLoop::new(None, false);
    let quit = main.clone();
    button.connect_clicked(move |_| {
        println!("clicked");
        quit.quit();
    });
    entry.connect_changed(|entry| {
        if entry.text() == TYPED {
            println!("typed {}", entry.text());
        }
    });
    // The entry's text, a child of it, holds the focus.
    let watched = entry.clone();
    window.connect_is_active_notify(move |window| {
        let focused =
            gtk::prelude::RootExt::focus(window).is_some_and(|focus| focus.is_ancestor(&watched));
        if window.is_active() && focused {
            println!("ready");
        }
    });
    entry.grab_focus();
    window.present();
    let quit = main.clone();
    gtk::glib::timeout_add_local_once(PATIENCE, move || quit.quit());
    main.run();
}

#[test]
fn text_typed_and_a_click_reach_a_gtk_window() {
    if std::env::var_os(CLIENT).is_some() {
        typing_client();
        return;
    }
    let (runtime, listener) = listening();
    let mut session = small_session(de());
    let mut child = client_started(&runtime, "text_typed_and_a_click_reach_a_gtk_window");
    let stdout = child.stdout.take().expect("the client's output");
    let (said, heard) = mpsc::channel();
    let reader = thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if said.send(line).is_err() {
                break;
            }
        }
    });
    let mut lines = Vec::new();
    let wait_for = |session: &mut Session<Headless>, line: &str, lines: &mut Vec<String>| {
        turned_until(session, &listener, &heard, lines, |_, lines| {
            lines.iter().any(|said| said == line)
        })
    };
    let ready = wait_for(&mut session, "ready", &mut lines);
    let key = |session: &mut Session<Headless>, code: u32, pressed: bool| {
        session.input(
            Event::Key {
                time_us: now_us().expect("the clock"),
                code,
                pressed,
            },
            now_us().expect("the clock"),
        );
    };
    // KEY_Y, Shift with KEY_2, KEY_Z.
    if ready {
        for (code, pressed) in [
            (21, true),
            (21, false),
            (42, true),
            (3, true),
            (3, false),
            (42, false),
            (44, true),
            (44, false),
        ] {
            key(&mut session, code, pressed);
        }
    }
    let typed = ready && wait_for(&mut session, &format!("typed {TYPED}"), &mut lines);
    // A click needs the window drawn, which typing did not.
    let start = Instant::now();
    while session
        .desktop()
        .visible(session.desktop().areas()[0])
        .next()
        .is_none()
        && start.elapsed() < PATIENCE
    {
        turn(&mut session, &listener);
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the GTK client's requests and the session's frames, pumped for every 2 ms; the event would be the client's socket or the listener readable, or the session's deadline, in the session's own loop"
        )]
        thread::sleep(Duration::from_millis(2));
    }
    // The window, 200x120, is centred at (60, 60); the button is its lower
    // half.
    if typed {
        for event in [
            Event::Position {
                time_us: now_us().expect("the clock"),
                x: 160.0,
                y: 150.0,
            },
            Event::Button {
                time_us: now_us().expect("the clock"),
                button: 0x110,
                pressed: true,
            },
            Event::Button {
                time_us: now_us().expect("the clock"),
                button: 0x110,
                pressed: false,
            },
        ] {
            session.input(event, now_us().expect("the clock"));
        }
    }
    let clicked = typed && wait_for(&mut session, "clicked", &mut lines);
    let _killed = child.kill();
    let status = child.wait();
    let _joined = reader.join();
    let mut errors = String::new();
    if let Some(mut stderr) = child.stderr.take() {
        let _read = stderr.read_to_string(&mut errors);
    }
    assert!(
        ready && typed && clicked,
        "ready {ready}, typed {typed}, clicked {clicked}; the client ended {status:?}, said {lines:?} and:\n{errors}"
    );
}

// --- a scaled output -----------------------------------------------------------

/// Set in the scaled test's client process.
const SCALED: &str = "ATOMOS_COMPOSITOR_TEST_SCALED";

/// The scaled test's screen: 720x480 pixels, which 1.5 and 2 divide into
/// whole logical pixels.
const SCALED_SIZE: (u32, u32) = (720, 480);

/// The scaled test's client: a red window of 200x120 asked for, its upper
/// half empty and its lower half a button, saying `shown WIDTH HEIGHT
/// SCALE` -- its logical size and the scale its surface draws at, as GTK
/// has them -- once it painted, and `clicked` when the button is.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "the test client draws a button the compositor scales, as GTK lets any app (ci/owners.tsv)"
)]
fn scaled_client() {
    gtk::init().expect("GTK on the compositor's display");
    let provider = gtk::CssProvider::new();
    provider.load_from_string("window { background: #c01c28; }");
    gtk::style_context_add_provider_for_display(
        &gtk::gdk::Display::default().expect("a display"),
        &provider,
        gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
    );
    let button = gtk::Button::builder().label("OK").vexpand(true).build();
    let column = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .homogeneous(true)
        .build();
    column.append(&gtk::Box::builder().vexpand(true).build());
    column.append(&button);
    let window = gtk::Window::builder()
        .title("atomos")
        .default_width(200)
        .default_height(120)
        .decorated(false)
        .child(&column)
        .build();
    let main = gtk::glib::MainLoop::new(None, false);
    let quit = main.clone();
    button.connect_clicked(move |_| {
        println!("clicked");
        quit.quit();
    });
    window.present();
    let shown = window.clone();
    after_painting(&window, move || {
        let scale = gtk::prelude::NativeExt::surface(&shown).map_or(0.0, |surface| {
            gtk::gdk::prelude::SurfaceExt::scale(&surface)
        });
        println!("shown {} {} {scale}", shown.width(), shown.height());
    });
    let quit = main.clone();
    gtk::glib::timeout_add_local_once(PATIENCE, move || quit.quit());
    main.run();
}

#[test]
fn a_gtk_window_on_a_scaled_output_has_its_logical_size_and_takes_a_click_on_its_widget() {
    // Requirement (M22.9): on an output shown at a scale above 1, a GTK 4
    // window has the logical size it asked for, is drawn over that size at
    // the scale -- not too small -- and pointer input lands on its widgets.
    // Technique: partition by scale, fractional (1.5) and whole (2).
    // Oracle: GTK's own account of its size and scale, the logical
    // geometry at the scale for the pixels, and the button's own `clicked`.
    if std::env::var_os(SCALED).is_some() {
        scaled_client();
        return;
    }
    for value in [180, 240] {
        on_a_scaled_output(value);
    }
}

/// A headless session of the scaled test's output at `scale`.
fn scaled_session(scale: Scale) -> Session<Headless> {
    let (width, height) = SCALED_SIZE;
    Session::new(
        Headless::new(
            atomos_graphics::Size { width, height },
            scale,
            60_000,
            Monotonic,
        )
        .expect("a headless screen"),
        us(),
        None,
    )
    .expect("a session")
}

/// The scaled test at `value` 120ths.
fn on_a_scaled_output(value: u32) {
    let scale = Scale::from_120ths(value).expect("a scale");
    let (runtime, listener) = listening();
    let (width, height) = SCALED_SIZE;
    let mut session = scaled_session(scale);
    let mut child = rerun_as_client(
        &runtime,
        &runtime.path().join("wayland-0"),
        "a_gtk_window_on_a_scaled_output_has_its_logical_size_and_takes_a_click_on_its_widget",
        (SCALED, "1"),
    );
    let (mut woken, heard, reader) = Woken::reading(listener, &mut child);
    let mut lines = Vec::new();
    let mut said = |woken: &mut Woken, session: &mut Session<Headless>, prefix: &str| {
        woken.turned_until(session, |_| {
            lines.extend(heard.try_iter());
            lines.iter().any(|line: &String| line.starts_with(prefix))
        });
        lines.iter().find(|line| line.starts_with(prefix)).cloned()
    };
    let shown = said(&mut woken, &mut session, "shown ");
    // Centred on the logical output, 720x480 at the scale; its pixels its
    // logical geometry at the scale, each edge rounded to the nearest.
    let corner = (
        (i32::try_from(width * 120 / value).expect("a width") - 200) / 2,
        (i32::try_from(height * 120 / value).expect("a height") - 120) / 2,
    );
    let pixel = |logical: i32| i64::from(at_scale(logical, value));
    let offset =
        |x: i64, y: i64| usize::try_from((y * i64::from(width) + x) * 4).expect("an index");
    // The window's upper half drawn red at its centre, and no frame due:
    // the picture the session holds still at.
    let centre = offset(pixel(corner.0 + 100), pixel(corner.1 + 30));
    woken.turned_until(&mut session, |session| {
        session.deadline().is_none()
            && session
                .screen()
                .read()
                .is_ok_and(|pixels| pixels.get(centre..centre + 4) == Some(&RED[..]))
    });
    let pixels = session.screen().read().expect("the screen read back");
    let at = session
        .desktop()
        .windows()
        .first()
        .and_then(|window| window.location);
    let colour = |x: i64, y: i64| -> [u8; 4] {
        let start = offset(x, y);
        pixels[start..start + 4].try_into().expect("four bytes")
    };
    // Across the upper half's middle row and down its middle column.
    let (row, column) = (pixel(corner.1 + 30), pixel(corner.0 + 100));
    let (left, top, right) = (pixel(corner.0), pixel(corner.1), pixel(corner.0 + 200));
    let edges = [
        colour(left - 1, row),
        colour(left, row),
        colour(right - 1, row),
        colour(right, row),
        colour(column, top - 1),
        colour(column, top),
    ];
    // A click on the button, the window's lower half.
    if at.is_some() {
        press_left_at(
            &mut session,
            f64::from(corner.0 + 100),
            f64::from(corner.1 + 90),
        );
    }
    let clicked = said(&mut woken, &mut session, "clicked");
    let ending = ended(child);
    let _joined = reader.join();
    let [dark_red, dark_green, dark_blue] = atomos_palette::BACKGROUND;
    let dark = [dark_red, dark_green, dark_blue, 0xff];
    assert_eq!(
        at.map(|at| (at.x, at.y)),
        Some(corner),
        "at {scale}; the client {ending}"
    );
    assert_eq!(
        shown.as_deref(),
        Some(format!("shown 200 120 {}", f64::from(value) / 120.0).as_str()),
        "at {scale}; the client {ending}"
    );
    assert_eq!(
        edges,
        [dark, RED, RED, dark, dark, RED],
        "at {scale}: from ({left}, {top})"
    );
    assert_eq!(
        clicked.as_deref(),
        Some("clicked"),
        "at {scale}; the client {ending}"
    );
}

/// What wakes a scaled test's session besides its own deadline: a client
/// at its listener, a request on a client's stream -- a copy of each it
/// served -- and a line of the client's, counted on an eventfd by the
/// thread that reads them ([`counted_lines_of`]).
struct Woken {
    listener: UnixListener,
    streams: Vec<UnixStream>,
    said: File,
}

impl Woken {
    /// What wakes a session at `listener`, `child` its client, whose lines
    /// it reads and counts ([`counted_lines_of`]): the lines heard, and the
    /// thread that reads them.
    fn reading(
        listener: UnixListener,
        child: &mut Child,
    ) -> (Self, mpsc::Receiver<String>, thread::JoinHandle<()>) {
        let said = atomos_syscall::event::eventfd(0, atomos_syscall::event::EventfdFlags::CLOEXEC)
            .map(File::from)
            .expect("an eventfd the client's lines are counted on");
        let (heard, reader) =
            counted_lines_of(child, said.try_clone().expect("a copy of the eventfd"));
        let woken = Self {
            listener,
            streams: Vec::new(),
            said,
        };
        (woken, heard, reader)
    }

    /// Turns `session` until `done` holds of it, waiting between turns for
    /// what wakes it, [`PATIENCE`] at most; whether `done` held.
    fn turned_until(
        &mut self,
        session: &mut Session<Headless>,
        mut done: impl FnMut(&mut Session<Headless>) -> bool,
    ) -> bool {
        let until = Instant::now() + PATIENCE;
        loop {
            self.served_turn(session);
            if done(session) {
                return true;
            }
            if Instant::now() >= until {
                return false;
            }
            self.wait(session, until);
        }
    }

    /// One turn of `session`, as [`turn`] takes it, a copy of each client's
    /// stream kept to wait on.
    fn served_turn(&mut self, session: &mut Session<Headless>) {
        while let Ok((stream, _)) = self.listener.accept() {
            self.streams
                .push(stream.try_clone().expect("a copy of the client's stream"));
            session.insert_client(stream).expect("the client served");
        }
        session
            .dispatch_clients(now_us().expect("the clock"))
            .expect("the clients read");
        session
            .advance(now_us().expect("the clock"))
            .expect("the session's frame");
    }

    /// Blocks in poll(2) until a client comes to the listener, a client's
    /// stream has a request or has hung up, the client says a line, or the
    /// session's deadline is reached; `until` at the latest. A stream hung
    /// up is waited on no more, and the lines counted are taken.
    fn wait(&mut self, session: &Session<Headless>, until: Instant) {
        use atomos_syscall::event::{PollFd, PollFlags, poll};

        let mut bound = until.saturating_duration_since(Instant::now());
        if let Some(deadline) = session.deadline() {
            let due = deadline.saturating_sub(now_us().expect("the clock"));
            bound = bound.min(Duration::from_micros(u64::try_from(due).unwrap_or(0)));
        }
        let mut polled = vec![
            PollFd::new(&self.listener, PollFlags::IN),
            PollFd::new(&self.said, PollFlags::IN),
        ];
        polled.extend(
            self.streams
                .iter()
                .map(|stream| PollFd::new(stream, PollFlags::IN)),
        );
        match poll(
            &mut polled,
            Some(&atomos_syscall::time::Timespec::from(bound)),
        ) {
            // A signal ends the wait early: the turn after it waits again.
            Ok(_) => {}
            Err(error) if error == atomos_syscall_process::Errno::INTR => {}
            Err(error) => panic!("polled: {}", atomos_error::said(&error)),
        }
        let counted = polled[1].revents().contains(PollFlags::IN);
        let hung_up: Vec<bool> = polled[2..]
            .iter()
            .map(|stream| {
                stream
                    .revents()
                    .intersects(PollFlags::HUP | PollFlags::ERROR)
            })
            .collect();
        if counted {
            let mut count = [0; 8];
            (&self.said)
                .read_exact(&mut count)
                .expect("the lines counted");
        }
        let mut hung_up = hung_up.into_iter();
        self.streams.retain(|_| !hung_up.next().unwrap_or(false));
    }
}

/// The client's lines, as [`lines_of`] reads them, each counted on `said`
/// as it is sent, so that a wait in poll(2) wakes for it.
fn counted_lines_of(
    child: &mut Child,
    mut said: File,
) -> (mpsc::Receiver<String>, thread::JoinHandle<()>) {
    let stdout = child.stdout.take().expect("the client's output");
    let (sent, heard) = mpsc::channel();
    let reader = thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if sent.send(line).is_err() || said.write_all(&1_u64.to_ne_bytes()).is_err() {
                break;
            }
        }
    });
    (heard, reader)
}

/// The left button pressed and let go at `x`, `y` of the logical space.
fn press_left_at(session: &mut Session<Headless>, x: f64, y: f64) {
    let time_us = now_us().expect("the clock");
    for event in [
        Event::Position { time_us, x, y },
        Event::Button {
            time_us,
            button: 0x110,
            pressed: true,
        },
        Event::Button {
            time_us,
            button: 0x110,
            pressed: false,
        },
    ] {
        session.input(event, now_us().expect("the clock"));
    }
}

// --- shadows, as Mutter draws them -----------------------------------------

/// Set in the scene's client process: the backdrop it draws, `dark` or
/// `light`.
const SCENE: &str = "ATOMOS_COMPOSITOR_TEST_SCENE";

/// Set where the scene is taken under Mutter instead: the framebuffer file
/// of the Xvfb screen nested Mutter shows on, which
/// `ci/mutter-reference.sh` starts; the test then writes the references.
const REFERENCE: &str = "ATOMOS_SHADOW_REFERENCE";

/// The screen the scene is drawn on, under both compositors.
const SCENE_SIZE: (u32, u32) = (640, 480);

/// The dark backdrop: `#241f31`, the desktop's background.
const DARK: [u8; 3] = [0x24, 0x1f, 0x31];

/// The light backdrop: `#fafafb`, a window's background in GNOME's style.
const LIGHT: [u8; 3] = [0xfa, 0xfa, 0xfb];

/// The window's title bar: GNOME's blue 3, `#3584e4`, by which the test
/// finds the window on the screen.
const TITLE: [u8; 3] = [0x35, 0x84, 0xe4];

/// The window's body: GNOME's red 3, `#c01c28`.
const BODY: [u8; 3] = [0xc0, 0x1c, 0x28];

/// The popover's contents: GNOME's green 4, `#2ec27e`.
const POPOVER: [u8; 3] = [0x2e, 0xc2, 0x7e];

/// How far a channel of the scene may be from Mutter's: the two draw
/// GTK's own pixels with the same blend, and differ only where the
/// renderer rounds.
const SHADOW_SLACK: u8 = 3;

/// The Mutter the references are of: Debian 13's, which
/// `ci/mutter-reference.sh` alone takes them from.
const MUTTER_VERSION: &str = "48.7";

/// How a reference of Mutter's is made: never by blessing this compositor's
/// pictures.
const MUTTER_REFERENCE: &str = "take it from Mutter with ci/mutter-reference.sh";

/// Where the references are: one picture per part and backdrop.
fn shadows_reference(backdrop: &str, part: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/shadows")
        .join(format!("{backdrop}-{part}.ppm.gz"))
}

/// The scene's client, styled by libadwaita as every app of the desktop
/// is: a backdrop of one colour as large as the screen, undecorated, under
/// a window decorated by GTK -- its shadow, its rounded corners, a title
/// bar of one colour -- with a popover open below it, half over the window
/// and half over the backdrop. No text, so that no font draws a pixel the
/// test compares. Says `ready` once the popover has painted.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn scene_client(backdrop: &str) {
    adw::init().expect("libadwaita on the compositor's display");
    let behind = if backdrop == "dark" {
        "#241f31"
    } else {
        "#fafafb"
    };
    let provider = gtk::CssProvider::new();
    provider.load_from_string(&format!(
        "window.backdrop {{ background: {behind}; }} \
         window.scene {{ background: #c01c28; }} \
         .scene-title {{ background: #3584e4; min-height: 24px; }} \
         popover.scene-popover > contents, popover.scene-popover > arrow \
         {{ background: #2ec27e; }}"
    ));
    gtk::style_context_add_provider_for_display(
        &gtk::gdk::Display::default().expect("a display"),
        &provider,
        gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
    );
    let (width, height) = SCENE_SIZE;
    let backdrop_window = gtk::Window::builder()
        .title("backdrop")
        .decorated(false)
        .default_width(i32::try_from(width).expect("a width"))
        .default_height(i32::try_from(height).expect("a height"))
        .build();
    let anchor = gtk::Box::builder()
        .halign(gtk::Align::Center)
        .valign(gtk::Align::End)
        .width_request(16)
        .height_request(8)
        .build();
    let window = gtk::Window::builder()
        .title("scene")
        .titlebar(&gtk::Box::builder().css_classes(["scene-title"]).build())
        .default_width(240)
        .default_height(140)
        .child(&anchor)
        .build();
    let popover = gtk::Popover::builder()
        .autohide(false)
        .position(gtk::PositionType::Bottom)
        .child(
            &gtk::Box::builder()
                .width_request(120)
                .height_request(50)
                .build(),
        )
        .build();
    // Added to what GTK gives each, never set over it: the window's `csd`
    // and the popover's `background` are what its style draws the shadow
    // and the rounded corners by.
    backdrop_window.add_css_class("backdrop");
    window.add_css_class("scene");
    popover.add_css_class("scene-popover");
    popover.set_parent(&anchor);
    // Each step once the one before has painted: the window above the
    // backdrop, the popover over both, and `ready` once it is drawn whole.
    after_painting(&popover, || println!("ready"));
    let shown = popover.clone();
    after_painting(&window, move || shown.popup());
    let above = window.clone();
    after_painting(&backdrop_window, move || above.present());
    backdrop_window.present();
    let main = gtk::glib::MainLoop::new(None, false);
    let quit = main.clone();
    gtk::glib::timeout_add_local_once(PATIENCE, move || quit.quit());
    main.run();
    popover.unparent();
}

/// Frames a surface of the scene paints before the scene's next step: drawn
/// whole and shown, since GTK paints the next only once the compositor
/// answers the last.
const PAINTED: u32 = 3;

/// Runs `then` once `widget` has painted [`PAINTED`] frames.
fn after_painting(widget: &impl IsA<gtk::Widget>, then: impl FnOnce() + 'static) {
    let then = Cell::new(Some(then));
    let ticks = Cell::new(0);
    widget.add_tick_callback(move |_, _| {
        ticks.set(ticks.get() + 1);
        if ticks.get() < PAINTED {
            return gtk::glib::ControlFlow::Continue;
        }
        if let Some(then) = then.take() {
            then();
        }
        gtk::glib::ControlFlow::Break
    });
}

/// Reads in a row that agree before a screen counts as settled: polled
/// every 2 ms or slower, more than three frames at 60 Hz.
const STEADY: u32 = 25;

/// What `next` reads once [`STEADY`] reads in a row agree, within an
/// answer's patience: the screen with the last frame drawn.
fn steady<T: PartialEq>(mut next: impl FnMut() -> T) -> T {
    let until = Instant::now() + Timeout::Answer.duration();
    let mut last = next();
    let mut same = 0;
    while same < STEADY && Instant::now() < until {
        let now = next();
        if now == last {
            same += 1;
        } else {
            same = 0;
            last = now;
        }
    }
    last
}

/// The scene's client started on `display`, and a channel of the lines it
/// says.
fn scene_started(
    runtime: &tempfile::TempDir,
    display: &std::path::Path,
    backdrop: &str,
) -> (Child, mpsc::Receiver<String>) {
    let mut child = rerun_as_client(
        runtime,
        display,
        "a_window_s_and_a_popover_s_shadows_are_drawn_as_mutter_draws_them",
        (SCENE, backdrop),
    );
    let stdout = child.stdout.take().expect("the client's output");
    let (said, heard) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if said.send(line).is_err() {
                break;
            }
        }
    });
    (child, heard)
}

/// What the client said on its error output, once it ended.
fn ended(mut child: Child) -> String {
    let _killed = child.kill();
    let status = child.wait();
    let mut said = String::new();
    if let Some(mut stderr) = child.stderr.take() {
        let _read = stderr.read_to_string(&mut said);
    }
    format!("ended {status:?}, said:\n{said}")
}

/// The scene on a headless session of this compositor, once its client
/// says it is ready, a few frames later.
fn on_this_compositor(backdrop: &str) -> atomos_testkit::screen::Picture {
    let (runtime, listener) = listening();
    let (width, height) = SCENE_SIZE;
    let screen = Headless::new(
        atomos_graphics::Size { width, height },
        Scale::ONE,
        60_000,
        Monotonic,
    )
    .expect("a headless screen");
    let mut session = Session::new(screen, us(), None).expect("a session");
    let (child, heard) = scene_started(&runtime, &runtime.path().join("wayland-0"), backdrop);
    let start = Instant::now();
    let mut ready = false;
    while !ready && start.elapsed() < PATIENCE {
        turn(&mut session, &listener);
        ready = heard.try_iter().any(|line| line == "ready");
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the scene's client's requests and the session's frames, pumped for every 2 ms until it is ready and the screen holds still; the event would be the client's socket or the listener readable, or the session's deadline, in the session's own loop"
        )]
        thread::sleep(Duration::from_millis(2));
    }
    let rgba = steady(|| {
        turn(&mut session, &listener);
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the scene's client's requests and the session's frames, pumped for every 2 ms until it is ready and the screen holds still; the event would be the client's socket or the listener readable, or the session's deadline, in the session's own loop"
        )]
        thread::sleep(Duration::from_millis(2));
        session.screen().read().expect("the screen read back")
    });
    let said = ended(child);
    assert!(ready, "the scene's client was not ready; it {said}");
    atomos_testkit::screen::Picture {
        width: usize::try_from(width).expect("a width"),
        height: usize::try_from(height).expect("a height"),
        pixels: rgba
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&[red, green, blue, _]| [red, green, blue])
            .collect(),
    }
}

/// The scene under Mutter, on the display `WAYLAND_DISPLAY` names, read
/// from `framebuffer`, the Xvfb screen nested Mutter shows on.
fn under_mutter(backdrop: &str, framebuffer: &std::path::Path) -> atomos_testkit::screen::Picture {
    let runtime = tempfile::tempdir().expect("a runtime directory");
    let display = std::path::PathBuf::from(
        std::env::var_os("WAYLAND_DISPLAY").expect("Mutter's display, as WAYLAND_DISPLAY"),
    );
    let (child, heard) = scene_started(&runtime, &display, backdrop);
    // The client is this test binary, which says what it runs first.
    let until = Instant::now() + PATIENCE;
    let ready = std::iter::from_fn(|| {
        heard
            .recv_timeout(until.saturating_duration_since(Instant::now()))
            .ok()
    })
    .any(|line| line == "ready");
    // Mutter draws the frame, and Xvfb takes it into its framebuffer.
    let picture = xwd(&steady(|| {
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): Xvfb's framebuffer read every 2 ms until it holds still; the event would be Mutter's frame presented, a frame callback the scene's client would pass on"
        )]
        thread::sleep(Duration::from_millis(2));
        std::fs::read(framebuffer).expect("Xvfb's framebuffer")
    }));
    let said = ended(child);
    assert!(
        ready,
        "the scene's client was not ready under Mutter; it {said}"
    );
    picture
}

/// A picture of the X window dump Xvfb keeps its screen in: a header of
/// big-endian words, the window's name, the colour map, then the pixels,
/// 32 bits each in the order the header says, red, green and blue by its
/// masks.
fn xwd(bytes: &[u8]) -> atomos_testkit::screen::Picture {
    let word = |index: usize| {
        let at = index * 4;
        usize::try_from(u32::from_be_bytes(
            bytes[at..at + 4].try_into().expect("four bytes"),
        ))
        .expect("a size")
    };
    let (header, width, height) = (word(0), word(4), word(5));
    let (little_endian, bits, stride, colours) = (word(7) == 0, word(11), word(12), word(19));
    let (red, green, blue) = (word(14), word(15), word(16));
    assert_eq!(bits, 32, "Xvfb's screen is of 32 bits a pixel");
    let start = header + colours * 12;
    let channel = |pixel: usize, mask: usize| {
        u8::try_from((pixel & mask) >> mask.trailing_zeros()).expect("eight bits")
    };
    let pixels = (0..height)
        .flat_map(|y| (0..width).map(move |x| start + y * stride + x * 4))
        .map(|at| {
            let four: [u8; 4] = bytes[at..at + 4].try_into().expect("four bytes");
            let pixel = usize::try_from(if little_endian {
                u32::from_le_bytes(four)
            } else {
                u32::from_be_bytes(four)
            })
            .expect("a pixel");
            [
                channel(pixel, red),
                channel(pixel, green),
                channel(pixel, blue),
            ]
        })
        .collect();
    atomos_testkit::screen::Picture {
        width,
        height,
        pixels,
    }
}

/// The smallest rectangle, `(left, top, right, bottom)` exclusive, holding
/// every pixel of `picture` that is exactly `colour`.
fn bounds(
    picture: &atomos_testkit::screen::Picture,
    colour: [u8; 3],
) -> Option<(usize, usize, usize, usize)> {
    picture
        .pixels
        .iter()
        .enumerate()
        .filter(|&(_, &pixel)| pixel == colour)
        .map(|(at, _)| (at % picture.width, at / picture.width))
        .fold(None, |held, (x, y)| {
            Some(held.map_or((x, y, x + 1, y + 1), |(l, t, r, b)| {
                (l.min(x), t.min(y), r.max(x + 1), b.max(y + 1))
            }))
        })
}

/// The part of `picture` of `width` x `height` whose top left corner is at
/// `x`, `y`.
fn cut(
    picture: &atomos_testkit::screen::Picture,
    (x, y): (usize, usize),
    (width, height): (usize, usize),
) -> atomos_testkit::screen::Picture {
    assert!(
        x + width <= picture.width && y + height <= picture.height,
        "{width}x{height} at {x},{y} is not on the {}x{} screen",
        picture.width,
        picture.height
    );
    atomos_testkit::screen::Picture {
        width,
        height,
        pixels: (y..y + height)
            .flat_map(|row| {
                picture.pixels[row * picture.width + x..row * picture.width + x + width]
                    .iter()
                    .copied()
            })
            .collect(),
    }
}

/// The parts of the scene compared, each where the window or the popover
/// actually is on the screen: the window's top left and bottom right
/// corners with their shadow, and the popover's top left and bottom right
/// corners and its arrow.
fn parts(
    picture: &atomos_testkit::screen::Picture,
) -> Vec<(&'static str, atomos_testkit::screen::Picture)> {
    let (title, body, popover) = (
        bounds(picture, TITLE).expect("the window's title bar on the screen"),
        bounds(picture, BODY).expect("the window's body on the screen"),
        bounds(picture, POPOVER).expect("the popover on the screen"),
    );
    let window = (
        title.0.min(body.0),
        title.1.min(body.1),
        title.2.max(body.2),
        title.3.max(body.3),
    );
    let middle = usize::midpoint(popover.0, popover.2);
    vec![
        (
            "window-top-left",
            cut(picture, (window.0 - 48, window.1 - 48), (96, 96)),
        ),
        (
            "window-bottom-right",
            cut(picture, (window.2 - 48, window.3 - 48), (96, 96)),
        ),
        (
            "popover-top-left",
            cut(picture, (popover.0 - 32, popover.1 - 32), (64, 64)),
        ),
        (
            "popover-arrow",
            cut(picture, (middle - 24, popover.1 - 24), (48, 32)),
        ),
        (
            "popover-bottom-right",
            cut(picture, (popover.2 - 32, popover.3 - 32), (64, 64)),
        ),
    ]
}

/// How far a shadow reaches from `from` in the direction `step`: the pixels
/// until the first that is the backdrop's colour within one level.
fn reach(
    picture: &atomos_testkit::screen::Picture,
    from: (usize, usize),
    step: (isize, isize),
    backdrop: [u8; 3],
) -> usize {
    (1..64)
        .find(|&n| {
            let x = from.0.checked_add_signed(step.0 * n).unwrap_or(usize::MAX);
            let y = from.1.checked_add_signed(step.1 * n).unwrap_or(usize::MAX);
            picture
                .pixels
                .get(y * picture.width + x)
                .is_none_or(|pixel| pixel.iter().zip(backdrop).all(|(&a, b)| a.abs_diff(b) <= 1))
        })
        .map_or(64, |n| usize::try_from(n - 1).expect("a count"))
}

/// What the shadows of `picture` reach: below the window's body, right of
/// it, and below the popover.
fn reaches(picture: &atomos_testkit::screen::Picture, backdrop: [u8; 3]) -> [usize; 3] {
    let body = bounds(picture, BODY).expect("the window's body");
    let popover = bounds(picture, POPOVER).expect("the popover");
    [
        reach(picture, (body.0 + 20, body.3 - 1), (0, 1), backdrop),
        reach(
            picture,
            (body.2 - 1, usize::midpoint(body.1, body.3)),
            (1, 0),
            backdrop,
        ),
        reach(picture, (popover.0 + 20, popover.3 - 1), (0, 1), backdrop),
    ]
}

/// The largest and the mean difference of a channel between two pictures
/// of one size.
fn difference(
    one: &atomos_testkit::screen::Picture,
    two: &atomos_testkit::screen::Picture,
) -> (u8, f64) {
    let channels: Vec<u8> = one
        .pixels
        .iter()
        .zip(&two.pixels)
        .flat_map(|(a, b)| a.iter().zip(b).map(|(&x, &y)| x.abs_diff(y)))
        .collect();
    let total: u32 = channels.iter().map(|&d| u32::from(d)).sum();
    (
        channels.iter().copied().max().unwrap_or_default(),
        f64::from(total) / f64::from(u32::try_from(channels.len().max(1)).expect("a count")),
    )
}

#[test]
fn a_window_s_and_a_popover_s_shadows_are_drawn_as_mutter_draws_them() {
    // GTK draws a window's and a popover's shadow, and the outside of their
    // rounded corners, in their own surfaces, around their geometry; GNOME's
    // compositor draws the surfaces whole, blended over what is behind. The
    // references are Mutter 48.7's pictures of this very scene, taken by
    // ci/mutter-reference.sh -- never this compositor's own: dark and light
    // behind, each part where it is on the screen.
    if let Some(backdrop) = std::env::var_os(SCENE) {
        scene_client(&backdrop.to_string_lossy());
        return;
    }
    let reference = std::env::var_os(REFERENCE).map(std::path::PathBuf::from);
    let mut differing = Vec::new();
    for (backdrop, colour) in [("dark", DARK), ("light", LIGHT)] {
        let picture = reference.as_deref().map_or_else(
            || on_this_compositor(backdrop),
            |framebuffer| under_mutter(backdrop, framebuffer),
        );
        println!(
            "{backdrop}: the shadows reach {:?} pixels",
            reaches(&picture, colour)
        );
        for (part, drawn) in parts(&picture) {
            let file = shadows_reference(backdrop, part);
            if reference.is_some() {
                let held = atomos_testkit::screen::held_to(&drawn, &file, 0)
                    .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
                println!("{backdrop} {part} under Mutter: {held}");
                assert!(held.holds(), "{backdrop} {part} under Mutter: {held}");
                continue;
            }
            let mutter = atomos_testkit::screen::reference(&file, MUTTER_REFERENCE)
                .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
            let (largest, mean) = difference(&drawn, &mutter);
            println!("{backdrop} {part}: largest {largest}, mean {mean:.3}");
            if drawn.differing(&mutter, SHADOW_SLACK) != Some(0) {
                differing.push(format!(
                    "{backdrop} {part}: largest {largest}, mean {mean:.3}"
                ));
            }
        }
    }
    assert!(
        differing.is_empty(),
        "drawn otherwise than Mutter draws it, beyond {SHADOW_SLACK} a channel: {differing:?}"
    );
}

#[test]
fn the_references_are_taken_from_the_one_mutter_they_are_of_and_no_other() {
    // ci/mutter-reference.sh, with a machine's programs of the test's own
    // in front: a Mutter of another version is refused before anything
    // starts -- no Xvfb, no Mutter, no test that writes the references --
    // so that a rerun elsewhere never blesses another compositor's pixels.
    let script = std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../ci/mutter-reference.sh"
    ));
    let text = std::fs::read_to_string(script).expect("the script");
    assert!(
        text.contains(&format!("\nreadonly MUTTER_VERSION={MUTTER_VERSION}\n")),
        "the script takes the references from Mutter {MUTTER_VERSION}"
    );
    let programs = tempfile::tempdir().expect("a directory of the test's own");
    let started = programs.path().join("started");
    let program = |name: &str, body: &str| {
        atomos_testkit::executable::write(
            programs.path().join(name),
            format!("#!/bin/sh\n{body}\n"),
            0o755,
        );
    };
    let starts = format!("echo \"$0\" >> '{}'", started.display());
    program("Xvfb", &starts);
    program("cargo", &starts);
    program(
        "mutter",
        &format!("[ \"$1\" = --version ] && {{ echo 'mutter 48.6'; exit 0; }}; {starts}"),
    );
    let ran = atomos_testkit::run::command("bash")
        .arg(script)
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", programs.path().display()),
        )
        .output()
        .expect("bash runs");
    let said = String::from_utf8_lossy(&ran.stderr);
    assert_eq!(ran.status.code(), Some(2), "{said}");
    assert!(
        said.contains(&format!(
            "mutter-reference: the references are Mutter {MUTTER_VERSION}'s, and this \
             machine's says \"mutter 48.6\""
        )),
        "{said}"
    );
    assert!(
        !started.exists(),
        "nothing started: {:?}",
        std::fs::read_to_string(&started)
    );
}

/// What the composing test types on the German layout with its compose
/// key: the umlauts and the sharp s, each a key of its own; the
/// circumflex's and the acute's dead keys, each before an e; and the
/// compose key before a double quote and an a, and before an o and a c.
const COMPOSED: &str = "\u{e4}\u{f6}\u{fc}\u{df}\u{ea}\u{e9}\u{e4}\u{a9}";

/// The keys that type [`COMPOSED`], each chord pressed and released, by
/// the German keyboard's engravings: the three umlauts' keys and the sharp
/// s's; the circumflex and E; the acute and E; Menu, the compose key, then
/// Shift with 2, the double quote, and A; Menu, O and C.
const COMPOSING_KEYS: [&[u32]; 14] = [
    &[40],
    &[39],
    &[26],
    &[12],
    &[41],
    &[18],
    &[13],
    &[18],
    &[127],
    &[42, 3],
    &[30],
    &[127],
    &[24],
    &[46],
];

/// A client of an entry that says `ready` once the entry has the keyboard
/// and `text TEXT` at each change of its text, and ends once it holds
/// `wanted`.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn entry_client(wanted: &'static str) {
    gtk::init().expect("GTK on the compositor's display");
    let entry = gtk::Entry::builder().vexpand(true).build();
    let window = gtk::Window::builder()
        .title("atomos")
        .default_width(200)
        .default_height(120)
        .decorated(false)
        .child(&entry)
        .build();
    let main = gtk::glib::MainLoop::new(None, false);
    let quit = main.clone();
    entry.connect_changed(move |entry| {
        println!("text {}", entry.text());
        if entry.text() == wanted {
            quit.quit();
        }
    });
    let watched = entry.clone();
    window.connect_is_active_notify(move |window| {
        let focused =
            gtk::prelude::RootExt::focus(window).is_some_and(|focus| focus.is_ancestor(&watched));
        if window.is_active() && focused {
            println!("ready");
        }
    });
    entry.grab_focus();
    window.present();
    let quit = main.clone();
    gtk::glib::timeout_add_local_once(PATIENCE, move || quit.quit());
    main.run();
}

/// The output lines of `child`, as they come, read in a thread of their
/// own.
fn lines_of(child: &mut Child) -> (mpsc::Receiver<String>, thread::JoinHandle<()>) {
    let stdout = child.stdout.take().expect("the client's output");
    let (said, heard) = mpsc::channel();
    let reader = thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if said.send(line).is_err() {
                break;
            }
        }
    });
    (heard, reader)
}

/// Turns `session` until `done` holds of it and the client's lines,
/// gathered into `lines` from `heard`, or the patience runs out: whether
/// it held.
fn turned_until(
    session: &mut Session<Headless>,
    listener: &UnixListener,
    heard: &mpsc::Receiver<String>,
    lines: &mut Vec<String>,
    mut done: impl FnMut(&Session<Headless>, &[String]) -> bool,
) -> bool {
    let start = Instant::now();
    while !done(session, lines) && start.elapsed() < PATIENCE {
        turn(session, listener);
        lines.extend(heard.try_iter());
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the GTK client's lines, the session turned every 2 ms; the event it should wait on instead: the session's display socket, its listener or the client's channel readable, polled with the remaining bound, a turn as either has something"
        )]
        thread::sleep(Duration::from_millis(2));
    }
    done(session, lines)
}

/// The key `code` pressed or released, handed to `session` as the seat's.
fn typed(session: &mut Session<Headless>, code: u32, pressed: bool) {
    session.input(
        Event::Key {
            time_us: now_us().expect("the clock"),
            code,
            pressed,
        },
        now_us().expect("the clock"),
    );
}

/// The keys `codes` handed to `session` pressed in order and released in
/// reverse, no client served between them: a key with its modifiers.
fn handed_chord(session: &mut Session<Headless>, codes: &[u32]) {
    for code in codes {
        typed(session, *code, true);
    }
    for code in codes.iter().rev() {
        typed(session, *code, false);
    }
}

#[test]
fn umlauts_dead_keys_and_a_compose_sequence_reach_a_gtk_entry_on_a_german_keyboard() {
    if std::env::var_os(CLIENT).is_some() {
        entry_client(COMPOSED);
        return;
    }
    let (runtime, listener) = listening();
    let mut session = small_session(de());
    let mut child = client_started(
        &runtime,
        "umlauts_dead_keys_and_a_compose_sequence_reach_a_gtk_entry_on_a_german_keyboard",
    );
    let (heard, reader) = lines_of(&mut child);
    let mut lines = Vec::new();
    let ready = turned_until(&mut session, &listener, &heard, &mut lines, |_, lines| {
        lines.iter().any(|line| line == "ready")
    });
    if ready {
        for codes in COMPOSING_KEYS {
            handed_chord(&mut session, codes);
            turn(&mut session, &listener);
        }
    }
    let wanted = format!("text {COMPOSED}");
    let typed = ready
        && turned_until(&mut session, &listener, &heard, &mut lines, |_, lines| {
            lines.contains(&wanted)
        });
    let said = ended(child);
    let _joined = reader.join();
    assert!(typed, "ready {ready}; lines {lines:?}; the client {said}");
}

// --- a touchpad's gestures --------------------------------------------------

/// The client of the gestures' test: a tall drawing in a scrolled window,
/// with GTK's pinch recogniser, as an image viewer and a scrolled list have
/// them, and a kinetic scroll controller on the window. It says `ready`
/// once it painted, `zoomed SCALE` at each scale its `GtkGestureZoom`
/// reads, `scroll begun`, `scrolled DY` and `scroll ended` as its scroll
/// controller begins, steps and ends a scroll -- the begin a scrolled
/// window stops its kinetic scroll at, which a hold of the fingers makes
/// (`gtkeventcontrollerscroll.c`, its hold events; `gtkscrolledwindow.c`,
/// `stop_kinetic_scrolling_cb`) -- and `at OFFSET` at each frame, the
/// scrolled window's offset then.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn gesturing_client() {
    gtk::init().expect("GTK on the compositor's display");
    let area = gtk::DrawingArea::builder()
        .content_width(200)
        .content_height(20_000)
        .build();
    let zoom = gtk::GestureZoom::new();
    zoom.connect_scale_changed(|_, scale| println!("zoomed {scale:.2}"));
    area.add_controller(zoom);
    let scroll = gtk::EventControllerScroll::new(
        gtk::EventControllerScrollFlags::VERTICAL | gtk::EventControllerScrollFlags::KINETIC,
    );
    // Ahead of the scrolled window's own, which keeps a scroll's later
    // events from the widgets in it.
    scroll.set_propagation_phase(gtk::PropagationPhase::Capture);
    scroll.connect_scroll_begin(|_| println!("scroll begun"));
    scroll.connect_scroll_end(|_| println!("scroll ended"));
    scroll.connect_scroll(|_, _, dy| {
        println!("scrolled {dy:.1}");
        gtk::glib::Propagation::Proceed
    });
    let scrolled = gtk::ScrolledWindow::builder()
        .kinetic_scrolling(true)
        .child(&area)
        .build();
    let offset = scrolled.vadjustment();
    scrolled.add_tick_callback(move |_, _| {
        println!("at {:.0}", offset.value());
        gtk::glib::ControlFlow::Continue
    });
    let window = gtk::Window::builder()
        .title("atomos")
        .default_width(200)
        .default_height(120)
        .decorated(false)
        .child(&scrolled)
        .build();
    window.add_controller(scroll);
    after_painting(&area, || println!("ready"));
    window.present();
    let main = gtk::glib::MainLoop::new(None, false);
    let quit = main.clone();
    gtk::glib::timeout_add_local_once(PATIENCE, move || quit.quit());
    main.run();
}

/// The offsets among `lines` the gestures' client said at its frames, in
/// order.
fn offsets_said(lines: &[String]) -> Vec<i64> {
    lines
        .iter()
        .filter_map(|line| line.strip_prefix("at "))
        .filter_map(|offset| offset.parse().ok())
        .collect()
}

/// Two fingers flung down `session`'s touchpad: six steps of 30 pixels,
/// 10 ms apart by their times, then the fingers lifted -- a fling a
/// scrolled window carries on kinetically. Each step is handed once the
/// gestures' client said the one before, so that GTK reads each in a frame
/// of its own (it merges the scrolls one frame reads into one): whether
/// the client said each step and the end.
fn flung(
    session: &mut Session<Headless>,
    listener: &UnixListener,
    heard: &mpsc::Receiver<String>,
    lines: &mut Vec<String>,
) -> bool {
    let start = now_us().expect("the clock");
    let scrolled = |lines: &[String]| {
        lines
            .iter()
            .filter(|line| line.starts_with("scrolled "))
            .count()
    };
    let before = scrolled(lines);
    for step in 0..7_usize {
        let lifted = step == 6;
        let offset = i64::try_from(step).expect("a step") * 10_000;
        session.input(
            Event::Scroll {
                time_us: start + offset,
                axes: AxisFrame {
                    source: Some(AxisSource::Finger),
                    vertical: AxisValue {
                        value: if lifted { 0.0 } else { 30.0 },
                        value120: 0,
                        stop: lifted,
                        inverted: false,
                    },
                    horizontal: AxisValue::default(),
                },
            },
            now_us().expect("the clock"),
        );
        let said = turned_until(session, listener, heard, lines, |_, lines| {
            if lifted {
                lines.iter().any(|line| line == "scroll ended")
            } else {
                scrolled(lines) > before + step
            }
        });
        if !said {
            return false;
        }
    }
    true
}

/// A two-finger fling on `session`'s touchpad, and once the gestures'
/// client's list glides on from it, a hold of two fingers begun and,
/// after eight frames from its begin, ended: whether the list glided,
/// whether the hold was begun, said eight frames and ended, and where in
/// `lines` the hold's lines begin.
fn flung_and_held(
    session: &mut Session<Headless>,
    listener: &UnixListener,
    heard: &mpsc::Receiver<String>,
    lines: &mut Vec<String>,
) -> (bool, bool, usize) {
    // The list moves on, frame by frame, once the fingers left.
    let gliding = flung(session, listener, heard, lines)
        && turned_until(session, listener, heard, lines, |_, lines| {
            let after = lines
                .iter()
                .rposition(|line| line == "scroll ended")
                .map_or(&[][..], |ended| &lines[ended..]);
            let offsets = offsets_said(after);
            offsets.windows(2).filter(|pair| pair[0] < pair[1]).count() >= 2
        });
    let before_hold = lines.len();
    if !gliding {
        return (false, false, before_hold);
    }
    let hold_event = |begun| {
        if begun {
            Event::GestureBegin {
                time_us: 0,
                gesture: Gesture::Hold,
                fingers: 2,
            }
        } else {
            Event::GestureEnd {
                time_us: 0,
                cancelled: false,
            }
        }
    };
    touchpad_said(session, &[hold_event(true)]);
    let framed = turned_until(session, listener, heard, lines, |_, lines| {
        let after = &lines[before_hold..];
        after
            .iter()
            .position(|line| line == "scroll begun")
            .is_some_and(|begun| offsets_said(&after[begun..]).len() > 8)
    });
    if framed {
        touchpad_said(session, &[hold_event(false)]);
    }
    let held = framed
        && turned_until(session, listener, heard, lines, |_, lines| {
            lines[before_hold..]
                .iter()
                .any(|line| line == "scroll ended")
        });
    (true, held, before_hold)
}

/// The gestures' client's offsets in `lines` around the hold whose lines
/// begin at `before_hold`: rising at its last two frames before the hold
/// began, the list still gliding, and one offset over eight frames after
/// its begin, the first aside.
fn stopped_by_the_hold(lines: &[String], before_hold: usize) {
    let after = &lines[before_hold..];
    let begun = after
        .iter()
        .position(|line| line == "scroll begun")
        .unwrap_or(after.len());
    // Still gliding when the hold began: its last two frames before rose.
    let before = offsets_said(&lines[..before_hold + begun]);
    assert!(
        before
            .last_chunk::<2>()
            .is_some_and(|[earlier, later]| earlier < later),
        "the list had stopped before the hold: {before:?}"
    );
    let still = offsets_said(&after[begun..]);
    assert!(
        still
            .iter()
            .skip(1)
            .take(8)
            .all(|offset| Some(offset) == still.get(1)),
        "the list moved on after the hold: {still:?}; lines {lines:?}"
    );
}

/// The gesture events `events` handed to `session` as the seat's touchpad
/// says them, each at the clock's time.
fn touchpad_said(session: &mut Session<Headless>, events: &[Event]) {
    for event in events {
        let now = now_us().expect("the clock");
        let event = match *event {
            Event::GestureBegin {
                gesture, fingers, ..
            } => Event::GestureBegin {
                time_us: now,
                gesture,
                fingers,
            },
            Event::GestureUpdate { update, .. } => Event::GestureUpdate {
                time_us: now,
                update,
            },
            Event::GestureEnd { cancelled, .. } => Event::GestureEnd {
                time_us: now,
                cancelled,
            },
            other => other,
        };
        session.input(event, now);
    }
}

/// Verifies: M22.425. Technique: example. Oracle: GTK 4 -- `GtkGestureZoom`'s
/// scale, `GtkScrolledWindow`'s kinetic scroll stopped by a hold.
#[test]
fn a_gtk_window_zooms_by_a_pinch_and_a_hold_stops_its_kinetic_scroll() {
    if std::env::var_os(CLIENT).is_some() {
        gesturing_client();
        return;
    }
    let (runtime, listener) = listening();
    let mut session = small_session(us());
    let mut child = client_started(
        &runtime,
        "a_gtk_window_zooms_by_a_pinch_and_a_hold_stops_its_kinetic_scroll",
    );
    let (heard, reader) = lines_of(&mut child);
    let mut lines = Vec::new();
    let ready = turned_until(
        &mut session,
        &listener,
        &heard,
        &mut lines,
        |session, lines| {
            lines.iter().any(|line| line == "ready")
                && session
                    .desktop()
                    .visible(session.desktop().areas()[0])
                    .next()
                    .is_some()
        },
    );
    // The window, 200x120, is centred: the pointer at the screen's centre
    // is over it.
    session.input(
        Event::Position {
            time_us: now_us().expect("the clock"),
            x: 160.0,
            y: 120.0,
        },
        now_us().expect("the clock"),
    );
    let pinch = |scale| Event::GestureUpdate {
        time_us: 0,
        update: GestureUpdate::Pinch {
            dx: 0.0,
            dy: 0.0,
            scale,
            rotation: 0.0,
        },
    };
    if ready {
        touchpad_said(
            &mut session,
            &[
                Event::GestureBegin {
                    time_us: 0,
                    gesture: Gesture::Pinch,
                    fingers: 2,
                },
                pinch(1.5),
                pinch(2.0),
                Event::GestureEnd {
                    time_us: 0,
                    cancelled: false,
                },
            ],
        );
    }
    let zoomed = ready
        && turned_until(&mut session, &listener, &heard, &mut lines, |_, lines| {
            lines.iter().any(|line| line == "zoomed 2.00")
        });
    let (gliding, held, before_hold) = if zoomed {
        flung_and_held(&mut session, &listener, &heard, &mut lines)
    } else {
        (false, false, lines.len())
    };
    let said = ended(child);
    let _joined = reader.join();
    assert!(
        held,
        "ready {ready}, zoomed {zoomed}, gliding {gliding}; lines {lines:?}; the client {said}"
    );
    stopped_by_the_hold(&lines, before_hold);
    // The pinch's scales in their order, the first its 1.5.
    let scales: Vec<_> = lines
        .iter()
        .filter(|line| line.starts_with("zoomed "))
        .collect();
    assert_eq!(
        scales.first().map(|line| line.as_str()),
        Some("zoomed 1.50"),
        "{lines:?}"
    );
}

/// The client of the withholding test: an entry and a password entry. It
/// says `ready` once the entry has the keyboard; once the entry holds
/// [`JAPANESE`], `composed`, and gives the password entry the focus; once
/// that has it, `secret ready`; and once it holds `pw`, `secret pw`.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn withholding_client() {
    gtk::init().expect("GTK on the compositor's display");
    let entry = gtk::Entry::builder().vexpand(true).build();
    let password = gtk::PasswordEntry::builder().vexpand(true).build();
    let column = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .homogeneous(true)
        .build();
    column.append(&entry);
    column.append(&password);
    let window = gtk::Window::builder()
        .title("atomos")
        .default_width(200)
        .default_height(120)
        .decorated(false)
        .child(&column)
        .build();
    let main = gtk::glib::MainLoop::new(None, false);
    let secret = password.clone();
    entry.connect_changed(move |entry| {
        println!("text {}", entry.text());
        if entry.text() == JAPANESE {
            println!("composed");
            secret.grab_focus();
        }
    });
    let quit = main.clone();
    let password_changed = password.clone();
    password_changed.connect_changed(move |password| {
        let text = password.text();
        println!("secret {text}");
        if text == "pw" {
            quit.quit();
        }
    });
    let watched = entry.clone();
    window.connect_is_active_notify(move |window| {
        let focused =
            gtk::prelude::RootExt::focus(window).is_some_and(|focus| focus.is_ancestor(&watched));
        if window.is_active() && focused {
            println!("ready");
        }
    });
    // The password entry's text, a child of it, takes the focus.
    window.connect_focus_widget_notify(move |window| {
        if gtk::prelude::RootExt::focus(window).is_some_and(|focus| focus.is_ancestor(&password)) {
            println!("secret ready");
        }
    });
    entry.grab_focus();
    window.present();
    let quit = main.clone();
    gtk::glib::timeout_add_local_once(PATIENCE, move || quit.quit());
    main.run();
}

#[test]
fn an_input_method_s_text_reaches_a_field_and_a_password_field_withholds_every_key() {
    if std::env::var_os(CLIENT).is_some() {
        withholding_client();
        return;
    }
    let (runtime, listener) = listening();
    let mut session = small_session(de());
    let (near, far) = UnixStream::pair().expect("a socket pair");
    session
        .insert_shell_client(near, HandedRole::InputMethod, None)
        .expect("the input method served");
    // J, pressed, is the input method's Japanese.
    let method = common::input_method::started(far, Deactivated::KeepsGrab);
    let mut child = client_started(
        &runtime,
        "an_input_method_s_text_reaches_a_field_and_a_password_field_withholds_every_key",
    );
    let (heard, reader) = lines_of(&mut child);
    let mut lines = Vec::new();
    let mut told = Vec::new();
    let ready = turned_until(&mut session, &listener, &heard, &mut lines, |_, lines| {
        lines.iter().any(|line| line == "ready")
    });
    // The field activated the input method, which takes the keyboard.
    let start = Instant::now();
    while !told.contains(&Told::Activated) && start.elapsed() < PATIENCE {
        turn(&mut session, &listener);
        told.extend(method.heard());
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the input method's activation, the session turned every 2 ms; the event it should wait on instead: the session's display socket or its listener readable, polled with the remaining bound, a turn as either has something"
        )]
        thread::sleep(Duration::from_millis(2));
    }
    for _ in 0..20 {
        turn(&mut session, &listener);
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): twenty turns 2 ms apart, the time the session is given for answers nothing waits on; the event it should wait on instead: the client's round trip, wl_display.sync's done, after which every answer to what came before is in"
        )]
        thread::sleep(Duration::from_millis(2));
    }
    if ready {
        handed_chord(&mut session, &[J]);
    }
    let composed = ready
        && turned_until(&mut session, &listener, &heard, &mut lines, |_, lines| {
            lines.iter().any(|line| line == "composed")
        });
    let secret_ready = composed
        && turned_until(&mut session, &listener, &heard, &mut lines, |_, lines| {
            lines.iter().any(|line| line == "secret ready")
        });
    // The password field took the focus: the input method is deactivated.
    let start = Instant::now();
    told.extend(method.heard());
    let mut deactivated = told.iter().rposition(|told| *told == Told::Deactivated);
    while deactivated.is_none() && start.elapsed() < PATIENCE {
        turn(&mut session, &listener);
        told.extend(method.heard());
        deactivated = told.iter().rposition(|told| *told == Told::Deactivated);
    }
    for _ in 0..20 {
        turn(&mut session, &listener);
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): twenty turns 2 ms apart, the time the session is given for answers nothing waits on; the event it should wait on instead: the client's round trip, wl_display.sync's done, after which every answer to what came before is in"
        )]
        thread::sleep(Duration::from_millis(2));
    }
    // p and w, typed into the password field.
    if secret_ready {
        handed_chord(&mut session, &[25]);
        handed_chord(&mut session, &[17]);
    }
    let typed = secret_ready
        && turned_until(&mut session, &listener, &heard, &mut lines, |_, lines| {
            lines.iter().any(|line| line == "secret pw")
        });
    told.extend(method.heard());
    let said = ended(child);
    let _joined = reader.join();
    assert!(
        ready && composed && secret_ready && typed,
        "ready {ready}, composed {composed}, secret ready {secret_ready}, typed {typed}; the input method was told {told:?}; lines {lines:?}; the client {said}"
    );
    // The entry's field was a normal one, and J went to the input method.
    assert!(told.contains(&Told::Purpose(0)), "{told:?}");
    assert!(told.contains(&Told::Key(J, true)), "{told:?}");
    // From the password field's focus on, the input method was told no key
    // and nothing of the field, though it kept the keyboard's grab.
    let Some(deactivated) = deactivated else {
        panic!("the input method was never deactivated: {told:?}");
    };
    let after = &told[deactivated..];
    assert!(
        after.iter().all(|told| *told == Told::Deactivated),
        "the input method was told {after:?} after the password field took the focus"
    );
    assert!(!method.has_ended());
}

// --- a window nobody sees draws nothing ------------------------------------

/// The client of the covered test: a window that draws at every frame its
/// clock gives, saying `tick N` at each, then -- once it ticked ten times --
/// a second window over the whole screen, of one opaque colour, as GTK
/// says its opaque body (`wl_surface.set_opaque_region`); it says
/// `suspended BOOL` at each change of the first window's suspension.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn covered_client() {
    gtk::init().expect("GTK on the compositor's display");
    let provider = gtk::CssProvider::new();
    provider.load_from_string("window { background: #c01c28; }");
    gtk::style_context_add_provider_for_display(
        &gtk::gdk::Display::default().expect("a display"),
        &provider,
        gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
    );
    let animated = gtk::Window::builder()
        .title("animated")
        .default_width(200)
        .default_height(120)
        .decorated(false)
        .build();
    let cover = gtk::Window::builder()
        .title("cover")
        .decorated(false)
        .build();
    let ticks = Cell::new(0_u32);
    animated.add_tick_callback(move |window, _clock| {
        ticks.set(ticks.get() + 1);
        println!("tick {}", ticks.get());
        window.queue_draw();
        if ticks.get() == 10 {
            cover.fullscreen();
            cover.present();
        }
        gtk::glib::ControlFlow::Continue
    });
    animated.connect_suspended_notify(|window| {
        println!("suspended {}", window.is_suspended());
    });
    animated.present();
    let main = gtk::glib::MainLoop::new(None, false);
    let quit = main.clone();
    gtk::glib::timeout_add_local_once(PATIENCE, move || quit.quit());
    main.run();
}

/// The ticks the covered test's client said, the highest.
fn ticks(lines: &[String]) -> u32 {
    lines
        .iter()
        .filter_map(|line| line.strip_prefix("tick "))
        .filter_map(|count| count.parse().ok())
        .max()
        .unwrap_or(0)
}

/// The surface of the window titled `title`, where there is one.
fn titled(session: &Session<Headless>, title: &str) -> Option<wayland_server::backend::ObjectId> {
    use wayland_server::Resource as _;
    session
        .desktop()
        .windows()
        .iter()
        .find(|window| {
            window.location.is_some() && window.toplevel.title().is_some_and(|shown| shown == title)
        })
        .map(|window| window.toplevel.wl_surface().id())
}

#[test]
fn a_gtk_window_covered_by_an_opaque_one_stops_drawing_and_draws_again_uncovered() {
    if std::env::var_os(CLIENT).is_some() {
        covered_client();
        return;
    }
    let (runtime, listener) = listening();
    let mut session = small_session(us());
    let mut child = client_started(
        &runtime,
        "a_gtk_window_covered_by_an_opaque_one_stops_drawing_and_draws_again_uncovered",
    );
    let (heard, reader) = lines_of(&mut child);
    let mut lines = Vec::new();
    // The cover shows, and the animated window, beneath it, is seen no
    // more: its frame callback waits.
    let hidden = |session: &Session<Headless>| {
        titled(session, "animated").is_some_and(|animated| {
            titled(session, "cover").is_some()
                && !session.desktop().is_exposed(&animated)
                && session.desktop().unexposed_callbacks() > 0
        })
    };
    let covered = turned_until(&mut session, &listener, &heard, &mut lines, |session, _| {
        hidden(session)
    });
    // Left alone for a second, it draws not a frame more: its ticks are
    // counted once the lines its last frame said have come.
    let alone = |session: &mut Session<Headless>, lines: &mut Vec<String>, long: Duration| {
        let start = Instant::now();
        let _left = covered
            && turned_until(session, &listener, &heard, lines, |_, _| {
                start.elapsed() >= long
            });
        ticks(lines)
    };
    let hidden_at = alone(&mut session, &mut lines, Duration::from_millis(250));
    let still = alone(&mut session, &mut lines, Duration::from_secs(1));
    // After Mutter's three seconds, it is told it is suspended.
    let mut state = None;
    let _told = covered
        && turned_until(
            &mut session,
            &listener,
            &heard,
            &mut lines,
            |session, lines| {
                state = session
                    .desktop()
                    .windows()
                    .iter()
                    .find(|window| {
                        window
                            .toplevel
                            .title()
                            .is_some_and(|title| title == "animated")
                    })
                    .map(|window| {
                        (
                            window.suspension,
                            window.toplevel.acknowledged().map(|told| told.states),
                            session.desktop().unexposed_callbacks(),
                        )
                    });
                lines.iter().any(|line| line == "suspended true")
            },
        );
    let suspended = lines.iter().any(|line| line == "suspended true");
    // Told, it was let draw the one frame it applies the configure at, and
    // then draws nothing more.
    let quiet = alone(&mut session, &mut lines, Duration::from_millis(250));
    let rested = alone(&mut session, &mut lines, Duration::from_secs(1));
    // The cover minimised: the window is seen, told it is not suspended,
    // and draws again.
    if let Some(cover) = titled(&session, "cover") {
        session.desktop_mut().minimise(&cover);
    }
    let woken = suspended
        && turned_until(&mut session, &listener, &heard, &mut lines, |_, lines| {
            lines.iter().any(|line| line == "suspended false") && ticks(lines) > quiet + 5
        });
    let _killed = child.kill();
    let status = child.wait();
    let _joined = reader.join();
    let mut errors = String::new();
    if let Some(mut stderr) = child.stderr.take() {
        let _read = stderr.read_to_string(&mut errors);
    }
    assert!(
        covered
            && still == hidden_at
            && quiet <= hidden_at + 1
            && rested == quiet
            && suspended
            && woken,
        "covered {covered} at tick {hidden_at}, {still} a second later, {quiet} once suspended, \
         {rested} a second after,
         suspended {suspended} (the desktop's word {state:?}), woken {woken}; the client ended {status:?}, said {:?} and:\n{errors}",
        lines
            .iter()
            .filter(|line| !line.starts_with("tick "))
            .collect::<Vec<_>>()
    );
}

// --- a menu opened by its key, a click and a header bar's drag -------------

/// The client of the menu test: a window decorated by GTK, a primary menu
/// button in its header bar -- F10 opens it, as in every app of the
/// desktop -- and a button filling the window. Says `ready` once active,
/// `bounds <name> x y width height` for the header bar and the button in
/// the window's coordinates once drawn, `menu mapped` and `menu unmapped`
/// as the menu's popover is, and `clicked` for each click of the button.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "the test client builds the menu and the button the compositor's menu test reads, as GTK lets any app (ci/owners.tsv)"
)]
fn menu_client() {
    adw::init().expect("libadwaita on the compositor's display");
    let model = gtk::gio::Menu::new();
    model.append(Some("About"), Some("app.about"));
    let menu = gtk::MenuButton::builder()
        .icon_name("open-menu-symbolic")
        .menu_model(&model)
        .primary(true)
        .build();
    let header = gtk::HeaderBar::new();
    header.pack_end(&menu);
    let button = gtk::Button::builder()
        .label("OK")
        .vexpand(true)
        .hexpand(true)
        .build();
    let window = gtk::Window::builder()
        .title("atomos")
        .default_width(240)
        .default_height(160)
        .titlebar(&header)
        .child(&button)
        .build();
    button.connect_clicked(|_| println!("clicked"));
    let popover = menu.popover().expect("the menu's popover");
    popover.connect_map(|_| println!("menu mapped"));
    popover.connect_unmap(|_| println!("menu unmapped"));
    window.connect_is_active_notify(|window| {
        if window.is_active() {
            println!("ready");
        }
    });
    let measured = window.clone();
    let parts = [
        (
            "header",
            gtk::glib::object::Cast::upcast::<gtk::Widget>(header),
        ),
        (
            "button",
            gtk::glib::object::Cast::upcast::<gtk::Widget>(button),
        ),
    ];
    after_painting(&window, move || {
        for (name, widget) in &parts {
            let bounds = widget.compute_bounds(&measured).expect("its bounds");
            println!(
                "bounds {name} {} {} {} {}",
                bounds.x(),
                bounds.y(),
                bounds.width(),
                bounds.height()
            );
        }
    });
    window.present();
    let main = gtk::glib::MainLoop::new(None, false);
    let quit = main.clone();
    gtk::glib::timeout_add_local_once(PATIENCE, move || quit.quit());
    main.run();
}

/// The bounds `name` the menu client said: x, y, width and height.
fn said_bounds(lines: &[String], name: &str) -> Option<(f64, f64, f64, f64)> {
    lines.iter().find_map(|line| {
        let rest = line.strip_prefix(&format!("bounds {name} "))?;
        let numbers: Vec<f64> = rest
            .split(' ')
            .filter_map(|word| word.parse().ok())
            .collect();
        (numbers.len() == 4).then(|| (numbers[0], numbers[1], numbers[2], numbers[3]))
    })
}

/// How many of `lines` are `line`.
fn counted(lines: &[String], line: &str) -> usize {
    lines.iter().filter(|said| *said == line).count()
}

/// The menu test's session, driven as a person's hand drives it: its
/// client's lines read as it turns.
struct MenuSession<'a> {
    session: Session<Headless>,
    listener: &'a UnixListener,
    heard: &'a mpsc::Receiver<String>,
    lines: Vec<String>,
}

impl MenuSession<'_> {
    /// Turns the session until `done` holds of the client's lines, or the
    /// patience runs out: whether it held.
    fn until(&mut self, mut done: impl FnMut(&[String]) -> bool) -> bool {
        turned_until(
            &mut self.session,
            self.listener,
            self.heard,
            &mut self.lines,
            |_, lines| done(lines),
        )
    }

    /// Turns the session for one refresh at 60 Hz: the pace of a hand's
    /// motions, each a frame apart -- the case's subject --, by the pump
    /// of [`turned_until`].
    fn refresh(&mut self) {
        let start = Instant::now();
        let _paced = self.until(|_| start.elapsed() >= Duration::from_micros(16_667));
    }

    /// Turns the session until `held` holds of its menus, or an answer's
    /// patience runs out: whether it held.
    fn until_menus(&mut self, held: impl Fn(&[Popup]) -> bool) -> bool {
        let start = Instant::now();
        while start.elapsed() < Timeout::Answer.duration() {
            if held(self.session.desktop().popups()) {
                return true;
            }
            self.refresh();
        }
        false
    }

    /// `event` handed to the session as the seat's.
    fn input(&mut self, event: Event) {
        self.session.input(event, now_us().expect("the clock"));
    }

    /// The pointer placed at `x`, `y`, a refresh after.
    fn point(&mut self, x: f64, y: f64) {
        self.input(Event::Position {
            time_us: now_us().expect("the clock"),
            x,
            y,
        });
        self.refresh();
    }

    /// The left button pressed or let go, a refresh after.
    fn button(&mut self, pressed: bool) {
        self.input(Event::Button {
            time_us: now_us().expect("the clock"),
            button: 0x110,
            pressed,
        });
        self.refresh();
    }

    /// Where the window's geometry has its corner.
    fn corner(&self) -> (f64, f64) {
        let at = self.session.desktop().windows()[0]
            .location
            .expect("the window shown");
        (f64::from(at.x), f64::from(at.y))
    }

    /// The window's button clicked in its middle: whether it said so.
    fn clicks(&mut self, button: (f64, f64, f64, f64)) -> bool {
        let (x, y) = self.corner();
        let clicks = counted(&self.lines, "clicked");
        self.point(x + button.0 + button.2 / 2.0, y + button.1 + button.3 / 2.0);
        self.button(true);
        self.button(false);
        self.until(|lines| counted(lines, "clicked") > clicks)
    }

    /// The window's header bar pressed near its left end and dragged 60
    /// pixels to the right, a motion a frame: how far the window went.
    fn drags(&mut self, header: (f64, f64, f64, f64)) -> f64 {
        let before = self.corner();
        let (x, y) = (
            before.0 + header.0 + 20.0,
            before.1 + header.1 + header.3 / 2.0,
        );
        self.point(x, y);
        self.button(true);
        for step in 1..=10_u8 {
            self.point(x + f64::from(step) * 6.0, y);
        }
        self.button(false);
        self.corner().0 - before.0
    }

    /// F10 pressed and let go in one turn, as a quick hand does -- both
    /// told before the client reads either, so GTK has the release's serial
    /// when it asks for the menu's grab --, then Escape: whether the menu
    /// was shown, on the client's word and on the screen with its grab, and
    /// closed again, on both too.
    fn opens_the_menu(&mut self) -> (bool, bool) {
        let (mapped, unmapped) = (
            counted(&self.lines, "menu mapped"),
            counted(&self.lines, "menu unmapped"),
        );
        handed_chord(&mut self.session, &[68]);
        let shown = self.until(|lines| counted(lines, "menu mapped") > mapped)
            && self.until_menus(|menus| {
                menus
                    .iter()
                    .any(|menu| menu.location.is_some() && menu.grab.is_some())
            });
        handed_chord(&mut self.session, &[1]);
        let closed = shown
            && self.until(|lines| counted(lines, "menu unmapped") > unmapped)
            && self.until_menus(<[Popup]>::is_empty);
        (shown, closed)
    }
}

/// Verifies: R23.1, R23.2. Technique: state-transition, scenario. Oracle: observation. Escape: ESC-4.
///
/// A GTK app's primary menu opened by F10 and closed by Escape again and
/// again, the key let go before GTK shows the menu each time, then its
/// button clicked and its header bar dragged: the menu shows every time,
/// and the window takes the click and follows the drag as before it.
#[test]
fn a_gtk_menu_opened_by_its_key_again_and_again_leaves_its_window_taking_clicks_and_drags() {
    if std::env::var_os(CLIENT).is_some() {
        menu_client();
        return;
    }
    let (runtime, listener) = listening();
    let screen = Headless::new(
        atomos_graphics::Size {
            width: 640,
            height: 480,
        },
        Scale::ONE,
        60_000,
        Monotonic,
    )
    .expect("a headless screen");
    let session = Session::new(screen, us(), None).expect("a session");
    let mut child = client_started(
        &runtime,
        "a_gtk_menu_opened_by_its_key_again_and_again_leaves_its_window_taking_clicks_and_drags",
    );
    let (heard, reader) = lines_of(&mut child);
    let mut hand = MenuSession {
        session,
        listener: &listener,
        heard: &heard,
        lines: Vec::new(),
    };
    let ready = hand.until(|lines| {
        lines.iter().any(|line| line == "ready")
            && said_bounds(lines, "header").is_some()
            && said_bounds(lines, "button").is_some()
    });
    let mut found = Vec::new();
    if ready {
        let header = said_bounds(&hand.lines, "header").expect("the header bar's bounds");
        let button = said_bounds(&hand.lines, "button").expect("the button's bounds");
        found.push(("clicked before the menu", hand.clicks(button)));
        found.push(("dragged before the menu", hand.drags(header) > 30.0));
        for _ in 0..5 {
            let (shown, closed) = hand.opens_the_menu();
            found.push(("the menu shown", shown));
            found.push(("the menu closed", closed));
            if !closed {
                break;
            }
        }
        found.push(("clicked after the menu", hand.clicks(button)));
        found.push(("dragged after the menu", hand.drags(header) > 30.0));
    }
    let said: Vec<String> = hand
        .session
        .take_said()
        .into_iter()
        .map(|(_, line)| line)
        .collect();
    let lines = std::mem::take(&mut hand.lines);
    let ended = ended(child);
    let _joined = reader.join();
    assert!(
        ready && found.iter().all(|(_, held)| *held),
        "ready {ready}; {found:?}; the session said {said:?}; the client said {lines:?} and {ended}"
    );
}

// --- a context menu at every scale -----------------------------------------------

/// Set in the context menu test's client process: the factor its text is
/// scaled by.
const CONTEXT: &str = "ATOMOS_COMPOSITOR_TEST_CONTEXT_MENU";

/// The context menu test's screen: 960x720 pixels, which 1.25 and 2
/// divide into whole logical pixels.
const CONTEXT_SIZE: (u32, u32) = (960, 720);

/// The colour the context menu test's client draws its menu's items in:
/// GNOME's green 4, `#2ec27e`.
const ITEM: [u8; 4] = [0x2e, 0xc2, 0x7e, 0xff];

/// How far right of the menu's left edge the test reads its column: past
/// its border, its padding and an item's rounded corner (libadwaita:
/// 1 + 6 + 6 pixels), before the item's text (12 pixels into it).
const COLUMN: i32 = 15;

/// The context menu test's client: a window whose box holds the desktop
/// kit's context menu of four groups, as Files's menu of a selection,
/// made and opened as every app makes and opens it
/// (`atomos_desktop_kit::menu::context` and `menu::open`) -- GTK adds its
/// separators after it is made --, its items drawn in [`ITEM`]. Once the
/// menu is drawn it says it as [`said_menu`] words it. Its text is scaled
/// by `text` halves, as the desktop's large text sets it. It says `ready`
/// once its window has the focus, and opens the menu on F10.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "the test client builds the menu and the button the compositor's context menu test reads, as GTK lets any app (ci/owners.tsv)"
)]
fn context_client(text: i32) {
    use gtk::gio::prelude::ActionMapExt as _;

    adw::init().expect("libadwaita on the compositor's display");
    let settings = gtk::Settings::default().expect("GTK's settings");
    settings.set_gtk_xft_dpi(96 * 1024 * text / 2);
    let provider = gtk::CssProvider::new();
    provider.load_from_string("popover.menu modelbutton { background: #2ec27e; }");
    gtk::style_context_add_provider_for_display(
        &gtk::gdk::Display::default().expect("a display"),
        &provider,
        gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
    );
    let model = context_model();
    let actions = gtk::gio::SimpleActionGroup::new();
    for (name, enabled) in [
        ("open", true),
        ("console", true),
        ("cut", true),
        ("copy", true),
        ("rename", true),
        ("shown", true),
        ("hidden", false),
    ] {
        let action = gtk::gio::SimpleAction::new(name, None);
        action.set_enabled(enabled);
        actions.add_action(&action);
    }
    // The kit's context menu, held by a box, as the Calculator's rows hold
    // theirs (`atomos_desktop_kit::menu::Host`). The keys bound on the box
    // show beside their items, as Files binds its views' keys on its host.
    let host = gtk::Box::builder().hexpand(true).vexpand(true).build();
    let keys = gtk::ShortcutController::new();
    for (key, action) in KEYS {
        keys.add_shortcut(gtk::Shortcut::new(
            gtk::ShortcutTrigger::parse_string(key),
            Some(gtk::NamedAction::new(action)),
        ));
    }
    host.add_controller(keys.clone());
    let window = gtk::Window::builder()
        .title("atomos")
        .default_width(400)
        .default_height(400)
        .decorated(false)
        .child(&host)
        .build();
    window.insert_action_group("menu", Some(&actions));
    // The menu opens on F10 pressed where the focus is, as an app's opens on
    // the menu key, through the kit as every app opens it: with the grab
    // GTK asks for, as a menu a person opens has it. Its content is measured
    // as it is made and as it is first shown.
    let owner = gtk::Button::with_label("owner");
    host.append(&owner);
    let holder = host.clone();
    keys.add_shortcut(gtk::Shortcut::new(
        gtk::ShortcutTrigger::parse_string("F10"),
        Some(gtk::CallbackAction::new(move |_, _| {
            let menu =
                atomos_desktop_kit::menu::context(&holder, &holder, &model, Some((40.0, 20.0)));
            let made = menu.measure(gtk::Orientation::Vertical, -1).1;
            let measured = menu.clone();
            menu.connect_map(move |_| {
                let shown = measured.measure(gtk::Orientation::Vertical, -1).1;
                let menu = measured.clone();
                after_painting(&measured, move || said_menu(&menu, made, shown));
            });
            atomos_desktop_kit::menu::open(&menu);
            gtk::glib::Propagation::Stop
        })),
    ));
    let focused = owner.clone();
    window.connect_is_active_notify(move |window| {
        let focus = gtk::prelude::RootExt::focus(window);
        if window.is_active()
            && focus.as_ref() == Some(gtk::glib::object::Cast::upcast_ref(&focused))
        {
            println!("ready");
        }
    });
    owner.grab_focus();
    window.present();
    let main = gtk::glib::MainLoop::new(None, false);
    let quit = main.clone();
    gtk::glib::timeout_add_local_once(PATIENCE, move || quit.quit());
    main.run();
    if let Some(menu) = atomos_desktop_kit::menu::shown(&host) {
        menu.unparent();
    }
}

/// The context menu test's menu: four groups, as Files's menu of a
/// selection, one item shown while its action is enabled and one hidden
/// while its action is disabled. No item names its key: the keys are
/// bound on the menu's holder, as Files binds its views' keys ([`KEYS`]).
#[expect(
    clippy::disallowed_methods,
    reason = "the test builds the menu its checks read, as GTK lets any app build it (ci/owners.tsv)"
)]
fn context_model() -> gtk::gio::Menu {
    use gtk::prelude::ToVariant as _;

    let model = gtk::gio::Menu::new();
    for items in [
        &[("Open", "menu.open")][..],
        &[("Open in Console", "menu.console")],
        &[("Cut", "menu.cut"), ("Copy", "menu.copy")],
        &[
            ("Rename", "menu.rename"),
            ("Move to Trash", "menu.shown"),
            ("Restore From Trash", "menu.hidden"),
        ],
    ] {
        let group = gtk::gio::Menu::new();
        for &(label, action) in items {
            let item = gtk::gio::MenuItem::new(Some(label), Some(action));
            if action == "menu.shown" || action == "menu.hidden" {
                item.set_attribute_value("hidden-when", Some(&"action-disabled".to_variant()));
            }
            group.append_item(&item);
        }
        model.append_section(None, &group);
    }
    model
}

/// The keys the context menu test's client binds on its menu's holder,
/// and the actions of [`context_model`] they run.
const KEYS: [(&str, &str); 5] = [
    ("<Control>o", "menu.open"),
    ("<Control>x", "menu.cut"),
    ("<Control>c", "menu.copy"),
    ("F2", "menu.rename"),
    ("Delete", "menu.shown"),
];

/// Says the open `menu` as [`context_client`] words it: `menu MADE SHOWN
/// CONTENT SURFACE ITEMS KEYS` -- its content's height as it was made, as
/// it was first shown and now, its surface's height, the window geometry
/// it asks the compositor for, in logical pixels, its items drawn and the
/// keys they show -- then a line `violation WORDS` for each of the test
/// kit's violations of R23.18 (`menu::context_violations`).
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn said_menu(menu: &gtk::PopoverMenu, made: i32, shown: i32) {
    use gtk::glib::object::Cast as _;
    use gtk::glib::object::ObjectExt as _;

    let surface = menu
        .first_child()
        .and_then(|surface| surface.compute_bounds(menu))
        .expect("the menu's surface");
    let (mut items, mut keys) = (0, 0);
    let mut widgets = vec![menu.clone().upcast::<gtk::Widget>()];
    while let Some(widget) = widgets.pop() {
        if widget.css_name() == "modelbutton" && widget.is_drawable() {
            items += 1;
            if widget
                .property::<Option<String>>("accel")
                .is_some_and(|key| !key.is_empty())
            {
                keys += 1;
            }
        }
        let mut child = widget.first_child();
        while let Some(next) = child {
            child = next.next_sibling();
            widgets.push(next);
        }
    }
    let content = menu.measure(gtk::Orientation::Vertical, menu.width()).1;
    println!(
        "menu {made} {shown} {content} {} {items} {keys}",
        surface.height()
    );
    for violation in atomos_desktop_testkit::menu::context_violations(menu) {
        println!("violation {violation}");
    }
}

/// Verifies: R23.18. Technique: partition by scale (1, 1.25, 2) and by the
/// text's size (its own, large). Oracle: the test kit's check on the
/// client's menu, its content as it was made and first shown, the
/// configure the compositor sent against the size the menu asked for, and
/// the menu's pixels on the screen.
///
/// The kit's context menu, opened by a key as soon as it is made, its
/// content growing after it is made, is first shown with that content,
/// configured at the size it asks for and drawn whole: its last item ends
/// as far above its lower edge as its first begins below its upper one,
/// on the client's word and on the screen, at every scale and at large
/// text.
#[test]
fn a_context_menu_ends_as_far_below_its_last_item_as_above_its_first_at_every_scale() {
    if let Some(text) = std::env::var_os(CONTEXT) {
        context_client(
            text.to_str()
                .and_then(|text| text.parse().ok())
                .expect("a text factor in halves"),
        );
        return;
    }
    for (value, text) in [(120, "2"), (150, "2"), (240, "2"), (120, "3")] {
        context_menu_at(value, text);
    }
}

/// F10, pressed and let go where the client has the focus.
fn f10_pressed(session: &mut Session<Headless>) {
    for pressed in [true, false] {
        session.input(
            Event::Key {
                time_us: now_us().expect("the clock"),
                code: 68,
                pressed,
            },
            now_us().expect("the clock"),
        );
    }
}

/// The context menu test at `value` 120ths, the client's text scaled by
/// `text` halves.
fn context_menu_at(value: u32, text: &str) {
    let scale = Scale::from_120ths(value).expect("a scale");
    let (width, height) = CONTEXT_SIZE;
    let (runtime, listener) = listening();
    let mut session = Session::new(
        Headless::new(
            atomos_graphics::Size { width, height },
            scale,
            60_000,
            Monotonic,
        )
        .expect("a headless screen"),
        us(),
        None,
    )
    .expect("a session");
    let mut child = rerun_as_client(
        &runtime,
        &runtime.path().join("wayland-0"),
        "a_context_menu_ends_as_far_below_its_last_item_as_above_its_first_at_every_scale",
        (CONTEXT, text),
    );
    let (mut woken, heard, reader) = Woken::reading(listener, &mut child);
    let mut lines: Vec<String> = Vec::new();
    let ready = woken.turned_until(&mut session, |_| {
        lines.extend(heard.try_iter());
        lines.iter().any(|line| line == "ready")
    });
    f10_pressed(&mut session);
    let measured = woken.turned_until(&mut session, |_| {
        lines.extend(heard.try_iter());
        lines.iter().any(|line| line.starts_with("menu "))
    });
    // The menu drawn and shown, and no frame due: the picture holds.
    let settled = woken.turned_until(&mut session, |session| {
        session.deadline().is_none()
            && session
                .desktop()
                .popups()
                .first()
                .is_some_and(|menu| menu.location.is_some())
    });
    let said = lines.iter().find(|line| line.starts_with("menu ")).cloned();
    let menu = session.desktop().popups().first().map(|menu| {
        let asked = menu.popup.positioner().map(|positioner| positioner.size);
        (menu.location, menu.size, asked)
    });
    let pixels = session.screen().read().expect("the screen read back");
    let ending = ended(child);
    let _joined = reader.join();
    let told = format!("at {scale}, text {text} halves: the client said {lines:?} and {ending}");
    assert!(ready, "the client never had the focus {told}");
    assert!(measured, "the client measured no menu {told}");
    assert!(settled, "the menu's picture never held {told}");
    let Some((Some(at), size, asked)) = menu else {
        panic!("no menu shown {told}");
    };
    assert_eq!(asked, Some(size), "the size the menu asked for, {told}");
    // The client's own account: no violation of the test kit's check -- its
    // last item as far above its lower edge as its first below its upper
    // one, as high as its content --, its surface the size it was
    // configured with, all six items drawn and the five keys shown beside
    // theirs, each a whole number of logical pixels.
    let numbers: Vec<i32> = said
        .as_deref()
        .unwrap_or_default()
        .split(' ')
        .filter_map(|word| word.parse().ok())
        .collect();
    let [made, shown, content, surface, items, keys] = numbers[..] else {
        panic!("no menu said in whole pixels, {told}");
    };
    let violations: Vec<&String> = lines
        .iter()
        .filter(|line| line.starts_with("violation "))
        .collect();
    assert_eq!(violations, Vec::<&String>::new(), "{told}");
    // The content grew after the menu was made -- the case --, and the menu
    // was first shown with it grown, at the size it asked for.
    assert!(made < content, "{told}");
    assert_eq!(
        (shown, surface, items, keys),
        (
            content,
            size.height,
            6,
            i32::try_from(KEYS.len()).expect("five keys")
        ),
        "{told}"
    );
    // On the screen, down a column through the items' left ends: the
    // first and the last row of the items' colour, against the menu's
    // edges at the scale.
    let pixel = |logical: i32| usize::try_from(at_scale(logical, value)).expect("a pixel");
    let column = pixel(at.x + COLUMN);
    let (top, bottom) = (pixel(at.y), pixel(at.y + size.height));
    let row_width = usize::try_from(width).expect("a width");
    let coloured: Vec<usize> = (top..bottom)
        .filter(|row| {
            let start = (row * row_width + column) * 4;
            pixels.get(start..start + 4) == Some(&ITEM[..])
        })
        .collect();
    let (Some(first), Some(last)) = (coloured.first(), coloured.last()) else {
        panic!("no item drawn between rows {top} and {bottom} of column {column}, {told}");
    };
    let (over, under) = (first - top, bottom - 1 - last);
    assert!(
        over.abs_diff(under) <= 1,
        "{over} rows above the first item and {under} below the last, {told}"
    );
}

// --- a page's values under a resting pointer ----------------------------------

/// Set in the client of the still page: `mended` where its window stops
/// the motion GTK makes up after a layout, as every window of a kit app
/// does (`atomos_desktop_kit::pointer`), `unmended` where it does not.
const PAGE: &str = "ATOMOS_COMPOSITOR_TEST_PAGE";

/// The still page's screen.
const PAGE_SCREEN: (u32, u32) = (640, 520);

/// The still page's window, centred on its screen: as tall as the System
/// Monitor's Resources page on the test laptop, whose scrollbar's strip
/// was 445 pixels tall (image r7, 2026-12-25).
const PAGE_WINDOW: (i32, i32) = (600, 480);

/// How often the page's value changes: half a second, so that a sample
/// falls in each of GTK's half-second looks whether to hide its scrollbar.
const SAMPLE: Duration = Duration::from_millis(500);

/// The samples let pass after the pointer came to rest, before the count:
/// the scrollbar the pointer's coming showed is hidden by then -- GTK shows
/// it for two seconds after the motion, looks each half second and fades
/// it out over one (`INDICATOR_FADE_OUT_DELAY`, `maybe_hide_indicator`,
/// `INDICATOR_FADE_OUT_DURATION`), three and a half at most.
const SETTLING: u32 = 8;

/// The samples the commits are counted over.
const COUNTED: u32 = 8;

/// The samples the commits are counted over after the pointer moved: the
/// scrollbar fades in over the first two.
const MOVED: u32 = 2;

/// The still page's client: a scrolled page taller than its window whose
/// value, a label, changes each [`SAMPLE`]; it says `shown` once it
/// painted and `sample N` as the value becomes N.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn page_client(mended: bool) {
    gtk::init().expect("GTK on the compositor's display");
    let value = gtk::Label::builder().label("0").xalign(0.0).build();
    let column = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .build();
    column.append(&value);
    // The rest of the page: three windows tall, so that it scrolls.
    column.append(
        &gtk::Box::builder()
            .height_request(PAGE_WINDOW.1 * 3)
            .build(),
    );
    let page = gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .child(&column)
        .build();
    let window = gtk::Window::builder()
        .title("atomos")
        .default_width(PAGE_WINDOW.0)
        .default_height(PAGE_WINDOW.1)
        .decorated(false)
        .child(&page)
        .build();
    if mended {
        atomos_desktop_kit::pointer::synthetic_motion_stopped(&window);
    }
    window.present();
    let sampled = Cell::new(0_u32);
    after_painting(&window, move || {
        println!("shown");
        gtk::glib::timeout_add_local(SAMPLE, move || {
            sampled.set(sampled.get() + 1);
            // A value of another width each time, as a rate's is.
            value.set_label(&"8".repeat(usize::try_from(sampled.get() % 7 + 1).unwrap_or(1)));
            println!("sample {}", sampled.get());
            gtk::glib::ControlFlow::Continue
        });
    });
    let main = gtk::glib::MainLoop::new(None, false);
    let quit = main.clone();
    gtk::glib::timeout_add_local_once(PATIENCE, move || quit.quit());
    main.run();
}

/// The still page's window's commits and frames, summed over `summaries`.
fn page_window(summaries: &[atomos_compositor::attribution::Summary]) -> (u64, u64) {
    let window: Vec<_> = summaries
        .iter()
        .flat_map(|summary| &summary.surfaces)
        .filter(|counted| counted.surface.surface.starts_with("xdg_toplevel "))
        .collect();
    assert!(
        !window.is_empty() && window.iter().all(|counted| counted.seen),
        "the page's window was counted, and seen: {summaries:?}"
    );
    (
        window.iter().map(|counted| counted.counts.commits).sum(),
        window.iter().map(|counted| counted.counts.frames()).sum(),
    )
}

/// The still page's window's commits and frames over [`COUNTED`] samples,
/// the pointer at rest over its page, and its commits over the [`MOVED`]
/// samples after the pointer then moved; `mended` or not.
fn page_counted(mended: bool) -> ((u64, u64), u64) {
    let (runtime, listener) = listening();
    let (width, height) = PAGE_SCREEN;
    let mut session = Session::new(
        Headless::new(
            atomos_graphics::Size { width, height },
            Scale::ONE,
            60_000,
            Monotonic,
        )
        .expect("a headless screen"),
        us(),
        None,
    )
    .expect("a session");
    let mut child = rerun_as_client(
        &runtime,
        &runtime.path().join("wayland-0"),
        "a_page_whose_values_change_under_a_resting_pointer_shows_no_scrollbar",
        (PAGE, if mended { "mended" } else { "unmended" }),
    );
    let (mut woken, heard, reader) = Woken::reading(listener, &mut child);
    let mut lines = Vec::new();
    let mut said = |woken: &mut Woken, session: &mut Session<Headless>, line: &str| {
        woken.turned_until(session, |_| {
            lines.extend(heard.try_iter());
            lines.iter().any(|said: &String| said == line)
        })
    };
    let pointed = |session: &mut Session<Headless>, x: f64| {
        session.input(
            Event::Position {
                time_us: now_us().expect("the clock"),
                x,
                y: f64::from(height) / 2.0,
            },
            now_us().expect("the clock"),
        );
    };
    let shown = said(&mut woken, &mut session, "shown");
    // The pointer comes to rest over the page, at the window's centre.
    pointed(&mut session, f64::from(width) / 2.0);
    let settled = shown && said(&mut woken, &mut session, &format!("sample {SETTLING}"));
    session.set_attributing(true);
    let rested = SETTLING + COUNTED;
    let counted = settled && said(&mut woken, &mut session, &format!("sample {rested}"));
    session.set_attributing(false);
    let resting = session.take_attributed();
    // A person moves the pointer over the page: its scrollbar shows.
    session.set_attributing(true);
    pointed(&mut session, f64::from(width) / 2.0 + 8.0);
    let moved = counted
        && said(
            &mut woken,
            &mut session,
            &format!("sample {}", rested + MOVED),
        );
    session.set_attributing(false);
    let moving = session.take_attributed();
    let ending = ended(child);
    let _joined = reader.join();
    assert!(
        moved,
        "the page's samples were not said: shown {shown}, settled {settled}, counted {counted}; the client {ending}"
    );
    (page_window(&resting), page_window(&moving).0)
}

#[test]
fn a_page_whose_values_change_under_a_resting_pointer_shows_no_scrollbar() {
    // Requirement (M22.426, R22.11): a page whose value changes each
    // sample, the pointer resting over it, commits once a sample and
    // never its scrollbar. Technique: the case of the test laptop's System
    // Monitor (image r7: 478 of 503 commits in 15 s its scrollbar's strip),
    // with its breaker -- the same page without the kit's stopper.
    // Oracle: the compositor's own count of the window's commits and
    // frames (`atomos_compositor::attribution`).
    if let Some(variant) = std::env::var_os(PAGE) {
        page_client(variant == "mended");
        return;
    }
    let samples = u64::from(COUNTED);
    // The breaker: GTK's own motion after each sample's layout shows the
    // scrollbar, which fades in and out at the refresh.
    let ((commits, frames), _) = page_counted(false);
    println!("without the stopper: {commits} commits, {frames} frames over {samples} samples");
    assert!(
        commits > 2 * samples && frames > 2 * samples,
        "without the stopper the scrollbar was not drawn: {commits} commits, {frames} frames over {samples} samples"
    );
    // Mended: the value's change, at most once a sample, and nothing else
    // -- were GTK's own motion no longer marked by its missing time, the
    // stopper would let it through and this would fail as the breaker
    // does. The claim is the bound above: a client held up past a sample
    // (a loaded machine, a coverage build) draws two samples' changes in
    // one commit, so below it only that the page drew at all. And a
    // person's motion, which bears the compositor's time, still shows the
    // scrollbar, faded in at the refresh.
    let ((commits, frames), moving) = page_counted(true);
    let moved = u64::from(MOVED);
    println!(
        "with the stopper: {commits} commits, {frames} frames over {samples} samples; {moving} commits over the {moved} after a motion"
    );
    assert!(
        (1..=samples + 1).contains(&commits) && frames <= samples + 1,
        "{commits} commits, {frames} frames over {samples} samples"
    );
    assert!(
        moving > 4 * moved,
        "a person's motion showed no scrollbar: {moving} commits over {moved} samples"
    );
}

/// Set in the client of the hover test.
const HOVER: &str = "ATOMOS_COMPOSITOR_TEST_HOVER";

/// The hover test's window, centred on [`PAGE_SCREEN`].
const HOVER_WINDOW: (i32, i32) = (300, 200);

/// The hover test's client, its window stopping GTK's own motion as a kit
/// app's does: a strip 100 pixels tall above a button with a tooltip and
/// the `pointer` cursor. It says `shown` once it painted; as the pointer
/// enters it hides the strip, so that the layout moves the button under
/// the resting pointer, and says `hovered CURSOR` once the button is
/// hovered, with the cursor the window then shows; `tooltip` as GTK asks
/// for the button's tooltip.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn hover_client() {
    use gtk::gdk::prelude::{DisplayExt as _, SeatExt as _, SurfaceExt as _};

    gtk::init().expect("GTK on the compositor's display");
    let strip = gtk::Box::builder().height_request(100).build();
    let button = gtk::Button::builder()
        .height_request(80)
        .tooltip_text("a tooltip")
        .build();
    button.set_cursor_from_name(Some("pointer"));
    let column = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .build();
    column.append(&strip);
    column.append(&button);
    column.append(&gtk::Box::builder().vexpand(true).build());
    let window = gtk::Window::builder()
        .title("atomos")
        .default_width(HOVER_WINDOW.0)
        .default_height(HOVER_WINDOW.1)
        .decorated(false)
        .child(&column)
        .build();
    atomos_desktop_kit::pointer::synthetic_motion_stopped(&window);
    let entered = gtk::EventControllerMotion::new();
    entered.connect_enter(move |_, _, _| strip.set_visible(false));
    window.add_controller(entered);
    let watched = window.clone();
    button.connect_state_flags_changed(move |button, _| {
        if button.state_flags().contains(gtk::StateFlags::PRELIGHT) {
            // GTK sets the cursor after the crossing that hovers the
            // button, within the same event: read once it is handled.
            let watched = watched.clone();
            gtk::glib::idle_add_local_once(move || {
                let cursor = gtk::prelude::NativeExt::surface(&watched).and_then(|surface| {
                    let pointer = surface.display().default_seat()?.pointer()?;
                    surface.device_cursor(&pointer)
                });
                println!(
                    "hovered {}",
                    cursor
                        .and_then(|cursor| cursor.name())
                        .map_or_else(String::new, String::from)
                );
            });
        }
    });
    button.connect_query_tooltip(|_, _, _, _, tooltip| {
        println!("tooltip");
        tooltip.set_text(Some("a tooltip"));
        true
    });
    window.present();
    after_painting(&window, || println!("shown"));
    let main = gtk::glib::MainLoop::new(None, false);
    let quit = main.clone();
    gtk::glib::timeout_add_local_once(PATIENCE, move || quit.quit());
    main.run();
}

#[test]
fn what_gtk_does_for_a_resting_pointer_is_kept_by_the_stopper() {
    // Requirement (M22.426): the kit's stopper of GTK's own motion takes
    // nothing GTK does for the pointer before its widgets see an event:
    // after a layout moved a button under the resting pointer, the button
    // is hovered and the window shows the button's cursor; and the pointer
    // resting on it, GTK asks for its tooltip. Technique: example, on the
    // compositor with a pointer to rest. Oracle: GTK's own state -- the
    // button's PRELIGHT flag, the surface's cursor for the pointer, its
    // `query-tooltip`.
    if std::env::var_os(HOVER).is_some() {
        hover_client();
        return;
    }
    let (runtime, listener) = listening();
    let (width, height) = PAGE_SCREEN;
    let mut session = Session::new(
        Headless::new(
            atomos_graphics::Size { width, height },
            Scale::ONE,
            60_000,
            Monotonic,
        )
        .expect("a headless screen"),
        us(),
        None,
    )
    .expect("a session");
    let mut child = rerun_as_client(
        &runtime,
        &runtime.path().join("wayland-0"),
        "what_gtk_does_for_a_resting_pointer_is_kept_by_the_stopper",
        (HOVER, "1"),
    );
    let (mut woken, heard, reader) = Woken::reading(listener, &mut child);
    let mut lines = Vec::new();
    let mut said = |woken: &mut Woken, session: &mut Session<Headless>, prefix: &str| {
        woken.turned_until(session, |_| {
            lines.extend(heard.try_iter());
            lines.iter().any(|said: &String| said.starts_with(prefix))
        });
        lines.iter().find(|said| said.starts_with(prefix)).cloned()
    };
    // The window's top left; the pointer rests 40 pixels down its middle,
    // over the strip, where the button comes once the strip is hidden.
    let corner = (
        f64::from((i32::try_from(width).expect("a width") - HOVER_WINDOW.0) / 2),
        f64::from((i32::try_from(height).expect("a height") - HOVER_WINDOW.1) / 2),
    );
    let pointed = |session: &mut Session<Headless>, dx: f64| {
        session.input(
            Event::Position {
                time_us: now_us().expect("the clock"),
                x: corner.0 + f64::from(HOVER_WINDOW.0) / 2.0 + dx,
                y: corner.1 + 40.0,
            },
            now_us().expect("the clock"),
        );
    };
    let shown = said(&mut woken, &mut session, "shown");
    if shown.is_some() {
        pointed(&mut session, 0.0);
    }
    let hovered = shown.and_then(|_| said(&mut woken, &mut session, "hovered "));
    // The pointer comes to rest on the button: its tooltip is asked for.
    if hovered.is_some() {
        pointed(&mut session, 4.0);
    }
    let tooltip = hovered
        .as_ref()
        .and_then(|_| said(&mut woken, &mut session, "tooltip"));
    let ending = ended(child);
    let _joined = reader.join();
    assert_eq!(
        (hovered.as_deref(), tooltip.as_deref()),
        (Some("hovered pointer"), Some("tooltip")),
        "the client {ending}"
    );
}
