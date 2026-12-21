// SPDX-License-Identifier: GPL-3.0-or-later

//! A GTK 4 window on the compositor: the test starts a headless session,
//! starts itself again as a GTK client of it, with the environment the
//! desktop's window tests draw in (`atomos-desktop-testkit`), and reads the
//! window back from the screen, and what the client says it was typed and
//! clicked.

mod common;

use std::io::{BufRead as _, BufReader, Read as _};
use std::os::unix::net::UnixListener;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use atomos_compositor::headless::Headless;
use atomos_compositor::input::Event;
use atomos_compositor::session::Session;
use atomos_compositor::time::now_us;
use atomos_testkit::timeout::Timeout;
use gtk::prelude::{
    BoxExt as _, ButtonExt as _, EditableExt as _, GtkWindowExt as _, WidgetExt as _,
};

use common::keyboard::{de, us};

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
    let runtime = tempfile::tempdir().expect("a runtime directory");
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
        60_000,
        now_us().expect("the clock"),
    )
    .expect("a headless screen");
    Session::new(screen, keyboard, None).expect("a session")
}

/// The test binary started again as the client of the test `test`, on the
/// display in `runtime`.
fn client_started(runtime: &tempfile::TempDir, test: &str) -> Child {
    let home = runtime.path().join("home");
    std::fs::create_dir(&home).expect("a home");
    Command::new(std::env::current_exe().expect("the test binary"))
        .args(["--exact", test, "--nocapture"])
        .env_clear()
        .env(CLIENT, "1")
        .env("XDG_RUNTIME_DIR", runtime.path())
        .env("WAYLAND_DISPLAY", runtime.path().join("wayland-0"))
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
    assert_eq!(windows[0].toplevel.title().as_deref(), Some("atomos"));
}

/// The text the typing test types on the German layout: Y's key gives z,
/// Shift with 2 a double quote, Z's key y.
const TYPED: &str = "z\"y";

/// The client of the typing test: a window of an entry above a button,
/// saying `ready` once the entry has the keyboard, `typed TEXT` once the
/// entry holds [`TYPED`], and `clicked` when the button is, then ending.
fn typing_client() {
    gtk::init().expect("GTK on the compositor's display");
    let entry = gtk::Entry::builder().vexpand(true).build();
    let button = gtk::Button::builder().label("OK").vexpand(true).build();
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
        let start = Instant::now();
        while !lines.iter().any(|said| said == line) && start.elapsed() < PATIENCE {
            turn(session, &listener);
            lines.extend(heard.try_iter());
            thread::sleep(Duration::from_millis(2));
        }
        lines.iter().any(|said| said == line)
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
