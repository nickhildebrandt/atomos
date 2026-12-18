// SPDX-License-Identifier: GPL-3.0-or-later

//! A GTK 4 window on the compositor: the test starts a headless session,
//! starts itself again as a GTK client of it, with the environment the
//! desktop's window tests draw in (`atomos-desktop-testkit`), and reads the
//! window back from the screen.

use std::io::Read as _;
use std::os::unix::net::UnixListener;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use atomos_compositor::headless::Headless;
use atomos_compositor::session::Session;
use atomos_compositor::time::now_us;
use atomos_testkit::timeout::Timeout;
use gtk::prelude::{GtkWindowExt as _, WidgetExt as _};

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

#[test]
fn a_gtk_window_is_shown_on_the_headless_screen() {
    if std::env::var_os(CLIENT).is_some() {
        client();
        return;
    }
    let runtime = tempfile::tempdir().expect("a runtime directory");
    let socket = runtime.path().join("wayland-0");
    let listener = UnixListener::bind(&socket).expect("the socket bound");
    listener
        .set_nonblocking(true)
        .expect("a non-blocking socket");
    let screen = Headless::new(
        atomos_graphics::Size {
            width: 320,
            height: 240,
        },
        60_000,
        now_us(),
    )
    .expect("a headless screen");
    let mut session = Session::new(screen, "HEADLESS-1").expect("a session");
    let home = runtime.path().join("home");
    std::fs::create_dir(&home).expect("a home");
    let mut child = Command::new(std::env::current_exe().expect("the test binary"))
        .args([
            "--exact",
            "a_gtk_window_is_shown_on_the_headless_screen",
            "--nocapture",
        ])
        .env_clear()
        .env(CLIENT, "1")
        .env("XDG_RUNTIME_DIR", runtime.path())
        .env("WAYLAND_DISPLAY", &socket)
        .env("GDK_BACKEND", "wayland")
        .env("GSK_RENDERER", "cairo")
        .env("GDK_DEBUG", "default-settings:no-portals")
        .env("GTK_A11Y", "test")
        .env("GSETTINGS_BACKEND", "memory")
        .env("GIO_USE_VFS", "local")
        .env("LANG", "C.UTF-8")
        .env("HOME", &home)
        .env("XDG_DATA_DIRS", "/usr/share")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the client started");
    let start = Instant::now();
    let mut centre = [0; 4];
    while start.elapsed() < PATIENCE {
        if let Ok((stream, _)) = listener.accept() {
            session.insert_client(stream).expect("the client served");
        }
        session
            .dispatch_clients(now_us())
            .expect("the clients read");
        session.advance(now_us()).expect("the session's frame");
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
