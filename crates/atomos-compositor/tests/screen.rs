// SPDX-License-Identifier: GPL-3.0-or-later

//! A session over screens other than the headless one: one whose frames
//! are shown when a page flip says so, as a DRM device's are, and one
//! whose source the loop refuses; and what the listening socket brings.

use std::fs::File;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use atomos_compositor::desktop::Desktop;
use atomos_compositor::frame_clock::State;
use atomos_compositor::headless::Headless;
use atomos_compositor::session::{Error, Screen, Session};
use atomos_compositor::time::now_us;
use atomos_journal::Priority;
use atomos_wayland::socket::Accepted;
use calloop::generic::Generic;
use calloop::{EventLoop, Interest, LoopHandle, PostAction};
use wayland_client::protocol::wl_callback;

/// A headless screen whose frames are shown when the test flips them:
/// what [`Screen::render`] returns is `None`, and the screen is busy until
/// its flip is read.
#[derive(Debug)]
struct Flipping {
    inner: Headless,
    busy: bool,
    flips: Vec<i64>,
}

impl Screen for Flipping {
    fn size(&self) -> atomos_graphics::Size {
        self.inner.size()
    }

    fn refresh_millihertz(&self) -> u32 {
        self.inner.refresh_millihertz()
    }

    fn render(&mut self, desktop: &mut Desktop, interval_us: i64) -> Result<Option<i64>, Error> {
        self.inner.render(desktop, interval_us)?;
        self.busy = true;
        Ok(None)
    }

    fn is_busy(&self) -> bool {
        self.busy
    }

    fn flips(&mut self) -> Result<Vec<i64>, Error> {
        self.busy = false;
        Ok(std::mem::take(&mut self.flips))
    }
}

/// A screen whose source is a regular file, which epoll refuses.
#[derive(Debug)]
struct Refusing(Headless);

impl Screen for Refusing {
    fn size(&self) -> atomos_graphics::Size {
        self.0.size()
    }

    fn refresh_millihertz(&self) -> u32 {
        self.0.refresh_millihertz()
    }

    fn render(&mut self, desktop: &mut Desktop, interval_us: i64) -> Result<Option<i64>, Error> {
        self.0.render(desktop, interval_us)
    }

    fn register<T: Screen + 'static>(
        &self,
        handle: &LoopHandle<'static, Session<T>>,
    ) -> Result<(), Error> {
        let file = OwnedFd::from(File::open("/proc/self/stat")?);
        handle.insert_source(
            Generic::new(file, Interest::READ, calloop::Mode::Level),
            |_, _, _: &mut Session<T>| Ok(PostAction::Continue),
        )?;
        Ok(())
    }
}

fn headless() -> Headless {
    Headless::new(
        atomos_graphics::Size {
            width: 64,
            height: 48,
        },
        60_000,
        now_us(),
    )
    .expect("a headless screen")
}

#[test]
fn a_frame_is_presented_when_its_page_flip_is_read() {
    let screen = Flipping {
        inner: headless(),
        busy: false,
        flips: Vec::new(),
    };
    let mut session = Session::new(screen, "FLIPPING-1").expect("a session");
    // The first frame: the desktop starts damaged, the background to draw.
    let start = now_us();
    session.dispatch_clients(start).expect("no clients to read");
    session.advance(start).expect("the first frame drawn");
    assert!(session.screen().is_busy(), "the frame waits for its flip");
    assert_eq!(session.clock().state(), State::DispatchedOne);
    assert_eq!(
        session.deadline(),
        None,
        "nothing is due before the flip: no time is known, no frame may start"
    );
    // The flip: the frame drawn is shown.
    let later = now_us();
    session.screen().flips.push(later);
    session.flipped(later).expect("the flip read");
    assert!(!session.screen().is_busy());
    assert_eq!(
        session.clock().state(),
        State::Idle,
        "the frame was presented at its flip"
    );
    // A flip read with no frame drawn waiting is no frame's.
    session.screen().flips.push(now_us());
    session.flipped(now_us()).expect("a flip of no frame read");
    assert_eq!(session.clock().state(), State::Idle);
}

#[test]
fn a_screen_whose_source_the_loop_refuses_is_a_loop_error() {
    let mut session = Session::new(Refusing(headless()), "REFUSING-1").expect("a session");
    let event_loop = EventLoop::<Session<Refusing>>::try_new().expect("a loop");
    let refused = session
        .screen()
        .register(&event_loop.handle())
        .expect_err("a regular file is no source");
    assert!(matches!(refused, Error::Loop(_)), "{refused:?}");
    assert_eq!(refused.to_string(), "the event loop failed");
}

#[test]
fn what_the_socket_brings_is_served_or_said() {
    let mut session = Session::new(headless(), "HEADLESS-1").expect("a session");
    // A stream the display cannot watch: a regular file, which epoll
    // refuses.
    let file = OwnedFd::from(File::open("/proc/self/stat").expect("a file"));
    session.accept(Accepted::Client(UnixStream::from(file)));
    session.accept(Accepted::Refused {
        pause: Duration::from_millis(10),
        said: None,
    });
    session.accept(Accepted::Refused {
        pause: Duration::from_millis(10),
        said: Some((Priority::Error, String::from("refused"))),
    });
    session.accept(Accepted::Resumed((Priority::Info, String::from("again"))));
    let (client, server) = UnixStream::pair().expect("a socket pair");
    session.accept(Accepted::Client(server));
    let said = session.take_said();
    assert_eq!(said.len(), 3, "{said:?}");
    assert_eq!(said[0].0, Priority::Warning);
    assert!(
        said[0].1.starts_with("a client could not be served: "),
        "{said:?}"
    );
    assert_eq!(said[1], (Priority::Error, String::from("refused")));
    assert_eq!(said[2], (Priority::Info, String::from("again")));
    // The pair's client is served: the display answers its sync.
    let connection = wayland_client::Connection::from_socket(client).expect("a client");
    let mut queue = connection.new_event_queue::<Synced>();
    let _sync = connection.display().sync(&queue.handle(), ());
    connection.flush().expect("sent");
    session.dispatch_clients(now_us()).expect("the client read");
    session.flush();
    let mut synced = Synced(false);
    queue.blocking_dispatch(&mut synced).expect("answered");
    assert!(synced.0, "the sync was answered");
}

/// Whether the client's sync was answered.
struct Synced(bool);

impl wayland_client::Dispatch<wl_callback::WlCallback, ()> for Synced {
    fn event(
        state: &mut Self,
        _callback: &wl_callback::WlCallback,
        event: wl_callback::Event,
        (): &(),
        _connection: &wayland_client::Connection,
        _handle: &wayland_client::QueueHandle<Self>,
    ) {
        if let wl_callback::Event::Done { .. } = event {
            state.0 = true;
        }
    }
}
