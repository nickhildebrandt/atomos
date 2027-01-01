// SPDX-License-Identifier: GPL-3.0-or-later

//! The greeter on the compositor it runs on: a headless session of
//! `atomos-compositor` on a thread of the test's own, serving the greeter's
//! window in the greeter's role, as greeter mode serves it, while the
//! greeter itself stays in the test, its daemon played by the test
//! ([`crate::fakes::Peer`]) and its window on a display of the session's
//! socket beside the harness's. The session darkens its screen as a
//! kiosk's blanking darkens it -- the one dark a session is given without
//! logind; the session away from the front is the same dark to the
//! compositor (`Desktop::darken`) -- until the greeter is told it is
//! suspended, and is woken by a key. The oracles: what the greeter's
//! window shows and holds, the calls on the wire, the greeter's deadline,
//! and what the compositor holds of its window.

use std::num::NonZeroUsize;
use std::os::unix::net::UnixListener;
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread::JoinHandle;
use std::time::Instant;

use adw::prelude::*;
use atomos_compositor::headless::Headless;
use atomos_compositor::input::Event;
use atomos_compositor::input::keyboard::Keyboard;
use atomos_compositor::input::layout::Layout;
use atomos_compositor::kiosk::Kiosk;
use atomos_compositor::session::{self, Session};
use atomos_compositor::shell::HandedRole;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::wait::until_telling;
use atomos_display_scale::Scale;
use atomos_event_loop::{Generic, PostAction, Received, Sender, Signals};
use atomos_json::json;
use atomos_monotonic::Monotonic;
use atomos_testkit::timeout::Timeout;
use gtk::gdk;

use crate::fakes::{Rig, password, people};
use crate::until;

pub(crate) fn suspension_tests() -> Vec<Test> {
    vec![Test::new(
        "suspension::a_half_typed_password_is_wiped_while_suspended_and_the_attempt_runs_on",
        a_half_typed_password_is_wiped_while_suspended_and_the_attempt_runs_on,
    )]
}

/// The kernel's number of the left Shift key, which wakes the screen.
const KEY_LEFTSHIFT: u32 = 42;

/// What the test asks of the compositor's thread.
#[derive(Debug, Clone, Copy)]
enum Asked {
    /// The screen darkened: blanked at once.
    Darken,
    /// The screen woken by a key, and blanked no more.
    Light,
}

/// What the compositor's thread found of the greeter's window, for the
/// test to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Found {
    /// Mapped, and drawn.
    shown: bool,
    /// Withheld after the screen was lit again: its old picture not drawn.
    withheld_on_return: bool,
    /// Drawn again after the screen was lit: a buffer it committed since.
    shown_again: bool,
}

/// A headless session of the compositor on a thread of its own, whose one
/// client is served in the greeter's role from the socket in its runtime
/// directory.
struct Compositor {
    runtime: atomos_testkit::shallow::Directory,
    asking: Option<Sender<Asked>>,
    found: Arc<Mutex<Found>>,
    timeline: Arc<Mutex<Vec<String>>>,
    thread: Option<JoinHandle<()>>,
}

/// How many of the session's last states a failed wait says.
const TIMELINE: usize = 40;

impl Compositor {
    /// The session started, listening.
    fn start() -> Self {
        // The kit's directory (§5d rule 31), whose path is short wherever it
        // lies: GDK connects to the socket by its path.
        let runtime = atomos_testkit::shallow::directory("greeter")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let listener = UnixListener::bind(runtime.path().join("wayland-0"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        listener
            .set_nonblocking(true)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let found = Arc::new(Mutex::new(Found::default()));
        let finding = Arc::clone(&found);
        let timeline = Arc::new(Mutex::new(Vec::new()));
        let following = Arc::clone(&timeline);
        // The channel's source is the session's thread's own; its sender
        // comes back from there.
        let (handing, handed) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            let (asking, asked) = atomos_event_loop::channel(NonZeroUsize::MIN.saturating_add(3))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            handing
                .send(asking)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            served(&listener, asked, &finding, &following);
        });
        let asking = handed
            .recv_timeout(Timeout::Start.duration())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        Self {
            runtime,
            asking: Some(asking),
            found,
            timeline,
            thread: Some(thread),
        }
    }

    /// The session's last states, each with the time since it started:
    /// what a failed wait says of the compositor's side.
    fn timeline(&self) -> String {
        self.timeline
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .join(" | ")
    }

    /// The display of the session's socket, opened beside the harness's.
    fn display(&self) -> gdk::Display {
        let socket = self.runtime.path().join("wayland-0");
        let name = socket.to_str().unwrap_or_else(|| panic!("a path in UTF-8"));
        gdk::Display::open(Some(name)).unwrap_or_else(|| panic!("the session's display opened"))
    }

    /// `asked` of the session's thread.
    fn ask(&self, asked: Asked) {
        self.asking
            .as_ref()
            .unwrap_or_else(|| panic!("the session runs"))
            .send(asked)
            .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)));
    }

    /// What the session's thread found so far.
    fn found(&self) -> Found {
        *self.found.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The session stopped, its thread ended whole.
    fn end(mut self) {
        // Its channel closed: the session stops at the next turn.
        drop(self.asking.take());
        let thread = self.thread.take().unwrap_or_else(|| panic!("the thread"));
        if let Err(panic) = thread.join() {
            std::panic::resume_unwind(panic);
        }
    }
}

/// The session's thread: served until the test's channel closes, telling
/// the test what it finds of the greeter's window after each turn.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn served(
    listener: &UnixListener,
    asked: atomos_event_loop::Channel<Asked>,
    found: &Arc<Mutex<Found>>,
    timeline: &Arc<Mutex<Vec<String>>>,
) {
    let start = Instant::now();
    let failed = |error: &dyn std::error::Error| -> ! { panic!("{}", atomos_error::said(error)) };
    let screen = Headless::new(
        atomos_graphics::Size {
            width: 640,
            height: 480,
        },
        Scale::ONE,
        60_000,
        Monotonic,
    )
    .unwrap_or_else(|error| failed(&error));
    let keyboard = Keyboard::new(&Layout::default()).unwrap_or_else(|error| failed(&error));
    let mut session = Session::new(screen, keyboard, None).unwrap_or_else(|error| failed(&error));
    let now = move || atomos_compositor::time::now_us().unwrap_or_else(|error| failed(&error));
    // A kiosk's that does not blank yet: its blanking is the dark the
    // test asks for.
    session.set_kiosk(Kiosk::default(), now());
    let mut event_loop = session::event_loop(
        &mut session,
        Signals::new(&[]).unwrap_or_else(|error| failed(&error)),
    )
    .unwrap_or_else(|error| failed(&error));
    let handle = event_loop.handle();
    let accepting = listener.try_clone().unwrap_or_else(|error| failed(&error));
    let socket = listener.try_clone().unwrap_or_else(|error| failed(&error));
    handle
        .insert_source(
            Generic::<_, std::io::Error>::new(socket),
            move |_, session: &mut Session<Headless>| {
                if let Ok((stream, _)) = accepting.accept() {
                    session
                        .insert_shell_client(stream, HandedRole::Greeter, None)
                        .map_err(std::io::Error::other)?;
                }
                Ok(PostAction::Continue)
            },
        )
        .unwrap_or_else(|error| failed(&error));
    let lit = Arc::new(Mutex::new(false));
    let lighting = Arc::clone(&lit);
    handle
        .insert_source(asked, move |received, session: &mut Session<Headless>| {
            let now = now();
            match received {
                Received::Value(Asked::Darken) => session.set_kiosk(
                    Kiosk {
                        administrator_key: None,
                        blank_after_us: Some(1),
                    },
                    now,
                ),
                Received::Value(Asked::Light) => {
                    for pressed in [true, false] {
                        session.input(
                            Event::Key {
                                time_us: now,
                                code: KEY_LEFTSHIFT,
                                pressed,
                            },
                            now,
                        );
                    }
                    session.set_kiosk(Kiosk::default(), now);
                    *lighting.lock().unwrap_or_else(PoisonError::into_inner) = true;
                }
                Received::Closed => session.ask_to_stop("the test"),
            }
        })
        .unwrap_or_else(|error| failed(&error));
    while !session.is_stopping() {
        session::turn(&mut event_loop, &mut session, Timeout::Answer.duration())
            .unwrap_or_else(|error| failed(&error));
        followed(timeline, start, &timeline_entry(&session));
        let lit = *lit.lock().unwrap_or_else(PoisonError::into_inner);
        let now_found = {
            let mut found = found.lock().unwrap_or_else(PoisonError::into_inner);
            let before = *found;
            for window in session.desktop().windows() {
                found.shown |= window.location.is_some() && !window.is_withheld();
                if lit && !session.is_blanked() {
                    found.withheld_on_return |= window.is_withheld();
                    found.shown_again |= found.withheld_on_return
                        && !window.is_withheld()
                        && window.location.is_some();
                }
            }
            *found != before
        };
        if now_found {
            // The test's main loop, waiting on its own sources, woken to
            // read it.
            glib::MainContext::default().wakeup();
        }
    }
}

/// The timeline's entry for `session`: what it holds of its screen and of
/// each window's suspension -- whether it is withheld, and what its client
/// acknowledged and is to be told of its states.
fn timeline_entry(session: &Session<Headless>) -> String {
    let statistics = session.statistics();
    let windows: Vec<String> = session
        .desktop()
        .windows()
        .iter()
        .map(|window| {
            let mut to_be_told = Vec::new();
            window
                .toplevel
                .with_pending(|configure| to_be_told.clone_from(&configure.states));
            format!(
                "{:?}, withheld {}, acknowledged {:?}, to be told {to_be_told:?}",
                window.suspension,
                window.is_withheld(),
                window
                    .toplevel
                    .acknowledged()
                    .map(|configure| configure.states),
            )
        })
        .collect();
    format!(
        "blanked {}, frames drawn {} and unchanged {}, windows [{}]",
        session.is_blanked(),
        statistics.drawn(),
        statistics.unchanged(),
        windows.join("; ")
    )
}

/// `state` added to `timeline` where it changed, with the time since
/// `start`; the last [`TIMELINE`] kept.
fn followed(timeline: &Arc<Mutex<Vec<String>>>, start: Instant, state: &str) {
    let mut timeline = timeline.lock().unwrap_or_else(PoisonError::into_inner);
    if timeline.last().is_some_and(|last| last.ends_with(state)) {
        return;
    }
    timeline.push(format!("{} ms: {state}", start.elapsed().as_millis()));
    let over = timeline.len().saturating_sub(TIMELINE);
    timeline.drain(..over);
}

/// The states `window`'s toplevel holds, as GTK applied them.
fn states(window: &impl IsA<gtk::Native>) -> Option<gdk::ToplevelState> {
    window
        .surface()
        .and_downcast::<gdk::Toplevel>()
        .map(|toplevel| toplevel.state())
}

/// Whether `window`'s toplevel is told it is suspended.
fn suspended(window: &impl IsA<gtk::Native>) -> bool {
    states(window).is_some_and(|states| states.contains(gdk::ToplevelState::SUSPENDED))
}

/// Verifies: R22.29. Technique: state-transition. Oracle: specification --
/// the coordinator's ruling of 2026-12-24 (block greetersuspend): told it
/// is suspended, the greeter wipes what is typed, as a failure's screen
/// wipes it, and its authentication runs on by its own deadline; the
/// compositor shows it again only as it draws after its return.
fn a_half_typed_password_is_wiped_while_suspended_and_the_attempt_runs_on() {
    let compositor = Compositor::start();
    let display = compositor.display();
    {
        let mut rig = Rig::on_display(&display);
        rig.list(&people());
        rig.choose(0);
        rig.peer.expect("Begin", &json!({"account": "alice"}));
        rig.peer.reply(&password());
        rig.until_open();
        until("the greeter's window shown on the compositor", || {
            compositor.found().shown
        });
        // Half a password typed: GTK holds its mask, the buffer the text.
        rig.type_in("hal");
        assert_eq!(rig.typed(), "***");
        let deadline = rig.greeter.deadline();
        assert!(
            deadline.is_some_and(|at| at > Instant::now()),
            "{deadline:?}"
        );
        // What a wait that missed says: the window's states as GTK holds
        // them, and the compositor's side, turn by turn.
        let state = || {
            format!(
                "GTK holds {:?}; the compositor: {}",
                states(&rig.window),
                compositor.timeline()
            )
        };
        // Dark, nobody sees it: told it is suspended after Mutter's delay.
        compositor.ask(Asked::Darken);
        until_telling(
            "the greeter told it is suspended",
            || suspended(&rig.window),
            state,
        );
        // Wiped, as a failure's screen wipes it: GTK's mask and the buffer.
        assert_eq!(rig.typed(), "");
        rig.window
            .prompt()
            .answer_with(|typed| assert_eq!(typed, "", "the buffer wiped"));
        // The attempt itself runs on: the prompt open, nothing called, its
        // deadline where it was.
        assert_eq!(rig.window.page().as_deref(), Some("prompt"));
        assert!(rig.is_open());
        assert!(rig.peer.quiet(), "no call made");
        assert_eq!(rig.greeter.deadline(), deadline);
        // Lit again: told it is not, withheld until it drew, then shown.
        compositor.ask(Asked::Light);
        until_telling(
            "the greeter told it is not suspended",
            || !suspended(&rig.window),
            state,
        );
        until_telling(
            "the greeter's window shown again as it drew",
            || compositor.found().shown_again,
            state,
        );
        assert!(compositor.found().withheld_on_return);
        assert_eq!(rig.typed(), "");
        assert_eq!(rig.greeter.deadline(), deadline);
        assert!(
            deadline.is_some_and(|at| at > Instant::now()),
            "{deadline:?}"
        );
        assert!(rig.peer.quiet(), "no call made");
        // The same attempt answered: what is typed now, alone.
        rig.answer("secret");
        rig.peer.expect("Answer", &json!({"answer": "secret"}));
        assert_eq!(rig.typed(), "", "the answer emptied once sent");
    }
    display.close();
    compositor.end();
}
