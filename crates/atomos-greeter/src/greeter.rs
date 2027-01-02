// SPDX-License-Identifier: GPL-3.0-or-later

//! The greeter: the model's state machine
//! (`atomos_greeter_model::conversation`) driven by what the person does in
//! the window and by what the login daemon says on the connection, its
//! calls made and its screens shown.
//!
//! Every event goes one way: into the model, whose reaction is carried out
//! here -- the call it asks for made on the connection, the screen it gives
//! shown, the time it waits for armed. The model's state is the only state;
//! the window and the connection hold none of their own.
//!
//! **An answer is taken once.** Where the model asks for the answer
//! (`Request::Answer`), the text typed is taken from the entry, written to
//! the connection ([`Login::call_with_secret`]) and let go of at once; the
//! screen that follows, which every such reaction has, empties the entry.
//!
//! **Nothing typed while nobody sees it.** Told its window is suspended --
//! the screen dark, the session away -- the greeter empties the entry, its
//! buffer wiped, as a screen that follows a failure empties it
//! ([`atomos_login_client::prompt::Prompt::empty`]): a half-typed password
//! or account goes. The model is not told: the authentication under way
//! stays where it is, a prompt answered by nobody ends by its own deadline,
//! which runs on while the window is suspended, and an answer awaited ends
//! by its reply or its timeout, its screen emptying the entry again.
//!
//! **What is lost is said.** A reply that is not one the call awaited can
//! be answered with, and a connection lost, are said to the journal with
//! why, as the catalogue's `greeter-connection-lost`, and end the greeter
//! once the person has read "Authentication error" (`Finish::Unavailable`).

use std::cell::{Cell, RefCell};
use std::os::unix::net::UnixStream;
use std::rc::{Rc, Weak};
use std::time::{Duration, Instant};

use atomos_gettext::Message;
use atomos_greeter_model::conversation::{Conversation, Event, Finish, Page, Reaction};
use atomos_greeter_model::reply::{self, Request};
use atomos_login_client::connection::{Heard, Login, removed};
use atomos_login_client::prompt;

use crate::window::{self, Journal, Window};

/// The greeter.
#[derive(Clone)]
pub struct Greeter {
    inner: Rc<Inner>,
}

impl std::fmt::Debug for Greeter {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Greeter").finish_non_exhaustive()
    }
}

struct Inner {
    model: RefCell<Conversation>,
    login: Login,
    window: Window,
    journal: Journal,
    timer: RefCell<Option<glib::SourceId>>,
    finished: Box<dyn Fn(Finish)>,
    told: Cell<bool>,
}

/// A handler that gives `event` to the greeter, where it still is.
fn giving(weak: &Weak<Inner>, event: Event) -> Rc<dyn Fn()> {
    let weak = weak.clone();
    Rc::new(move || {
        weak.upgrade().inspect(|inner| inner.on(event.clone()));
    })
}

impl Greeter {
    /// The greeter of `window`, speaking to the daemon on `stream`, each
    /// reply awaited `within` at most; what goes wrong said to `journal`,
    /// and its end to `finished`, once.
    #[must_use]
    pub fn new(
        window: &Window,
        stream: UnixStream,
        within: Duration,
        journal: Journal,
        finished: impl Fn(Finish) + 'static,
    ) -> Self {
        let inner = Rc::new_cyclic(|weak: &Weak<Inner>| {
            let hearing = weak.clone();
            Inner {
                model: RefCell::new(Conversation::new()),
                login: Login::new(stream, within, move |heard| {
                    hearing.upgrade().inspect(|inner| inner.heard(heard));
                }),
                window: window.clone(),
                journal,
                timer: RefCell::new(None),
                finished: Box::new(finished),
                told: Cell::new(false),
            }
        });
        let weak = Rc::downgrade(&inner);
        let choosing = weak.clone();
        let wiping = weak.clone();
        let refusing = weak.clone();
        window.connect(window::Handlers {
            chose: Rc::new(move |index| {
                choosing
                    .upgrade()
                    .inspect(|inner| inner.on(Event::Chose(index)));
            }),
            not_listed: giving(&weak, Event::NotListed),
            suspended: Rc::new(move || {
                wiping
                    .upgrade()
                    .inspect(|inner| inner.window.prompt().empty());
            }),
            power_refused: Rc::new(move |message| {
                refusing
                    .upgrade()
                    .inspect(|inner| inner.on(Event::PowerRefused(message)));
            }),
        });
        let answering = weak.clone();
        window.prompt().connect(prompt::Handlers {
            answered: Rc::new(move || {
                answering.upgrade().inspect(Inner::answered);
            }),
            back: giving(&weak, Event::Back),
        });
        Self { inner }
    }

    /// The greeter that says `message`, where there is one, on its list of
    /// people each time the list is shown ([`Conversation::telling`]):
    /// told before it starts.
    pub fn tell(&self, message: Option<Message>) {
        let mut model = self.inner.model.borrow_mut();
        *model = std::mem::take(&mut *model).telling(message);
    }

    /// The greeter started: the people asked for.
    pub fn start(&self) {
        let reaction = self.inner.model.borrow_mut().start(Instant::now());
        self.inner.carried(reaction);
    }

    /// When the greeter next acts by itself, as its timer is armed: the
    /// model's deadline -- a prompt no longer waited on, a message read, a
    /// second of a wait counted down -- on the monotonic clock, which runs
    /// on whether or not the window is suspended.
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        self.inner.model.borrow().deadline(Instant::now())
    }
}

impl Drop for Inner {
    /// The time waited for let go of with the greeter.
    fn drop(&mut self) {
        removed(&self.timer);
    }
}

impl Inner {
    /// What `event` does, carried out.
    fn on(self: &Rc<Self>, event: Event) {
        let reaction = self.model.borrow_mut().on(event, Instant::now());
        self.carried(reaction);
    }

    /// The person confirmed what is typed: an account named, or an answer.
    fn answered(self: &Rc<Self>) {
        let naming = self.model.borrow().naming();
        let event = if naming {
            let mut named = String::new();
            self.window
                .prompt()
                .answer_with(|typed| typed.clone_into(&mut named));
            Event::Named(named)
        } else {
            Event::Answered
        };
        self.on(event);
    }

    /// What the connection heard, given to the model as a reply read for
    /// the call awaited, or as the connection lost.
    fn heard(self: &Rc<Self>, heard: Heard) {
        let refused = |why: &str| {
            crate::journal::connection_lost(&mut *self.journal.borrow_mut(), why);
            Event::Lost
        };
        // A reply read, which the model may still take for the daemon's
        // fault: what it was, said if it does.
        let mut read = None;
        let event = match heard {
            Heard::Reply(answer) => {
                let awaited = self.model.borrow().awaited();
                let what = answer.error.clone();
                match awaited.map(|asked| {
                    (
                        asked,
                        reply::read(asked, answer.error.as_deref(), answer.parameters),
                    )
                }) {
                    Some((asked, Ok(reply))) => {
                        read = Some(format!(
                            "the login daemon answered {} with {}, which ends the connection",
                            asked.member(),
                            what.as_deref()
                                .unwrap_or("a reply no such call is answered with")
                        ));
                        Event::Replied(reply)
                    }
                    Some((_, Err(unreadable))) => refused(&format!(
                        "the login daemon's reply is refused: {}",
                        atomos_desktop_kit::journal::said(&unreadable)
                    )),
                    None => refused("the login daemon replied where no call was made"),
                }
            }
            Heard::Lost(error) => refused(&atomos_desktop_kit::journal::said(&error)),
        };
        let was = self.model.borrow().unavailable();
        self.on(event);
        let now = self.model.borrow().unavailable();
        if let Some(read) = read.filter(|_| now && !was) {
            crate::journal::connection_lost(&mut *self.journal.borrow_mut(), read);
        }
    }

    /// `reaction` carried out: its call made, its screen shown, the time it
    /// waits for armed, and the greeter's end told once.
    fn carried(self: &Rc<Self>, reaction: Reaction) {
        if let Some(request) = reaction.request {
            self.call(&request);
        }
        if let Some(screen) = reaction.screen {
            if screen.page == Page::People && self.window.people_list().row_at_index(0).is_none() {
                // Taken out of the model first: GTK runs no code of the
                // greeter's while the model is held.
                let people = self.model.borrow().people().to_vec();
                self.window.set_people(&people);
            }
            self.window.show(&screen);
        }
        self.armed();
        let finished = self.model.borrow().finished();
        if let Some(finish) = finished.filter(|_| !self.told.replace(true)) {
            (self.finished)(finish);
        }
    }

    /// `request` made on the connection: an answer taken from the entry,
    /// and let go of once written.
    fn call(&self, request: &Request) {
        if *request == Request::Answer {
            self.window.prompt().answer_with(|typed| {
                self.login
                    .call_with_secret(&request.method(), "answer", typed);
            });
        } else {
            self.login.call(&request.method(), request.parameters());
        }
    }

    /// The model's next deadline armed, any earlier one let go.
    fn armed(self: &Rc<Self>) {
        removed(&self.timer);
        let now = Instant::now();
        let deadline = self.model.borrow().deadline(now);
        let weak = Rc::downgrade(self);
        self.timer.replace(deadline.map(|at| {
            glib::timeout_add_local_once(at.saturating_duration_since(now), move || {
                weak.upgrade().inspect(|inner| {
                    inner.timer.take();
                    inner.on(Event::Elapsed);
                });
            })
        }));
    }
}
