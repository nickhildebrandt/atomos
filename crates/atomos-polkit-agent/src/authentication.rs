// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/components/polkitAgent.js`; ported to Rust over the model's
//! state machine and polkit's helper socket, the answer cleared from memory.
//!
//! One authentication: a request's dialog and its conversations with the
//! helper, driven by the model's [`Conversation`].
//!
//! A conversation with the helper is opened for the identity chosen, and
//! the dialog is shown when the helper first asks or says something, or
//! the conversation stops -- as GNOME Shell's `_ensureOpen` has it: an
//! authentication the helper grants without a word shows nothing. Each
//! line the helper says, each answer the person gives and each
//! conversation lost is an event of the model's conversation, and its
//! effects are carried out here: on the dialog, and on the helper's
//! connection. A failure after an answer opens a new conversation for the
//! same identity; another identity chosen opens one for it. The dialog
//! ends once, and [`Authentication::outcome`] says how ([`Outcome`]).
//!
//! **An answer is the helper's alone.** It goes from the entry to the
//! helper's socket and nowhere else: it is written to no bus and no
//! journal line. The entry is emptied as the answer is taken, and the
//! agent's own copies are cleared from memory once it is written; the
//! copy GLib hands out of the entry is freed without clearing, which no
//! safe binding can reach. A conversation replaced -- a failure, another
//! identity -- is closed, and what it says after that is not heard.

use std::cell::{Cell, RefCell};
use std::future::Future;
use std::path::PathBuf;
use std::rc::Rc;
use std::task::{Poll, Waker};

use atomos_journal::Priority;
use atomos_journal::message::Message;
use atomos_journal::message::polkit_agent::{
    POLKIT_AGENT_CONVERSATION_ENDED, POLKIT_AGENT_HELPER_UNREACHED,
};
use atomos_polkit_agent_model::accounts::Identity;
use atomos_polkit_agent_model::conversation::{Conversation, Effect, Event, Outcome};
use atomos_polkit_agent_model::request::Request;
use atomos_polkit_agent_model::{helper as protocol, text};
use atomos_secret::Zeroize as _;

use crate::dialog::{Dialog, Handlers};
use crate::helper;
use crate::messages::{line, translated};

/// Where the agent says what happened, each entry an instance of a message
/// of the journal's catalogue (§5d rule 27, decision 0256): the process's
/// journal on a machine ([`atomos_journal::Process`]), a test's own in a
/// test; one, shared by the agent and each of its authentications.
pub type Journal = Rc<RefCell<dyn atomos_journal::Journal>>;

/// One authentication.
#[derive(Clone)]
pub struct Authentication {
    inner: Rc<Inner>,
}

impl std::fmt::Debug for Authentication {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Authentication")
            .field("action", &self.inner.request.action)
            .finish_non_exhaustive()
    }
}

/// The authentication's state.
struct Inner {
    request: Request,
    identities: Vec<Identity>,
    /// The identity authenticated as, by its index.
    chosen: Cell<usize>,
    /// The helper's socket.
    socket: PathBuf,
    dialog: Dialog,
    conversation: RefCell<Conversation>,
    /// The helper's conversation now open.
    helper: RefCell<Option<Rc<helper::Conversation>>>,
    /// The number of the conversation now open: what an earlier one says
    /// is not heard.
    generation: Cell<u64>,
    /// How it ended, once it did.
    outcome: Cell<Option<Outcome>>,
    /// Who waits for the outcome.
    waiting: RefCell<Option<Waker>>,
    journal: Journal,
}

impl Authentication {
    /// Shows the dialog for `request`, to authenticate as one of
    /// `identities` -- `chosen` first -- through the helper at `socket`,
    /// and opens the first conversation; [`Authentication::outcome`] is
    /// how it ends.
    #[must_use]
    pub fn start(
        request: Request,
        identities: Vec<Identity>,
        chosen: usize,
        socket: PathBuf,
        journal: Journal,
    ) -> Self {
        let dialog = Dialog::new(&request.message, &identities, chosen);
        let inner = Rc::new(Inner {
            request,
            identities,
            chosen: Cell::new(chosen),
            socket,
            dialog: dialog.clone(),
            conversation: RefCell::new(Conversation::new()),
            helper: RefCell::new(None),
            generation: Cell::new(0),
            outcome: Cell::new(None),
            waiting: RefCell::new(None),
            journal,
        });
        dialog.connect(Handlers {
            answered: Rc::new(glib::clone!(
                #[weak]
                inner,
                move |typed| inner.answered(typed)
            )),
            chosen: Rc::new(glib::clone!(
                #[weak]
                inner,
                move |index| inner.choose(index)
            )),
            dismissed: Rc::new(glib::clone!(
                #[weak]
                inner,
                move || inner.on(Event::Dismissed)
            )),
        });
        inner.open();
        Self { inner }
    }

    /// The request's cookie.
    #[must_use]
    pub fn cookie(&self) -> &str {
        &self.inner.request.cookie
    }

    /// The dialog.
    #[must_use]
    pub fn dialog(&self) -> Dialog {
        self.inner.dialog.clone()
    }

    /// polkitd withdrew the request: the dialog ends.
    pub fn withdraw(&self) {
        self.inner.on(Event::Withdrawn);
    }

    /// How the authentication ends, once it has.
    pub fn outcome(&self) -> impl Future<Output = Outcome> + 'static {
        let inner = self.inner.clone();
        std::future::poll_fn(move |context| {
            if let Some(outcome) = inner.outcome.get() {
                return Poll::Ready(outcome);
            }
            inner.waiting.replace(Some(context.waker().clone()));
            Poll::Pending
        })
    }
}

impl Inner {
    /// The account of the identity authenticated as: none where the
    /// agent offered none, which the helper is never asked for.
    fn account(&self) -> String {
        self.identities
            .get(self.chosen.get())
            .map_or_else(String::new, |identity| identity.account.clone())
    }

    /// Opens a conversation with the helper for the identity chosen, in
    /// place of any before it.
    fn open(self: &Rc<Self>) {
        self.close();
        let generation = self.generation.get() + 1;
        self.generation.set(generation);
        let weak = Rc::downgrade(self);
        let socket = self.socket.clone();
        let account = self.account();
        let cookie = self.request.cookie.clone();
        glib::MainContext::default().spawn_local(async move {
            let opened = helper::Conversation::open(&socket, &account, &cookie).await;
            // A conversation opened for an authentication over or replaced
            // closes as it is let go.
            let Some(inner) = weak.upgrade().filter(|inner| inner.current(generation)) else {
                return;
            };
            match opened {
                Ok(conversation) => {
                    let conversation = Rc::new(conversation);
                    // A conversation replaced or ended is closed, and its
                    // reading with it: what it would say after is not heard.
                    // Within one reading, the helper's last word -- the only
                    // line that can replace or end it -- is the last heard.
                    conversation.listen(glib::clone!(
                        #[weak]
                        inner,
                        move |said| inner.heard(said)
                    ));
                    inner.helper.replace(Some(conversation));
                }
                Err(error) => {
                    inner.said(
                        Priority::Warning,
                        &POLKIT_AGENT_HELPER_UNREACHED,
                        "the authentication helper could not be asked",
                        &error,
                    );
                    inner.on(Event::Lost);
                }
            }
        });
    }

    /// What the helper said, or how its conversation was lost.
    fn heard(self: &Rc<Self>, said: Result<protocol::Said, helper::Lost>) {
        let event = said.map_or_else(
            |lost| {
                self.said(
                    Priority::Notice,
                    &POLKIT_AGENT_CONVERSATION_ENDED,
                    "the authentication helper's conversation ended",
                    &lost,
                );
                Event::Lost
            },
            Event::Said,
        );
        self.on(event);
    }

    /// Whether `generation` is the conversation now open, of an
    /// authentication not over.
    fn current(&self, generation: u64) -> bool {
        self.generation.get() == generation && !self.conversation.borrow().ended()
    }

    /// Closes the conversation now open, if one is.
    fn close(&self) {
        if let Some(conversation) = self.helper.take() {
            conversation.close();
        }
    }

    /// Says to the journal, as an instance of `message`, what failed for
    /// the request's action, and why.
    #[track_caller]
    fn said(
        &self,
        priority: Priority,
        message: &'static Message,
        what: &str,
        error: &dyn std::error::Error,
    ) {
        self.journal.borrow_mut().say(
            priority,
            message,
            format_args!(
                "{what} ({}): {}",
                self.request.action,
                atomos_error::said(error)
            ),
        );
    }

    /// Carries out what `event` does.
    fn on(self: &Rc<Self>, event: Event) {
        let effects = self.conversation.borrow_mut().on(event);
        for effect in effects {
            self.carry_out(effect);
        }
    }

    /// Carries out one effect.
    fn carry_out(self: &Rc<Self>, effect: Effect) {
        match effect {
            Effect::Prompt { hint, echo } => {
                self.dialog.show();
                self.dialog.show_prompt(&line(&hint), echo);
            }
            Effect::Error(error) => {
                self.dialog.show();
                self.dialog.show_error(&line(&error));
            }
            Effect::Info(info) => {
                self.dialog.show();
                self.dialog.show_info(&info);
            }
            Effect::Wait => self.dialog.show_waiting(),
            Effect::Restart => self.open(),
            Effect::Stop => {
                self.close();
                self.dialog.show();
                self.dialog.show_stopped();
            }
            Effect::End(outcome) => {
                self.close();
                self.dialog.finish();
                self.outcome.set(Some(outcome));
                if let Some(waiting) = self.waiting.take() {
                    waiting.wake();
                }
            }
        }
    }

    /// The person gave `typed` as the answer: written to the helper, where
    /// it asks and the answer is one it reads whole.
    fn answered(self: &Rc<Self>, mut typed: String) {
        let line = protocol::answer(&typed);
        typed.zeroize();
        let conversation = self.helper.borrow().clone();
        let (Some(conversation), true) = (conversation, self.conversation.borrow().asking()) else {
            return;
        };
        let Ok(line) = line else {
            self.dialog.show_error(&translated(text::UNSENDABLE));
            return;
        };
        self.on(Event::Answered);
        let weak = Rc::downgrade(self);
        let generation = self.generation.get();
        glib::MainContext::default().spawn_local(async move {
            let written = conversation.write(line).await;
            if let (Err(error), Some(inner)) = (written, weak.upgrade()) {
                inner.said(
                    Priority::Warning,
                    &POLKIT_AGENT_HELPER_UNREACHED,
                    "the answer could not be given to the authentication helper",
                    &error,
                );
                if inner.current(generation) {
                    inner.on(Event::Lost);
                }
            }
        });
    }

    /// The person chose the identity of index `index`: a conversation is
    /// opened for it, from the start. The list tells only a change, and
    /// tells nothing once the dialog is finished; an index it does not
    /// hold names no account, which the helper is never given
    /// ([`Inner::account`]).
    fn choose(self: &Rc<Self>, index: usize) {
        self.chosen.set(index);
        self.conversation.replace(Conversation::new());
        self.dialog.show_waiting();
        self.open();
    }
}
