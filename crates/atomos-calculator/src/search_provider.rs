// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `search-provider/search-provider.vala`; ported to Rust, its front
//! alone, every question asked of a confined helper kept running.
//!
//! The search provider: `org.gnome.Shell.SearchProvider2`, which the
//! shell's search asks for a calculation or a conversion of units typed
//! into it (decision 0262; research central-search §4.2 and §5; GNOME
//! Calculator's `search-provider/search-provider.vala`), declared by
//! the desktop entry's `Implements=` and served at the application's own
//! path.
//!
//! This is the provider's front: it holds the D-Bus object and evaluates
//! nothing itself. Every question goes to the answers helper
//! (`atomos-calculator-answers`), confined, which the front starts at the
//! first question and keeps running while questions come
//! ([`atomos_calculator_model::answers::answerer`]): the query is any
//! process's text, and the engine that reads it runs where a misread
//! reaches nothing (decision 0139). The front waits [`WAIT`] for an
//! answer from the moment the query came, well inside the shell's second
//! (decision 0262 point 6): a query that waited behind another is given
//! what is left of its wait, and one whose wait ran out before it was
//! asked is answered with no result, unasked. A helper that does not
//! answer in time, that ended, or whose answer does not read is ended,
//! the query answered with no result, and the next query starts another.
//! An expression with `=` is answered with no result, unasked, as
//! upstream's: an assignment is no calculation the search shows.
//!
//! A query is one expression, its terms joined by spaces, as upstream's;
//! its one result is the expression itself, described by its value and
//! the expression. Activating it -- "Open in Calculator" -- and launching
//! the search from the shell are the application's own action
//! `show-equation`, the expression in a tab of its own (decision 0262
//! point 5).
//!
//! The helper is started, and asked, by a thread of the front's own that
//! lives as long as the front: the helper is tied to the end of the thread
//! that started it (decision 0139: `SIGKILL` as that thread ends), and a
//! thread of GIO's worker pool, which ends when it has been idle a while,
//! would take a warm helper with it.
//!
//! The application holds itself while it answers a call, so that an
//! instance the bus started for the call does not end in the middle of
//! one; started by the bus as a `GApplication` service, it draws no window
//! until a result is activated, and ends [`IDLE`] after the last call
//! (`program::ends_idle_as_a_service`), as upstream's search
//! provider ends.

use std::collections::VecDeque;
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use adw::prelude::*;
use atomos_calculator_model::answers::answer::Answer;
use atomos_calculator_model::answers::answerer::{Answerer, Failure};
use atomos_calculator_model::answers::question::Question;
use atomos_journal::Priority;
use atomos_journal::message::calculator::{
    CALCULATOR_SEARCH_NOT_ANSWERED, CALCULATOR_SEARCH_NOT_ASKABLE,
};
use atomos_journal::message::desktop::APP_SEARCH_PROVIDER_NOT_SERVED;
use atomos_shell_interface::search::{
    self, Activate, Answer as Answered, Call, Initial, Launch, Subsearch,
};
use atomos_shell_model::provided::Meta;

use crate::settings::SCHEMA;

/// The provider's object: the application's own path, where its
/// `org.freedesktop.Application` is (decision 0262 point 1).
pub const OBJECT: &str = "/de/ts13/atomos/Calculator";

/// The application's action that opens an expression in a tab of its own.
pub const SHOW_EQUATION: &str = "show-equation";

/// How long the front waits for the helper's answer: a quarter of the
/// shell's second (decision 0262 point 6), so that a helper that does not
/// answer is ended, and the section said empty, well before the shell
/// gives up on the provider. The helper's own budget is
/// [`atomos_calculator_model::answers::BUDGET`].
pub const WAIT: Duration = Duration::from_millis(250);

/// How long an instance the bus started as a service runs after the last
/// call: upstream's search provider's ten seconds, which each answer
/// renews (GNOME Calculator's `search-provider/search-provider.vala`,
/// lines 98 and 269); here each call renews them.
pub const IDLE: Duration = Duration::from_secs(10);

/// What the journal says where the thread that asks the helper could not
/// be started.
const UNASKED: &str = "the search's calculations cannot be asked";

/// The answers the front remembers, the newest last: those a search's
/// descriptions are asked for after its results.
const REMEMBERED: usize = 16;

/// A question for the asking thread, its deadline -- the time it came and
/// the front's wait -- and where its answer goes.
type Asked = (Question, Instant, mpsc::Sender<Result<Answer, Failure>>);

/// The front's answerer, and the answers it remembers.
#[derive(Debug, Clone)]
pub struct Answers {
    /// The thread that holds the helper's side and asks it each question,
    /// one at a time; none where it could not be started, which the
    /// journal says. It ends, and ends the helper, as the last of these
    /// goes.
    asking: Option<mpsc::Sender<Asked>>,
    /// The answers remembered: each expression and its value.
    remembered: Arc<Mutex<VecDeque<(String, String)>>>,
    /// The radix answers are written with.
    radix: char,
    /// How long a question is waited for from the time it came.
    wait: Duration,
}

impl Answers {
    /// The image's helper, `/usr/libexec/atomos/atomos-calculator-answers`,
    /// the locale's radix and the front's [`WAIT`].
    #[must_use]
    pub fn system() -> Self {
        Self::of(
            atomos_programs::CALCULATOR_ANSWERS.path,
            atomos_desktop_kit::numbers::radix(),
            WAIT,
        )
    }

    /// The helper `program`, answers written with `radix`, each waited for
    /// `wait` at most.
    #[must_use]
    pub fn of(program: &str, radix: char, wait: Duration) -> Self {
        let (asking, questions) = mpsc::channel::<Asked>();
        let mut answerer = Answerer::new(program);
        let started = std::thread::Builder::new()
            .name("search answers".to_owned())
            .spawn(move || served(&mut answerer, &questions));
        let asking = started.is_ok().then_some(asking);
        atomos_journal::failed_if(
            &started,
            Priority::Error,
            &CALCULATOR_SEARCH_NOT_ASKABLE,
            UNASKED,
        );
        Self {
            asking,
            remembered: Arc::default(),
            radix,
            wait,
        }
    }

    /// The value of `expression`, remembered or from the helper; none where
    /// it has none, where it is not asked, or where the helper did not
    /// answer, which the journal says.
    async fn value(&self, expression: String) -> Option<String> {
        if let Some(value) = self.remembered(&expression) {
            return Some(value);
        }
        match self.asked(&expression).await? {
            Ok(Answer::Value(value)) => {
                self.remember(expression, value.clone());
                Some(value)
            }
            Ok(Answer::Echo | Answer::None(_)) => None,
            Err(failure) => {
                atomos_journal::say(
                    Priority::Info,
                    &CALCULATOR_SEARCH_NOT_ANSWERED,
                    format_args!(
                        "a search's calculation was not answered: {}",
                        atomos_error::said(&failure)
                    ),
                );
                None
            }
        }
    }

    /// The helper's answer to `expression`, or why there is none, waited
    /// for off the main thread, the front's wait from now at most; none
    /// where it is not asked: an expression that is no question, one with
    /// `=`, as upstream's (GNOME Calculator's
    /// `search-provider/search-provider.vala`, lines 120-122), or where no
    /// thread asks.
    pub async fn asked(&self, expression: &str) -> Option<Result<Answer, Failure>> {
        if expression.contains('=') {
            return None;
        }
        let question = Question::new(expression, self.radix).ok()?;
        let deadline = Instant::now().checked_add(self.wait)?;
        let (replying, reply) = mpsc::channel();
        let asking = self.asking.as_ref()?;
        asking.send((question, deadline, replying)).ok()?;
        // The asking thread answers every question by its deadline, those
        // before it in turn first: the reply is waited for off the main
        // thread.
        gio::spawn_blocking(move || reply.recv()).await.ok()?.ok()
    }

    /// The value remembered for `expression`.
    fn remembered(&self, expression: &str) -> Option<String> {
        self.remembered
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|(remembered, _)| remembered == expression)
            .map(|(_, value)| value.clone())
    }

    /// `value` remembered for `expression`, the oldest forgotten past
    /// [`REMEMBERED`].
    fn remember(&self, expression: String, value: String) {
        let mut remembered = self
            .remembered
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        remembered.retain(|(kept, _)| *kept != expression);
        remembered.push_back((expression, value));
        while remembered.len() > REMEMBERED {
            remembered.pop_front();
        }
    }
}

/// Serves the search provider on `connection`, `application`'s, its
/// answers from `answers`; none where the application is on no bus, as a
/// test's may be, and none where it could not be served, which the
/// journal says.
#[must_use]
pub fn registered(
    connection: Option<&gio::DBusConnection>,
    application: &adw::Application,
    answers: Answers,
) -> Option<gio::RegistrationId> {
    register(connection?, application, answers)
        .inspect_err(|error| {
            atomos_journal::say(
                Priority::Error,
                &APP_SEARCH_PROVIDER_NOT_SERVED,
                format_args!(
                    "the search provider could not be served: {}",
                    atomos_error::said(error)
                ),
            );
        })
        .ok()
}

/// Serves the search provider at [`OBJECT`] on `connection`.
///
/// # Errors
///
/// GIO's, where the object is served already.
pub fn register(
    connection: &gio::DBusConnection,
    application: &adw::Application,
    answers: Answers,
) -> Result<gio::RegistrationId, glib::Error> {
    let application = application.clone();
    search::register(connection, OBJECT, move |call| {
        let (application, answers) = (application.clone(), answers.clone());
        async move {
            let _held = application.hold();
            Ok(answered(&application, &answers, call).await)
        }
    })
}

/// The answer to `call`.
async fn answered(application: &adw::Application, answers: &Answers, call: Call) -> Answered {
    match call {
        Call::Initial(Initial { terms }) | Call::Subsearch(Subsearch { terms, .. }) => {
            let expression = terms.join(" ");
            Answered::Results(
                answers
                    .value(expression.clone())
                    .await
                    .map(|_| expression)
                    .into_iter()
                    .collect(),
            )
        }
        Call::Metas(search::Metas { identifiers }) => {
            let mut metas = Vec::with_capacity(identifiers.len());
            for expression in identifiers {
                let value = answers.value(expression.clone()).await;
                metas.push(meta(expression, value));
            }
            Answered::Metas(metas)
        }
        Call::Activate(Activate { identifier, .. }) => {
            application.activate_action(SHOW_EQUATION, Some(&identifier.to_variant()));
            Answered::Done
        }
        Call::Launch(Launch { terms, .. }) => {
            application.activate_action(SHOW_EQUATION, Some(&terms.join(" ").to_variant()));
            Answered::Done
        }
    }
}

/// The description of the result `expression`: its value, where it has
/// one, and the expression, with the Calculator's icon. The shell takes a
/// description for every identifier it asks for or none at all, so an
/// expression without a value is named by itself.
#[must_use]
pub fn meta(expression: String, value: Option<String>) -> Meta {
    match value {
        Some(value) => Meta {
            name: value,
            description: Some(expression.clone()),
            icon: Some(SCHEMA.word().to_owned()),
            id: expression,
        },
        None => Meta {
            name: expression.clone(),
            id: expression,
            description: None,
            icon: Some(SCHEMA.word().to_owned()),
        },
    }
}

/// The asking thread's work: each question asked of `answerer` as it
/// comes, by its deadline, and the helper ended once it has been kept
/// unasked for its idle time (`answerer::IDLE`) -- the wait for the next
/// question bounded by that time, never a poll -- until the last sender of
/// questions is gone.
fn served(answerer: &mut Answerer, questions: &mpsc::Receiver<Asked>) {
    loop {
        let next = match answerer.idle_until() {
            Some(until) => questions.recv_timeout(until.saturating_duration_since(Instant::now())),
            None => questions
                .recv()
                .map_err(|_| mpsc::RecvTimeoutError::Disconnected),
        };
        match next {
            Ok((question, deadline, reply)) => {
                let _ = reply.send(answerer.ask_by(&question, deadline));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => answerer.rest(),
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        }
    }
}
