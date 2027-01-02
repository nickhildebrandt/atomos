// SPDX-License-Identifier: GPL-3.0-or-later

//! The search provider: `org.gnome.Shell.SearchProvider2`, which the
//! shell's search asks for a calculation or a conversion of units typed
//! into it (decision 0262; research central-search §4.2 and §5; GNOME
//! Calculator 51's `search-provider/search-provider.vala`), declared by
//! the desktop entry's `Implements=` and served at the application's own
//! path.
//!
//! This is the provider's front: it holds the D-Bus object and evaluates
//! nothing itself. Every question goes to the answers helper
//! (`atomos-calculator-answers`), confined, which the front starts at the
//! first question and keeps running while questions come
//! ([`atomos_calculator_model::answers::answerer`]): the query is any
//! process's text, and the engine that reads it runs where a misread
//! reaches nothing (decision 0139). The front waits
//! [`atomos_calculator_model::answers::WAIT`] for an answer from the
//! moment the helper can answer it -- the moment the call came, or, where
//! the helper was still starting then, the helper's word that it is ready
//! -- and answers every call within [`shown`], the shell's second less
//! that wait, which it leaves the call's way to it and back (decision 0262
//! point 6): a query that waited behind another is given what is left of
//! its wait, and one whose wait ran out before it was asked is answered
//! with no result, unasked. The helper's start is never taken for a slow
//! answer: on a loaded machine it is mostly a wait for a processor
//! (measurement 0554), and a query that came while it started is asked
//! once it is ready, as long as its answer's wait still ends within
//! [`shown`]; else the query is answered with no result, unasked, and the
//! helper starts on for the next. A ready helper that does not answer in
//! time, one that ended, or one whose answer does not read is ended, the
//! query answered with no result, and the next query starts another. The
//! questions of one call -- a description asked for each of several
//! results -- are bounded by that call's time together.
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

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use adw::prelude::*;
use atomos_calculator_model::answers::WAIT;
use atomos_calculator_model::answers::answer::Answer;
use atomos_calculator_model::answers::answerer::{Answerer, Bounds, Failure};
use atomos_calculator_model::answers::question::Question;
use atomos_desktop_kit::carried;
use atomos_journal::Priority;
use atomos_journal::message::calculator::{
    CALCULATOR_SEARCH_NOT_ANSWERED, CALCULATOR_SEARCH_NOT_ASKABLE,
};
use atomos_shell_interface::search::{
    self, Activate, Answer as Answered, Call, Initial, Launch, Owed, Subsearch,
};
use atomos_shell_model::provided::Meta;

use crate::settings::SCHEMA;

/// The provider's object: the application's own path, where its
/// `org.freedesktop.Application` is (decision 0262 point 1).
pub const OBJECT: &str = "/de/ts13/atomos/Calculator";

/// The application's action that opens an expression in a tab of its own.
pub const SHOW_EQUATION: &str = "show-equation";

/// How long after a call came an answer to it is still shown
/// ([`atomos_calculator_model::answers::shown`]) under the shell's deadline
/// for a provider's answer
/// (`atomos_shell_model::provided::DEADLINE_MILLISECONDS`, decision 0262
/// point 6): the quarter of the second the front kept for the call's way
/// and its answer's before it counted from the helper's readiness.
#[must_use]
pub fn shown() -> Duration {
    atomos_calculator_model::answers::shown(Duration::from_millis(u64::from(
        atomos_shell_model::provided::DEADLINE_MILLISECONDS,
    )))
}

/// How long an instance the bus started as a service runs after the last
/// call: upstream's search provider's ten seconds, which each answer
/// renews (GNOME Calculator 51.1's `search-provider/search-provider.vala`,
/// lines 98 and 269); here each call renews them.
pub const IDLE: Duration = Duration::from_secs(10);

/// What the journal says where the thread that asks the helper could not
/// be started.
const UNASKED: &str = "the search's calculations cannot be asked";

/// The answers the front remembers, the newest last: those a search's
/// descriptions are asked for after its results.
const REMEMBERED: usize = 16;

/// A question for the asking thread, the time it came, and where its
/// answer goes.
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
}

impl Answers {
    /// The image's helper, `/usr/libexec/atomos/atomos-calculator-answers`,
    /// the locale's radix, the Calculator's [`WAIT`] and the front's
    /// [`shown`].
    #[must_use]
    pub fn system() -> Self {
        Self::of(
            atomos_programs::CALCULATOR_ANSWERS.path,
            atomos_desktop_kit::numbers::radix(),
            WAIT,
            shown(),
        )
    }

    /// The helper `program`, answers written with `radix`, each waited for
    /// `wait` once the helper can answer, and shown `shown` after its
    /// question came ([`Bounds`]).
    #[must_use]
    pub fn of(program: &str, radix: char, wait: Duration, shown: Duration) -> Self {
        let (asking, questions) = mpsc::channel::<Asked>();
        let mut answerer = Answerer::new(program);
        let started = std::thread::Builder::new()
            .name("search answers".to_owned())
            .spawn(move || served(&mut answerer, &questions, wait, shown));
        let asking = started.is_ok().then_some(asking);
        atomos_desktop_kit::journal::failed_if(
            &started,
            Priority::Error,
            &CALCULATOR_SEARCH_NOT_ASKABLE,
            UNASKED,
        );
        Self {
            asking,
            remembered: Arc::default(),
            radix,
        }
    }

    /// The value of `expression`, remembered or from the helper within the
    /// bounds of a call that came at `came`; none where it has none, where
    /// it is not asked, or where the helper did not answer, which the
    /// journal says.
    async fn value(&self, expression: String, came: Instant) -> Option<String> {
        if let Some(value) = self.remembered(&expression) {
            return Some(value);
        }
        match self.asked(&expression, came).await? {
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
                        atomos_desktop_kit::journal::said(&failure)
                    ),
                );
                None
            }
        }
    }

    /// The helper's answer to `expression`, or why there is none, waited
    /// for off the main thread within the bounds of a call that came at
    /// `came` ([`Bounds`]); none where it is not asked: an expression that
    /// is no question, one with
    /// `=`, as upstream's (GNOME Calculator 51.1's
    /// `search-provider/search-provider.vala`, lines 120-122), or where no
    /// thread asks.
    pub async fn asked(&self, expression: &str, came: Instant) -> Option<Result<Answer, Failure>> {
        if expression.contains('=') {
            return None;
        }
        let question = Question::new(expression, self.radix).ok()?;
        let (replying, reply) = mpsc::channel();
        let asking = self.asking.as_ref()?;
        asking.send((question, came, replying)).ok()?;
        // The asking thread answers every question within its bounds, those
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
) -> Option<carried::Served> {
    register(connection?, application, answers)
        .inspect_err(|error| {
            atomos_journal::desktop::search_provider_not_served(
                &mut atomos_journal::Process,
                format_args!(
                    "the search provider could not be served: {}",
                    atomos_desktop_kit::journal::said(error)
                ),
            );
        })
        .ok()
}

/// Serves the search provider at [`OBJECT`] on `connection`: each call
/// read by the interface's one description and answered in its own time,
/// off the call ([`search::Provider`]), by atomos-dbus's messages GDBus
/// carries ([`carried`]).
///
/// # Errors
///
/// [`carried::Error`], where the object is served already.
pub fn register(
    connection: &gio::DBusConnection,
    application: &adw::Application,
    answers: Answers,
) -> Result<carried::Served, carried::Error> {
    let (application, sending) = (application.clone(), connection.clone());
    let provider = search::Provider::new(move |call, owed: Owed| {
        let (application, answers, sending) =
            (application.clone(), answers.clone(), sending.clone());
        glib::spawn_future_local(async move {
            let _held = application.hold();
            let answer = answered(&application, &answers, call).await;
            // Nothing is sent where no answer is owed (the call expected none).
            let owed = owed.answered(Ok(answer)).ok().flatten();
            let _ = owed.map(|message| carried::send(&sending, &message));
        });
    });
    carried::serve(
        connection,
        OBJECT,
        Rc::new(search::object()?),
        Rc::new(RefCell::new(provider)),
    )
}

/// The answer to `call`, each of its questions within the bounds of the
/// call, which came now.
async fn answered(application: &adw::Application, answers: &Answers, call: Call) -> Answered {
    let came = Instant::now();
    match call {
        Call::Initial(Initial { terms }) | Call::Subsearch(Subsearch { terms, .. }) => {
            let expression = terms.join(" ");
            Answered::Results(
                answers
                    .value(expression.clone(), came)
                    .await
                    .map(|_| expression)
                    .into_iter()
                    .collect(),
            )
        }
        Call::Metas(search::Metas { identifiers }) => {
            let mut metas = Vec::with_capacity(identifiers.len());
            for expression in identifiers {
                let value = answers.value(expression.clone(), came).await;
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
/// comes, within its bounds -- its answer waited for `wait` once the
/// helper can answer, and shown `shown` after it came ([`Bounds`]) --, and
/// the helper ended once it has been kept unasked for its idle time
/// (`answerer::IDLE`) -- the wait for the next question bounded by that
/// time, never a poll -- until the last sender of questions is gone.
fn served(
    answerer: &mut Answerer,
    questions: &mpsc::Receiver<Asked>,
    wait: Duration,
    shown: Duration,
) {
    loop {
        let next = match answerer.idle_until() {
            Some(until) => questions.recv_timeout(until.saturating_duration_since(Instant::now())),
            None => questions
                .recv()
                .map_err(|_| mpsc::RecvTimeoutError::Disconnected),
        };
        match next {
            Ok((question, came, reply)) => {
                let bounds = Bounds {
                    came,
                    answer_within: wait,
                    shown_within: shown,
                };
                let _ = reply.send(answerer.ask(&question, &bounds));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => answerer.rest(),
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        }
    }
}
