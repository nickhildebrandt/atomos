// SPDX-License-Identifier: GPL-3.0-or-later

//! The search provider as the shell asks it (decision 0262): over the
//! private bus, from a connection of the test's own, each method of
//! `de.ts13.atomos.DesktopShell.SearchProvider1` -- a calculation's and a conversion's
//! value from the answers helper, nothing for what has none, nothing
//! within the shell's deadline from a helper that does not answer or is
//! not there, and the expression the result opens in a tab of its own.
//!
//! The helper is this binary, linked under the helper's name: its `main`
//! is the answers helper's -- its channel taken, confined, at work -- as
//! `atomos-calculator-answers`'s, from that crate's library; linked under
//! `silent`, it says it is ready, reads every question and answers none;
//! linked under `starting`, it never says it is ready -- a start that
//! does not end. One engine, two callers: the window's tests hold the
//! engine to its tables, and these hold the provider to what the helper
//! answers.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use atomos_calculator::search_provider::{self, Answers, OBJECT};
use atomos_calculator::settings::{SCHEMA, View};
use atomos_calculator_model::answers::WAIT;
use atomos_calculator_model::answers::answer::Answer;
use atomos_calculator_model::answers::answerer::Failure;
use atomos_confinement::parent::Failure as Helped;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::search::{Service, Shell};
use atomos_desktop_testkit::wait::{drained, until};
use atomos_shell_interface::items;
use atomos_shell_model::provided::Meta;
use atomos_testkit::timeout::Timeout;

use crate::{on, registered, said, window};

/// The name this binary is linked under to be the answers helper.
const HELPER: &str = "atomos-calculator-answers";

/// The name this binary is linked under to be a helper that says it is
/// ready and answers nothing.
const SILENT: &str = "silent";

/// The name this binary is linked under to be a helper that never says it
/// is ready.
const STARTING: &str = "starting";

/// The shell's deadline for a provider's answer (decision 0262 point 6),
/// as the shell's model holds it.
fn deadline() -> Duration {
    Duration::from_millis(u64::from(
        atomos_shell_model::provided::DEADLINE_MILLISECONDS,
    ))
}

/// The tests of the search provider.
pub(crate) fn provider_tests() -> Vec<Test> {
    vec![
        Test::new(
            "the_provider_answers_a_calculation_and_a_conversion_and_nothing_else",
            results,
        ),
        Test::new(
            "a_helper_that_does_not_answer_or_is_not_there_costs_its_query_within_the_deadline",
            unanswered,
        ),
        Test::new(
            "queries_that_waited_behind_a_hung_helper_are_asked_only_within_the_shell_s_deadline",
            queued,
        ),
        Test::new(
            "the_provider_opens_the_expression_in_a_tab_of_its_own",
            opened_by_the_search,
        ),
        Test::new(
            "the_provider_is_served_once_at_the_application_s_path",
            served,
        ),
        Test::new(
            "started_for_a_search_it_draws_no_window_and_ends_after_its_idle_time",
            started_for_a_search,
        ),
    ]
}

/// This process as a helper where it was started under a helper's name:
/// the answers helper, one that answers nothing, or one that never says it
/// is ready; it never returns then.
pub(crate) fn helper_by_name() {
    let named = std::env::current_exe().ok().and_then(|path| {
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
    });
    match named.as_deref() {
        Some(HELPER) => atomos_calculator_answers::main(),
        // Ready, then every question left unread and unanswered, until its
        // parent ends it, as it ends every helper.
        Some(SILENT) => {
            if let Ok(given) = atomos_confinement::helper::given(&[]) {
                let _ = atomos_calculator_answers::ready(&given.channel);
            }
            parked()
        }
        Some(STARTING) => parked(),
        _ => {}
    }
}

/// Nothing read or answered, until its parent ends it, as it ends every
/// helper.
fn parked() -> ! {
    loop {
        std::thread::park();
    }
}

/// This binary linked under `name`, in a folder of this run's own under
/// the target directory. A hard link, never a copy (§5d rule 36).
fn linked(name: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("provider-{}", std::process::id()))
        .join(name);
    if !path.exists() {
        if let Some(folder) = path.parent() {
            std::fs::create_dir_all(folder).unwrap_or_else(|error| panic!("{}", said(&error)));
        }
        let binary = std::env::current_exe().unwrap_or_else(|error| panic!("{}", said(&error)));
        match atomos_testkit::links::hard(binary, &path) {
            Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => {
                panic!("linked: {}", said(&error))
            }
            _ => {}
        }
    }
    path
}

/// A provider of the Calculator's application on a connection of the
/// test's own, its answers from the helper `program`, each waited for
/// `wait` once the helper can answer and shown `shown` after its query
/// came; the connection, its name on the bus, and the registration.
fn served_by(
    program: &Path,
    wait: Duration,
    shown: Duration,
) -> (Shell, String, gio::RegistrationId) {
    let own = Shell::connected().unwrap_or_else(|error| panic!("{}", said(&error)));
    let application = registered();
    let path = program.to_string_lossy().into_owned();
    let registration = search_provider::register(
        own.connection(),
        &application,
        Answers::of(&path, '.', wait, shown),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let name = own.connection().unique_name().map_or_else(
        || panic!("a connection to the bus has a name"),
        |name| name.to_string(),
    );
    (own, name, registration)
}

/// Verifies: R21.6. Technique: partition (a calculation, a conversion, a
/// number written out, an expression of no value, a currency, which the
/// engine has none of). Oracle: specification (the arithmetic; the unit
/// definitions' exact factors: an inch is 2.54 cm; GNOME Calculator's
/// search answering one result, the expression).
///
/// What the helper answers is judged here, not how soon: the front waits
/// for an answer by the category of an answer ([`Timeout::Answer`], §5d
/// rule 35) and takes the shell's deadline for that of a program the test
/// starts ([`Timeout::Start`]), ends that fail the test, as the shell's
/// side waits for each call by its category. The first question starts
/// the helper -- this test binary, GTK's libraries and all, executed under
/// the helper's name and confined --, whose start the front counts in no
/// question's wait: it waits from the helper's word that it is ready
/// (measurement 0554). The front's own bounds are judged where they are
/// the subject: [`unanswered`] and [`queued`].
fn results() {
    let (own, name, registration) = served_by(
        &linked(HELPER),
        Timeout::Answer.duration(),
        Timeout::Start.duration(),
    );
    let shell = Shell::connected().unwrap_or_else(|error| panic!("{}", said(&error)));
    let found = |terms: &[&str]| {
        shell
            .results(&name, OBJECT, terms)
            .unwrap_or_else(|error| panic!("{terms:?}: {}", said(&error)))
    };
    assert_eq!(found(&["2", "+", "3"]), ["2 + 3"]);
    assert_eq!(found(&["1", "inch", "in", "cm"]), ["1 inch in cm"]);
    assert_eq!(found(&["42"]), Vec::<String>::new());
    assert_eq!(found(&["wellbeing"]), Vec::<String>::new());
    assert_eq!(found(&["10", "USD", "in", "EUR"]), Vec::<String>::new());
    // An assignment, which the engine would answer with its value: no
    // result, as upstream's search answers none.
    assert_eq!(found(&["pi", "=", "3"]), Vec::<String>::new());
    assert_eq!(
        shell
            .narrowed(&name, OBJECT, &["2 + 3".to_owned()], &["2", "+", "34"])
            .unwrap_or_else(|error| panic!("{}", said(&error))),
        ["2 + 34"]
    );
    let asked = shell
        .metas(
            &name,
            OBJECT,
            &["1 inch in cm".to_owned(), "wellbeing".to_owned()],
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        items::metas(&asked).unwrap_or_else(|error| panic!("{}", said(&error))),
        [
            Meta {
                id: "1 inch in cm".to_owned(),
                name: "2.54".to_owned(),
                description: Some("1 inch in cm".to_owned()),
                icon: Some(SCHEMA.word().to_owned()),
            },
            Meta {
                id: "wellbeing".to_owned(),
                name: "wellbeing".to_owned(),
                description: None,
                icon: Some(SCHEMA.word().to_owned()),
            },
        ]
    );
    // More answers than the front remembers: the oldest is forgotten, and
    // its description asked of the helper again.
    for summand in 1..=20 {
        let expression = format!("{summand}+1");
        assert_eq!(found(&[expression.as_str()]), [expression.as_str()]);
    }
    let again = shell
        .metas(&name, OBJECT, &["1+1".to_owned()])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let again = items::metas(&again).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        again
            .iter()
            .map(|meta| meta.name.as_str())
            .collect::<Vec<_>>(),
        ["2"]
    );
    assert!(own.connection().unregister_object(registration).is_ok());
}

/// Verifies: R21.6 (a hung provider and an absent one held to the shell's
/// deadline). Technique: state transition (a helper that says it is ready,
/// reads and never answers; one that never says it is ready; one that is
/// not there). Oracle: specification (decision 0262 point 6: a provider
/// past its second shows nothing; M22.154). The provider answers, empty,
/// once its own wait has run out, or once a helper still starting could no
/// longer answer within the shell's second: those bounds are held under
/// the shell's second here, never the wall clock.
fn unanswered() {
    assert!(
        WAIT < search_provider::shown() && search_provider::shown() < deadline(),
        "the provider waits past the shell's deadline"
    );
    for program in [
        linked(SILENT),
        linked(STARTING),
        PathBuf::from("/nonexistent/atomos-calculator-answers"),
    ] {
        let (own, name, registration) = served_by(&program, WAIT, search_provider::shown());
        let shell = Shell::connected().unwrap_or_else(|error| panic!("{}", said(&error)));
        let found = shell
            .results(&name, OBJECT, &["2", "+", "2"])
            .unwrap_or_else(|error| panic!("{}: {}", program.display(), said(&error)));
        assert_eq!(found, Vec::<String>::new(), "{}", program.display());
        assert!(own.connection().unregister_object(registration).is_ok());
    }
}

/// Verifies: R21.6, R22.52. Technique: state transition (nothing running;
/// the program started for a search; its calls; its idle time; started
/// again and a result activated). Oracle: observation (the windows GTK
/// exports on the bus, the program's end and exit code) and specification
/// (decision 0262 point 6: nothing is started for nothing; decision 0239,
/// amended 2026-12-26: a search draws no window, and the app ends its idle
/// time after the last call).
///
/// The program started as the bus starts it once the session starts no
/// app -- its unit's `--gapplication-service` -- on a bus of its own, so
/// that nothing of the app runs before: asked twice as the shell asks,
/// it answers each -- with no result, where no helper is at the image's place, shows no window, and ends by itself, its idle time
/// after the last call, with exit code 0 -- the second call answered
/// because the first did not end it; started again, a result activated, it
/// shows one window. Started as its unit starts it before the session
/// starts no app, without the option, it shows a window for the search
/// alone: the breaker.
fn started_for_a_search() {
    let state = tempfile::tempdir().unwrap_or_else(|error| panic!("{}", said(&error)));
    let started = || {
        Service::started(
            Path::new(env!("CARGO_BIN_EXE_atomos-calculator")),
            SCHEMA.word(),
            |command| {
                command.env("XDG_STATE_HOME", state.path());
            },
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)))
    };
    let windows = |service: &Service| service.windows().map_err(|error| said(&error));
    let service = started();
    let shell = service.shell();
    let found = shell
        .results(SCHEMA.word(), OBJECT, &["2", "+", "2"])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(found, Vec::<String>::new());
    assert_eq!(windows(&service), Ok(Vec::new()));
    let narrowed = shell
        .narrowed(SCHEMA.word(), OBJECT, &[], &["2", "+", "2"])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(narrowed, Vec::<String>::new());
    assert_eq!(windows(&service), Ok(Vec::new()));
    let ended = service
        .ended_within(search_provider::IDLE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(ended.exit, Some(0), "{}", ended.said);
    let service = started();
    service
        .shell()
        .asked(
            SCHEMA.word(),
            OBJECT,
            "ActivateResult",
            &("2+2", vec!["2", "+", "2"], "").to_variant(),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        service.shown().map_err(|error| said(&error)),
        Ok(vec!["1".to_owned()])
    );
    let ended = service
        .quit()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(ended.exit, Some(0), "{}", ended.said);
}

/// What the front made of a query: the helper's answer, why there is
/// none, or none where it was not asked.
type Replied = Option<Result<Answer, Failure>>;

/// Verifies: R21.6 (a hung provider held to the shell's deadline).
/// Technique: state transition (queries of one call, while helpers that
/// say they are ready and never answer hold them in turn). Oracle:
/// specification (decision 0262 point 6; M22.52's "the front answers the
/// section empty within the deadline"): each query asked is given the
/// front's wait from when its helper could answer, and ended there; one is
/// asked only where that wait still ends within what the front shows
/// ([`search_provider::shown`], three waits), so of four that came
/// together at most the first two are asked -- the second's helper starts
/// after the first's wait, and the third's after the second's, past its
/// time to be asked -- and once one is not asked, none after it is. Each
/// cause is read from the answer, never from the wall clock.
fn queued() {
    let answers = Rc::new(Answers::of(
        &linked(SILENT).to_string_lossy(),
        '.',
        WAIT,
        search_provider::shown(),
    ));
    let replies: Rc<RefCell<Vec<(usize, Replied)>>> = Rc::default();
    let expressions = ["1+1", "2+2", "3+3", "4+4"];
    let came = std::time::Instant::now();
    for (index, expression) in expressions.into_iter().enumerate() {
        let (answers, replies) = (answers.clone(), replies.clone());
        glib::MainContext::default().spawn_local(async move {
            let reply = answers.asked(expression, came).await;
            replies.borrow_mut().push((index, reply));
        });
    }
    until("every query answered", || {
        replies.borrow().len() == expressions.len()
    });
    let mut replies = replies.take();
    replies.sort_by_key(|(index, _)| *index);
    let causes: Vec<&str> = replies
        .iter()
        .map(|(_, reply)| match reply {
            // Asked, and given at most the front's wait once its helper
            // could answer.
            Some(Err(Failure::Helper(Helped::Deadline { within, .. }))) if *within <= WAIT => {
                "asked"
            }
            // Not asked: its helper was not ready while an answer's wait
            // could still end within what is shown -- or ready, and the
            // thread kept from a processor past the query's wait before it
            // could ask.
            Some(Err(Failure::Starting | Failure::Late)) => "unasked",
            _ => "neither",
        })
        .collect();
    // At most the first two asked, and every one after them unasked.
    let asked = causes.iter().take_while(|cause| **cause == "asked").count();
    assert!(
        asked <= 2 && causes.iter().skip(asked).all(|cause| *cause == "unasked"),
        "{replies:?}"
    );
    // An assignment is not asked at all.
    assert!(
        glib::MainContext::default()
            .block_on(answers.asked("pi=3", std::time::Instant::now()))
            .is_none()
    );
}

/// Verifies: R21.6, R22.88. Technique: state transition (a result
/// activated, the search launched, each into a tab of its own in the open
/// window, the second with the person's token, which the window takes as
/// its startup ID, the first with none, which sets none).
/// Oracle: specification (`SearchProvider2`'s `ActivateResult` and
/// `LaunchSearch`; research central-search §5: "Open in Calculator hands
/// over the expression"; decision 0262 point 5). The application is not
/// run again: it ran, and quit, in
/// `the_application_runs_with_a_view_and_an_equation_and_quit_ends_it`,
/// and a `GApplication` that has quit never runs again in its process;
/// its actions act still, as the run's command line left them.
fn opened_by_the_search() {
    let application = registered();
    assert!(application.windows().is_empty(), "windows left");
    let window = window(View::Basic);
    let handed = atomos_desktop_kit::presenting::taken_by(&window);
    let own = Shell::connected().unwrap_or_else(|error| panic!("{}", said(&error)));
    let registration = search_provider::register(
        own.connection(),
        &application,
        Answers::of(
            "/nonexistent/atomos-calculator-answers",
            '.',
            WAIT,
            search_provider::shown(),
        ),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let name = own.connection().unique_name().map_or_else(
        || panic!("a connection to the bus has a name"),
        |name| name.to_string(),
    );
    let shell = Shell::connected().unwrap_or_else(|error| panic!("{}", said(&error)));
    let shown = || on(&window).equation().display();
    shell
        .asked(
            &name,
            OBJECT,
            "ActivateResult",
            &("2+3", vec!["2+3"], "").to_variant(),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the expression's tab", || window.sheets().len() == 2);
    assert_eq!(shown(), "2+3");
    assert_eq!(
        *handed.borrow(),
        Vec::<String>::new(),
        "a startup ID set where no token was handed"
    );
    shell
        .asked(
            &name,
            OBJECT,
            "LaunchSearch",
            &(vec!["1", "+", "1"], "the-person-s-act").to_variant(),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the search's tab", || window.sheets().len() == 3);
    assert_eq!(
        *handed.borrow(),
        ["the-person-s-act"],
        "the person's token is not the window's"
    );
    // The oracle is upstream's, GNOME Calculator 51.1 read at its source:
    // `launch_search` joins the terms by spaces (search-provider.vala:52)
    // and starts `--equation "1 + 1"` (:210), which `activate` sets as the
    // text (src/gnome-calculator.vala:140, math-equation.vala:831-833).
    // The insertion regroups the digits (math-equation.vala:1726,
    // `reformat_separators` :304-382), and a space is a separator to it
    // (serializer.vala:191): the one after a digit is deleted, the one
    // after the operator, outside a number, is written back as the
    // separator (:360-371), a space where the locale has none
    // (serializer.vala:54-63).
    assert_eq!(shown(), "1+ 1");
    assert_eq!(application.windows().len(), 1, "a window of their own");
    assert!(own.connection().unregister_object(registration).is_ok());
    application.windows().iter().for_each(gtk::Window::destroy);
    drained();
}

/// Verifies: R21.6. Technique: partition (a second registration, an
/// application on no bus). Oracle: specification (decision 0262 point 1:
/// the application's path; the entry's `Implements=`).
fn served() {
    let application = registered();
    let own = Shell::connected().unwrap_or_else(|error| panic!("{}", said(&error)));
    let first = search_provider::register(own.connection(), &application, Answers::system())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(search_provider::register(own.connection(), &application, Answers::system()).is_err());
    assert!(own.connection().unregister_object(first).is_ok());
    assert_eq!(OBJECT, atomos_activation::object_path(SCHEMA.word()));
    let entry = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/data/de.ts13.atomos.Calculator.desktop.in"
    ))
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(
        entry
            .lines()
            .any(|line| line == "Implements=de.ts13.atomos.DesktopShell.SearchProvider1;"),
        "the entry declares the provider"
    );
    let alone = adw::Application::new(None::<&str>, gio::ApplicationFlags::NON_UNIQUE);
    assert!(search_provider::registered(None, &alone, Answers::system()).is_none());
}
