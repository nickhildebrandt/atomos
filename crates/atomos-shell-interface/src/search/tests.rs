// SPDX-License-Identifier: GPL-3.0-or-later

//! The search provider interface's tests: each call read and made, each
//! answer written and read back, and a provider answering in its own time
//! -- a module of its own, beside the interface it holds.

use std::cell::RefCell;
use std::rc::Rc;

use atomos_dbus::description::{Access, Method, Property};
use atomos_dbus::message::{Flags, Kind, Message};
use atomos_dbus::served::{Failure, Implementation as _, Outcome};
use atomos_dbus::value::{Array, Value};
use atomos_shell_model::provided::{Meta, RESULT_ID_BYTES, RESULTS, SEARCH};

use super::{
    Activate, Answer, Call, DESCRIPTION, Initial, Launch, Metas, Mistyped, NAME, Owed, Provider,
    Subsearch, described, object,
};

/// Every call, with arguments.
fn calls() -> Vec<Call> {
    let terms = vec!["two".to_owned(), "terms".to_owned()];
    vec![
        Call::Initial(Initial {
            terms: terms.clone(),
        }),
        Call::Subsearch(Subsearch {
            previous: vec!["a".to_owned()],
            terms: terms.clone(),
        }),
        Call::Metas(Metas {
            identifiers: vec!["a".to_owned()],
        }),
        Call::Activate(Activate {
            identifier: "a".to_owned(),
            terms: terms.clone(),
            timestamp: 7,
        }),
        Call::Launch(Launch {
            terms,
            timestamp: 9,
        }),
    ]
}

/// The described method `name`.
fn method(name: &str) -> &'static Method {
    DESCRIPTION
        .method(name)
        .unwrap_or_else(|| panic!("{name} is described"))
}

/// `call`'s message as a provider receives it: written with a serial and
/// read back, from a sender.
fn received(call: &Call, flags: Flags) -> Message {
    let message = call
        .message("org.example.Provider", "/org/example/Provider")
        .and_then(|message| message.with_sender(":1.7"))
        .map_or_else(
            |error| panic!("{}", atomos_error::said(&error)),
            |message| message.with_flags(flags),
        );
    let bytes = message
        .encode(std::num::NonZeroU32::MIN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    Message::read(&bytes).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Verifies: R21.6. Technique: partition (each method, a wrong signature,
/// a method of another interface). Oracle: specification (GNOME Shell's
/// `org.gnome.Shell.SearchProvider2.xml`) and relation (a call's message
/// reads back whole).
#[test]
fn every_method_is_read_to_its_arguments_and_nothing_else_reads() {
    let calls = calls();
    assert_eq!(DESCRIPTION.methods().len(), calls.len());
    for call in calls {
        let described = method(call.method());
        let message = received(&call, Flags::empty());
        assert_eq!(message.signature().to_string(), described.input_signature());
        assert_eq!(
            message.interface().map(ToString::to_string).as_deref(),
            Some(SEARCH)
        );
        assert_eq!(
            Call::read(described, message.body().unwrap_or_default()),
            Ok(call)
        );
        assert_eq!(
            Call::read(described, &[Value::from("a"), Value::Int32(1)]),
            Err(Mistyped {
                method: described.name()
            })
        );
    }
    let activate = method("ActivateResult");
    assert!(
        Call::read(
            activate,
            &[Value::from("a"), Value::from("b"), Value::Uint32(1)]
        )
        .is_err(),
        "terms no as"
    );
    assert_eq!(
        Call::read(&Method::new("GetItems", &[], &[]), &[]),
        Err(Mistyped { method: "GetItems" })
    );
    assert_eq!(
        Mistyped { method: "GetItems" }.to_string(),
        "GetItems is no method of org.gnome.Shell.SearchProvider2, or takes other arguments"
    );
    assert!(
        Call::Initial(Initial { terms: Vec::new() })
            .message("no name!", "/a")
            .is_err()
    );
}

/// Verifies: R21.6. Technique: partition (each answer's kind). Oracle:
/// specification (the methods' out arguments) and relation (the shell's
/// reader reads back what was written).
#[test]
fn each_answer_has_its_method_s_type_and_the_shell_reads_the_metas_back() {
    let results = Answer::Results(vec!["a".to_owned()]).values();
    assert_eq!(results[0].type_of().to_string(), "as");
    assert_eq!(Answer::results(&results), Some(vec!["a".to_owned()]));
    assert_eq!(Answer::results(&[]), None);
    assert_eq!(Answer::results(&[Value::from("a")]), None);
    assert_eq!(
        Answer::results(&[Value::from(Array::of_int64s(vec![1]))]),
        None,
        "an array of another type than as"
    );
    // Read to the shell's bound: no empty or overlong identifier, the
    // first RESULTS of the rest.
    let mut long = vec![String::new(), "x".repeat(RESULT_ID_BYTES + 1)];
    long.extend((0..RESULTS + 3).map(|index| format!("r{index}")));
    let kept = Answer::results(&[Value::from(Array::of_strings(long))]).unwrap_or_default();
    assert_eq!(kept.len(), RESULTS);
    assert_eq!(kept.first().map(String::as_str), Some("r0"));
    assert_eq!(kept.last().map(String::as_str), Some("r63"));
    assert_eq!(Answer::Done.values(), Vec::<Value>::new());
    let metas = vec![
        Meta {
            id: "full".to_owned(),
            name: "Full".to_owned(),
            description: Some("a line more".to_owned()),
            icon: Some("weather-clear".to_owned()),
        },
        Meta {
            id: "bare".to_owned(),
            name: "Bare".to_owned(),
            description: None,
            icon: None,
        },
    ];
    let answer = Answer::Metas(metas.clone()).values();
    assert_eq!(answer[0].type_of().to_string(), "aa{sv}");
    assert_eq!(crate::items::metas(&answer[0]).ok(), Some(metas.clone()));
    assert_eq!(described(&metas), answer[0]);
}

/// Verifies: R21.6. Technique: partition (the description, its
/// introspection). Oracle: specification (GNOME Shell's
/// `org.gnome.Shell.SearchProvider2.xml`: its five methods).
#[test]
fn the_introspection_describes_the_five_methods() {
    let object = object().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let document = object.document();
    for method in [
        "GetInitialResultSet",
        "GetSubsearchResultSet",
        "GetResultMetas",
        "ActivateResult",
        "LaunchSearch",
    ] {
        assert!(
            document.contains(&format!("<method name=\"{method}\">")),
            "{SEARCH} describes no {method}"
        );
    }
    assert_eq!(NAME.word(), SEARCH);
}

/// Verifies: R21.6, R12.4. Technique: state transition (a call handed,
/// answered later with results, with a failure, one that expects no
/// answer, one that cannot be kept). Oracle: specification (the D-Bus
/// Specification: a return or an error to the caller, by its serial;
/// none where none is expected).
#[test]
fn a_call_is_handed_to_the_provider_and_answered_in_its_own_time() {
    /// A property the interface has not.
    const NONE: Property = Property::new("None", "b", Access::Read);
    let handed: Rc<RefCell<Vec<(Call, Owed)>>> = Rc::default();
    let kept = Rc::clone(&handed);
    let mut provider = Provider::new(move |call, owed| kept.borrow_mut().push((call, owed)));
    assert!(format!("{provider:?}").starts_with("Provider"));
    let initial = &calls()[0];
    let described = method(initial.method());
    for flags in [Flags::empty(), Flags::empty(), Flags::NO_REPLY_EXPECTED] {
        let message = received(initial, flags);
        assert!(matches!(
            provider.call(&DESCRIPTION, described, &message),
            Outcome::Later
        ));
    }
    let mut handed = handed.borrow_mut().drain(..).collect::<Vec<_>>();
    assert_eq!(handed.len(), 3);
    let (quiet_call, quiet) = handed.remove(2);
    assert_eq!(&quiet_call, initial);
    assert!(matches!(quiet.answered(Ok(Answer::Done)), Ok(None)));
    let (_, failing) = handed.remove(1);
    let failed = failing
        .answered(Err(Failure::new(atomos_dbus::specified::FAILED, "no")))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .unwrap_or_else(|| panic!("an answer"));
    assert_eq!(failed.kind(), Kind::Error);
    assert_eq!(failed.error_text(), Some("no"));
    assert_eq!(
        failed.destination().map(ToString::to_string).as_deref(),
        Some(":1.7")
    );
    let (_, owed) = handed.remove(0);
    let returned = owed
        .answered(Ok(Answer::Results(vec!["r".to_owned()])))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .unwrap_or_else(|| panic!("an answer"));
    assert_eq!(returned.kind(), Kind::MethodReturn);
    assert_eq!(returned.reply_serial(), Some(std::num::NonZeroU32::MIN));
    assert_eq!(
        Answer::results(returned.body().unwrap_or_default()),
        Some(vec!["r".to_owned()])
    );
    // Arguments of other types, and a call never sent, which has no serial
    // to be answered by.
    let mistyped = received(&calls()[3], Flags::empty());
    assert!(matches!(
        provider.call(&DESCRIPTION, described, &mistyped),
        Outcome::Failed(failure) if failure.name() == atomos_dbus::specified::INVALID_ARGS
    ));
    let unsent = initial
        .message("org.example.Provider", "/org/example/Provider")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(matches!(
        provider.call(&DESCRIPTION, described, &unsent),
        Outcome::Failed(failure) if failure.name() == atomos_dbus::specified::FAILED
    ));
    assert!(Owed::of(&unsent).is_err());
    assert_eq!(provider.property(&DESCRIPTION, &NONE), Value::from(false));
}
