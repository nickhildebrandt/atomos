// SPDX-License-Identifier: GPL-3.0-or-later

//! The actions apps offer on files (decision 0329), read, offered and
//! handed over as Files and the viewers do: the image's entries taken from
//! the table of the applications installed and every hostile one refused
//! whole, the person's own passed over; a menu's section of an offer; the
//! files handed only as the action declared it may use them, the call that
//! asks the app answered on a bus of the test's own; and a provider's
//! entry held to what is read and run.
//!
//! The installed entries are `tests/fixtures/file-actions/applications/`,
//! a data directory of the image's.

use std::cell::RefCell;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_dbus::connection::{Connection, Error as Refused};
use atomos_dbus::description::{Argument, Interface, Method, Object, Property};
use atomos_dbus::dispatch::Dispatcher;
use atomos_dbus::message::Message;
use atomos_dbus::served::{Implementation, Outcome};
use atomos_dbus::value::{Array, Value};
use atomos_desktop_entry::installed::Installed;
use atomos_desktop_entry::keyfile::Locale;
use atomos_event_loop::{EventLoop, LoopHandle};
use atomos_namespace::ReverseDomainName;
use atomos_shell_interface::application;
use atomos_shell_interface::file_actions::{self, Catalogue, Error, Item, Section, Unread};
use atomos_shell_model::file_action::{Access, Declared, FileAction, Malformed, Offer};
use atomos_testkit::bus::Bus;
use atomos_testkit::timeout::Timeout;

/// The fixtures' prefix of every app's desktop file ID.
const PREFIX: &str = "de.ts13.atomos.test.";

/// How many of the fixtures' entries are refused.
const REFUSED: usize = 7;

/// How long an answer is waited for.
const PATIENCE: Duration = Timeout::Answer.duration();

/// Where the fixtures' apps are installed, as the image's are beneath its
/// `/usr`.
fn image() -> PathBuf {
    fixture("")
}

/// A fixture of this target's.
fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/file-actions")
        .join(name)
}

/// `result`, or the test failed with its error said whole.
fn ok<T, E: std::error::Error>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The table of the fixtures' applications, after those of `before`.
fn installed(before: &[PathBuf]) -> Installed {
    let mut directories = before.to_vec();
    directories.push(fixture("applications"));
    Installed::read(&directories).0
}

/// The action the keys `pairs` declare, for app `app`.
fn declared(app: &str, pairs: &[(&str, &str)]) -> Declared {
    let group: Vec<(String, String)> = pairs
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect();
    Declared {
        app: format!("{PREFIX}{app}.desktop"),
        action: ok(FileAction::read(&group)),
    }
}

/// The fixtures' refusals of `refused` by app, each said as the journal
/// says it; an entry whose group could not be read said by its app alone.
fn refusals(refused: &[Error]) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = refused
        .iter()
        .map(|error| match error {
            Error::Unread { desktop_id, .. } => (desktop_id.clone(), "unread".to_owned()),
            Error::Unreachable { desktop_id } | Error::Refused { desktop_id, .. } => {
                (desktop_id.clone(), atomos_error::said(error))
            }
            other => panic!("no refusal of a declaration: {other:?}"),
        })
        .collect();
    found.sort();
    found
}

/// Verifies: R18.9, R14.3, R18.2. Technique: decision table, an entry of
/// the image's and of the person's, declared or not, of another kind,
/// reached or not, and each hostile declaration. Oracle: specification
/// (decision 0262 point 2 and decision 0329's keys).
#[test]
fn only_the_image_s_entries_declare_and_each_hostile_one_is_refused_whole() {
    let person = ok(tempfile::tempdir());
    std::fs::write(
        person.path().join(format!("{PREFIX}Person.desktop")),
        "[Desktop Entry]\nType=Application\nName=Person\nDBusActivatable=true\n\
         Implements=de.ts13.atomos.FileAction1;\n\n[de.ts13.atomos.FileAction1]\n\
         Name=Run as the person wishes\nAction=act\nMimeType=application/octet-stream;\nCount=1-\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let table = installed(&[person.path().to_owned()]);
    let reads = atomos_desktop_entry::installed::reads();
    let (declared, refused) = file_actions::read(&table, &image(), None);
    assert_eq!(
        atomos_desktop_entry::installed::reads(),
        reads,
        "no file opened"
    );
    let apps: Vec<&str> = declared.iter().map(|one| one.app.as_str()).collect();
    assert_eq!(
        apps,
        [
            "de.ts13.atomos.test.Converter.desktop",
            "de.ts13.atomos.test.Terminal.desktop"
        ]
    );
    let converter = &declared[0];
    assert_eq!(converter.action.name(), "Convert...");
    assert_eq!(converter.action.icon(), Some("media-convert"));
    assert_eq!(converter.action.types(), ["image/*", "audio/*"]);
    let said = |app: &str, malformed: Malformed| {
        (
            format!("{PREFIX}{app}.desktop"),
            atomos_error::said(&Error::Refused {
                desktop_id: format!("{PREFIX}{app}.desktop"),
                source: malformed,
            }),
        )
    };
    assert_eq!(
        refusals(&refused),
        [
            said(
                "Extra",
                Malformed::Unknown {
                    key: "Exec".to_owned()
                }
            ),
            (format!("{PREFIX}Groupless.desktop"), "unread".to_owned()),
            said("Hidden", Malformed::Character { character: 9 }),
            said(
                "Localized",
                Malformed::Unknown {
                    key: "Action[de]".to_owned()
                }
            ),
            said("Long", Malformed::Long),
            (
                format!("{PREFIX}Unreachable.desktop"),
                atomos_error::said(&Error::Unreachable {
                    desktop_id: format!("{PREFIX}Unreachable.desktop")
                })
            ),
            said(
                "Wrong",
                Malformed::Type {
                    value: "folders".to_owned()
                }
            ),
        ]
    );
    let groupless = refused
        .iter()
        .find(|error| matches!(error, Error::Unread { .. }))
        .unwrap_or_else(|| panic!("the groupless entry"));
    assert!(matches!(
        groupless,
        Error::Unread {
            source: Unread::Groupless,
            ..
        }
    ));
    assert!(atomos_error::said(groupless).contains("has no group [de.ts13.atomos.FileAction1]"));
}

/// Verifies: R18.9. Technique: partition (the person's language, another,
/// none; a key of a language other than the name's; a value that does
/// not read). Oracle: specification (the Desktop Entry Specification's
/// matching of a locale; decision 0329: only the name is translated).
#[test]
fn only_the_name_is_read_in_the_person_s_language() {
    let entry = |group: &str| {
        let text = format!(
            "[Desktop Entry]\nType=Application\nName=L\nDBusActivatable=true\n\n\
             [de.ts13.atomos.FileAction1]\n{group}"
        );
        ok(atomos_desktop_entry::entry::read(&text))
    };
    let localised = entry("Name=Open\nName[de]=Oeffnen\nAction=act\nName[fr]=Ouvrir\n");
    let german: Locale = ok("de_DE.UTF-8".parse());
    let pairs = |locale: Option<&Locale>| ok(file_actions::group(localised.key_file(), locale));
    let owned = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    };
    assert_eq!(
        pairs(Some(&german)),
        owned(&[("Name", "Oeffnen"), ("Action", "act")])
    );
    assert_eq!(pairs(None), owned(&[("Name", "Open"), ("Action", "act")]));
    let italian: Locale = ok("it".parse());
    assert_eq!(
        pairs(Some(&italian)),
        owned(&[("Name", "Open"), ("Action", "act")])
    );
    let other = entry("Action[de]=handeln\nAction=act\n");
    assert_eq!(
        ok(file_actions::group(other.key_file(), Some(&german))),
        owned(&[("Action[de]", "handeln"), ("Action", "act")])
    );
    // A key file as GLib reads one holds a key twice, the last one counting.
    let twice = ok(atomos_desktop_entry::keyfile::read(
        "[de.ts13.atomos.FileAction1]\nAction=a\nAction[de]=b\nAction=c\nAction[de]=d\n",
    ));
    assert_eq!(
        ok(file_actions::group(&twice, None)),
        owned(&[("Action", "c"), ("Action[de]", "d")])
    );
    let empty = entry("");
    assert_eq!(
        ok(file_actions::group(empty.key_file(), None)),
        Vec::<(String, String)>::new()
    );
    let unread = ok(atomos_desktop_entry::keyfile::read(
        "[de.ts13.atomos.FileAction1]\nName=a\\qb\n",
    ));
    assert!(matches!(
        file_actions::group(&unread, None),
        Err(Unread::Value(_))
    ));
}

/// Verifies: R14.3, R13.2. Technique: state transition, a catalogue
/// renewed as the table is read again. Oracle: specification (empty
/// before the first read, each refusal handed back, the newest read
/// counts).
#[test]
fn a_catalogue_is_renewed_with_the_table_and_hands_back_each_refusal() {
    let catalogue = Catalogue::new(image(), None);
    assert_eq!(catalogue.reads(), 0);
    assert!(catalogue.declared().is_empty());
    let refused = catalogue.renew(&installed(&[]));
    assert_eq!(catalogue.reads(), 1);
    assert_eq!(refused.len(), REFUSED);
    assert_eq!(catalogue.declared().len(), 2);
    let elsewhere = Catalogue::new(PathBuf::from("/nowhere"), None);
    assert!(elsewhere.renew(&installed(&[])).is_empty());
    assert!(elsewhere.declared().is_empty());
    let same = catalogue.clone();
    let _ = same.renew(&Installed::default());
    assert_eq!(catalogue.reads(), 2);
    assert!(catalogue.declared().is_empty());
    assert!(format!("{catalogue:?}").starts_with("Catalogue"));
}

/// Verifies: R23.17, R13.2. Technique: decision table, an action that
/// fits, one named as the menu's own item, asked twice, and an app chosen
/// that is offered or not. Oracle: specification (decision 0329 point 3:
/// withheld and said once; a menu's item looked up again).
#[test]
fn a_catalogue_offers_its_actions_and_says_each_withheld_app_once() {
    let catalogue = Catalogue::new(image(), None);
    let _ = catalogue.renew(&installed(&[]));
    let declared = catalogue.declared();
    let types = ["image/png".to_owned()];
    let own = ["Convert...".to_owned()];
    let is_a = |one: &str, other: &str| {
        one == other
            || other
                .strip_suffix("/*")
                .is_some_and(|kind| one.starts_with(kind))
    };
    let (offer, first) = catalogue.offered(&declared, &types, &own, is_a);
    assert_eq!(offer.shown, [] as [&Declared; 0]);
    let converter = format!("{PREFIX}Converter.desktop");
    let apps =
        |list: &[&Declared]| -> Vec<String> { list.iter().map(|one| one.app.clone()).collect() };
    assert_eq!(apps(&first), std::slice::from_ref(&converter));
    assert!(file_actions::withholding(first[0]).contains("\"Convert...\""));
    assert!(file_actions::withholding(first[0]).contains(&converter));
    let (again, said) = catalogue.offered(&declared, &types, &own, is_a);
    assert_eq!(apps(&again.withheld), std::slice::from_ref(&converter));
    assert_eq!(said, [] as [&Declared; 0]);
    let (fitting, _) = catalogue.offered(&declared, &types, &[], is_a);
    assert_eq!(apps(&fitting.shown), std::slice::from_ref(&converter));
    assert_eq!(
        catalogue
            .chosen(&converter, &types, &[], is_a)
            .map(|one| one.app),
        Some(converter.clone())
    );
    assert_eq!(catalogue.chosen(&converter, &types, &own, is_a), None);
    assert_eq!(
        catalogue.chosen(&format!("{PREFIX}Terminal.desktop"), &types, &[], is_a),
        None
    );
}

/// Verifies: R23.17. Technique: scenario, an offer of four, and none.
/// Oracle: specification (the shown in the section, the rest under its
/// submenu, every `_` a character, the app the target).
#[test]
fn a_section_shows_the_offer_and_the_rest_under_more() {
    let all: Vec<Declared> = ["A_b", "Two", "Three", "Four"]
        .iter()
        .enumerate()
        .map(|(index, name)| {
            let icon = if index == 0 { "edit-copy" } else { "" };
            let mut pairs = vec![
                ("Name", *name),
                ("Action", "act"),
                ("MimeType", "text/plain"),
                ("Count", "1"),
            ];
            if !icon.is_empty() {
                pairs.push(("Icon", icon));
            }
            declared(&format!("App{index}"), &pairs)
        })
        .collect();
    let offer = Offer {
        shown: all.iter().take(3).collect(),
        more: all.iter().skip(3).collect(),
        withheld: Vec::new(),
    };
    let item = |index: usize, label: &str, icon: Option<&str>| Item {
        label: label.to_owned(),
        app: format!("{PREFIX}App{index}.desktop"),
        icon: icon.map(str::to_owned),
    };
    assert_eq!(
        file_actions::section(&offer, "More"),
        Section {
            shown: vec![
                item(0, "A__b", Some("edit-copy")),
                item(1, "Two", None),
                item(2, "Three", None),
            ],
            more: Some(("More".to_owned(), vec![item(3, "Four", None)])),
        }
    );
    assert_eq!(
        file_actions::section(&Offer::default(), "More"),
        Section {
            shown: Vec::new(),
            more: None
        }
    );
}

/// A file `name` of `mode` in `folder`.
fn file_of(folder: &Path, name: &str, mode: u32) -> PathBuf {
    let path = folder.join(name);
    ok(std::fs::write(&path, "text\n"));
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the file just written gets its mode"
    )]
    ok(std::fs::set_permissions(
        &path,
        std::fs::Permissions::from_mode(mode),
    ));
    path
}

/// The URI of `path`.
fn uri(path: &Path) -> String {
    ok(atomos_uri::file::write(path))
}

/// Verifies: R18.9. Technique: decision table, a file readable or not,
/// writable or not, missing, relative, for an action that reads and one
/// that writes, and an app with no name on the bus. Oracle: specification
/// (the grant's extent: exactly the files, as the action declared).
#[test]
fn the_files_are_handed_only_as_the_action_may_use_them() {
    let folder = ok(tempfile::tempdir());
    let readable = file_of(folder.path(), "readable.txt", 0o444);
    let writable = file_of(folder.path(), "writable.txt", 0o644);
    let closed = file_of(folder.path(), "closed.txt", 0o000);
    let missing = folder.path().join("missing.txt");
    let reader = declared(
        "Reader",
        &[
            ("Name", "Read"),
            ("Action", "read-them"),
            ("MimeType", "text/plain"),
            ("Count", "1-"),
        ],
    );
    let writer = declared(
        "Writer",
        &[
            ("Name", "Write"),
            ("Action", "write-them"),
            ("MimeType", "text/plain"),
            ("Count", "1-"),
            ("Changes", "true"),
        ],
    );
    assert_eq!(writer.action.access(), Access::Write);
    let handed = ok(file_actions::handover(
        &reader,
        &[readable.clone(), writable.clone()],
    ));
    assert_eq!(handed.desktop_id, format!("{PREFIX}Reader.desktop"));
    assert_eq!(handed.app.as_str(), "de.ts13.atomos.test.Reader");
    assert_eq!(handed.action, "read-them");
    assert_eq!(handed.uris, [uri(&readable), uri(&writable)]);
    // Root reads and writes every file whatever its mode: the refusals by
    // mode are the person's alone.
    if atomos_syscall::process::geteuid().as_raw() != 0 {
        assert!(matches!(
            file_actions::handover(&reader, &[readable.clone(), closed.clone()]),
            Err(Error::Unreadable { uri: refused }) if refused == uri(&closed)
        ));
        assert!(matches!(
            file_actions::handover(&writer, &[writable.clone(), readable.clone()]),
            Err(Error::Unwritable { uri: refused }) if refused == uri(&readable)
        ));
    }
    assert!(matches!(
        file_actions::handover(&reader, std::slice::from_ref(&missing)),
        Err(Error::Unknown { .. })
    ));
    assert!(matches!(
        file_actions::handover(&writer, std::slice::from_ref(&missing)),
        Err(Error::Unknown { .. })
    ));
    assert!(matches!(
        file_actions::handover(&reader, &[PathBuf::from("relative.txt")]),
        Err(Error::Relative { .. })
    ));
    ok(file_actions::handover(
        &writer,
        std::slice::from_ref(&writable),
    ));
    let nameless = Declared {
        app: "nameless".to_owned(),
        ..writer
    };
    assert!(matches!(
        file_actions::handover(&nameless, std::slice::from_ref(&writable)),
        Err(Error::Nameless { .. })
    ));
}

/// What the test's app was asked: each action and its parameter.
type Asked = Rc<RefCell<Vec<(String, Vec<Value>)>>>;

/// The app the hand-over asks: it takes every `ActivateAction` and
/// answers it.
struct Viewer {
    asked: Asked,
}

impl Implementation for Viewer {
    fn call(&mut self, _: &'static Interface, _: &'static Method, call: &Message) -> Outcome {
        let body = call.body().unwrap_or_default();
        let action = body.first().and_then(Value::string).unwrap_or_default();
        let parameters = match body.get(1) {
            Some(Value::Array(parameters)) => parameters.items().to_vec(),
            _ => Vec::new(),
        };
        self.asked
            .borrow_mut()
            .push((action.to_owned(), parameters));
        Outcome::Returned(Vec::new())
    }

    fn property(&self, _: &'static Interface, _: &'static Property) -> Value {
        Value::from(false)
    }
}

/// The part of `org.freedesktop.Application` the test's app serves.
const APPLICATION: Interface = Interface::new(
    application::APPLICATION,
    &[Method::new(
        application::ACTIVATE_ACTION,
        &[
            Argument::new("action_name", "s"),
            Argument::new("parameter", "av"),
            Argument::new("platform_data", "a{sv}"),
        ],
        &[],
    )],
    &[],
    &[],
);

/// `connection` driven by `handle`'s loop.
fn dispatched(connection: Connection, handle: &LoopHandle<()>) -> Dispatcher {
    Dispatcher::on_bus(connection, handle, |why| {
        panic!("the connection ended: {why}")
    })
    .unwrap_or_else(|error| panic!("dispatched: {}", atomos_error::said(&error)))
}

/// Verifies: R18.9, R22.88. Technique: scenario, a hand-over asked of an
/// app on a bus of the test's own, with the person's token. Oracle:
/// specification (`ActivateAction` of the action with the URIs as its one
/// parameter, the token in the platform data; decisions 0238 and 0239).
#[test]
fn the_hand_over_asks_the_app_s_action_with_the_uris() {
    let bus = Bus::start("shell-interface-handover");
    let mut event_loop = EventLoop::<()>::new()
        .unwrap_or_else(|error| panic!("a loop: {}", atomos_error::said(&error)));
    let handle = event_loop.handle();
    let mut owner = ok(Connection::open(bus.address(), PATIENCE));
    let name = ReverseDomainName::atomos("de.ts13.atomos.test.Viewer");
    assert_eq!(ok(owner.request_name(name, 4, PATIENCE)), 1);
    let app = dispatched(owner, &handle);
    let asked: Asked = Rc::default();
    let object = Rc::new(ok(Object::new(&[&APPLICATION])));
    let _served = ok(app.serve(
        &atomos_app_id::object_path(name.word()),
        object,
        Rc::new(RefCell::new(Viewer {
            asked: Rc::clone(&asked),
        })),
    ));
    let folder = ok(tempfile::tempdir());
    let file = file_of(folder.path(), "seen.txt", 0o644);
    let viewer = declared(
        "Viewer",
        &[
            ("Name", "View"),
            ("Action", "view-them"),
            ("MimeType", "text/plain"),
            ("Count", "1"),
        ],
    );
    let handed = ok(file_actions::handover(&viewer, std::slice::from_ref(&file)));
    let call = ok(handed.message(Some("t-1")));
    let platform = call.body().unwrap_or_default().get(2).cloned();
    let entry = |key: &str| {
        Value::DictEntry(Box::new((
            Value::from(key),
            Value::Variant(Box::new(Value::from("t-1"))),
        )))
    };
    assert_eq!(
        platform.as_ref().and_then(Value::array).map(Array::items),
        Some(
            &[
                entry(application::ACTIVATION_TOKEN),
                entry(application::STARTUP_ID)
            ][..]
        )
    );
    let client = dispatched(ok(Connection::open(bus.address(), PATIENCE)), &handle);
    let answers: Rc<RefCell<Vec<Result<Message, Refused>>>> = Rc::default();
    let kept = Rc::clone(&answers);
    ok(client.call(call, PATIENCE, move |answer| kept.borrow_mut().push(answer))).detach();
    let deadline = Instant::now() + PATIENCE;
    while answers.borrow().is_empty() {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "no answer within {PATIENCE:?}");
        ok(event_loop.dispatch(Some(left), &mut ()));
    }
    assert!(answers.borrow()[0].is_ok());
    let uris = Value::Array(atomos_dbus::value::Array::of_strings(vec![uri(&file)]));
    assert_eq!(
        *asked.borrow(),
        [("view-them".to_owned(), vec![Value::Variant(Box::new(uris))])]
    );
}

/// How the test's app takes its actions: `open-folders` a list of URIs,
/// `open-one` one string, `bare` nothing.
fn parameter(name: &str) -> file_actions::Parameter {
    match name {
        "open-folders" => Some(Some(file_actions::URIS.to_owned())),
        "open-one" => Some(Some("s".to_owned())),
        "bare" => Some(None),
        _ => None,
    }
}

/// Verifies: R14.3. Technique: decision table, an entry declaring or not,
/// activatable or not, of a group that reads or not, naming an action the
/// app has, has not, or that takes another parameter or none. Oracle:
/// specification.
#[test]
fn a_provider_s_entry_is_held_to_what_is_read_and_run() {
    let template = |name: &str| fixture("templates").join(format!("{name}.desktop"));
    assert_eq!(
        file_actions::violations(&template("good"), parameter),
        Vec::<String>::new()
    );
    assert_eq!(
        file_actions::violations(&template("undeclared"), parameter),
        Vec::<String>::new()
    );
    assert_eq!(
        file_actions::violations(&template("unnamed-action"), parameter),
        ["its file action's action open-elsewhere is no action of the app's (app.open-elsewhere)"]
    );
    assert_eq!(
        file_actions::violations(&template("string-action"), parameter),
        ["its file action's action app.open-one takes no list of URIs (as)"]
    );
    assert_eq!(
        file_actions::violations(&template("good"), |_| Some(None)),
        ["its file action's action app.open-folders takes no list of URIs (as)"]
    );
    assert_eq!(
        file_actions::violations(&template("unactivatable"), parameter),
        [
            "the entry declares a file action and does not say DBusActivatable=true: no launcher \
             runs it"
        ]
    );
    assert_eq!(
        file_actions::violations(&template("malformed"), parameter),
        ["its file action is refused: the de.ts13.atomos.FileAction1 group has no key MimeType"]
    );
    assert_eq!(
        file_actions::violations(&template("groupless"), parameter),
        [
            "its de.ts13.atomos.FileAction1 group does not read: it has no group \
             [de.ts13.atomos.FileAction1]"
        ]
    );
    let missing = file_actions::violations(&template("absent"), parameter);
    assert_eq!(missing.len(), 1);
    assert!(missing[0].starts_with("the entry "), "{missing:?}");
    let folder = ok(tempfile::tempdir());
    let unread = folder.path().join("unread.desktop");
    ok(std::fs::write(&unread, "[Other]\nName=x\n"));
    let said = file_actions::violations(&unread, parameter);
    assert_eq!(said.len(), 1);
    assert!(said[0].starts_with("the entry "), "{said:?}");
}
