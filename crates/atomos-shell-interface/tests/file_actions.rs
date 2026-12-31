// SPDX-License-Identifier: GPL-3.0-or-later

//! The actions apps offer on files (decision 0329), read, offered and run
//! as Files and the viewers do, on the harness's private bus: the image's
//! entries read and every hostile one refused whole, the person's own
//! passed over; a menu's section of an offer and the labels of a menu; the
//! files handed only as the action declared it may use them, to an app
//! that answers, refuses or never answers; and a provider's entry held to
//! what is read and run.
//!
//! The installed entries are `tests/fixtures/file-actions/applications/`,
//! a data directory the harness puts before the system's.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::rc::Rc;

use atomos_activation::Activation;
use atomos_desktop_testkit::activation::{App, REFUSAL};
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::wait::until_undrained as until;
use atomos_shell_interface::file_actions::{self, Catalogue, Error};
use atomos_shell_model::file_action::{
    self, Access, Declared, FOLDER, FileAction, Malformed, Offer,
};
use gio::prelude::*;

/// The fixtures' prefix of every app's desktop file ID.
const PREFIX: &str = "de.ts13.atomos.test.";

/// How many of the fixtures' entries are refused.
const REFUSED: usize = 7;

fn main() -> ExitCode {
    Harness::new(vec![
        // First: the person's own entry is written before GIO first reads
        // the installed entries.
        Test::new(
            "only_the_image_s_entries_declare_and_each_hostile_one_is_refused_whole",
            image_entries_alone,
        ),
        Test::new(
            "a_catalogue_reads_once_and_tells_each_refusal",
            catalogue_reads,
        ),
        Test::new(
            "a_catalogue_reads_again_when_the_installed_apps_change",
            catalogue_read_again,
        ),
        Test::new("a_read_begun_before_another_ends_unheeded", read_overtaken),
        Test::new(
            "a_catalogue_offers_its_actions_and_says_each_withheld_app_once",
            catalogue_offers,
        ),
        Test::new(
            "a_menu_takes_a_section_after_its_first_item",
            sections_inserted,
        ),
        Test::new(
            "a_section_shows_the_offer_and_the_rest_under_more",
            section_of_an_offer,
        ),
        Test::new("a_menu_s_labels_are_every_item_s", labels_of_a_menu),
        Test::new(
            "the_files_are_handed_only_as_the_action_may_use_them",
            handed_as_granted,
        ),
        Test::new(
            "a_launch_that_fails_withdraws_its_token_and_only_then",
            launched_with_a_token,
        ),
        Test::new(
            "an_app_that_never_answers_holds_up_no_other",
            never_answering,
        ),
        Test::new(
            "a_provider_s_entry_is_held_to_what_is_read_and_run",
            providers_held,
        ),
    ])
    .data(
        fixture("applications")
            .parent()
            .map_or_else(PathBuf::new, Path::to_path_buf),
    )
    .run()
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Where the fixtures' apps are installed, as the image's are beneath its
/// `/usr`.
fn installed() -> PathBuf {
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
/// says it; an entry that could not be read said by its app alone, as GLib
/// words its reason in the person's language.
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
        .filter(|(app, _)| app.starts_with(PREFIX))
        .collect();
    found.sort();
    found
}

/// Verifies: R18.9, R14.3, R18.2. Technique: decision table, an entry of
/// the image's and of the person's, declared or not, of another kind,
/// reached or not, and each hostile declaration. Oracle: specification
/// (decision 0262 point 2 and decision 0329's keys).
fn image_entries_alone() {
    let person = glib::user_data_dir();
    let applications = person.join("applications");
    ok(std::fs::create_dir_all(&applications));
    ok(std::fs::write(
        applications.join(format!("{PREFIX}Person.desktop")),
        "[Desktop Entry]\nType=Application\nName=Person\nDBusActivatable=true\n\
         Implements=de.ts13.atomos.FileAction1;\n\n[de.ts13.atomos.FileAction1]\n\
         Name=Run as the person wishes\nAction=act\nMimeType=application/octet-stream;\nCount=1-\n",
    ));
    let (declared, refused) =
        glib::MainContext::default().block_on(file_actions::read(&installed()));
    let mut apps: Vec<&str> = declared
        .iter()
        .map(|one| one.app.as_str())
        .filter(|app| app.starts_with(PREFIX))
        .collect();
    apps.sort_unstable();
    assert_eq!(
        apps,
        [
            "de.ts13.atomos.test.Converter.desktop",
            "de.ts13.atomos.test.Terminal.desktop"
        ]
    );
    let converter = declared
        .iter()
        .find(|one| one.app.ends_with("Converter.desktop"))
        .unwrap_or_else(|| panic!("the converter"));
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
}

/// Verifies: R14.3, R13.2. Technique: scenario, a catalogue followed.
/// Oracle: specification (one read at once, each refusal told).
fn catalogue_reads() {
    let told = Rc::new(std::cell::RefCell::new(Vec::new()));
    let catalogue = Catalogue::follow(installed(), {
        let told = Rc::clone(&told);
        move |refusal| told.borrow_mut().push(atomos_error::said(refusal))
    });
    assert_eq!(catalogue.reads(), 0);
    assert!(catalogue.declared().is_empty());
    until("the catalogue's first read", || catalogue.reads() == 1);
    assert_eq!(fixtures(&catalogue), 2);
    let ours = told
        .borrow()
        .iter()
        .filter(|said| said.contains(PREFIX))
        .count();
    assert_eq!(ours, REFUSED);
    assert!(format!("{catalogue:?}").contains("reads: 1"));
}

/// Verifies: R14.3, R23.17. Technique: state transition, the installed
/// apps changed while a catalogue follows them, and a catalogue dropped
/// before its read ends. Oracle: specification (read again on GIO's word;
/// a read ends whole).
fn catalogue_read_again() {
    let told = Rc::new(std::cell::RefCell::new(0_usize));
    let dropped = Catalogue::follow(installed(), {
        let told = Rc::clone(&told);
        move |refusal| {
            if atomos_error::said(refusal).contains(PREFIX) {
                *told.borrow_mut() += 1;
            }
        }
    });
    drop(dropped);
    let catalogue = Catalogue::follow(installed(), |_| ());
    until("the catalogue's first read", || catalogue.reads() == 1);
    until("the dropped catalogue's read ends", || {
        *told.borrow() == REFUSED
    });
    let applications = glib::user_data_dir().join("applications");
    ok(std::fs::create_dir_all(&applications));
    ok(std::fs::write(
        applications.join(format!("{PREFIX}Later.desktop")),
        "[Desktop Entry]\nType=Application\nName=Later\nDBusActivatable=true\n",
    ));
    until("the catalogue's read on the change", || {
        catalogue.reads() >= 2
    });
    assert_eq!(fixtures(&catalogue), 2);
}

/// Verifies: R14.3. Technique: state transition, a read asked again
/// before the first ends. Oracle: specification (the newest read counts,
/// and its refusals alone are told).
fn read_overtaken() {
    let told = Rc::new(std::cell::RefCell::new(0_usize));
    let catalogue = Catalogue::follow(installed(), {
        let told = Rc::clone(&told);
        move |refusal| {
            if atomos_error::said(refusal).contains(PREFIX) {
                *told.borrow_mut() += 1;
            }
        }
    });
    catalogue.read_again();
    until("the second read", || catalogue.reads() == 2);
    assert_eq!(*told.borrow(), REFUSED);
    assert_eq!(fixtures(&catalogue), 2);
}

/// How many of the actions `catalogue` holds are the fixtures' own, not
/// of an app the machine running the test has installed.
fn fixtures(catalogue: &Catalogue) -> usize {
    catalogue
        .declared()
        .iter()
        .filter(|one| one.app.starts_with(PREFIX))
        .count()
}

/// The labels and targets of `menu`'s items, and its submenus' labels.
fn entries(menu: &gio::MenuModel) -> Vec<(String, Option<String>, Option<String>)> {
    (0..menu.n_items())
        .map(|index| {
            let text = |attribute: &str| {
                menu.item_attribute_value(index, attribute, None)
                    .and_then(|value| value.str().map(str::to_owned))
            };
            (
                text(gio::MENU_ATTRIBUTE_LABEL).unwrap_or_default(),
                text(gio::MENU_ATTRIBUTE_TARGET),
                text(gio::MENU_ATTRIBUTE_ACTION),
            )
        })
        .collect()
}

/// Verifies: R23.17, R13.2. Technique: decision table, an action that
/// fits, one named as the menu's own item, asked twice, and an app chosen
/// that is offered or not. Oracle: specification (decision 0329 point 3:
/// withheld and said once; a menu's item looked up again).
fn catalogue_offers() {
    let catalogue = Catalogue::follow(installed(), |_| ());
    until("the catalogue's first read", || catalogue.reads() == 1);
    let declared = catalogue.declared();
    let types = ["image/png".to_owned()];
    let own = ["Convert...".to_owned()];
    let (offer, first) = catalogue.offered(&declared, &types, &own);
    assert_eq!(offer.shown, [] as [&Declared; 0]);
    let converter = format!("{PREFIX}Converter.desktop");
    let apps =
        |list: &[&Declared]| -> Vec<String> { list.iter().map(|one| one.app.clone()).collect() };
    assert_eq!(apps(&first), std::slice::from_ref(&converter));
    assert!(file_actions::withholding(first[0]).contains("\"Convert...\""));
    assert!(file_actions::withholding(first[0]).contains(&converter));
    let (again, said) = catalogue.offered(&declared, &types, &own);
    assert_eq!(apps(&again.withheld), std::slice::from_ref(&converter));
    assert_eq!(said, [] as [&Declared; 0]);
    let (fitting, _) = catalogue.offered(&declared, &types, &[]);
    assert_eq!(apps(&fitting.shown), std::slice::from_ref(&converter));
    assert_eq!(
        catalogue.chosen(&converter, &types, &[]).map(|one| one.app),
        Some(converter.clone())
    );
    assert_eq!(catalogue.chosen(&converter, &types, &own), None);
    assert_eq!(
        catalogue.chosen(&format!("{PREFIX}Terminal.desktop"), &types, &[]),
        None
    );
}

/// Verifies: R23.17. Technique: scenario, a section inserted after the
/// first item, and after none. Oracle: specification (the menu's own
/// items whole, the section after the first).
#[expect(
    clippy::disallowed_methods,
    reason = "the test builds the menus the actions are inserted into, as GTK lets any app (ci/owners.tsv)"
)]
fn sections_inserted() {
    let menu = gio::Menu::new();
    menu.append(Some("_Open"), Some("win.open"));
    let second = gio::Menu::new();
    second.append(Some("_Copy"), Some("win.copy"));
    menu.append_section(None, &second);
    let actions = gio::Menu::new();
    actions.append(Some("Act"), Some("win.file-action::x"));
    let whole = file_actions::inserted(menu.upcast_ref(), 0, actions.upcast_ref());
    assert_eq!(whole.n_items(), 3);
    assert_eq!(file_actions::labels(&whole), ["_Open", "Act", "_Copy"]);
    assert_eq!(
        whole
            .item_attribute_value(0, gio::MENU_ATTRIBUTE_ACTION, None)
            .and_then(|value| value.str().map(str::to_owned)),
        Some("win.open".to_owned())
    );
    assert!(whole.item_link(1, gio::MENU_LINK_SECTION).is_some());
    let untouched = file_actions::inserted(menu.upcast_ref(), -1, actions.upcast_ref());
    assert_eq!(file_actions::labels(&untouched), ["_Open", "_Copy"]);
}

/// Verifies: R23.17. Technique: scenario, an offer of four. Oracle:
/// specification (three in the section, the rest under its submenu, every
/// `_` a character, the app the target).
fn section_of_an_offer() {
    let all: Vec<Declared> = ["A_b", "Two", "Three", "Four"]
        .iter()
        .enumerate()
        .map(|(index, name)| {
            declared(
                &format!("App{index}"),
                &[
                    ("Name", name),
                    ("Icon", "edit-copy"),
                    ("Action", "act"),
                    ("MimeType", "text/plain"),
                    ("Count", "1"),
                ],
            )
        })
        .collect();
    let offer = Offer {
        shown: all.iter().take(3).collect(),
        more: all.iter().skip(3).collect(),
        withheld: Vec::new(),
    };
    let section = file_actions::section(&offer, "win.file-action", "More");
    let model: gio::MenuModel = section.upcast();
    let found = entries(&model);
    assert_eq!(found.len(), 4);
    assert_eq!(
        found[0],
        (
            "A__b".to_owned(),
            Some(format!("{PREFIX}App0.desktop")),
            Some("win.file-action".to_owned())
        )
    );
    assert_eq!(found[3].0, "More");
    let icon = model
        .item_attribute_value(0, gio::MENU_ATTRIBUTE_ICON, None)
        .and_then(|icon| gio::Icon::deserialize(&icon))
        .and_downcast::<gio::ThemedIcon>()
        .unwrap_or_else(|| panic!("no themed icon"));
    assert_eq!(
        icon.names().first().map(glib::GString::as_str),
        Some("edit-copy")
    );
    let more = model
        .item_link(3, gio::MENU_LINK_SUBMENU)
        .unwrap_or_else(|| panic!("no submenu"));
    assert_eq!(entries(&more)[0].0, "Four");
    let none = file_actions::section(&Offer::default(), "win.file-action", "More");
    assert_eq!(none.n_items(), 0);
}

/// Verifies: R23.17. Technique: scenario, a menu of sections and a
/// submenu. Oracle: specification.
#[expect(
    clippy::disallowed_methods,
    reason = "the test builds the menu whose labels it reads, as GTK lets any app (ci/owners.tsv)"
)]
fn labels_of_a_menu() {
    let menu = gio::Menu::new();
    let first = gio::Menu::new();
    first.append(Some("_Open"), Some("win.open"));
    let second = gio::Menu::new();
    second.append(Some("Cu_t"), Some("win.cut"));
    let deeper = gio::Menu::new();
    deeper.append(Some("Deep"), Some("win.deep"));
    second.append_submenu(Some("Sub"), &deeper);
    menu.append_section(None, &first);
    menu.append_section(None, &second);
    assert_eq!(
        file_actions::labels(&menu.upcast()),
        ["_Open", "Cu_t", "Sub", "Deep"]
    );
}

/// A folder of the test's own with a file `name` of `mode`.
fn file_of(folder: &Path, name: &str, mode: u32) -> gio::File {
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
    gio::File::for_path(path)
}

/// Verifies: R18.9. Technique: decision table, a hand-over that runs and
/// one refused, with a token and without. Oracle: specification (the
/// hand-over is `run`'s; the token of one that does not run withdrawn, so
/// that no window waits on it, and no other).
fn launched_with_a_token() {
    let folder = ok(tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")));
    let readable = file_of(folder.path(), "readable.txt", 0o444);
    let closed = file_of(folder.path(), "closed.txt", 0o000);
    let reader = declared(
        "Launched",
        &[
            ("Name", "Read"),
            ("Action", "read-them"),
            ("MimeType", "text/plain"),
            ("Count", "1-"),
        ],
    );
    let launched = ok(App::served(&format!("{PREFIX}Launched")));
    let context = gio::AppLaunchContext::new();
    let failed = Rc::new(std::cell::RefCell::new(Vec::new()));
    context.connect_launch_failed({
        let failed = Rc::clone(&failed);
        move |_, token| failed.borrow_mut().push(token.to_owned())
    });
    let launch = |files: &[gio::File], token: Option<&str>| {
        glib::MainContext::default()
            .block_on(file_actions::launched(&reader, files, &context, token))
    };
    ok(launch(std::slice::from_ref(&readable), Some("ran")));
    assert_eq!(launched.action_parameters().len(), 1);
    assert!(matches!(
        launch(std::slice::from_ref(&closed), None),
        Err(Error::Unreadable { .. })
    ));
    assert!(matches!(
        launch(std::slice::from_ref(&closed), Some("refused")),
        Err(Error::Unreadable { .. })
    ));
    assert_eq!(launched.action_parameters().len(), 1);
    assert_eq!(*failed.borrow(), ["refused"]);
}

/// Verifies: R18.9. Technique: decision table, a file readable or not,
/// writable or not, missing, for an action that reads and one that writes,
/// and an app that refuses. Oracle: specification (the grant's extent:
/// exactly the files, as the action declared).
fn handed_as_granted() {
    let folder = ok(tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")));
    let readable = file_of(folder.path(), "readable.txt", 0o444);
    let writable = file_of(folder.path(), "writable.txt", 0o644);
    let closed = file_of(folder.path(), "closed.txt", 0o000);
    let missing = gio::File::for_path(folder.path().join("missing.txt"));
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
    let reading = ok(App::served(&format!("{PREFIX}Reader")));
    let writing = ok(App::served(&format!("{PREFIX}Writer")));
    let run = |declared: &Declared, files: &[gio::File]| {
        glib::MainContext::default().block_on(file_actions::run(
            declared,
            files,
            Activation::of_act(Some("t1")),
        ))
    };
    let uris = |files: &[&gio::File]| -> Vec<String> {
        files.iter().map(|file| file.uri().to_string()).collect()
    };
    ok(run(&reader, &[readable.clone(), writable.clone()]));
    let asked = reading.action_parameters();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].0, "read-them");
    assert_eq!(
        asked[0]
            .1
            .as_ref()
            .and_then(glib::Variant::get::<Vec<String>>),
        Some(uris(&[&readable, &writable]))
    );
    assert!(matches!(
        run(&reader, &[readable.clone(), closed.clone()]),
        Err(Error::Unreadable { uri }) if uri == closed.uri().as_str()
    ));
    assert!(matches!(
        run(&writer, &[writable.clone(), readable.clone()]),
        Err(Error::Unwritable { uri }) if uri == readable.uri().as_str()
    ));
    assert!(matches!(
        run(&reader, std::slice::from_ref(&missing)),
        Err(Error::Unknown { uri, .. }) if uri == missing.uri().as_str()
    ));
    assert_eq!(
        reading.action_parameters().len(),
        1,
        "a refused hand-over asked nothing"
    );
    assert_eq!(
        writing.action_parameters().len(),
        0,
        "a refused hand-over asked nothing"
    );
    ok(run(&writer, std::slice::from_ref(&writable)));
    assert_eq!(writing.action_parameters().len(), 1);
    writing.refuse(true);
    assert!(matches!(
        run(&writer, std::slice::from_ref(&writable)),
        Err(Error::Run { source, .. })
            if gio::DBusError::remote_error(&source).is_some_and(|name| name.as_str() == REFUSAL)
    ));
    let nameless = Declared {
        app: "nameless".to_owned(),
        ..writer
    };
    assert!(matches!(
        run(&nameless, std::slice::from_ref(&writable)),
        Err(Error::Nameless { .. })
    ));
}

/// Verifies: R23.17, R18.2. Technique: fault injection, an app that owns
/// its name and never answers. Oracle: specification (no menu and no
/// other action waits for an app).
fn never_answering() {
    let name = format!("{PREFIX}Mute");
    // An app that owns its name and takes every call, answering none: each
    // invocation kept.
    let kept: Rc<std::cell::RefCell<Vec<gio::DBusMethodInvocation>>> = Rc::default();
    let node = ok(gio::DBusNodeInfo::for_xml(
        "<node><interface name=\"org.freedesktop.Application\"><method \
         name=\"ActivateAction\"><arg type=\"s\" direction=\"in\"/><arg type=\"av\" \
         direction=\"in\"/><arg type=\"a{sv}\" direction=\"in\"/></method></interface></node>",
    ));
    let interface = node
        .lookup_interface("org.freedesktop.Application")
        .unwrap_or_else(|| panic!("the interface"));
    let mute = ok(gio::DBusConnection::for_address_sync(
        &ok(gio::dbus_address_get_for_bus_sync(
            gio::BusType::Session,
            gio::Cancellable::NONE,
        )),
        gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
            | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
        None,
        gio::Cancellable::NONE,
    ));
    let _registration = ok(mute
        .register_object(&atomos_activation::object_path(&name), &interface)
        .method_call({
            let kept = Rc::clone(&kept);
            move |_, _, _, _, _, _, invocation| kept.borrow_mut().push(invocation)
        })
        .build());
    let owned = glib::MainContext::default().block_on(mute.call_future(
        Some("org.freedesktop.DBus"),
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "RequestName",
        Some(&(name.as_str(), 4_u32).to_variant()),
        None,
        gio::DBusCallFlags::NONE,
        -1,
    ));
    assert_eq!(ok(owned).get::<(u32,)>(), Some((1,)), "the name owned");
    let waiting_action = declared(
        "Mute",
        &[
            ("Name", "Wait"),
            ("Action", "wait"),
            ("MimeType", FOLDER),
            ("Count", "1"),
        ],
    );
    let answering = ok(App::served(&format!("{PREFIX}Reader")));
    let reader = declared(
        "Reader",
        &[
            ("Name", "Read"),
            ("Action", "read-them"),
            ("MimeType", FOLDER),
            ("Count", "1"),
        ],
    );
    let folder = gio::File::for_path(env!("CARGO_TARGET_TMPDIR"));
    let waiting = glib::spawn_future_local({
        let folder = folder.clone();
        async move { file_actions::run(&waiting_action, &[folder], Activation::Unprompted).await }
    });
    until("the silent app is asked", || !kept.borrow().is_empty());
    // While it does not answer, the menu is made and another app runs.
    let offered = file_action::offer(
        std::slice::from_ref(&reader),
        &[FOLDER],
        &[],
        gio::content_type_is_a,
    );
    assert_eq!(offered.shown.len(), 1);
    ok(glib::MainContext::default().block_on(file_actions::run(
        &reader,
        &[folder],
        Activation::Unprompted,
    )));
    assert_eq!(answering.action_parameters().len(), 1);
    assert!(kept.borrow().len() == 1, "the silent app was asked once");
    waiting.abort();
}

/// An application of `actions`, by name and parameter type, unregistered.
fn application(actions: &[(&str, Option<&glib::VariantTy>)]) -> gio::Application {
    let application = gio::Application::new(None, gio::ApplicationFlags::NON_UNIQUE);
    for (name, parameter) in actions {
        application.add_action(&gio::SimpleAction::new(name, *parameter));
    }
    application
}

/// Verifies: R14.3. Technique: decision table, an entry declaring or not,
/// activatable or not, of a group that reads or not, naming an action the
/// app has, has not, or that takes another parameter. Oracle:
/// specification.
fn providers_held() {
    let template = |name: &str| fixture("templates").join(format!("{name}.desktop"));
    let folders = application(&[("open-folders", Some(glib::VariantTy::STRING_ARRAY))]);
    let one = application(&[("open-one", Some(glib::VariantTy::STRING))]);
    assert_eq!(
        file_actions::violations(&folders, &template("good")),
        Vec::<String>::new()
    );
    assert_eq!(
        file_actions::violations(&folders, &template("undeclared")),
        Vec::<String>::new()
    );
    assert_eq!(
        file_actions::violations(&folders, &template("unnamed-action")),
        ["its file action's action open-elsewhere is no action of the app's (app.open-elsewhere)"]
    );
    assert_eq!(
        file_actions::violations(&one, &template("string-action")),
        ["its file action's action app.open-one takes no list of URIs (as)"]
    );
    assert_eq!(
        file_actions::violations(&folders, &template("unactivatable")),
        [
            "the entry declares a file action and does not say DBusActivatable=true: no launcher \
             runs it"
        ]
    );
    assert_eq!(
        file_actions::violations(&folders, &template("malformed")),
        ["its file action is refused: the de.ts13.atomos.FileAction1 group has no key MimeType"]
    );
    let groupless = file_actions::violations(&folders, &template("groupless"));
    assert_eq!(groupless.len(), 1);
    assert!(
        groupless[0].starts_with("its de.ts13.atomos.FileAction1 group does not read: "),
        "{groupless:?}"
    );
    let missing = file_actions::violations(&folders, &template("absent"));
    assert_eq!(missing.len(), 1);
    assert!(missing[0].starts_with("the entry "), "{missing:?}");
}
