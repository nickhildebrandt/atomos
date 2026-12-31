// SPDX-License-Identifier: Apache-2.0

//! The store on a bus of the test's own (decision 0334): the Documents
//! portal's methods as the host and as a confined app call them, each
//! caller told by the unit its process runs in; and an app's view handed
//! over by `Mount`, attached as the app's sandbox helper attaches it, and
//! read through end to end.
//!
//! The oracle is xdg-document-portal's interface as its specification
//! (`org.freedesktop.portal.Documents.xml`, version 3) defines each method
//! and the rules of decision 0334 for who may call what; the file on the
//! host side for what a view reaches.
//!
//! The namespaces are entered by `main` before any thread is made, which
//! the kernel requires; a libtest harness starts its threads first.

mod common;

use std::fs::{self, File, OpenOptions};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_dbus::connection::{Connection, Error};
use atomos_dbus::message::{Flags, Kind, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{PROPERTIES, UNKNOWN_INTERFACE};
use atomos_dbus::value::{Array, Value};
use atomos_document_store::inspection::{DEADLINE, INSPECTIONS_PER_CALLER};
use atomos_document_store::mount::{self, DEVICE};
use atomos_document_store::request::{DOCUMENTS, PATH, REUSE_EXISTING, STORE};
use atomos_document_store::service::{
    FAILED, INTROSPECTION, NAME, PATIENCE, Places, Store, VIEWS, VIEWS_PER_APP,
};
use atomos_document_store::view::VALID;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_peer::{Refusal, Stranger};
use atomos_syscall::fs::{CWD, Mode, OFlags};
use atomos_syscall::mount::{
    MountAttributes, UnmountFlags, fsconfig_create, fsconfig_set_string, fsmount, fsopen,
    mount_bind, move_mount_attach, unmount,
};
use atomos_test_harness::{Failed, Threads, Trial};
use atomos_testkit_bus::bus::Bus;

use common::{EDITOR, EDITOR_ID, HOST, running_in};

/// Another app.
const VIEWER_ID: &str = "org.example.Viewer";

/// `org.freedesktop.portal.Error.NotAllowed`.
const NOT_ALLOWED: &str = "org.freedesktop.portal.Error.NotAllowed";
/// `org.freedesktop.portal.Error.NotFound`.
const NOT_FOUND: &str = "org.freedesktop.portal.Error.NotFound";
/// `org.freedesktop.portal.Error.InvalidArgument`.
const INVALID_ARGUMENT: &str = "org.freedesktop.portal.Error.InvalidArgument";

fn main() -> ExitCode {
    // Every test runs on this thread: the namespaces are the process's.
    atomos_test_harness::main(Threads::Main, |arguments| {
        let entered = if arguments.lists() {
            Ok(())
        } else {
            common::entered()
        };
        let tests: [(&str, fn()); 18] = [
            (
                "what_is_not_served_is_refused_and_a_call_that_wants_no_answer_gets_none",
                what_is_not_served_is_refused_and_a_call_that_wants_no_answer_gets_none,
            ),
            (
                "the_host_names_documents_in_a_directory_and_a_word_no_permission_is_refused",
                the_host_names_documents_in_a_directory_and_a_word_no_permission_is_refused,
            ),
            (
                "a_caller_of_another_user_is_refused",
                a_caller_of_another_user_is_refused,
            ),
            (
                "the_store_gives_at_most_its_views_of_all_apps",
                the_store_gives_at_most_its_views_of_all_apps,
            ),
            (
                "a_view_the_kernel_will_not_make_is_refused_as_failed_and_said",
                a_view_the_kernel_will_not_make_is_refused_as_failed_and_said,
            ),
            (
                "the_store_says_exactly_what_it_serves_and_refuses_the_rest_by_name",
                the_store_says_exactly_what_it_serves_and_refuses_the_rest_by_name,
            ),
            (
                "the_host_makes_grants_lists_finds_and_deletes_documents",
                the_host_makes_grants_lists_finds_and_deletes_documents,
            ),
            (
                "the_host_is_refused_what_breaks_the_interface_by_its_errors",
                the_host_is_refused_what_breaks_the_interface_by_its_errors,
            ),
            (
                "an_app_is_granted_what_its_descriptor_proves_and_passes_on_only_what_it_holds",
                an_app_is_granted_what_its_descriptor_proves_and_passes_on_only_what_it_holds,
            ),
            (
                "an_app_deletes_and_takes_back_only_what_it_holds",
                an_app_deletes_and_takes_back_only_what_it_holds,
            ),
            (
                "an_app_reusing_a_document_may_not_delete_it_and_a_call_refused_makes_none",
                an_app_reusing_a_document_may_not_delete_it_and_a_call_refused_makes_none,
            ),
            (
                "an_app_is_given_at_most_its_share_of_views",
                an_app_is_given_at_most_its_share_of_views,
            ),
            (
                "a_caller_where_apps_run_that_is_no_app_is_refused",
                a_caller_where_apps_run_that_is_no_app_is_refused,
            ),
            (
                "an_app_s_view_is_handed_over_and_reads_its_document_until_it_is_taken_back",
                an_app_s_view_is_handed_over_and_reads_its_document_until_it_is_taken_back,
            ),
            (
                "a_file_stacked_over_a_view_is_told_while_the_store_answers_the_view",
                a_file_stacked_over_a_view_is_told_while_the_store_answers_the_view,
            ),
            (
                "files_that_never_answer_are_refused_at_the_deadline_and_bound_their_caller_alone",
                files_that_never_answer_are_refused_at_the_deadline_and_bound_their_caller_alone,
            ),
            (
                "a_name_there_already_is_refused_to_an_app_which_hands_over_the_file_instead",
                a_name_there_already_is_refused_to_an_app_which_hands_over_the_file_instead,
            ),
            (
                "a_new_name_an_app_gives_reaches_the_file_it_made_and_none_another_made",
                a_new_name_an_app_gives_reaches_the_file_it_made_and_none_another_made,
            ),
        ];
        tests
            .into_iter()
            .map(|(name, test)| {
                let entered = entered.clone();
                Trial::test(name, move || {
                    entered.map_err(|why| {
                        Failed::from(format!("no namespaces of the test's own: {why}"))
                    })?;
                    test();
                    Ok(())
                })
            })
            .collect()
    })
}

/// The person's places under `home`, the test's process running in
/// `group`.
fn places(home: &Path, group: &str) -> Places {
    let (uid, gid) = common::person();
    Places {
        uid,
        gid,
        runtime: home.join("runtime"),
        processes: running_in(home, group),
    }
}

/// The store serving on `bus` over `places`: what it said to its journal,
/// once the bus stopped.
fn serving(bus: &Bus, places: Places) -> JoinHandle<String> {
    watched(bus, places, VALID).0
}

/// A journal the test reads while the store writes it.
#[derive(Clone, Default)]
struct Journal(Arc<Mutex<Vec<u8>>>);

impl Journal {
    /// What the store has said so far.
    fn said(&self) -> String {
        let bytes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

impl std::io::Write for Journal {
    fn write(&mut self, bytes: &[u8]) -> Result<usize, std::io::Error> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> Result<(), std::io::Error> {
        Ok(())
    }
}

/// The store serving on `bus` over `places`, its views telling the kernel
/// to keep what it was told for `valid`, and its journal as it is written.
fn watched(bus: &Bus, places: Places, valid: Duration) -> (JoinHandle<String>, Journal) {
    let mut connection = bus.connect();
    assert_eq!(
        connection.request_name(NAME, 4, PATIENCE).expect("asked"),
        1,
        "the store holds its name"
    );
    let journal = Journal::default();
    let mut written = journal.clone();
    let store = std::thread::spawn(move || {
        Store::new(places, valid)
            .serve(&mut connection, &mut written)
            .unwrap_or_else(|error| panic!("served: {}", atomos_error::said(&error)));
        written.said()
    });
    (store, journal)
}

/// The store stopped with its bus: what it said.
fn stopped(mut bus: Bus, store: JoinHandle<String>) -> String {
    bus.stop();
    store.join().expect("the store ended")
}

/// A call of `member` of `interface` on the store's object, holding `body`
/// and `fds`.
fn call(
    interface: ReverseDomainName,
    member: &str,
    body: Vec<Value>,
    fds: Vec<OwnedFd>,
) -> Message {
    Message::method_call(PATH, member)
        .and_then(|call| call.with_interface(interface))
        .and_then(|call| call.with_destination(NAME.word()))
        .and_then(|call| call.with_body(body))
        .map(|call| call.with_fds(fds))
        .expect("a call")
}

/// The values, and the descriptors, of the answer to `call`.
fn answer(connection: &mut Connection, call: &Message) -> (Vec<Value>, Vec<OwnedFd>) {
    let mut answer = connection
        .call(call, PATIENCE)
        .unwrap_or_else(|error| panic!("answered: {}", atomos_error::said(&error)));
    let fds = answer.take_fds();
    (answer.body().expect("a body").to_vec(), fds)
}

/// The values of the answer to `call`.
fn values(connection: &mut Connection, call: &Message) -> Vec<Value> {
    answer(connection, call).0
}

/// The error `call` is refused with.
fn refusal(connection: &mut Connection, call: &Message) -> String {
    match connection.call(call, PATIENCE) {
        Err(Error::Refused { name, .. }) => name,
        other => panic!("refused, not {other:?}"),
    }
}

/// A byte string ending in a NUL, as GLib writes a path.
fn bytes(path: &Path) -> Value {
    let mut bytes = path.as_os_str().as_bytes().to_vec();
    bytes.push(0);
    Value::Array(Array::of_bytes(&bytes))
}

/// An array of strings.
fn strings(items: &[&str]) -> Value {
    Value::Array(
        Array::new(
            Type::String,
            items.iter().map(|item| Value::from(*item)).collect(),
        )
        .expect("strings"),
    )
}

/// `Add` of `file`.
fn add(file: OwnedFd, reuse: bool) -> Message {
    call(
        DOCUMENTS,
        "Add",
        vec![Value::UnixFd(0), reuse.into(), false.into()],
        vec![file],
    )
}

/// `path` opened as `options` say.
fn opened(path: &Path, options: &OpenOptions) -> OwnedFd {
    options.open(path).expect("opened").into()
}

/// A file at `home`/`name` holding `contents`: its path.
fn file(home: &Path, name: &str, contents: &[u8]) -> PathBuf {
    let path = home.join(name);
    fs::write(&path, contents).expect("written");
    path
}

/// The one string of `values`.
fn string(values: &[Value]) -> String {
    match values {
        [Value::String(text)] => text.clone(),
        other => panic!("one string, not {other:?}"),
    }
}

/// What `Info` says of `id`: its path, and each app's permissions' words.
fn info(connection: &mut Connection, id: &str) -> (Value, Vec<(String, Vec<String>)>) {
    let values = values(
        connection,
        &call(DOCUMENTS, "Info", vec![id.into()], Vec::new()),
    );
    let [path, Value::Array(apps)] = values.as_slice() else {
        panic!("a path and the apps, not {values:?}");
    };
    let apps = apps
        .entries()
        .map(|(app, words)| {
            let words = match words {
                Value::Array(words) => words
                    .items()
                    .iter()
                    .filter_map(Value::string)
                    .map(str::to_owned)
                    .collect(),
                other => panic!("words, not {other:?}"),
            };
            (app.string().expect("an app").to_owned(), words)
        })
        .collect();
    (path.clone(), apps)
}

/// `AddNamed` of `name` in the directory `directory` holds, asking to
/// reuse a document or not.
fn named(directory: OwnedFd, name: &str, reuse: bool) -> Message {
    call(
        DOCUMENTS,
        "AddNamed",
        vec![
            Value::UnixFd(0),
            bytes(Path::new(name)),
            reuse.into(),
            false.into(),
        ],
        vec![directory],
    )
}

/// The test's process told the store as running in `group` from now on.
fn now_running_in(home: &Path, group: &str) {
    running_in(home, group);
}

/// Verifies: REQ-DOC-1. Technique: syntax. Oracle: specification.
fn the_store_says_exactly_what_it_serves_and_refuses_the_rest_by_name() {
    let bus = Bus::start("documents");
    let home = common::directory();
    let store = serving(&bus, places(home.path(), HOST));
    let mut client = bus.connect();
    let introspected = values(
        &mut client,
        &call(
            atomos_dbus::specified::INTROSPECTABLE,
            "Introspect",
            Vec::new(),
            Vec::new(),
        ),
    );
    assert_eq!(introspected, [Value::from(INTROSPECTION)]);
    assert_eq!(
        values(
            &mut client,
            &call(
                PROPERTIES,
                "Get",
                vec![DOCUMENTS.word().into(), "version".into()],
                Vec::new()
            )
        ),
        [Value::Variant(Box::new(Value::Uint32(3)))]
    );
    let all = values(
        &mut client,
        &call(
            PROPERTIES,
            "GetAll",
            vec![DOCUMENTS.word().into()],
            Vec::new(),
        ),
    );
    let [Value::Array(all)] = all.as_slice() else {
        panic!("properties, not {all:?}");
    };
    assert_eq!(
        all.entry("version"),
        Some(&Value::Variant(Box::new(Value::Uint32(3))))
    );
    for (refused, name) in [
        (
            call(
                PROPERTIES,
                "Get",
                vec![DOCUMENTS.word().into(), "colour".into()],
                Vec::new(),
            ),
            "org.freedesktop.DBus.Error.UnknownProperty",
        ),
        (
            call(
                PROPERTIES,
                "Set",
                vec![
                    DOCUMENTS.word().into(),
                    "version".into(),
                    Value::Variant(Box::new(Value::Uint32(9))),
                ],
                Vec::new(),
            ),
            "org.freedesktop.DBus.Error.PropertyReadOnly",
        ),
        (
            call(
                ReverseDomainName::standard(
                    Standard::FreeDesktop,
                    "org.freedesktop.portal.FileTransfer",
                ),
                "AddFiles",
                Vec::new(),
                Vec::new(),
            ),
            "org.freedesktop.DBus.Error.UnknownInterface",
        ),
        (
            call(DOCUMENTS, "GetHostPaths", Vec::new(), Vec::new()),
            "org.freedesktop.DBus.Error.UnknownMethod",
        ),
        (
            call(DOCUMENTS, "Delete", vec![Value::Uint32(1)], Vec::new()),
            "org.freedesktop.DBus.Error.InvalidArgs",
        ),
    ] {
        assert_eq!(refusal(&mut client, &refused), name);
    }
    let elsewhere = Message::method_call("/elsewhere", "Delete")
        .and_then(|call| call.with_interface(DOCUMENTS))
        .and_then(|call| call.with_destination(NAME.word()))
        .and_then(|call| call.with_body(vec!["x".into()]))
        .expect("a call");
    assert_eq!(
        refusal(&mut client, &elsewhere),
        "org.freedesktop.DBus.Error.UnknownObject"
    );
    stopped(bus, store);
}

/// Verifies: REQ-DOC-3, REQ-DOC-1. Technique: scenario. Oracle: specification.
fn the_host_makes_grants_lists_finds_and_deletes_documents() {
    let bus = Bus::start("documents");
    let home = common::directory();
    let store = serving(&bus, places(home.path(), HOST));
    let mut client = bus.connect();
    let path = file(home.path(), "letter.txt", b"letter");
    let read_only = OpenOptions::new().read(true).clone();
    let id = string(&values(&mut client, &add(opened(&path, &read_only), false)));
    assert_eq!(id.len(), 8, "{id}");
    // Made again, reused or not.
    assert_eq!(
        string(&values(&mut client, &add(opened(&path, &read_only), true))),
        id
    );
    let another = string(&values(&mut client, &add(opened(&path, &read_only), false)));
    assert_ne!(another, id);
    // The host's own document grants nobody.
    assert_eq!(info(&mut client, &id), (bytes(&path), Vec::new()));
    let grant = |id: &str, app: &str, words: &[&str], revoke: bool| {
        call(
            DOCUMENTS,
            if revoke {
                "RevokePermissions"
            } else {
                "GrantPermissions"
            },
            vec![id.into(), app.into(), strings(words)],
            Vec::new(),
        )
    };
    assert_eq!(
        values(
            &mut client,
            &grant(&id, EDITOR_ID, &["read", "write"], false)
        ),
        Vec::<Value>::new()
    );
    assert_eq!(
        info(&mut client, &id).1,
        [(
            EDITOR_ID.to_owned(),
            vec!["read".to_owned(), "write".to_owned()]
        )]
    );
    let listed = values(
        &mut client,
        &call(DOCUMENTS, "List", vec![EDITOR_ID.into()], Vec::new()),
    );
    let [Value::Array(listed)] = listed.as_slice() else {
        panic!("documents, not {listed:?}");
    };
    assert_eq!(listed.entry(&id), Some(&bytes(&path)));
    assert_eq!(listed.items().len(), 1);
    let lookup = |path: &Path| call(DOCUMENTS, "Lookup", vec![bytes(path)], Vec::new());
    let found = string(&values(&mut client, &lookup(&path)));
    assert!(found == id || found == another, "{found}");
    assert_eq!(
        string(&values(&mut client, &lookup(&home.path().join("none")))),
        ""
    );
    values(&mut client, &grant(&id, EDITOR_ID, &["write"], true));
    assert_eq!(
        info(&mut client, &id).1,
        [(EDITOR_ID.to_owned(), vec!["read".to_owned()])]
    );
    // Deleted, it is no more; the file stays.
    values(
        &mut client,
        &call(DOCUMENTS, "Delete", vec![id.as_str().into()], Vec::new()),
    );
    assert_eq!(
        refusal(
            &mut client,
            &call(DOCUMENTS, "Info", vec![id.as_str().into()], Vec::new())
        ),
        NOT_FOUND
    );
    assert_eq!(fs::read(&path).expect("read"), b"letter");
    // The host has no view, and no mount point to see one at.
    assert_eq!(
        refusal(
            &mut client,
            &call(DOCUMENTS, "GetMountPoint", Vec::new(), Vec::new())
        ),
        NOT_ALLOWED
    );
    assert_eq!(
        refusal(&mut client, &call(STORE, "Mount", Vec::new(), Vec::new())),
        NOT_ALLOWED
    );
    let journal = stopped(bus, store);
    assert!(
        journal.contains(&format!(
            "the host made document {id} of {}",
            path.display()
        )),
        "{journal}"
    );
}

/// Verifies: REQ-DOC-1. Technique: partition. Oracle: specification.
fn the_host_is_refused_what_breaks_the_interface_by_its_errors() {
    let bus = Bus::start("documents");
    let home = common::directory();
    let store = serving(&bus, places(home.path(), HOST));
    let mut client = bus.connect();
    let path = file(home.path(), "letter.txt", b"letter");
    let read_only = OpenOptions::new().read(true).clone();
    let id = string(&values(&mut client, &add(opened(&path, &read_only), false)));
    let grant = |id: &str, app: &str, words: &[&str], revoke: bool| {
        call(
            DOCUMENTS,
            if revoke {
                "RevokePermissions"
            } else {
                "GrantPermissions"
            },
            vec![id.into(), app.into(), strings(words)],
            Vec::new(),
        )
    };
    // A word the portal does not define, an app's id that is none, a
    // document that is not there.
    assert_eq!(
        refusal(&mut client, &grant(&id, EDITOR_ID, &["execute"], false)),
        INVALID_ARGUMENT
    );
    assert_eq!(
        refusal(&mut client, &grant(&id, "no app", &["read"], false)),
        INVALID_ARGUMENT
    );
    assert_eq!(
        refusal(&mut client, &grant("00000000", EDITOR_ID, &["read"], false)),
        NOT_FOUND
    );
    // A descriptor opened for writing alone, a directory, flags of a later
    // version: refused as arguments.
    let write_only = OpenOptions::new().write(true).clone();
    assert_eq!(
        refusal(&mut client, &add(opened(&path, &write_only), false)),
        INVALID_ARGUMENT
    );
    let directory: OwnedFd = File::open(home.path()).expect("opened").into();
    assert_eq!(
        refusal(&mut client, &add(directory, false)),
        INVALID_ARGUMENT
    );
    let full = call(
        DOCUMENTS,
        "AddFull",
        vec![
            Value::Array(Array::new(Type::UnixFd, vec![Value::UnixFd(0)]).expect("an array")),
            Value::Uint32(8),
            "".into(),
            strings(&[]),
        ],
        vec![opened(&path, &read_only)],
    );
    assert_eq!(refusal(&mut client, &full), INVALID_ARGUMENT);
    stopped(bus, store);
}

/// Verifies: REQ-DOC-3, REQ-DOC-2. Technique: decision-table. Oracle: specification.
fn an_app_is_granted_what_its_descriptor_proves_and_passes_on_only_what_it_holds() {
    let bus = Bus::start("documents");
    let home = common::directory();
    let places = places(home.path(), EDITOR);
    let runtime = places.runtime.clone();
    let store = serving(&bus, places);
    let mut client = bus.connect();
    let path = file(home.path(), "photo.jpg", b"photo");
    let read_only = OpenOptions::new().read(true).clone();
    let id = string(&values(&mut client, &add(opened(&path, &read_only), false)));
    // A descriptor that reads proves read: write is not granted.
    now_running_in(home.path(), HOST);
    assert_eq!(
        info(&mut client, &id).1,
        [(
            EDITOR_ID.to_owned(),
            vec![
                "read".to_owned(),
                "grant-permissions".to_owned(),
                "delete".to_owned()
            ]
        )]
    );
    now_running_in(home.path(), EDITOR);
    let grant = |app: &str, words: &[&str]| {
        call(
            DOCUMENTS,
            "GrantPermissions",
            vec![id.as_str().into(), app.into(), strings(words)],
            Vec::new(),
        )
    };
    // It passes on what it holds, never more.
    assert_eq!(
        refusal(&mut client, &grant(VIEWER_ID, &["write"])),
        NOT_ALLOWED
    );
    values(&mut client, &grant(VIEWER_ID, &["read"]));
    // It reads nothing of the files beyond its own.
    for refused in [
        call(DOCUMENTS, "Lookup", vec![bytes(&path)], Vec::new()),
        call(DOCUMENTS, "Info", vec![id.as_str().into()], Vec::new()),
        call(DOCUMENTS, "List", vec![EDITOR_ID.into()], Vec::new()),
    ] {
        assert_eq!(refusal(&mut client, &refused), NOT_ALLOWED);
    }
    // It sees its view where its toolkit looks.
    assert_eq!(
        values(
            &mut client,
            &call(DOCUMENTS, "GetMountPoint", Vec::new(), Vec::new())
        ),
        [bytes(&runtime.join("doc"))]
    );
    // Read and write through a descriptor that does both, by AddFull; to
    // another app what it grants itself, never more than the descriptor
    // proves.
    let read_write = OpenOptions::new().read(true).write(true).clone();
    let full = |app: &str, words: &[&str], options: &OpenOptions| {
        call(
            DOCUMENTS,
            "AddFull",
            vec![
                Value::Array(Array::new(Type::UnixFd, vec![Value::UnixFd(0)]).expect("an array")),
                Value::Uint32(0),
                app.into(),
                strings(words),
            ],
            vec![opened(&path, options)],
        )
    };
    let added = values(&mut client, &full("", &["read", "write"], &read_write));
    let [Value::Array(ids), Value::Array(extra)] = added.as_slice() else {
        panic!("ids and more, not {added:?}");
    };
    assert_eq!(ids.items().len(), 1);
    assert_eq!(
        extra.entry("mountpoint"),
        Some(&Value::Variant(Box::new(bytes(&runtime.join("doc")))))
    );
    let passed = values(&mut client, &full(VIEWER_ID, &["read"], &read_write));
    let [Value::Array(passed), _] = passed.as_slice() else {
        panic!("ids and more, not {passed:?}");
    };
    let [Value::String(passed)] = passed.items() else {
        panic!("one id, not {passed:?}");
    };
    for (app, words) in [(VIEWER_ID, &["read", "write"][..]), (EDITOR_ID, &["write"])] {
        assert_eq!(
            refusal(&mut client, &full(app, words, &read_only)),
            NOT_ALLOWED,
            "{app} {words:?}"
        );
    }
    now_running_in(home.path(), HOST);
    let both = ["read", "write", "grant-permissions", "delete"].map(str::to_owned);
    assert_eq!(
        info(&mut client, passed).1,
        [
            (EDITOR_ID.to_owned(), both.to_vec()),
            (VIEWER_ID.to_owned(), vec!["read".to_owned()])
        ]
    );
    stopped(bus, store);
}

/// Verifies: REQ-DOC-3, REQ-DOC-4. Technique: decision-table. Oracle: specification.
fn an_app_reusing_a_document_may_not_delete_it_and_a_call_refused_makes_none() {
    let bus = Bus::start("documents");
    let home = common::directory();
    let store = serving(&bus, places(home.path(), HOST));
    let mut client = bus.connect();
    let path = file(home.path(), "shared.txt", b"shared");
    let read_only = OpenOptions::new().read(true).clone();
    // The host's document for another app, reused by the editor: it is
    // granted to read and pass on, never to delete what is not its own.
    let full = |app: &str, words: &[&str], fds: Vec<OwnedFd>, flags: u32| {
        let indices = (0..fds.len())
            .map(|index| Value::UnixFd(u32::try_from(index).expect("few")))
            .collect();
        call(
            DOCUMENTS,
            "AddFull",
            vec![
                Value::Array(Array::new(Type::UnixFd, indices).expect("an array")),
                Value::Uint32(flags),
                app.into(),
                strings(words),
            ],
            fds,
        )
    };
    let hosts = values(
        &mut client,
        &full(VIEWER_ID, &["read"], vec![opened(&path, &read_only)], 0),
    );
    let [Value::Array(hosts), _] = hosts.as_slice() else {
        panic!("ids and more, not {hosts:?}");
    };
    let [Value::String(hosts)] = hosts.items() else {
        panic!("one id, not {hosts:?}");
    };
    now_running_in(home.path(), EDITOR);
    let reused = string(&values(&mut client, &add(opened(&path, &read_only), true)));
    assert_eq!(&reused, hosts);
    assert_eq!(
        refusal(
            &mut client,
            &call(
                DOCUMENTS,
                "Delete",
                vec![reused.as_str().into()],
                Vec::new()
            )
        ),
        NOT_ALLOWED
    );
    // Nor, reusing it, is it granted grant-permissions.
    reusing_passes_nothing_on(&mut client, &reused, &path);
    now_running_in(home.path(), HOST);
    assert_eq!(
        info(&mut client, &reused).1,
        [
            (EDITOR_ID.to_owned(), vec!["read".to_owned()]),
            (VIEWER_ID.to_owned(), vec!["read".to_owned()])
        ]
    );
    // Two files, the second's descriptor reading nothing: the call is
    // refused whole, the first file's new document gone with it.
    let first = file(home.path(), "first.txt", b"first");
    let second = file(home.path(), "second.txt", b"second");
    let write_only = OpenOptions::new().write(true).clone();
    now_running_in(home.path(), EDITOR);
    let halfway = full(
        "",
        &[],
        vec![opened(&first, &read_only), opened(&second, &write_only)],
        0,
    );
    assert_eq!(refusal(&mut client, &halfway), INVALID_ARGUMENT);
    now_running_in(home.path(), HOST);
    let listed = values(
        &mut client,
        &call(DOCUMENTS, "List", vec![EDITOR_ID.into()], Vec::new()),
    );
    let [Value::Array(listed)] = listed.as_slice() else {
        panic!("a dictionary, not {listed:?}");
    };
    assert_eq!(listed.items().len(), 1, "{listed:?}");
    // A document reused, then a pipe: the call is refused whole, and what
    // it granted on the document it reused is taken back with it.
    let (pipe, _writer) = std::io::pipe().expect("a pipe");
    let granted_before = info(&mut client, &reused).1;
    let reusing = full(
        "org.example.Other",
        &["read"],
        vec![opened(&path, &read_only), OwnedFd::from(pipe)],
        REUSE_EXISTING,
    );
    assert_eq!(refusal(&mut client, &reusing), INVALID_ARGUMENT);
    assert_eq!(info(&mut client, &reused).1, granted_before);
    stopped(bus, store);
}

/// What an app reusing the document `reused` of the file at `path` may not,
/// holding no grant-permissions on it: take back the viewer's permission,
/// or grant a third app, by a grant or by reusing the document again.
fn reusing_passes_nothing_on(client: &mut Connection, reused: &str, path: &Path) {
    let third = "org.example.Third";
    let descriptors = Array::new(Type::UnixFd, vec![Value::UnixFd(0)]).expect("an array");
    for refused in [
        call(
            DOCUMENTS,
            "RevokePermissions",
            vec![reused.into(), VIEWER_ID.into(), strings(&["read"])],
            Vec::new(),
        ),
        call(
            DOCUMENTS,
            "GrantPermissions",
            vec![reused.into(), third.into(), strings(&["read"])],
            Vec::new(),
        ),
        call(
            DOCUMENTS,
            "AddFull",
            vec![
                Value::Array(descriptors),
                Value::Uint32(REUSE_EXISTING),
                third.into(),
                strings(&["read"]),
            ],
            vec![opened(path, OpenOptions::new().read(true))],
        ),
    ] {
        assert_eq!(refusal(client, &refused), NOT_ALLOWED);
    }
}

/// Verifies: REQ-DOC-10. Technique: boundary. Oracle: specification.
fn an_app_is_given_at_most_its_share_of_views() {
    let bus = Bus::start("documents");
    let home = common::directory();
    let store = serving(&bus, places(home.path(), EDITOR));
    let mut client = bus.connect();
    let mount = call(STORE, "Mount", Vec::new(), Vec::new());
    // Each view held, as a helper holds it until it is attached.
    let held: Vec<OwnedFd> = (0..VIEWS_PER_APP)
        .map(|_| answer(&mut client, &mount).1.pop().expect("a mount"))
        .collect();
    assert_eq!(refusal(&mut client, &mount), NOT_ALLOWED);
    drop(held);
    let journal = stopped(bus, store);
    assert_eq!(
        journal.matches("was given its view").count(),
        VIEWS_PER_APP,
        "{journal}"
    );
}

/// Verifies: REQ-DOC-3. Technique: decision-table. Oracle: specification.
fn an_app_deletes_and_takes_back_only_what_it_holds() {
    let bus = Bus::start("documents");
    let home = common::directory();
    let store = serving(&bus, places(home.path(), EDITOR));
    let mut client = bus.connect();
    let path = file(home.path(), "photo.jpg", b"photo");
    let read_only = OpenOptions::new().read(true).clone();
    // A document the host granted it to read alone, it may not delete.
    now_running_in(home.path(), HOST);
    let hosts = string(&values(&mut client, &add(opened(&path, &read_only), false)));
    values(
        &mut client,
        &call(
            DOCUMENTS,
            "GrantPermissions",
            vec![hosts.as_str().into(), EDITOR_ID.into(), strings(&["read"])],
            Vec::new(),
        ),
    );
    now_running_in(home.path(), EDITOR);
    assert_eq!(
        refusal(
            &mut client,
            &call(DOCUMENTS, "Delete", vec![hosts.as_str().into()], Vec::new())
        ),
        NOT_ALLOWED
    );
    // Nor take back another app's, nor its own: without
    // grant-permissions it takes back nothing, as the portal's
    // RevokePermissions asks.
    let revoke_on = |id: &str, app: &str| {
        call(
            DOCUMENTS,
            "RevokePermissions",
            vec![id.into(), app.into(), strings(&["read"])],
            Vec::new(),
        )
    };
    let revoke = |app: &str| revoke_on(&hosts, app);
    now_running_in(home.path(), HOST);
    values(
        &mut client,
        &call(
            DOCUMENTS,
            "GrantPermissions",
            vec![hosts.as_str().into(), VIEWER_ID.into(), strings(&["read"])],
            Vec::new(),
        ),
    );
    // A document the host granted only the viewer is, to the editor, no
    // document at all.
    let viewers = string(&values(&mut client, &add(opened(&path, &read_only), false)));
    values(
        &mut client,
        &call(
            DOCUMENTS,
            "GrantPermissions",
            vec![
                viewers.as_str().into(),
                VIEWER_ID.into(),
                strings(&["read"]),
            ],
            Vec::new(),
        ),
    );
    now_running_in(home.path(), EDITOR);
    assert_eq!(refusal(&mut client, &revoke(VIEWER_ID)), NOT_ALLOWED);
    assert_eq!(
        refusal(&mut client, &revoke_on(&viewers, VIEWER_ID)),
        NOT_FOUND
    );
    now_running_in(home.path(), HOST);
    assert_eq!(
        info(&mut client, &hosts).1,
        [
            (EDITOR_ID.to_owned(), vec!["read".to_owned()]),
            (VIEWER_ID.to_owned(), vec!["read".to_owned()])
        ]
    );
    // Its own it always gives up.
    now_running_in(home.path(), EDITOR);
    values(&mut client, &revoke(EDITOR_ID));
    now_running_in(home.path(), HOST);
    assert_eq!(
        info(&mut client, &hosts).1,
        [(VIEWER_ID.to_owned(), vec!["read".to_owned()])]
    );
    stopped(bus, store);
}

/// Verifies: REQ-DOC-2, REQ-DOC-9. Technique: partition. Oracle: specification.
fn a_caller_where_apps_run_that_is_no_app_is_refused() {
    let bus = Bus::start("documents");
    let home = common::directory();
    let store = serving(
        &bus,
        places(home.path(), "app.slice/app-org.x.slice/run-u7.scope"),
    );
    let mut client = bus.connect();
    let path = file(home.path(), "a.txt", b"a");
    let read_only = OpenOptions::new().read(true).clone();
    assert_eq!(
        refusal(&mut client, &add(opened(&path, &read_only), false)),
        NOT_ALLOWED
    );
    assert_eq!(
        refusal(&mut client, &call(STORE, "Mount", Vec::new(), Vec::new())),
        NOT_ALLOWED
    );
    let journal = stopped(bus, store);
    assert!(
        journal.contains("runs as no app where apps run"),
        "{journal}"
    );
}

/// Verifies: REQ-DOC-9, REQ-DOC-11, REQ-DOC-6. Technique: scenario. Oracle: observation.
fn an_app_s_view_is_handed_over_and_reads_its_document_until_it_is_taken_back() {
    let bus = Bus::start("documents");
    let home = common::directory();
    let store = serving(&bus, places(home.path(), EDITOR));
    let mut client = bus.connect();
    let path = file(home.path(), "story.txt", b"once upon a time");
    let read_only = OpenOptions::new().read(true).clone();
    let id = string(&values(&mut client, &add(opened(&path, &read_only), false)));
    let (handed, mut fds) = answer(&mut client, &call(STORE, "Mount", Vec::new(), Vec::new()));
    assert_eq!(handed, [Value::UnixFd(0)]);
    let mounted = fds.pop().expect("a mount");
    let place = home.path().join("view");
    fs::create_dir(&place).expect("made");
    move_mount_attach(&mounted, CWD, &place).expect("attached");
    let seen = place.join(&id).join("story.txt");
    assert_eq!(fs::read(&seen).expect("read"), b"once upon a time");
    // A file of its view handed to the store is the document it is, told
    // without a request to the view the store's one thread answers; a
    // view's directory makes no document.
    let again = string(&values(&mut client, &add(opened(&seen, &read_only), false)));
    assert_eq!(again, id);
    // Through it, the app passes on only what it holds.
    let passed = |words: &[&str]| {
        let descriptors = Array::new(Type::UnixFd, vec![Value::UnixFd(0)]).expect("an array");
        let arguments = vec![
            Value::Array(descriptors),
            Value::Uint32(0),
            VIEWER_ID.into(),
            strings(words),
        ];
        call(
            DOCUMENTS,
            "AddFull",
            arguments,
            vec![opened(&seen, &read_only)],
        )
    };
    assert_eq!(refusal(&mut client, &passed(&["write"])), NOT_ALLOWED);
    let in_view = call(
        DOCUMENTS,
        "AddNamed",
        vec![
            Value::UnixFd(0),
            bytes(Path::new("new.txt")),
            false.into(),
            false.into(),
        ],
        vec![File::open(place.join(&id)).expect("opened").into()],
    );
    assert_eq!(refusal(&mut client, &in_view), NOT_ALLOWED);
    // The host hands it on to another app, as a portal hands on a file an
    // app gave it: the same document, granted to that app too.
    now_running_in(home.path(), HOST);
    a_call_refused_whole_takes_back_its_grant_on_a_view_s_document(&mut client, &seen, &id);
    let handed = values(&mut client, &passed(&["read"]));
    let [Value::Array(ids), _] = handed.as_slice() else {
        panic!("ids and more, not {handed:?}");
    };
    assert_eq!(ids.items(), [Value::String(id.clone())]);
    assert!(
        info(&mut client, &id)
            .1
            .contains(&(VIEWER_ID.to_owned(), vec!["read".to_owned()]))
    );
    now_running_in(home.path(), EDITOR);
    // A file open before, whose page the kernel keeps.
    let file = File::open(&seen).expect("opened");
    let mut buffer = [0_u8; 4];
    std::os::unix::fs::FileExt::read_at(&file, &mut buffer, 0).expect("read");
    assert_eq!(&buffer, b"once");
    // Taken back by the host: every request is refused at once, and the
    // kernel, told by the store's notice, drops the page it kept.
    now_running_in(home.path(), HOST);
    values(
        &mut client,
        &call(
            DOCUMENTS,
            "RevokePermissions",
            vec![
                id.as_str().into(),
                EDITOR_ID.into(),
                strings(&["read", "grant-permissions", "delete"]),
            ],
            Vec::new(),
        ),
    );
    assert!(fs::read(&seen).is_err());
    // The notice is written by a thread of the store's: the page goes
    // when the kernel has taken it, which the test waits for.
    let deadline = Instant::now() + PATIENCE;
    while std::os::unix::fs::FileExt::read_at(&file, &mut buffer, 0).is_ok() {
        assert!(Instant::now() < deadline, "the kernel kept the page");
        std::thread::yield_now();
    }
    assert!(
        fs::read_dir(&place).expect("listed").next().is_none(),
        "the view lists nothing"
    );
    // Deleted while the view is there: its handles in every view go too.
    let deleted = call(DOCUMENTS, "Delete", vec![id.as_str().into()], Vec::new());
    values(&mut client, &deleted);
    drop(file);
    unmount(&place, UnmountFlags::DETACH).expect("detached");
    let journal = stopped(bus, store);
    assert!(
        journal.contains(&format!("app {EDITOR_ID} was given its view")),
        "{journal}"
    );
}

/// Verifies: REQ-DOC-1. Technique: partition. Oracle: specification.
fn what_is_not_served_is_refused_and_a_call_that_wants_no_answer_gets_none() {
    let bus = Bus::start("documents");
    let home = common::directory();
    let store = serving(&bus, places(home.path(), HOST));
    let mut client = bus.connect();
    let nothing = "org.example.Nothing";
    for refused in [
        call(
            PROPERTIES,
            "Get",
            vec![nothing.into(), "x".into()],
            Vec::new(),
        ),
        call(PROPERTIES, "GetAll", vec![nothing.into()], Vec::new()),
    ] {
        assert_eq!(refusal(&mut client, &refused), UNKNOWN_INTERFACE.word());
    }
    let all = values(
        &mut client,
        &call(PROPERTIES, "GetAll", vec![STORE.word().into()], Vec::new()),
    );
    let [Value::Array(all)] = all.as_slice() else {
        panic!("a dictionary, not {all:?}");
    };
    assert!(all.items().is_empty(), "{all:?}");
    // A call that wants no answer gets none: nothing but signals comes
    // before the next call's answer.
    let quiet = call(DOCUMENTS, "GetMountPoint", Vec::new(), Vec::new())
        .with_flags(Flags::NO_REPLY_EXPECTED);
    client.send(&quiet, PATIENCE).expect("sent");
    values(
        &mut client,
        &call(
            PROPERTIES,
            "Get",
            vec![DOCUMENTS.word().into(), "version".into()],
            Vec::new(),
        ),
    );
    while let Some(message) = client.receive(Duration::ZERO).expect("received") {
        assert_eq!(message.kind(), Kind::Signal, "{message:?}");
    }
    stopped(bus, store);
}

/// Verifies: REQ-DOC-1, REQ-DOC-4. Technique: partition. Oracle: specification.
fn the_host_names_documents_in_a_directory_and_a_word_no_permission_is_refused() {
    let bus = Bus::start("documents");
    let home = common::directory();
    let store = serving(&bus, places(home.path(), HOST));
    let mut client = bus.connect();
    let folder = home.path().join("folder");
    fs::create_dir(&folder).expect("made");
    let directory = || -> OwnedFd { File::open(&folder).expect("opened").into() };
    let named = call(
        DOCUMENTS,
        "AddNamed",
        vec![
            Value::UnixFd(0),
            bytes(Path::new("new.txt")),
            false.into(),
            false.into(),
        ],
        vec![directory()],
    );
    let id = string(&values(&mut client, &named));
    assert_eq!(info(&mut client, &id).0, bytes(&folder.join("new.txt")));
    let full = call(
        DOCUMENTS,
        "AddNamedFull",
        vec![
            Value::UnixFd(0),
            bytes(Path::new("other.txt")),
            Value::Uint32(0),
            VIEWER_ID.into(),
            strings(&["read"]),
        ],
        vec![directory()],
    );
    let answered = values(&mut client, &full);
    let [Value::String(other), Value::Array(extra)] = answered.as_slice() else {
        panic!("an id and more, not {answered:?}");
    };
    assert!(extra.items().is_empty(), "the host has no view: {extra:?}");
    assert_eq!(
        info(&mut client, other).1,
        [(VIEWER_ID.to_owned(), vec!["read".to_owned()])]
    );
    let path = file(home.path(), "a.txt", b"a");
    let unknown = call(
        DOCUMENTS,
        "AddFull",
        vec![
            Value::Array(Array::new(Type::UnixFd, vec![Value::UnixFd(0)]).expect("an array")),
            Value::Uint32(0),
            VIEWER_ID.into(),
            strings(&["execute"]),
        ],
        vec![opened(&path, OpenOptions::new().read(true))],
    );
    assert_eq!(refusal(&mut client, &unknown), INVALID_ARGUMENT);
    stopped(bus, store);
}

/// Verifies: REQ-DOC-2. Technique: partition. Oracle: specification.
fn a_caller_of_another_user_is_refused() {
    let bus = Bus::start("documents");
    let home = common::directory();
    let mut places = places(home.path(), HOST);
    places.uid += 1;
    let store = serving(&bus, places);
    let mut client = bus.connect();
    let path = file(home.path(), "a.txt", b"a");
    assert_eq!(
        refusal(
            &mut client,
            &add(opened(&path, OpenOptions::new().read(true)), false)
        ),
        NOT_ALLOWED
    );
    // Refused by the person's-user bound: the bus named the caller's own
    // user, not the store's person -- root or another user, never a number.
    let journal = stopped(bus, store);
    let (caller, _) = common::person();
    let unserved = Refusal::Unserved {
        rule: 0,
        user: Stranger::of(caller),
    };
    assert!(
        journal.contains(&format!("it may not ask the store: {unserved}")),
        "{journal}"
    );
}

/// Verifies: REQ-DOC-10. Technique: boundary. Oracle: specification.
fn the_store_gives_at_most_its_views_of_all_apps() {
    let bus = Bus::start("documents");
    let home = common::directory();
    let store = serving(&bus, places(home.path(), HOST));
    let mut client = bus.connect();
    let mount = call(STORE, "Mount", Vec::new(), Vec::new());
    let apps = VIEWS / VIEWS_PER_APP;
    let mut held: Vec<OwnedFd> = Vec::new();
    for app in 0..=apps {
        now_running_in(
            home.path(),
            &format!("app.slice/app-org.example.App{app}.service"),
        );
        if app == apps {
            assert_eq!(refusal(&mut client, &mount), NOT_ALLOWED);
        } else {
            for _ in 0..VIEWS_PER_APP {
                held.extend(answer(&mut client, &mount).1);
            }
        }
    }
    assert_eq!(held.len(), VIEWS);
    drop(held);
    let journal = stopped(bus, store);
    assert_eq!(journal.matches("was given its view").count(), VIEWS);
}

/// Verifies: REQ-DOC-9. Technique: fault-injection. Oracle: specification.
fn a_view_the_kernel_will_not_make_is_refused_as_failed_and_said() {
    let bus = Bus::start("documents");
    let home = common::directory();
    let store = serving(&bus, places(home.path(), EDITOR));
    let mut client = bus.connect();
    // In the test's own mount namespace the FUSE device is a plain file:
    // the kernel makes no FUSE file system of it.
    let plain = file(home.path(), "plain", b"");
    mount_bind(&plain, DEVICE).expect("bound");
    let refused = refusal(&mut client, &call(STORE, "Mount", Vec::new(), Vec::new()));
    unmount(DEVICE, UnmountFlags::DETACH).expect("unbound");
    assert_eq!(refused, FAILED.word());
    let journal = stopped(bus, store);
    assert!(
        journal.contains(&format!("app {EDITOR_ID} was given no view")),
        "{journal}"
    );
}

/// A file of a view, then a pipe, handed by the host to another app: the
/// call is refused whole, and the grant it made on the view's document
/// `id` -- the file at `seen` -- is taken back with it.
fn a_call_refused_whole_takes_back_its_grant_on_a_view_s_document(
    client: &mut Connection,
    seen: &Path,
    id: &str,
) {
    // A file of the view, then a pipe: refused whole, the grant on the
    // view's document taken back with it.
    let (pipe, _writer) = std::io::pipe().expect("a pipe");
    let halfway = call(
        DOCUMENTS,
        "AddFull",
        vec![
            Value::Array(
                Array::new(Type::UnixFd, vec![Value::UnixFd(0), Value::UnixFd(1)])
                    .expect("an array"),
            ),
            Value::Uint32(0),
            "org.example.Other".into(),
            strings(&["read"]),
        ],
        vec![
            opened(seen, OpenOptions::new().read(true)),
            OwnedFd::from(pipe),
        ],
    );
    assert_eq!(refusal(client, &halfway), INVALID_ARGUMENT);
    assert_eq!(
        info(client, id).1,
        [(
            EDITOR_ID.to_owned(),
            vec![
                "read".to_owned(),
                "grant-permissions".to_owned(),
                "delete".to_owned()
            ]
        )]
    );
}

/// Verifies: REQ-DOC-11. Technique: fault-injection. Oracle: observation.
///
/// An overlay whose lower layer is an app's view, as an app with user
/// namespaces of its own may mount: its file's device is the overlay's, so
/// the store asks what the file is, and once the view's attributes have
/// expired that question is a request to the view itself. A worker asks
/// it while the store's thread answers the view: the call is answered.
/// The view keeps nothing it told the kernel (a validity of none), so
/// every question is such a request, with no clock waited on.
fn a_file_stacked_over_a_view_is_told_while_the_store_answers_the_view() {
    let bus = Bus::start("documents");
    let home = common::directory();
    let (store, _) = watched(&bus, places(home.path(), EDITOR), Duration::ZERO);
    let mut client = bus.connect();
    let path = file(home.path(), "story.txt", b"once upon a time");
    let read_only = OpenOptions::new().read(true).clone();
    let id = string(&values(&mut client, &add(opened(&path, &read_only), false)));
    let mut fds = answer(&mut client, &call(STORE, "Mount", Vec::new(), Vec::new())).1;
    let view = home.path().join("view");
    let (empty, merged) = (home.path().join("empty"), home.path().join("merged"));
    for directory in [&view, &empty, &merged] {
        fs::create_dir(directory).expect("made");
    }
    move_mount_attach(fds.pop().expect("a mount"), CWD, &view).expect("attached");
    // Read first, as an app reads its view: an overlay copies its root's
    // attributes when it is made, and a FUSE root has none it was told
    // until the kernel has asked (mode 0, the machine's root's).
    assert_eq!(fs::read_dir(&view).expect("listed").count(), 1);
    let context = fsopen("overlay").expect("a context");
    // One layer at a time, the view on top: a string the kernel takes for
    // a mount is at most 256 bytes, and a test's directories may be deep.
    for layer in [&view, &empty] {
        fsconfig_set_string(&context, "lowerdir+", layer.as_path()).expect("set");
    }
    fsconfig_create(&context).expect("made");
    let overlay =
        fsmount(&context, MountAttributes::NOSUID | MountAttributes::NODEV).expect("mounted");
    move_mount_attach(&overlay, CWD, &merged).expect("attached");
    let stacked = opened(&merged.join(&id).join("story.txt"), &read_only);
    // The view's attributes of the file are kept by nothing: telling it
    // asks the view.
    now_running_in(home.path(), HOST);
    let made = string(&values(&mut client, &add(stacked, false)));
    assert_ne!(made, id, "the overlay's file is no file of a view");
    assert_eq!(
        fs::read(view.join(&id).join("story.txt")).expect("read"),
        b"once upon a time"
    );
    values(
        &mut client,
        &call(DOCUMENTS, "Delete", vec![made.as_str().into()], Vec::new()),
    );
    unmount(&merged, UnmountFlags::DETACH).expect("detached");
    unmount(&view, UnmountFlags::DETACH).expect("detached");
    stopped(bus, store);
}

/// Verifies: REQ-DOC-10, REQ-DOC-11. Technique: fault-injection, boundary. Oracle: specification.
///
/// A FUSE file system nobody serves: its root's descriptor is handed over
/// with a name to make, and telling the directory waits for ever. Each
/// call is refused at the store's deadline, a caller's further calls are
/// refused at its bound while its workers wait, the store answers
/// everything else meanwhile, and when the file system ends the workers
/// end and the store says so.
fn files_that_never_answer_are_refused_at_the_deadline_and_bound_their_caller_alone() {
    let bus = Bus::start("documents");
    let home = common::directory();
    let (store, journal) = watched(&bus, places(home.path(), HOST), VALID);
    let mut client = bus.connect();
    let (uid, gid) = common::person();
    let silent = mount::connected(uid, gid).expect("a file system nobody serves");
    let named = |root: &OwnedFd| {
        call(
            DOCUMENTS,
            "AddNamed",
            vec![
                Value::UnixFd(0),
                bytes(Path::new("never.txt")),
                false.into(),
                false.into(),
            ],
            vec![root.try_clone().expect("a copy")],
        )
    };
    let started = Instant::now();
    let serials: Vec<_> = (0..INSPECTIONS_PER_CALLER)
        .map(|_| client.send(&named(&silent.mount), PATIENCE).expect("sent"))
        .collect();
    // The caller's bound reached: refused at once, as everything else is
    // answered at once.
    assert_eq!(refusal(&mut client, &named(&silent.mount)), NOT_ALLOWED);
    values(
        &mut client,
        &call(
            PROPERTIES,
            "Get",
            vec![DOCUMENTS.word().into(), "version".into()],
            Vec::new(),
        ),
    );
    assert!(
        started.elapsed() < DEADLINE,
        "the store waited on the files"
    );
    let mut refused = Vec::new();
    while refused.len() < serials.len() {
        let message = client
            .receive(PATIENCE)
            .expect("received")
            .expect("a message");
        if message
            .reply_serial()
            .is_some_and(|serial| serials.contains(&serial))
        {
            assert_eq!(
                message.error_name().map(ToString::to_string).as_deref(),
                Some(FAILED.word())
            );
            refused.push(message.error_text().unwrap_or_default().to_owned());
        }
    }
    assert!(started.elapsed() >= DEADLINE, "refused before the deadline");
    assert!(refused[0].contains("does not answer"), "{refused:?}");
    // The file system ends: every worker left waiting ends, and is said.
    drop(silent);
    let deadline = Instant::now() + PATIENCE;
    while journal.said().matches("ended after").count() < INSPECTIONS_PER_CALLER {
        assert!(Instant::now() < deadline, "{}", journal.said());
        std::thread::yield_now();
    }
    let path = file(home.path(), "a.txt", b"a");
    let read_only = OpenOptions::new().read(true).clone();
    string(&values(&mut client, &add(opened(&path, &read_only), false)));
    let said = stopped(bus, store);
    assert_eq!(
        said.matches("is refused and its worker left waiting")
            .count(),
        INSPECTIONS_PER_CALLER,
        "{said}"
    );
}

/// Verifies: REQ-DOC-14. Technique: decision-table. Oracle: specification.
fn a_name_there_already_is_refused_to_an_app_which_hands_over_the_file_instead() {
    let bus = Bus::start("documents");
    let home = common::directory();
    let store = serving(&bus, places(home.path(), EDITOR));
    let mut client = bus.connect();
    let folder = home.path().join("folder");
    fs::create_dir(&folder).expect("made");
    let there = file(&folder, "there.txt", b"the person's");
    std::os::unix::fs::symlink("there.txt", folder.join("link")).expect("linked");
    let directory = || -> OwnedFd { File::open(&folder).expect("opened").into() };
    // A file there, or anything else, is not the app's to name, reused or
    // not.
    for (name, reuse) in [("there.txt", false), ("there.txt", true), ("link", false)] {
        assert_eq!(
            refusal(&mut client, &named(directory(), name, reuse)),
            NOT_ALLOWED,
            "{name}"
        );
    }
    // A descriptor opened as a path alone proves nothing of an app's, a
    // file's or a directory's: refused, as it reads nothing.
    let path_alone = |path: &Path, flags: OFlags| -> OwnedFd {
        atomos_syscall::fs::open(path, flags, Mode::empty()).expect("opened")
    };
    assert_eq!(
        refusal(&mut client, &add(path_alone(&there, OFlags::PATH), false)),
        NOT_ALLOWED
    );
    let in_folder = path_alone(&folder, OFlags::PATH | OFlags::DIRECTORY);
    assert_eq!(
        refusal(&mut client, &named(in_folder, "new.txt", false)),
        NOT_ALLOWED
    );
    // Its own descriptor, opened to read, proves read alone.
    let read_only = OpenOptions::new().read(true).clone();
    let added = string(&values(
        &mut client,
        &add(opened(&there, &read_only), false),
    ));
    // The host names it as before.
    now_running_in(home.path(), HOST);
    assert_eq!(
        info(&mut client, &added).1,
        [(
            EDITOR_ID.to_owned(),
            ["read", "grant-permissions", "delete"]
                .map(str::to_owned)
                .to_vec()
        )]
    );
    let hosts = string(&values(
        &mut client,
        &named(directory(), "there.txt", false),
    ));
    assert_eq!(info(&mut client, &hosts).0, bytes(&there));
    let journal = stopped(bus, store);
    assert_eq!(
        journal.matches("made document").count(),
        2,
        "the refused calls made none: {journal}"
    );
}

/// Verifies: REQ-DOC-14, REQ-DOC-7. Technique: scenario, fault-injection. Oracle: observation.
fn a_new_name_an_app_gives_reaches_the_file_it_made_and_none_another_made() {
    let bus = Bus::start("documents");
    let home = common::directory();
    let store = serving(&bus, places(home.path(), EDITOR));
    let mut client = bus.connect();
    let folder = home.path().join("folder");
    fs::create_dir(&folder).expect("made");
    let directory = || -> OwnedFd { File::open(&folder).expect("opened").into() };
    // Two names not there yet, each granted as a new file of the app's own.
    let mine = string(&values(&mut client, &named(directory(), "mine.txt", true)));
    let theirs = string(&values(
        &mut client,
        &named(directory(), "theirs.txt", false),
    ));
    // A directory opened to read proves read alone: the host, as the
    // person's file chooser would, grants the app to write them.
    now_running_in(home.path(), HOST);
    for id in [&mine, &theirs] {
        values(
            &mut client,
            &call(
                DOCUMENTS,
                "GrantPermissions",
                vec![id.as_str().into(), EDITOR_ID.into(), strings(&["write"])],
                Vec::new(),
            ),
        );
    }
    now_running_in(home.path(), EDITOR);
    // Somebody else makes one of them before the app does.
    file(&folder, "theirs.txt", b"somebody else's");
    let (_, mut fds) = answer(&mut client, &call(STORE, "Mount", Vec::new(), Vec::new()));
    let place = home.path().join("view");
    fs::create_dir(&place).expect("made");
    move_mount_attach(fds.pop().expect("a mount"), CWD, &place).expect("attached");
    // The app's own, made through its view, is the file in the folder.
    let own = place.join(&mine).join("mine.txt");
    fs::write(&own, b"mine").expect("made");
    assert_eq!(fs::read(&own).expect("read"), b"mine");
    assert_eq!(fs::read(folder.join("mine.txt")).expect("read"), b"mine");
    // The other's file it reaches not at all: not read, not written.
    let others = place.join(&theirs).join("theirs.txt");
    assert!(fs::read(&others).is_err());
    assert!(fs::write(&others, b"overwritten").is_err());
    assert_eq!(
        fs::read(folder.join("theirs.txt")).expect("read"),
        b"somebody else's"
    );
    // The host sees both where they are named; each new file is the
    // app's own alone, deleted at its will, reuse asked or not.
    now_running_in(home.path(), HOST);
    let all = ["read", "write", "grant-permissions", "delete"].map(str::to_owned);
    for (id, name) in [(&mine, "mine.txt"), (&theirs, "theirs.txt")] {
        let (path, apps) = info(&mut client, id);
        assert_eq!(path, bytes(&folder.join(name)));
        assert_eq!(apps, [(EDITOR_ID.to_owned(), all.to_vec())]);
    }
    unmount(&place, UnmountFlags::DETACH).expect("detached");
    stopped(bus, store);
}
