// SPDX-License-Identifier: Apache-2.0

//! The Secret Service API answered by the core, without a socket: every
//! method of the specification, held where the specification is silent to
//! what gnome-keyring 48 answered (`tests/fixtures/gnome-keyring/`), with
//! the departures decision 0242 names; the bounds; the signals; and what is
//! said to the journal.

mod common;

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use atomos_catalogue::Entry as Catalogued;
use atomos_cryptography::secret_service::Exchange;
use atomos_dbus::message::Kind;
use atomos_dbus::value::Value;
use atomos_journal::entry::FieldName;
use atomos_journal::field::{Field, Personal, Technical};
use atomos_journal::message::secret_service::{
    COLLECTION as COLLECTION_FIELD, CONNECTION, ITEM as ITEM_FIELD, PROGRAM,
    SECRET_SERVICE_CALLER_REFUSED, SECRET_SERVICE_SECRET_GIVEN, SECRET_SERVICE_SECRET_KEPT,
};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_peer::unit::Placement;
use atomos_secret_service::service::{
    Audit, Caller, MOST_HANDED_OUT, MOST_SESSIONS, MOST_SESSIONS_PER_PEER, Program, Refusal,
    Service,
};
use atomos_secret_service::store::{
    self, Collection, Item, LONGEST_SECRET, LONGEST_TEXT, MOST_ATTRIBUTES, MOST_COLLECTIONS,
    MOST_ITEMS, Store,
};
use atomos_secret_service::transfer::{Peer, byte_array, bytes_value};

use common::{
    Client, DEFAULT, DH, LOGIN, SERVICE, answer_line, attributes, call, carried, decrypted,
    in_memory, item_properties, key, members, object_paths, path, paths_of, sealed, secret,
};

const SERVICE_INTERFACE: &str = "org.freedesktop.Secret.Service";

/// The messages of `said`, the audit records of a call, in order.
fn messages(said: &[Audit]) -> Vec<&'static Catalogued> {
    said.iter().map(|audit| audit.message).collect()
}

/// The values of `audit`'s field `name`, in order.
fn audit_field<'a>(audit: &'a Audit, name: &FieldName) -> Vec<&'a str> {
    audit
        .fields
        .iter()
        .filter(|field| field.name() == name)
        .map(Field::value)
        .collect()
}

/// Whether `audit` names the item numbered `number` in `login` -- never
/// by its label, the person's words -- and the caller by its program
/// `program` and its connection `connection`.
fn names_the_item(audit: &Audit, number: &str, program: &str, connection: &str) -> bool {
    audit_field(audit, &PROGRAM) == [program]
        && audit_field(audit, &CONNECTION) == [connection]
        && audit_field(audit, &COLLECTION_FIELD) == ["login"]
        && audit_field(audit, &ITEM_FIELD) == [number]
}
const COLLECTION: &str = "org.freedesktop.Secret.Collection";
const ITEM: &str = "org.freedesktop.Secret.Item";
/// The interface of every object's properties, as the helpers take a name.
const PROPERTIES: &str = atomos_dbus::specified::PROPERTIES.word();

/// The caller of a test: a connection to the session bus.
fn ada() -> Peer {
    Peer(":1.1".to_owned())
}

/// The recorded answers, in order: the path, the method and the answer --
/// a session's path as the provider writes it, gnome-keyring's `s1` its
/// `1`.
fn recorded() -> Vec<(String, String, String)> {
    include_str!("fixtures/gnome-keyring/answers.txt")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let mut fields = line.split('\t').map(str::to_owned);
            (
                fields
                    .next()
                    .expect("a path")
                    .replace("/session/s", "/session/"),
                fields.next().expect("a method"),
                fields.next().expect("an answer"),
            )
        })
        .collect()
}

/// The provider's answers to the calls `make-fixtures.py` made of
/// gnome-keyring, in its order, made on the bus: each secret carried
/// through the one encrypted session where the recording carried it
/// through its `plain` one, which the provider refuses, so that every
/// answer the transfer does not decide is held to the recorded one.
#[expect(
    clippy::too_many_lines,
    reason = "the recording's calls, one after another, in its order"
)]
fn replayed() -> Vec<(String, String, String)> {
    let mut client = Client::new(ada());
    let mut answers = Vec::new();
    let mut ask = |client: &mut Client,
                   path: &str,
                   interface: &'static str,
                   member: &str,
                   body: Vec<Value>| {
        let reply = client.ask(path, interface, member, body);
        answers.push((
            path.to_owned(),
            format!("{interface}.{member}"),
            answer_line(&reply),
        ));
        reply
    };
    let open =
        |algorithm: &str, input: Value| vec![algorithm.into(), Value::Variant(Box::new(input))];
    ask(
        &mut client,
        SERVICE,
        SERVICE_INTERFACE,
        "OpenSession",
        open("plain", "".into()),
    );
    ask(
        &mut client,
        SERVICE,
        SERVICE_INTERFACE,
        "OpenSession",
        open("bogus", "".into()),
    );
    ask(
        &mut client,
        SERVICE,
        SERVICE_INTERFACE,
        "OpenSession",
        open(DH, "x".into()),
    );
    ask(
        &mut client,
        SERVICE,
        SERVICE_INTERFACE,
        "OpenSession",
        open(DH, bytes_value(&[0])),
    );
    ask(
        &mut client,
        SERVICE,
        SERVICE_INTERFACE,
        "OpenSession",
        open(DH, bytes_value(&[1])),
    );
    ask(
        &mut client,
        SERVICE,
        SERVICE_INTERFACE,
        "OpenSession",
        open("plain", bytes_value(b"x")),
    );
    let exchange = Exchange::new().expect("a pair");
    let opened = ask(
        &mut client,
        SERVICE,
        SERVICE_INTERFACE,
        "OpenSession",
        open(DH, bytes_value(&exchange.public().expect("public"))),
    );
    let body = opened.body().expect("a body");
    let encrypted = body[1].string_or_path().expect("a path").to_owned();
    let key = exchange
        .agree(&byte_array(body[0].variant().expect("a variant")).expect("bytes"))
        .expect("agreed");
    ask(
        &mut client,
        SERVICE,
        SERVICE_INTERFACE,
        "ReadAlias",
        vec!["default".into()],
    );
    ask(
        &mut client,
        SERVICE,
        SERVICE_INTERFACE,
        "ReadAlias",
        vec!["nothing".into()],
    );
    ask(
        &mut client,
        SERVICE,
        SERVICE_INTERFACE,
        "Unlock",
        vec![object_paths(&[LOGIN])],
    );
    ask(
        &mut client,
        SERVICE,
        PROPERTIES,
        "GetAll",
        vec![SERVICE_INTERFACE.into()],
    );
    ask(
        &mut client,
        SERVICE,
        PROPERTIES,
        "Get",
        vec![SERVICE_INTERFACE.into(), "Nothing".into()],
    );
    let properties = item_properties(
        "A label",
        &[("xdg:schema", "org.example.Test"), ("user", "ada")],
    );
    let stored = carried(&encrypted, &key, b"the secret", "text/plain");
    let create = |properties: &Value, stored: &Value, replace: bool| {
        vec![properties.clone(), stored.clone(), replace.into()]
    };
    let item = ask(
        &mut client,
        DEFAULT,
        COLLECTION,
        "CreateItem",
        create(&properties, &stored, true),
    );
    let item = item.body().expect("a body")[0]
        .string_or_path()
        .expect("a path")
        .to_owned();
    ask(
        &mut client,
        LOGIN,
        COLLECTION,
        "CreateItem",
        create(&properties, &stored, true),
    );
    ask(
        &mut client,
        LOGIN,
        COLLECTION,
        "CreateItem",
        create(&properties, &stored, false),
    );
    let unlabelled = Value::Array(
        atomos_dbus::value::Array::dictionary(
            atomos_dbus::signature::Type::String,
            atomos_dbus::signature::Type::Variant,
            Vec::new(),
        )
        .expect("a dictionary"),
    );
    ask(
        &mut client,
        LOGIN,
        COLLECTION,
        "CreateItem",
        create(
            &unlabelled,
            &carried(&encrypted, &key, b"no label", "text/plain"),
            false,
        ),
    );
    ask(
        &mut client,
        LOGIN,
        COLLECTION,
        "CreateItem",
        create(
            &properties,
            &secret(&encrypted, b"iv", b"x", "text/plain"),
            true,
        ),
    );
    let nowhere = "/org/freedesktop/secrets/session/9999";
    ask(
        &mut client,
        LOGIN,
        COLLECTION,
        "CreateItem",
        create(&properties, &secret(nowhere, b"", b"x", "text/plain"), true),
    );
    ask(
        &mut client,
        "/org/freedesktop/secrets/collection/nothing",
        COLLECTION,
        "CreateItem",
        create(&properties, &stored, true),
    );
    ask(
        &mut client,
        SERVICE,
        SERVICE_INTERFACE,
        "SearchItems",
        vec![attributes(&[("user", "ada")])],
    );
    ask(
        &mut client,
        SERVICE,
        SERVICE_INTERFACE,
        "SearchItems",
        vec![attributes(&[])],
    );
    ask(
        &mut client,
        LOGIN,
        COLLECTION,
        "SearchItems",
        vec![attributes(&[("user", "ada")])],
    );
    let secrets = ask(
        &mut client,
        SERVICE,
        SERVICE_INTERFACE,
        "GetSecrets",
        vec![object_paths(&[&item]), path(&encrypted)],
    );
    let entry = secrets.body().expect("a body")[0]
        .array()
        .expect("a dictionary")
        .entry_path(&item);
    let fields = entry.fields().expect("a structure");
    let opened = key
        .decrypt(
            &byte_array(&fields[1]).expect("an IV"),
            &byte_array(&fields[2]).expect("a value"),
        )
        .expect("decrypted");
    assert_eq!(opened.expose_secret(), b"the secret");
    ask(
        &mut client,
        SERVICE,
        SERVICE_INTERFACE,
        "GetSecrets",
        vec![
            object_paths(&[&item, "/org/freedesktop/secrets/collection/login/999"]),
            path(&encrypted),
        ],
    );
    ask(
        &mut client,
        SERVICE,
        SERVICE_INTERFACE,
        "GetSecrets",
        vec![object_paths(&[&item]), path(nowhere)],
    );
    ask(
        &mut client,
        &item,
        ITEM,
        "GetSecret",
        vec![path(&encrypted)],
    );
    ask(&mut client, &item, PROPERTIES, "GetAll", vec![ITEM.into()]);
    ask(
        &mut client,
        LOGIN,
        PROPERTIES,
        "GetAll",
        vec![COLLECTION.into()],
    );
    let set = |property: &str, value: Value| {
        vec![
            ITEM.into(),
            property.into(),
            Value::Variant(Box::new(value)),
        ]
    };
    ask(
        &mut client,
        &item,
        PROPERTIES,
        "Set",
        set("Label", "Relabelled".into()),
    );
    ask(
        &mut client,
        &item,
        PROPERTIES,
        "Set",
        set("Created", 1_u64.into()),
    );
    ask(
        &mut client,
        &item,
        PROPERTIES,
        "Set",
        set("Attributes", attributes(&[("user", "bob")])),
    );
    ask(
        &mut client,
        &item,
        ITEM,
        "SetSecret",
        vec![carried(&encrypted, &key, b"another", "text/plain")],
    );
    let (iv, sealed) = key.encrypt(b"sent encrypted").expect("encrypted");
    ask(
        &mut client,
        &item,
        ITEM,
        "SetSecret",
        vec![secret(&encrypted, &iv, &sealed, "text/plain")],
    );
    let got = ask(
        &mut client,
        &item,
        ITEM,
        "GetSecret",
        vec![path(&encrypted)],
    );
    assert_eq!(
        decrypted(&key, &got.body().expect("a body")[0]),
        b"sent encrypted"
    );
    ask(
        &mut client,
        &item,
        ITEM,
        "SetSecret",
        vec![secret(&encrypted, &iv[..8], &sealed, "text/plain")],
    );
    ask(
        &mut client,
        &item,
        ITEM,
        "SetSecret",
        vec![secret(
            &encrypted,
            &iv,
            &sealed[..sealed.len() - 1],
            "text/plain",
        )],
    );
    ask(
        &mut client,
        SERVICE,
        SERVICE_INTERFACE,
        "Lock",
        vec![object_paths(&[LOGIN])],
    );
    ask(
        &mut client,
        &item,
        ITEM,
        "GetSecret",
        vec![path(&encrypted)],
    );
    ask(
        &mut client,
        SERVICE,
        SERVICE_INTERFACE,
        "Unlock",
        vec![object_paths(&[LOGIN])],
    );
    let label = Value::Array(
        atomos_dbus::value::Array::dictionary(
            atomos_dbus::signature::Type::String,
            atomos_dbus::signature::Type::Variant,
            vec![(
                Value::from("org.freedesktop.Secret.Collection.Label"),
                Value::Variant(Box::new(Value::from("Other"))),
            )],
        )
        .expect("a dictionary"),
    );
    ask(
        &mut client,
        SERVICE,
        SERVICE_INTERFACE,
        "CreateCollection",
        vec![label, "".into()],
    );
    ask(
        &mut client,
        SERVICE,
        SERVICE_INTERFACE,
        "SetAlias",
        vec!["other".into(), path(LOGIN)],
    );
    ask(
        &mut client,
        SERVICE,
        SERVICE_INTERFACE,
        "ReadAlias",
        vec!["other".into()],
    );
    ask(
        &mut client,
        SERVICE,
        SERVICE_INTERFACE,
        "SetAlias",
        vec!["other".into(), path("/")],
    );
    ask(
        &mut client,
        SERVICE,
        SERVICE_INTERFACE,
        "SetAlias",
        vec![
            "other".into(),
            path("/org/freedesktop/secrets/collection/nothing"),
        ],
    );
    ask(&mut client, &item, ITEM, "Delete", Vec::new());
    ask(
        &mut client,
        &item,
        ITEM,
        "GetSecret",
        vec![path(&encrypted)],
    );
    ask(
        &mut client,
        &encrypted,
        "org.freedesktop.Secret.Session",
        "Close",
        Vec::new(),
    );
    ask(
        &mut client,
        LOGIN,
        COLLECTION,
        "CreateItem",
        create(&properties, &stored, true),
    );
    ask(
        &mut client,
        SERVICE,
        "org.freedesktop.DBus.Peer",
        "Ping",
        Vec::new(),
    );
    ask(
        &mut client,
        SERVICE,
        "org.freedesktop.DBus.Introspectable",
        "Introspect",
        Vec::new(),
    );
    ask(
        &mut client,
        SERVICE,
        SERVICE_INTERFACE,
        "Nothing",
        Vec::new(),
    );
    ask(
        &mut client,
        SERVICE,
        "org.freedesktop.impl.portal.Secret",
        "RetrieveSecret",
        Vec::new(),
    );
    answers
}

/// A dictionary's value at a path key.
trait EntryPath {
    fn entry_path(&self, key: &str) -> Value;
}

impl EntryPath for atomos_dbus::value::Array {
    fn entry_path(&self, key: &str) -> Value {
        self.items()
            .iter()
            .find_map(|entry| match entry {
                Value::DictEntry(pair) if pair.0.string_or_path() == Some(key) => {
                    Some(pair.1.clone())
                }
                _ => None,
            })
            .expect("the entry")
    }
}

#[test]
fn the_provider_answers_as_gnome_keyring_did_but_where_decision_0242_departs() {
    let recorded = recorded();
    let replayed = replayed();
    assert_eq!(recorded.len(), replayed.len());
    // Each departure: the call's place in the recording, and the provider's
    // answer instead, for the reason decision 0242 names.
    let departures: BTreeMap<usize, &str> = BTreeMap::from([
        // `plain` is refused, with any input.
        (0, "error org.freedesktop.DBus.Error.NotSupported"),
        (5, "error org.freedesktop.DBus.Error.NotSupported"),
        // A public value of 0 or 1 makes the session's key known to anyone.
        (3, "error org.freedesktop.DBus.Error.InvalidArgs"),
        (4, "error org.freedesktop.DBus.Error.InvalidArgs"),
        // A secret's parameters are always the encrypted transfer's: an IV
        // of another length does not decrypt, where gnome-keyring failed
        // the parameters of its plain session.
        (16, "error org.freedesktop.DBus.Error.InvalidArgs"),
        // Nothing is locked: the item still answers.
        (37, "reply ((oayays))"),
        // An alias is set and taken away; one naming nothing is refused.
        (40, "reply ()"),
        (42, "reply ()"),
        (43, "error org.freedesktop.Secret.Error.NoSuchObject"),
        // Nothing locked, the item is deleted, and then is not there.
        (44, "reply (o)"),
        (45, "error org.freedesktop.DBus.Error.UnknownMethod"),
    ]);
    for (at, (recorded, replayed)) in recorded.iter().zip(&replayed).enumerate() {
        assert_eq!(
            (&recorded.0, &recorded.1),
            (&replayed.0, &replayed.1),
            "call {at}"
        );
        let expected = departures.get(&at).copied().unwrap_or(recorded.2.as_str());
        assert_eq!(
            replayed.2, expected,
            "call {at}: {} {}",
            recorded.0, recorded.1
        );
    }
}

#[test]
fn plain_is_refused_and_every_secret_crosses_the_bus_encrypted() {
    let mut client = Client::new(Peer(":1.40".to_owned()));
    // The program the journal names: the unit its process runs in.
    client.caller.program = placed(&["app.slice"], "app-org.example.Mail.service");
    let refused = client.ask(
        SERVICE,
        SERVICE_INTERFACE,
        "OpenSession",
        vec!["plain".into(), Value::Variant(Box::new("".into()))],
    );
    assert_eq!(
        refused.error_name().map(ToString::to_string).as_deref(),
        Some("org.freedesktop.DBus.Error.NotSupported")
    );
    assert!(
        refused
            .error_text()
            .expect("why")
            .starts_with("plain is refused: any process of the person may monitor the session bus")
    );
    let (session, key) = client.encrypted();
    let (iv, sealed) = key.encrypt(b"hunter2").expect("encrypted");
    let made = client.outcome(
        DEFAULT,
        COLLECTION,
        "CreateItem",
        vec![
            item_properties("Mail", &[("user", "ada")]),
            secret(&session, &iv, &sealed, "text/plain"),
            true.into(),
        ],
    );
    let mail = "app.slice/app-org.example.Mail.service";
    assert_eq!(messages(&made.said), [&SECRET_SERVICE_SECRET_KEPT]);
    assert!(made.changed);
    let item = made.reply.expect("an answer").body().expect("a body")[0]
        .string_or_path()
        .expect("a path")
        .to_owned();
    // The item by its number in its collection, never by its label, which
    // an app writes for the person (CONTRIBUTING §12d, REQ-SEC-250).
    let number = item.rsplit('/').next().expect("the item's number");
    assert!(
        names_the_item(&made.said[0], number, mail, ":1.40"),
        "{:?}",
        made.said
    );
    assert_eq!(
        made.said[0].text,
        format!(
            "kept the secret of item {number} in login for \
             app.slice/app-org.example.Mail.service as :1.40 on the session bus"
        )
    );
    let got = client.outcome(&item, ITEM, "GetSecret", vec![path(&session)]);
    assert_eq!(messages(&got.said), [&SECRET_SERVICE_SECRET_GIVEN]);
    assert!(
        names_the_item(&got.said[0], number, mail, ":1.40"),
        "{:?}",
        got.said
    );
    assert_eq!(
        got.said[0].text,
        format!(
            "gave the secret of item {number} in login to \
             app.slice/app-org.example.Mail.service as :1.40 on the session bus"
        )
    );
    let reply = got.reply.expect("an answer");
    let fields = reply.body().expect("a body")[0]
        .fields()
        .expect("a structure")
        .to_vec();
    let carried = byte_array(&fields[2]).expect("bytes");
    assert!(!carried.windows(7).any(|window| window == b"hunter2"));
    let iv = byte_array(&fields[1]).expect("an IV");
    assert_eq!(
        key.decrypt(&iv, &carried)
            .expect("decrypted")
            .expose_secret(),
        b"hunter2"
    );
    // The secret is kept as it came, and in the store alone.
    let kept = &client.service.store().collections["login"].items[&1];
    assert_eq!(
        kept.secret
            .opened(&common::key())
            .expect("opened")
            .expose_secret(),
        b"hunter2"
    );
}

#[test]
fn a_session_is_its_opener_s_alone_and_closes_when_its_opener_leaves() {
    let mut ada = Client::new(ada());
    let (session, _) = ada.encrypted();
    assert_eq!(ada.service.sessions(), 1);
    let service = std::mem::replace(&mut ada.service, in_memory(Store::default()));
    let mut eve = Client::of(service, Peer(":1.2".to_owned()));
    let refused = eve.ask(
        SERVICE,
        SERVICE_INTERFACE,
        "GetSecrets",
        vec![object_paths(&[]), path(&session)],
    );
    assert_eq!(
        answer_line(&refused),
        "error org.freedesktop.Secret.Error.NoSession"
    );
    // Nor can another close it, or see it.
    let refused = eve.ask(
        &session,
        "org.freedesktop.Secret.Session",
        "Close",
        Vec::new(),
    );
    assert_eq!(
        answer_line(&refused),
        "error org.freedesktop.DBus.Error.UnknownMethod"
    );
    eve.service.left(&Peer(":1.2".to_owned()));
    assert_eq!(eve.service.sessions(), 1);
    eve.service.left(&Peer(":1.1".to_owned()));
    assert_eq!(eve.service.sessions(), 0);
}

#[test]
fn sessions_are_bounded_for_each_peer_and_together() {
    // What a client opens a session with: its public value.
    let input = || {
        let exchange = Exchange::new().expect("a pair");
        vec![
            DH.into(),
            Value::Variant(Box::new(bytes_value(&exchange.public().expect("public")))),
        ]
    };
    let mut client = Client::new(ada());
    for _ in 0..MOST_SESSIONS_PER_PEER {
        client.encrypted();
    }
    let refused = client.ask(SERVICE, SERVICE_INTERFACE, "OpenSession", input());
    assert_eq!(
        answer_line(&refused),
        "error org.freedesktop.DBus.Error.LimitsExceeded"
    );
    assert!(
        refused
            .error_text()
            .expect("why")
            .starts_with(":1.1 on the session bus holds 64 sessions open")
    );
    let mut service = std::mem::replace(&mut client.service, in_memory(Store::default()));
    for peer in 2..=u64::try_from(MOST_SESSIONS / MOST_SESSIONS_PER_PEER).expect("small") {
        let mut other = Client::of(service, Peer(format!(":1.{peer}")));
        for _ in 0..MOST_SESSIONS_PER_PEER {
            other.encrypted();
        }
        service = other.service;
    }
    assert_eq!(service.sessions(), MOST_SESSIONS);
    let mut last = Client::of(service, Peer(":1.999".to_owned()));
    let refused = last.ask(SERVICE, SERVICE_INTERFACE, "OpenSession", input());
    assert_eq!(
        answer_line(&refused),
        "error org.freedesktop.DBus.Error.LimitsExceeded"
    );
}

/// `CreateCollection`'s properties: a label.
fn label(label: &str) -> Value {
    Value::Array(
        atomos_dbus::value::Array::dictionary(
            atomos_dbus::signature::Type::String,
            atomos_dbus::signature::Type::Variant,
            vec![(
                Value::from("org.freedesktop.Secret.Collection.Label"),
                Value::Variant(Box::new(Value::from(label))),
            )],
        )
        .expect("a dictionary"),
    )
}

/// The collection of the alias `work`, labelled `Work Mail!`.
const WORK: &str = "/org/freedesktop/secrets/collection/work_mail_";

#[test]
fn collections_are_made_and_found_by_alias_with_their_signals() {
    let mut client = Client::new(ada());
    let made = client.outcome(
        SERVICE,
        SERVICE_INTERFACE,
        "CreateCollection",
        vec![label("Work Mail!"), "work".into()],
    );
    let work = WORK;
    assert_eq!(
        made.reply.expect("an answer").body().expect("a body")[0].string_or_path(),
        Some(work)
    );
    let signals = members(&made.signals);
    assert_eq!(signals, ["CollectionCreated", "PropertiesChanged"]);
    // The alias names it; asked again for the alias, the same is answered.
    let again = client.values(
        SERVICE,
        SERVICE_INTERFACE,
        "CreateCollection",
        vec![label("Other"), "work".into()],
    );
    assert_eq!(again[0].string_or_path(), Some(work));
    assert_eq!(
        client.values(SERVICE, SERVICE_INTERFACE, "ReadAlias", vec!["work".into()])[0]
            .string_or_path(),
        Some(work)
    );
    // A label like another's gets a number; none gets a word.
    let second = client.values(
        SERVICE,
        SERVICE_INTERFACE,
        "CreateCollection",
        vec![label("Work Mail?"), "".into()],
    );
    assert_eq!(
        second[0].string_or_path(),
        Some("/org/freedesktop/secrets/collection/work_mail__2")
    );
    let third = client.values(
        SERVICE,
        SERVICE_INTERFACE,
        "CreateCollection",
        vec![label("Work Mail#"), "".into()],
    );
    assert_eq!(
        third[0].string_or_path(),
        Some("/org/freedesktop/secrets/collection/work_mail__3")
    );
    let empty = client.values(
        SERVICE,
        SERVICE_INTERFACE,
        "CreateCollection",
        vec![label(""), "".into()],
    );
    assert_eq!(
        empty[0].string_or_path(),
        Some("/org/freedesktop/secrets/collection/collection")
    );
    let refused = client.ask(
        SERVICE,
        SERVICE_INTERFACE,
        "CreateCollection",
        vec![label("x"), "no-alias".into()],
    );
    assert_eq!(
        answer_line(&refused),
        "error org.freedesktop.DBus.Error.InvalidArgs"
    );
    let refused = client.ask(
        SERVICE,
        SERVICE_INTERFACE,
        "CreateCollection",
        vec![label(&"x".repeat(LONGEST_TEXT + 1)), "".into()],
    );
    assert_eq!(
        answer_line(&refused),
        "error org.freedesktop.DBus.Error.LimitsExceeded"
    );
}

#[test]
fn a_collection_is_relabelled_and_deleted_with_its_alias_and_signals() {
    let mut client = Client::new(ada());
    let work = client.values(
        SERVICE,
        SERVICE_INTERFACE,
        "CreateCollection",
        vec![label("Work Mail!"), "work".into()],
    );
    let work = work[0].string_or_path().expect("a path").to_owned();
    let work = work.as_str();
    // Relabelled, with its signals.
    let relabelled = client.outcome(
        work,
        PROPERTIES,
        "Set",
        vec![
            COLLECTION.into(),
            "Label".into(),
            Value::Variant(Box::new("Mail".into())),
        ],
    );
    assert!(relabelled.changed);
    let signals = members(&relabelled.signals);
    assert_eq!(signals, ["CollectionChanged", "PropertiesChanged"]);
    let label_now = client.values(
        work,
        PROPERTIES,
        "Get",
        vec![COLLECTION.into(), "Label".into()],
    );
    assert_eq!(label_now[0].variant().and_then(Value::string), Some("Mail"));
    let refused = client.ask(
        work,
        PROPERTIES,
        "Set",
        vec![
            COLLECTION.into(),
            "Label".into(),
            Value::Variant(Box::new(1_u32.into())),
        ],
    );
    assert_eq!(
        answer_line(&refused),
        "error org.freedesktop.DBus.Error.InvalidArgs"
    );
    let refused = client.ask(
        work,
        PROPERTIES,
        "Set",
        vec![
            COLLECTION.into(),
            "Items".into(),
            Value::Variant(Box::new(1_u32.into())),
        ],
    );
    assert_eq!(
        refused.error_text(),
        Some("the property Items is read-only")
    );
    let refused = client.ask(
        work,
        PROPERTIES,
        "Set",
        vec![
            COLLECTION.into(),
            "Colour".into(),
            Value::Variant(Box::new(1_u32.into())),
        ],
    );
    assert_eq!(
        refused.error_text(),
        Some("org.freedesktop.Secret.Collection has no property \"Colour\"")
    );
    // Deleted, with the alias that named it.
    let deleted = client.outcome(work, COLLECTION, "Delete", Vec::new());
    let signals = members(&deleted.signals);
    assert_eq!(signals, ["CollectionDeleted", "PropertiesChanged"]);
    assert_eq!(
        client.values(SERVICE, SERVICE_INTERFACE, "ReadAlias", vec!["work".into()])[0]
            .string_or_path(),
        Some("/")
    );
}

#[test]
fn the_store_holds_at_most_so_many_collections() {
    let mut client = Client::new(ada());
    for number in client.service.store().collections.len()..MOST_COLLECTIONS {
        client.values(
            SERVICE,
            SERVICE_INTERFACE,
            "CreateCollection",
            vec![label(&format!("c{number}")), "".into()],
        );
    }
    let refused = client.ask(
        SERVICE,
        SERVICE_INTERFACE,
        "CreateCollection",
        vec![label("one more"), "".into()],
    );
    assert_eq!(
        answer_line(&refused),
        "error org.freedesktop.DBus.Error.LimitsExceeded"
    );
}

#[test]
fn items_are_made_replaced_changed_and_deleted_with_their_signals() {
    let mut client = Client::new(ada());
    let (session, transfer) = client.encrypted();
    let make = |client: &mut Client,
                label: &str,
                attributes: &[(&str, &str)],
                secret_value: &[u8],
                replace: bool| {
        client.outcome(
            LOGIN,
            COLLECTION,
            "CreateItem",
            vec![
                item_properties(label, attributes),
                carried(&session, &transfer, secret_value, "text/plain"),
                replace.into(),
            ],
        )
    };
    let first = make(&mut client, "One", &[("a", "1")], b"first", true);
    let signals = members(&first.signals);
    assert_eq!(signals, ["ItemCreated", "PropertiesChanged"]);
    let replaced = make(&mut client, "One again", &[("a", "1")], b"second", true);
    let signals = members(&replaced.signals);
    assert_eq!(
        signals,
        ["ItemChanged", "PropertiesChanged", "PropertiesChanged"]
    );
    let item = "/org/freedesktop/secrets/collection/login/1";
    let label = client.values(item, PROPERTIES, "Get", vec![ITEM.into(), "Label".into()]);
    assert_eq!(
        label[0].variant().and_then(Value::string),
        Some("One again")
    );
    // Attributes set, and the item found by them.
    let changed = client.outcome(
        item,
        PROPERTIES,
        "Set",
        vec![
            ITEM.into(),
            "Attributes".into(),
            Value::Variant(Box::new(attributes(&[("b", "2")]))),
        ],
    );
    assert!(changed.changed);
    let found = client.values(
        SERVICE,
        SERVICE_INTERFACE,
        "SearchItems",
        vec![attributes(&[("b", "2")])],
    );
    assert_eq!(paths_of(&found[0]), [item]);
    assert_eq!(paths_of(&found[1]), Vec::<String>::new());
    let refused = client.ask(
        item,
        PROPERTIES,
        "Set",
        vec![
            ITEM.into(),
            "Attributes".into(),
            Value::Variant(Box::new("x".into())),
        ],
    );
    assert_eq!(
        refused.error_text(),
        Some("the property Attributes is a{ss}")
    );
    let refused = client.ask(
        item,
        PROPERTIES,
        "Set",
        vec![
            ITEM.into(),
            "Label".into(),
            Value::Variant(Box::new(1_u32.into())),
        ],
    );
    assert_eq!(refused.error_text(), Some("the property Label is s"));
    // Deleted.
    let deleted = client.outcome(item, ITEM, "Delete", Vec::new());
    let signals = members(&deleted.signals);
    assert_eq!(signals, ["ItemDeleted", "PropertiesChanged"]);
    // A number is never taken again.
    make(&mut client, "Two", &[], b"x", false);
    assert!(
        client.service.store().collections["login"]
            .items
            .contains_key(&2)
    );
}

#[test]
fn an_item_s_properties_are_asked_of_its_interface_alone_and_in_their_shape() {
    let mut client = Client::new(ada());
    let (session, transfer) = client.encrypted();
    client.values(
        LOGIN,
        COLLECTION,
        "CreateItem",
        vec![
            item_properties("One", &[]),
            carried(&session, &transfer, b"first", "text/plain"),
            true.into(),
        ],
    );
    let item = "/org/freedesktop/secrets/collection/login/1";
    // Properties asked of another interface, or with arguments of another shape.
    let refused = client.ask(item, PROPERTIES, "GetAll", vec![COLLECTION.into()]);
    assert_eq!(
        refused.error_text(),
        Some("the object has no properties of \"org.freedesktop.Secret.Collection\"")
    );
    let refused = client.ask(item, PROPERTIES, "GetAll", vec![1_u32.into()]);
    assert_eq!(
        refused.error_text(),
        Some("org.freedesktop.DBus.Properties.GetAll was called with u")
    );
    let refused = client.ask(item, PROPERTIES, "Frobnicate", Vec::new());
    assert_eq!(
        answer_line(&refused),
        "error org.freedesktop.DBus.Error.UnknownMethod"
    );
    // A method the item's own interface does not have.
    let refused = client.ask(item, ITEM, "Frobnicate", Vec::new());
    assert_eq!(
        refused.error_text(),
        Some("the object has no method org.freedesktop.Secret.Item.Frobnicate")
    );
    let all = client.values(item, PROPERTIES, "GetAll", vec!["".into()]);
    let names: Vec<String> = all[0]
        .array()
        .expect("a dictionary")
        .items()
        .iter()
        .map(|entry| match entry {
            Value::DictEntry(pair) => pair.0.string().expect("a name").to_owned(),
            _ => panic!("an entry"),
        })
        .collect();
    assert_eq!(
        names,
        ["Locked", "Attributes", "Label", "Created", "Modified"]
    );
}

#[test]
fn what_an_item_holds_is_bounded() {
    let mut client = Client::new(ada());
    let (session, transfer) = client.encrypted();
    let too_long = "x".repeat(LONGEST_TEXT + 1);
    let many: Vec<(String, String)> = (0..=MOST_ATTRIBUTES)
        .map(|at| (format!("n{at}"), String::new()))
        .collect();
    let many: Vec<(&str, &str)> = many
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    for (properties, value, content_type, said) in [
        (
            item_properties(&too_long, &[]),
            b"x".to_vec(),
            "text/plain",
            "a label is at most 4096 bytes long, and this one is 4097",
        ),
        (
            item_properties("l", &[(&too_long, "")]),
            b"x".to_vec(),
            "text/plain",
            "an attribute's name is at most 4096 bytes long, and this one is 4097",
        ),
        (
            item_properties("l", &[("n", &too_long)]),
            b"x".to_vec(),
            "text/plain",
            "an attribute's value is at most 4096 bytes long, and this one is 4097",
        ),
        (
            item_properties("l", &many),
            b"x".to_vec(),
            "text/plain",
            "an item has at most 64 attributes, and this one 65",
        ),
        (
            item_properties("l", &[]),
            vec![0; LONGEST_SECRET + 1],
            "text/plain",
            "a secret is at most 65536 bytes long, and this one is 65537",
        ),
        (
            item_properties("l", &[]),
            b"x".to_vec(),
            too_long.as_str(),
            "a content type is at most 4096 bytes long, and this one is 4097",
        ),
    ] {
        let refused = client.ask(
            LOGIN,
            COLLECTION,
            "CreateItem",
            vec![
                properties,
                carried(&session, &transfer, &value, content_type),
                true.into(),
            ],
        );
        assert_eq!(
            answer_line(&refused),
            "error org.freedesktop.DBus.Error.LimitsExceeded"
        );
        assert_eq!(refused.error_text(), Some(said));
    }
}

#[test]
fn an_item_of_another_shape_than_the_specification_s_is_refused() {
    let mut client = Client::new(ada());
    let (session, transfer) = client.encrypted();
    let wrong = Value::Array(
        atomos_dbus::value::Array::dictionary(
            atomos_dbus::signature::Type::String,
            atomos_dbus::signature::Type::Variant,
            vec![(
                Value::from("org.freedesktop.Secret.Item.Label"),
                Value::Variant(Box::new(1_u32.into())),
            )],
        )
        .expect("a dictionary"),
    );
    let refused = client.ask(
        LOGIN,
        COLLECTION,
        "CreateItem",
        vec![wrong, carried(&session, &transfer, b"x", "t"), true.into()],
    );
    assert_eq!(
        refused.error_text(),
        Some(
            "the property org.freedesktop.Secret.Item.Label is of another type than the specification's"
        )
    );
    let refused = client.ask(
        LOGIN,
        COLLECTION,
        "CreateItem",
        vec![
            item_properties("l", &[]),
            "not a secret".into(),
            true.into(),
        ],
    );
    assert_eq!(
        answer_line(&refused),
        "error org.freedesktop.DBus.Error.InvalidArgs"
    );
    let unshaped = Value::Struct(vec![
        path(&session),
        1_u32.into(),
        2_u32.into(),
        3_u32.into(),
    ]);
    let refused = client.ask(
        LOGIN,
        COLLECTION,
        "CreateItem",
        vec![item_properties("l", &[]), unshaped, true.into()],
    );
    assert_eq!(
        refused.error_text(),
        Some("org.freedesktop.Secret.Collection.CreateItem takes a{sv}(oayays)b, not a{sv}(ouuu)b")
    );
}

#[test]
fn the_store_holds_at_most_so_many_items_and_a_collection_numbers_at_most_so_many() {
    let mut store = Store::first(0);
    let login = store.collections.get_mut("login").expect("the login");
    for number in 1..=u32::try_from(MOST_ITEMS).expect("small") {
        login.items.insert(
            number,
            Item {
                label: String::new(),
                attributes: BTreeMap::from([("n".to_owned(), number.to_string())]),
                secret: sealed(b""),
                content_type: String::new(),
                created: 0,
                modified: 0,
            },
        );
    }
    login.next = u32::try_from(MOST_ITEMS).expect("small") + 1;
    let mut client = Client::of(in_memory(store), ada());
    let (session, transfer) = client.encrypted();
    let refused = client.ask(
        LOGIN,
        COLLECTION,
        "CreateItem",
        vec![
            item_properties("l", &[("n", "new")]),
            carried(&session, &transfer, b"x", "t"),
            true.into(),
        ],
    );
    assert_eq!(
        refused.error_text(),
        Some("the person keeps 10000 items, the most there may be")
    );
    // Replacing is no new item.
    let replaced = client.ask(
        LOGIN,
        COLLECTION,
        "CreateItem",
        vec![
            item_properties("l", &[("n", "1")]),
            carried(&session, &transfer, b"x", "t"),
            true.into(),
        ],
    );
    assert_eq!(answer_line(&replaced), "reply (oo)");
    let mut store = Store::first(0);
    store.collections.get_mut("login").expect("the login").next = u32::MAX;
    let mut client = Client::of(in_memory(store), ada());
    let (session, transfer) = client.encrypted();
    let refused = client.ask(
        LOGIN,
        COLLECTION,
        "CreateItem",
        vec![
            item_properties("l", &[]),
            carried(&session, &transfer, b"x", "t"),
            false.into(),
        ],
    );
    assert_eq!(
        refused.error_text(),
        Some("the collection has numbered every item it may")
    );
}

#[test]
fn one_answer_hands_out_a_bounded_number_of_secret_bytes() {
    let mut store = Store::first(0);
    let login = store.collections.get_mut("login").expect("the login");
    let count = MOST_HANDED_OUT / LONGEST_SECRET + 1;
    for number in 1..=u32::try_from(count).expect("small") {
        login.items.insert(
            number,
            Item {
                label: String::new(),
                attributes: BTreeMap::new(),
                secret: sealed(&vec![1; LONGEST_SECRET]),
                content_type: String::new(),
                created: 0,
                modified: 0,
            },
        );
    }
    login.next = u32::try_from(count).expect("small") + 1;
    let mut client = Client::of(in_memory(store), ada());
    let (session, _) = client.encrypted();
    let all: Vec<String> = (1..=count)
        .map(|number| format!("{LOGIN}/{number}"))
        .collect();
    let all: Vec<&str> = all.iter().map(String::as_str).collect();
    let refused = client.ask(
        SERVICE,
        SERVICE_INTERFACE,
        "GetSecrets",
        vec![object_paths(&all), path(&session)],
    );
    assert_eq!(
        answer_line(&refused),
        "error org.freedesktop.DBus.Error.LimitsExceeded"
    );
    // One fewer is answered, an item named twice once.
    let fewer = [&all[..count - 1], &all[..1]].concat();
    let got = client.outcome(
        SERVICE,
        SERVICE_INTERFACE,
        "GetSecrets",
        vec![object_paths(&fewer), path(&session)],
    );
    let reply = got.reply.expect("an answer");
    assert_eq!(
        reply.body().expect("a body")[0]
            .array()
            .expect("a dictionary")
            .items()
            .len(),
        count - 1
    );
    // A record of each item given, once each.
    assert_eq!(got.said.len(), count - 1, "{:?}", got.said);
    // Each by its number, never its label.
    let mut named: Vec<u32> = got
        .said
        .iter()
        .flat_map(|audit| audit_field(audit, &ITEM_FIELD))
        .map(|number| number.parse().expect("a number"))
        .collect();
    named.sort_unstable();
    let numbers: Vec<u32> = (1..u32::try_from(count).expect("small")).collect();
    assert_eq!(named, numbers, "{:?}", got.said);
    assert!(
        got.said
            .iter()
            .all(|audit| audit.message == &SECRET_SERVICE_SECRET_GIVEN
                && audit_field(audit, &PROGRAM) == ["outside"]
                && audit_field(audit, &CONNECTION) == [":1.1"]),
        "{:?}",
        got.said
    );
}

#[test]
fn every_object_says_what_it_serves_and_what_is_below_it() {
    let mut client = Client::new(ada());
    let (session, transfer) = client.encrypted();
    client.values(
        LOGIN,
        COLLECTION,
        "CreateItem",
        vec![
            item_properties("l", &[]),
            carried(&session, &transfer, b"x", "t"),
            true.into(),
        ],
    );
    let introspect = |client: &mut Client, path: &str| {
        let reply = client.ask(
            path,
            "org.freedesktop.DBus.Introspectable",
            "Introspect",
            Vec::new(),
        );
        if reply.error_name().is_some() {
            return String::new();
        }
        reply.body().expect("a body")[0]
            .string()
            .expect("a document")
            .to_owned()
    };
    let root = introspect(&mut client, "/");
    assert!(
        root.contains("<node name=\"org\"/>") && !root.contains("<interface"),
        "{root}"
    );
    let service = introspect(&mut client, SERVICE);
    for part in [
        "org.freedesktop.Secret.Service",
        "<node name=\"collection\"/>",
        "<node name=\"aliases\"/>",
        "<node name=\"session\"/>",
    ] {
        assert!(service.contains(part), "{part}: {service}");
    }
    assert!(introspect(&mut client, LOGIN).contains("org.freedesktop.Secret.Collection"));
    assert!(introspect(&mut client, &format!("{LOGIN}/1")).contains("org.freedesktop.Secret.Item"));
    assert!(introspect(&mut client, &session).contains("org.freedesktop.Secret.Session"));
    let missing = client.ask(
        "/elsewhere",
        "org.freedesktop.DBus.Introspectable",
        "Introspect",
        Vec::new(),
    );
    assert_eq!(
        answer_line(&missing),
        "error org.freedesktop.DBus.Error.UnknownMethod"
    );
    // Another's session is not below the service for this one.
    let mut other = Client::of(
        std::mem::replace(&mut client.service, in_memory(Store::default())),
        Peer(":1.2".to_owned()),
    );
    let sessions = introspect(&mut other, "/org/freedesktop/secrets/session");
    assert_eq!(introspect(&mut other, &session), "");
    assert!(!sessions.contains("<node name=\"1\"/>"), "{sessions}");
}

/// The value of the first attribute `opening` begins in `line`, where the
/// line opens with it: `<interface name="org.example.A">` read as
/// `org.example.A`.
fn quoted_after<'a>(line: &'a str, opening: &str) -> Option<&'a str> {
    line.trim().strip_prefix(opening)?.split('"').next()
}

/// Verifies: REQ-SECRETS-48. Technique: partition -- every object a
/// caller holding a session and an item is served, each found by walking
/// the introspection tree from the root as `busctl tree` walks it. Oracle:
/// specification -- the interfaces of the freedesktop.org Secret Service
/// API and D-Bus's own, and nothing else: the Secret portal's back end
/// is gone (decision 0242 as amended 2027-01-01), and the specification's
/// `org.freedesktop.Secret.Prompt` is served by no object, as nothing ever
/// prompts (decision 0242 point 6).
#[test]
fn the_objects_serve_the_secret_service_s_interfaces_and_nothing_else() {
    let mut client = Client::new(ada());
    let (session, transfer) = client.encrypted();
    client.values(
        LOGIN,
        COLLECTION,
        "CreateItem",
        vec![
            item_properties("l", &[]),
            carried(&session, &transfer, b"x", "t"),
            true.into(),
        ],
    );
    let mut served = BTreeSet::new();
    let mut objects = BTreeSet::new();
    let mut waiting = vec!["/".to_owned()];
    while let Some(at) = waiting.pop() {
        let document = client.values(
            &at,
            "org.freedesktop.DBus.Introspectable",
            "Introspect",
            Vec::new(),
        );
        let document = document[0].string().expect("a document");
        for line in document.lines() {
            if let Some(interface) = quoted_after(line, "<interface name=\"") {
                served.insert(interface.to_owned());
                objects.insert(at.clone());
            }
            if let Some(child) = quoted_after(line, "<node name=\"") {
                waiting.push(format!("{}/{child}", at.trim_end_matches('/')));
            }
        }
    }
    assert_eq!(
        served,
        BTreeSet::from(
            [
                "org.freedesktop.DBus.Introspectable",
                "org.freedesktop.DBus.Peer",
                "org.freedesktop.DBus.Properties",
                "org.freedesktop.Secret.Collection",
                "org.freedesktop.Secret.Item",
                "org.freedesktop.Secret.Service",
                "org.freedesktop.Secret.Session",
            ]
            .map(str::to_owned)
        )
    );
    // The control: the walk reached every kind of object there is.
    assert_eq!(
        objects,
        BTreeSet::from(
            [
                SERVICE,
                DEFAULT,
                LOGIN,
                "/org/freedesktop/secrets/collection/login/1",
                session.as_str(),
            ]
            .map(str::to_owned)
        )
    );
}

#[test]
fn a_call_without_an_interface_finds_its_method_and_a_message_that_is_no_call_is_not_answered() {
    let mut client = Client::new(ada());
    for (member, body, answer) in [
        ("ReadAlias", vec![Value::from("default")], "reply (o)"),
        ("Ping", Vec::new(), "reply ()"),
        ("Introspect", Vec::new(), "reply (s)"),
        (
            "GetAll",
            vec![Value::from(SERVICE_INTERFACE)],
            "reply (a{sv})",
        ),
    ] {
        let message = call(SERVICE, None, member, body, 1, Some(":1.1"));
        let reply = client
            .service
            .answer(&message, &client.caller, 0)
            .reply
            .expect("an answer");
        assert_eq!(answer_line(&reply), answer, "{member}");
    }
    let signal = atomos_dbus::message::Message::signal(
        SERVICE,
        ReverseDomainName::standard(Standard::FreeDesktop, SERVICE_INTERFACE),
        "Spoken",
    )
    .expect("a signal");
    let outcome = client.service.answer(&signal, &client.caller, 0);
    assert!(outcome.reply.is_none() && outcome.signals.is_empty());
    assert_eq!(signal.kind(), Kind::Signal);
    // Every method of every object refuses another method's name.
    for path in [SERVICE, LOGIN] {
        for interface in [SERVICE_INTERFACE, COLLECTION, ITEM] {
            let reply = client.ask(path, interface, "Frobnicate", Vec::new());
            assert_eq!(
                answer_line(&reply),
                "error org.freedesktop.DBus.Error.UnknownMethod",
                "{path} {interface}"
            );
        }
    }
}

/// Verifies: REQ-PERM-290. Technique: partition -- a caller the
/// provider does not serve asking a question, the peer's ping and a change
/// of the store; the same calls of the person's own process. Oracle:
/// specification -- the person's-user bound (coretech-r46 B1): the
/// person's Secret Service answers its person alone; every call of a
/// process it does not serve is refused with the bus's word, changes
/// nothing, signals nothing and is recorded.
#[test]
fn a_caller_of_another_user_is_refused_every_call() {
    let mut client = Client::new(Peer(":1.9".to_owned()));
    let served = client.ask(
        SERVICE,
        SERVICE_INTERFACE,
        "ReadAlias",
        vec![Value::from("default")],
    );
    assert_eq!(answer_line(&served), "reply (o)");
    let before = client.service.store().bytes();
    let why = "the caller rule 0 admits runs as root, not as the person the service serves";
    client.caller.program = Program::Unadmitted(why.to_owned());
    let refused = format!(
        "the person's Secret Service serves the person alone: a process the provider does not \
         serve ({why}) as :1.9 on the session bus"
    );
    for (interface, member, body) in [
        (SERVICE_INTERFACE, "ReadAlias", vec![Value::from("default")]),
        ("org.freedesktop.DBus.Peer", "Ping", Vec::new()),
        (
            SERVICE_INTERFACE,
            "CreateCollection",
            vec![label("Work Mail!"), "work".into()],
        ),
    ] {
        let outcome = client.outcome(SERVICE, interface, member, body);
        let reply = outcome.reply.expect("an answer");
        assert_eq!(
            answer_line(&reply),
            "error org.freedesktop.DBus.Error.AccessDenied",
            "{member}"
        );
        assert_eq!(
            reply
                .body()
                .expect("a body")
                .first()
                .and_then(Value::string),
            Some(refused.as_str()),
            "{member}"
        );
        assert!(outcome.signals.is_empty() && !outcome.changed, "{member}");
        assert_eq!(
            messages(&outcome.said),
            [&SECRET_SERVICE_CALLER_REFUSED],
            "{member}"
        );
        assert_eq!(
            audit_field(&outcome.said[0], &PROGRAM),
            ["unadmitted"],
            "{member}"
        );
        assert_eq!(audit_field(&outcome.said[0], &CONNECTION), [":1.9"]);
    }
    assert_eq!(client.service.store().bytes(), before);
}

#[test]
fn arguments_of_another_shape_or_naming_nothing_are_answered_as_the_specification_says() {
    let mut client = Client::new(ada());
    let (session, _) = client.encrypted();
    let reply = client.ask(
        &session,
        "org.freedesktop.Secret.Session",
        "Frobnicate",
        Vec::new(),
    );
    assert_eq!(
        answer_line(&reply),
        "error org.freedesktop.DBus.Error.UnknownMethod"
    );
    let reply = client.ask(SERVICE, SERVICE_INTERFACE, "ReadAlias", vec![1_u32.into()]);
    assert_eq!(
        reply.error_text(),
        Some("org.freedesktop.Secret.Service.ReadAlias takes s, not u")
    );
    let reply = client.ask(
        SERVICE,
        SERVICE_INTERFACE,
        "SetAlias",
        vec!["a-b".into(), path(LOGIN)],
    );
    assert_eq!(
        reply.error_text(),
        Some("the alias \"a-b\" is no element of an object path")
    );
    let reply = client.ask(
        SERVICE,
        SERVICE_INTERFACE,
        "SetAlias",
        vec!["default".into(), path(LOGIN)],
    );
    assert_eq!(answer_line(&reply), "reply ()");
    let none = client.outcome(
        SERVICE,
        SERVICE_INTERFACE,
        "GetSecrets",
        vec![
            object_paths(&["/org/freedesktop/secrets/collection/login/9"]),
            path(&session),
        ],
    );
    assert!(none.said.is_empty(), "{:?}", none.said);
    assert_eq!(
        answer_line(&none.reply.expect("an answer")),
        "reply (a{o(oayays)})"
    );
    let reply = client.ask(
        SERVICE,
        PROPERTIES,
        "Get",
        vec![SERVICE_INTERFACE.into(), "Collections".into()],
    );
    assert_eq!(answer_line(&reply), "reply (v)");
    let none = client.values(&session, PROPERTIES, "GetAll", vec!["".into()]);
    assert_eq!(none[0].array().expect("a dictionary").items(), []);
}

/// A program in `unit`, below the person's manager in `slices`.
fn placed(slices: &[&str], unit: &str) -> Program {
    Program::Unit(Placement {
        slices: slices.iter().map(ToString::to_string).collect(),
        unit: unit.to_owned(),
    })
}

/// Where a test's service keeps: what it was last handed, how often, and
/// whether keeping fails now.
#[derive(Clone, Default)]
struct Disk {
    kept: Rc<RefCell<Vec<u8>>>,
    times: Rc<Cell<usize>>,
    full: Rc<Cell<bool>>,
}

impl Disk {
    /// A service over `store`, kept here.
    fn service(&self, store: Store) -> Service {
        store.bytes().clone_into(&mut self.kept.borrow_mut());
        let disk = self.clone();
        Service::new(store, key(), move |bytes| {
            disk.times.set(disk.times.get() + 1);
            if disk.full.get() {
                return Err(store::Error::File {
                    doing: "written",
                    source: std::io::Error::other("no space is left on the device"),
                });
            }
            bytes.clone_into(&mut disk.kept.borrow_mut());
            Ok(())
        })
    }

    /// The store last kept, read.
    fn store(&self) -> Store {
        Store::read(&self.kept.borrow()).expect("what was kept reads")
    }
}

#[test]
fn a_change_is_kept_before_it_is_answered_and_undone_where_it_cannot_be() {
    let disk = Disk::default();
    let mut client = Client::of(disk.service(Store::first(100)), ada());
    let (session, transfer) = client.encrypted();
    let create = |client: &mut Client, label: &str, value: &[u8]| {
        client.outcome(
            LOGIN,
            COLLECTION,
            "CreateItem",
            vec![
                item_properties(label, &[("site", label)]),
                carried(&session, &transfer, value, "text/plain"),
                true.into(),
            ],
        )
    };
    // Opening a session changes nothing, and keeps nothing.
    assert_eq!(disk.times.get(), 0);
    // Kept: the bytes handed over are the store with the item, before the
    // answer.
    let made = create(&mut client, "Mail", b"first");
    assert!(made.changed);
    assert_eq!(made.failed, None);
    assert_eq!(disk.times.get(), 1);
    assert_eq!(disk.store().items(), 1);
    // The disk full: the change is undone, answered Failed, and nothing is
    // signalled or said but the failure.
    disk.full.set(true);
    let refused = create(&mut client, "Bank", b"second");
    assert_eq!(
        refused.reply.as_ref().expect("an answer").error_text(),
        Some(
            "the change could not be kept on disk, and was undone: the secrets' store could \
             not be written: no space is left on the device"
        )
    );
    assert!(!refused.changed);
    assert!(refused.signals.is_empty());
    assert!(refused.said.is_empty(), "{:?}", refused.said);
    assert_eq!(
        refused.failed.as_deref(),
        Some(
            "the change a process outside the person's service manager as :1.1 on the session \
             bus asked for could not be kept on disk, and was undone: the secrets' store could \
             not be written: no space is left on the device"
        )
    );
    assert_eq!(client.service.store().items(), 1);
    assert_eq!(client.service.store().bytes(), *disk.kept.borrow());
    // A secret replaced and not kept is the old one still.
    let item = "/org/freedesktop/secrets/collection/login/1";
    let refused = client.outcome(
        item,
        ITEM,
        "SetSecret",
        vec![carried(&session, &transfer, b"changed", "text/plain")],
    );
    assert_eq!(
        answer_line(&refused.reply.expect("an answer")),
        "error org.freedesktop.DBus.Error.Failed"
    );
    let got = client.values(item, ITEM, "GetSecret", vec![path(&session)]);
    assert_eq!(decrypted(&transfer, &got[0]), b"first");
    // The disk back: the next change is kept.
    disk.full.set(false);
    assert!(create(&mut client, "Bank", b"second").changed);
    assert_eq!(disk.store().items(), 2);
}

#[test]
fn every_refusal_has_its_name_on_the_bus() {
    let names: Vec<&str> = [
        Refusal::UnknownMethod(String::new()),
        Refusal::InvalidArgs(String::new()),
        Refusal::NotSupported(String::new()),
        Refusal::Failed(String::new()),
        Refusal::AccessDenied(String::new()),
        Refusal::LimitsExceeded(String::new()),
        Refusal::NoSession(String::new()),
        Refusal::NoSuchObject(String::new()),
    ]
    .iter()
    .map(|refusal| refusal.name().word())
    .collect();
    assert_eq!(
        names,
        [
            "org.freedesktop.DBus.Error.UnknownMethod",
            "org.freedesktop.DBus.Error.InvalidArgs",
            "org.freedesktop.DBus.Error.NotSupported",
            "org.freedesktop.DBus.Error.Failed",
            "org.freedesktop.DBus.Error.AccessDenied",
            "org.freedesktop.DBus.Error.LimitsExceeded",
            "org.freedesktop.Secret.Error.NoSession",
            "org.freedesktop.Secret.Error.NoSuchObject",
        ]
    );
    let caller = Caller {
        peer: ada(),
        program: Program::Untold("where its process runs could not be read".to_owned()),
    };
    assert_eq!(caller.clone(), caller);
    assert_eq!(
        caller.to_string(),
        "a process that could not be told (where its process runs could not be read) as :1.1 on \
         the session bus"
    );
    assert_eq!(
        Program::Outside.to_string(),
        "a process outside the person's service manager"
    );
    // Its fields hold data alone, which a reader selects by: the
    // program's unit, or a word for none; the connection's unique name --
    // why a program could not be told is the text's. The program is
    // personal detail, the connection technical.
    assert_eq!(
        caller.fields(),
        [
            Field::new(PROGRAM, &Personal("untold")),
            Field::new(CONNECTION, &Technical(":1.1"))
        ]
    );
    assert_eq!(Program::Outside.field(), "outside");
    assert_eq!(
        placed(&["app.slice"], "app-org.example.App.service").field(),
        "app.slice/app-org.example.App.service"
    );
    assert_eq!(Peer(":1.40".to_owned()).field(), ":1.40");
    // The service's state shows, never a secret.
    let shown = format!("{:?}", in_memory(Store::first(1)));
    assert_eq!(
        shown,
        "Service { collections: 1, items: 0, sessions: 0, next_session: 1, .. }"
    );
    // A refusal made of an error says the error and its causes.
    let cause = std::io::Error::other("the cause");
    assert_eq!(
        Refusal::invalid(std::io::Error::other("the cause")),
        Refusal::InvalidArgs("the cause".to_owned())
    );
    assert_eq!(
        Refusal::failed(cause),
        Refusal::Failed("the cause".to_owned())
    );
    let collection = Collection::new("x".to_owned(), 5);
    assert_eq!(
        (collection.created, collection.modified, collection.next),
        (5, 5, 1)
    );
}

#[test]
fn the_store_holds_at_most_so_many_aliases_and_reads_again_when_full() {
    let mut client = Client::new(ada());
    let set = |client: &mut Client, alias: &str| {
        answer_line(&client.ask(
            SERVICE,
            SERVICE_INTERFACE,
            "SetAlias",
            vec![alias.into(), path(LOGIN)],
        ))
    };
    // The first store has `default`; the rest fill it.
    for number in client.service.store().aliases.len()..MOST_COLLECTIONS {
        assert_eq!(set(&mut client, &format!("a{number}")), "reply ()");
    }
    assert_eq!(
        set(&mut client, "one_more"),
        "error org.freedesktop.DBus.Error.LimitsExceeded"
    );
    // An alias there already is set again.
    assert_eq!(set(&mut client, "default"), "reply ()");
    let refused = client.ask(
        SERVICE,
        SERVICE_INTERFACE,
        "CreateCollection",
        vec![label("Full"), "one_more".into()],
    );
    assert_eq!(
        refused.error_text(),
        Some("the person keeps 64 aliases, the most there may be")
    );
    // What is kept reads again at the next start.
    let kept = client.service.store().bytes();
    let read = Store::read(&kept).expect("the full store reads");
    assert_eq!(read.aliases.len(), MOST_COLLECTIONS);
}
