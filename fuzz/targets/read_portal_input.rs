// SPDX-License-Identifier: Apache-2.0

//! Verifies: R22.6, R22.35. Technique: fuzz. Oracle: invariant.
//!
//! What the portal front end reads (§7: every parser boundary, decision
//! 0227), the first byte choosing:
//!
//! - `0`: the rest as a `GVariant` variant in either byte order, through
//!   `gvariant::read`: a value read is of the D-Bus type its `GVariant`
//!   type says, and is one D-Bus can send in a variant;
//! - `1`: the rest as a GVDB file, through `gvdb::read`: every table the
//!   portal opens -- dconf's locks, each schema of the settings -- opens
//!   or is refused, every value's bytes lie in the file;
//! - `2`: the rest as a dconf profile, through `dconf::Profile::read`: a
//!   database read is one file's name;
//! - `3`: the rest as compiled schemas, through `schemas::read`: a schema
//!   read is one asked for, and every key's default is of the key's type;
//! - `4`: the rest as a process's `/proc/<pid>/cgroup`, through
//!   `atomos_peer::unit::read`: the slices read are slices, outermost
//!   first, the unit below them a line of the text names, and a unit in
//!   the apps' slice its app or refused, never the host, but a terminal's
//!   shell, an app the one its unit's name names, an app claimed the app
//!   asked and only in its own unit (`Placement::claim`); and the rest
//!   as a unit's name, through `atomos_app_id::app_named`: an app read
//!   is named by a unit's name beginning `app-`, and an app's ID read is
//!   read back from the unit the image would name for it;
//! - `5`: the rest as a D-Bus message, through `call::read`: every
//!   message read is a call or a refusal by one of the four errors' names,
//!   a method's call is the member the message names, and a call of a
//!   request's or a session's object is one at a path below its root;
//! - `6`: the rest as a call's options, an `a{sv}` in either byte order,
//!   through `handle::token` for a request's and a session's option and
//!   `HandleToken::read` below it: a token read is an element of an object path
//!   of at most `TOKEN_LENGTH` bytes, and a refusal is invalid arguments.
//!
//! The databases and the profile are the person's -- any app of theirs
//! that writes dconf --, the schemas the image's, the group file the
//! kernel's, whose path any process of the person's names in part, and the
//! calls and their options any client's on the person's bus.
//!
//! Checksums: none.

use atomos_dbus::marshalling::{self, Endianness};
use atomos_dbus::message::Message;
use atomos_dbus::names::ObjectPath;
use atomos_dbus::signature::Type;
use atomos_dbus::specified;
use atomos_dbus::value::Value;
use atomos_peer::unit;
use atomos_portal::call::{self, Call, Method, Question, RequestMethod, SessionMethod};
use atomos_portal::dconf::{Profile, Source};
use atomos_portal::handle;
use atomos_portal::settings::SCHEMAS;
use atomos_portal::{gvariant, gvdb, schemas};
use atomos_portal_interface::handle::TOKEN_LENGTH;
use atomos_portal_interface::{request, session};

/// The rest as a variant, in both byte orders.
fn variant(rest: &[u8]) {
    for order in [Endianness::Little, Endianness::Big] {
        if let Ok((kind, value)) = gvariant::read(rest, order) {
            assert_eq!(
                kind.dbus(),
                Some(value.type_of()),
                "a value of another type than its own"
            );
            let sent = Value::Variant(Box::new(value));
            assert!(
                marshalling::encode(&[sent], order, 0).is_ok(),
                "a value D-Bus cannot send"
            );
        }
    }
}

/// The rest as a GVDB file.
fn database(rest: &[u8]) {
    let Ok(table) = gvdb::read(rest) else {
        return;
    };
    for name in table.values() {
        if let Some(bytes) = table.value(name) {
            assert!(bytes.len() <= rest.len(), "a value longer than the file");
        }
    }
    // The tables the portal opens by name: dconf's locks, and the schemas
    // the settings ask for.
    for name in [".locks"].into_iter().chain(SCHEMAS) {
        if let Some(Ok(inner)) = table.table(name) {
            assert_eq!(
                inner.endianness(),
                table.endianness(),
                "a table of another byte order"
            );
        }
    }
}

/// The rest as a profile.
fn profile(rest: &[u8]) {
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    if let Ok(profile) = Profile::read(text) {
        for source in profile.sources {
            let (Source::User(name) | Source::System(name)) = source;
            assert!(
                !name.is_empty() && !name.contains('/') && name != "." && name != "..",
                "no file's name"
            );
        }
    }
}

/// The rest as compiled schemas.
fn compiled(rest: &[u8]) {
    if let Ok(read) = schemas::read(rest, &SCHEMAS) {
        for schema in read {
            assert!(
                SCHEMAS.contains(&schema.id.as_str()),
                "a schema not asked for"
            );
            for key in schema.keys.values() {
                assert_eq!(
                    key.kind.dbus(),
                    Some(key.default.type_of()),
                    "a default of another type"
                );
            }
        }
    }
}

/// The rest as a process's group file.
fn group(rest: &[u8]) {
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    // The system's unit a group is: after its slices alone, never a slice
    // itself, and a part of the path (the keyring's reading).
    if let Some(system) = unit::group(text).ok().and_then(|group| group.system()) {
        assert!(
            !system
                .unit
                .rsplit_once('.')
                .is_some_and(|(_, kind)| kind == "slice"),
            "a slice taken for a unit"
        );
        assert!(text.contains(&system.unit), "a unit the text does not name");
    }
    if let Ok(Some(placement)) = unit::read(text, 1000) {
        assert!(
            placement.slices.iter().all(|slice| slice
                .rsplit_once('.')
                .is_some_and(|(_, kind)| kind == "slice")),
            "a slice that is none"
        );
        assert!(
            !placement.unit.is_empty() && text.contains(&placement.unit),
            "a unit the text does not name"
        );
        // An app read is the app its unit's name names.
        if let Ok(Some(app)) = placement.app() {
            assert_eq!(
                atomos_app_id::app_named(&placement.unit).as_deref(),
                Some(app.as_str()),
                "an app its unit's name does not name"
            );
        }
        // An app claimed is the app asked, in the unit the image names its
        // own by and as `Claim::unit` names it, and nothing else is claimed.
        match placement.claim() {
            Ok(Some(own)) => {
                assert_eq!(
                    placement.app().ok().flatten().as_ref(),
                    Some(own.app()),
                    "an app claimed that is not the app asked"
                );
                assert_eq!(
                    placement.unit,
                    atomos_app_id::app_unit(own.app().as_str()),
                    "an app claimed in a unit not its own"
                );
                assert_eq!(placement.unit, own.unit(), "a claim of another unit");
            }
            Ok(None) => assert!(
                matches!(placement.app(), Ok(None)),
                "an app asked taken for the host where it is claimed"
            ),
            Err(_) => assert!(
                !matches!(placement.app(), Ok(None)),
                "the host refused where it is claimed"
            ),
        }
        // Fail closed: what runs in the apps' slice is its app or refused,
        // but a terminal's shell, which is the host.
        if placement
            .slices
            .first()
            .is_some_and(|slice| slice == unit::APP_SLICE)
            && !unit::is_terminal(&placement.unit)
        {
            assert!(
                !matches!(placement.app(), Ok(None)),
                "a unit of the apps' slice taken for the host"
            );
        }
    }
}

/// The rest as a unit's name.
fn unit_name(rest: &[u8]) {
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    if let Some(app) = atomos_app_id::app_named(text) {
        assert!(text.starts_with("app-"), "an app read from no app's unit");
        if let Ok(id) = app.parse::<atomos_app_id::AppId>() {
            assert_eq!(
                atomos_app_id::app_named(&atomos_app_id::app_unit(id.as_str())).as_deref(),
                Some(id.as_str()),
                "an app's own unit read as another"
            );
        }
    }
}

/// The rest as a call on the bus.
fn call(rest: &[u8]) {
    let Ok(message) = Message::read(rest) else {
        return;
    };
    let member = message
        .member()
        .map(ToString::to_string)
        .unwrap_or_default();
    let below = |path: &str, root: &str| {
        path.strip_prefix(root)
            .is_some_and(|rest| rest.starts_with('/') && rest.matches('/').count() == 2)
    };
    match call::read(&message) {
        Call::Refused(name, _) => assert!(
            [
                specified::UNKNOWN_OBJECT,
                specified::UNKNOWN_INTERFACE,
                specified::UNKNOWN_METHOD,
                specified::INVALID_ARGS
            ]
            .contains(&name),
            "a refusal by another name: {name}"
        ),
        Call::Portal(method) => assert_eq!(
            member,
            match method {
                Method::Introspect => "Introspect",
                Method::Get { .. } => "Get",
                Method::GetAll { .. } => "GetAll",
                Method::Set => "Set",
                Method::ReadAll { .. } => "ReadAll",
                Method::ReadOne { old: true, .. } => "Read",
                Method::ReadOne { old: false, .. } => "ReadOne",
                Method::TrashFile { .. } => "TrashFile",
                Method::Network(Question::Available) => "GetAvailable",
                Method::Network(Question::Metered) => "GetMetered",
                Method::Network(Question::Connectivity) => "GetConnectivity",
                Method::Network(Question::Status) => "GetStatus",
                Method::Network(Question::CanReach { .. }) => "CanReach",
                Method::Lookup { .. } => "Lookup",
            }
        ),
        Call::Request(path, method) => {
            assert!(below(&path, request::ROOT), "a request's call at {path}");
            assert_eq!(
                member,
                match method {
                    RequestMethod::Introspect => "Introspect",
                    RequestMethod::Close => "Close",
                }
            );
        }
        Call::Session(path, method) => {
            assert!(below(&path, session::ROOT), "a session's call at {path}");
            assert_eq!(
                member,
                match method {
                    SessionMethod::Introspect => "Introspect",
                    SessionMethod::Get { .. } => "Get",
                    SessionMethod::GetAll { .. } => "GetAll",
                    SessionMethod::Set => "Set",
                    SessionMethod::Close => "Close",
                }
            );
        }
    }
}

/// The rest as a call's options.
fn options(rest: &[u8]) {
    let dictionary = Type::Array(Box::new(Type::DictEntry(
        Box::new(Type::String),
        Box::new(Type::Variant),
    )));
    for order in [Endianness::Little, Endianness::Big] {
        let Ok(values) = marshalling::decode(rest, std::slice::from_ref(&dictionary), order, 0)
        else {
            continue;
        };
        let [Value::Array(options)] = values.as_slice() else {
            panic!("an a{{sv}} read as {values:?}");
        };
        for key in [request::TOKEN, session::TOKEN] {
            match handle::token(options, key) {
                Ok(Some(token)) => {
                    let token = token.to_string();
                    assert!(
                        !token.is_empty() && token.len() <= TOKEN_LENGTH,
                        "a token of {} bytes",
                        token.len()
                    );
                    assert!(
                        !token.contains('/') && ObjectPath::read(&format!("/{token}")).is_ok(),
                        "a token no element of a path: {token:?}"
                    );
                }
                Ok(None) => assert!(options.entry(key).is_none(), "a token named and not read"),
                Err(error) => assert_eq!(
                    error.refusal(),
                    specified::INVALID_ARGS,
                    "{}",
                    atomos_error::said(&error)
                ),
            }
        }
    }
}

/// One run.
fn exercise(data: &[u8]) {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    match selector % 7 {
        0 => variant(rest),
        1 => database(rest),
        2 => profile(rest),
        3 => compiled(rest),
        4 => {
            group(rest);
            unit_name(rest);
        }
        5 => call(rest),
        _ => options(rest),
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
