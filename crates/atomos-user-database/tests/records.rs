// SPDX-License-Identifier: Apache-2.0

//! Any record round-trips: a user's and a group's record, written as
//! systemd's JSON records write their fields (`docs/USER_RECORD.md`,
//! `docs/GROUP_RECORD.md`), reads as what it was written from; and
//! whatever its fields hold -- names, numbers, paths and text of every
//! shape, odd types, nothing -- a record read holds systemd's rules. Bytes
//! that are no object at all are the fuzz target's (`read_user_record`).

use std::path::PathBuf;

use atomos_json::{Map, Value, json};
use atomos_user_database::record::{self, Disposition};
use atomos_user_database::{group, user};
use proptest::prelude::*;

/// Every disposition.
const DISPOSITIONS: [Disposition; 6] = [
    Disposition::Intrinsic,
    Disposition::System,
    Disposition::Dynamic,
    Disposition::Regular,
    Disposition::Container,
    Disposition::Reserved,
];

/// A name systemd reads.
fn name() -> impl Strategy<Value = String> {
    "[a-zA-Z_][a-zA-Z0-9_.@ -]{0,30}[a-zA-Z0-9_]"
        .prop_filter("a name", |name| record::is_name(name))
}

/// An ID systemd reads.
fn id() -> impl Strategy<Value = u32> {
    any::<u32>().prop_filter("an ID", |id| record::is_id(*id))
}

/// A path systemd reads.
fn path() -> impl Strategy<Value = PathBuf> {
    proptest::collection::vec("[a-zA-Z0-9_ -][a-zA-Z0-9_. -]{0,12}", 0..5)
        .prop_map(|parts| PathBuf::from(format!("/{}", parts.join("/"))))
        .prop_filter("a path", |path| record::is_path(&path.to_string_lossy()))
}

/// A user's record.
fn user_record() -> impl Strategy<Value = user::Record> {
    (
        name(),
        id(),
        id(),
        proptest::option::of("[a-zA-Z ,.'-]{0,40}"),
        proptest::option::of(path()),
        proptest::option::of(path()),
        proptest::sample::select(DISPOSITIONS.to_vec()),
    )
        .prop_map(
            |(name, uid, gid, real_name, home, shell, disposition)| user::Record {
                name,
                uid,
                gid,
                real_name,
                home,
                shell,
                disposition,
            },
        )
}

/// What a field may hold, of every shape: a name, a path, a number, a
/// string with control characters, `:` or long parts, another type, none.
fn any_value() -> impl Strategy<Value = Value> {
    prop_oneof![
        name().prop_map(Value::from),
        path().prop_map(|path| Value::from(path.to_string_lossy().into_owned())),
        "(/[a-z.:]{0,3}){0,4}|[a-z/]{0,6}".prop_map(Value::from),
        (250_usize..262).prop_map(|long| Value::from(format!("/{}", "a".repeat(long)))),
        any::<String>().prop_map(Value::from),
        any::<u32>().prop_map(Value::from),
        any::<i64>().prop_map(Value::from),
        Just(Value::from(1.5)),
        any::<bool>().prop_map(Value::from),
        Just(Value::Null),
        Just(json!(["a"])),
    ]
}

/// A record's fields, user's and group's alike, each absent or holding
/// anything -- the name and the ID mostly what systemd reads, so that most
/// records read and are held to the rules.
fn any_fields() -> impl Strategy<Value = Map<String, Value>> {
    let named = prop_oneof![3 => name().prop_map(Value::from), 1 => any_value()];
    let numbered = || prop_oneof![3 => id().prop_map(Value::from), 1 => any_value()];
    (
        named,
        numbered(),
        proptest::option::of(numbered()),
        proptest::collection::vec(proptest::option::of(any_value()), 4),
    )
        .prop_map(|(name, id, gid, rest)| {
            let mut fields = Map::new();
            fields.insert("userName".to_owned(), name.clone());
            fields.insert("groupName".to_owned(), name);
            fields.insert("uid".to_owned(), id);
            if let Some(gid) = gid {
                fields.insert("gid".to_owned(), gid);
            }
            for (field, value) in ["realName", "homeDirectory", "shell", "disposition"]
                .into_iter()
                .zip(rest)
            {
                if let Some(value) = value {
                    fields.insert(field.to_owned(), value);
                }
            }
            fields
        })
}

/// `record` as systemd writes it: every field it has, under its name.
fn written(record: &user::Record) -> Value {
    let mut fields = Map::new();
    fields.insert("userName".to_owned(), json!(record.name));
    fields.insert("uid".to_owned(), json!(record.uid));
    fields.insert("gid".to_owned(), json!(record.gid));
    fields.insert("disposition".to_owned(), json!(record.disposition.word()));
    if let Some(real_name) = &record.real_name {
        fields.insert("realName".to_owned(), json!(real_name));
    }
    if let Some(home) = &record.home {
        fields.insert("homeDirectory".to_owned(), json!(home));
    }
    if let Some(shell) = &record.shell {
        fields.insert("shell".to_owned(), json!(shell));
    }
    Value::Object(fields)
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn any_user_record_reads_back_as_itself(record in user_record()) {
        let bytes = written(&record).to_string().into_bytes();
        prop_assert_eq!(user::read(&bytes), Ok(record));
    }

    #[test]
    fn any_group_record_reads_back_as_itself(
        name in name(),
        gid in id(),
        disposition in proptest::sample::select(DISPOSITIONS.to_vec()),
    ) {
        let written = json!({"groupName": name, "gid": gid, "disposition": disposition.word()});
        prop_assert_eq!(
            group::read(written.to_string().as_bytes()),
            Ok(group::Record { name, gid, disposition })
        );
    }

    #[test]
    fn a_record_read_whatever_its_fields_hold_holds_systemd_s_rules(fields in any_fields()) {
        let mut group = fields.clone();
        if let Some(uid) = group.remove("uid") {
            group.insert("gid".to_owned(), uid);
        }
        let input = Value::Object(fields).to_string().into_bytes();
        if let Ok(record) = user::read(&input) {
            prop_assert!(record::is_name(&record.name));
            prop_assert!(record::is_id(record.uid) && record::is_id(record.gid));
            prop_assert!(record.real_name.as_deref().is_none_or(record::is_real_name));
            prop_assert!(record.home.iter().all(|home| record::is_path(&home.to_string_lossy())));
            prop_assert!(record.shell.iter().all(|shell| record::is_shell(&shell.to_string_lossy())));
        }
        if let Ok(record) = group::read(Value::Object(group).to_string().as_bytes()) {
            prop_assert!(record::is_name(&record.name));
            prop_assert!(record::is_id(record.gid));
        }
    }

    #[test]
    fn a_record_without_its_disposition_is_given_the_derived_one(uid in id(), name in name()) {
        let read = user::read(json!({"userName": name, "uid": uid}).to_string().as_bytes());
        let intrinsic_name = name == "root" || name == "nobody";
        prop_assert_eq!(
            read.map(|record| record.disposition),
            Ok(Disposition::derived(uid, intrinsic_name))
        );
    }
}
