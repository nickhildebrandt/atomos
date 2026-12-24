// SPDX-License-Identifier: Apache-2.0

//! The database asked, against a multiplexer of the test's own that
//! answers as `systemd-userdbd` does (`docs/USER_GROUP_API.md`): a user and
//! a group found by number and by name, every user, none where none is --
//! and every way the database can fail to answer said, never read as an
//! answer: no socket, a refusal, a record that does not read, a reply that
//! is not the one asked for, more records than are read, and silence past
//! the deadline.

use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_error::said;
use atomos_json::{Map, Value, json};
use atomos_user_database::multiplexer::{Multiplexer, Records};
use atomos_user_database::record::{Disposition, Error as Malformed};
use atomos_user_database::{Database, Error, Listing, MOST_RECORDS, WITHIN};
use atomos_varlink::message::Reply;

/// The multiplexer's socket in `directory`, as on a machine.
fn socket(directory: &Path) -> PathBuf {
    directory.join("run/systemd/userdb/io.systemd.Multiplexer")
}

/// A machine's records: the C library's accounts as the bridge writes
/// them, and a service's account systemd made up.
fn machine() -> Records {
    Records {
        users: vec![
            json!({"userName": "root", "uid": 0, "gid": 0, "realName": "root",
                   "homeDirectory": "/root", "shell": "/bin/bash"}),
            json!({"userName": "ada", "uid": 1000, "gid": 1000, "realName": "Ada Lovelace,,,",
                   "homeDirectory": "/home/ada", "shell": "/bin/bash"}),
            json!({"userName": "atomos-forecasts", "uid": 61_400, "gid": 61_400,
                   "realName": "Dynamic User", "homeDirectory": "/",
                   "shell": "/usr/sbin/nologin", "disposition": "dynamic"}),
        ],
        groups: vec![
            json!({"groupName": "root", "gid": 0}),
            json!({"groupName": "sudo", "gid": 27, "members": ["ada"]}),
        ],
        ..Records::default()
    }
}

/// A database of `records` in a directory of its own.
fn database(records: Records) -> (tempfile::TempDir, Multiplexer, Database) {
    let directory = tempfile::tempdir().expect("a directory");
    let multiplexer =
        Multiplexer::serving(&socket(directory.path()), records).expect("the multiplexer serving");
    let database = Database::at(multiplexer.socket().to_path_buf(), WITHIN);
    (directory, multiplexer, database)
}

#[test]
fn a_user_is_found_by_its_number_and_by_its_name() {
    let (_directory, _multiplexer, database) = database(machine());
    let ada = database.user_by_uid(1000).expect("answered").expect("ada");
    assert_eq!(ada.name, "ada");
    assert_eq!(ada.to_string(), "Ada Lovelace");
    assert_eq!(ada.home.as_deref(), Some(Path::new("/home/ada")));
    assert_eq!(ada.disposition, Disposition::Regular);
    assert_eq!(database.user_by_name("ada").expect("answered"), Some(ada));
    let dynamic = database
        .user_by_uid(61_400)
        .expect("answered")
        .expect("found");
    assert_eq!(
        (dynamic.name.as_str(), dynamic.disposition),
        ("atomos-forecasts", Disposition::Dynamic)
    );
    assert_eq!(database.user_by_uid(4242).expect("answered"), None);
    assert_eq!(
        database.user_by_name("nobody-here").expect("answered"),
        None
    );
}

#[test]
fn every_user_is_enumerated_in_the_database_s_order() {
    let (_directory, _multiplexer, database) = database(machine());
    let listing = database.users().expect("answered");
    let names: Vec<&str> = listing
        .users
        .iter()
        .map(|user| user.name.as_str())
        .collect();
    assert_eq!(names, ["root", "ada", "atomos-forecasts"]);
    assert_eq!((listing.refused.len(), listing.left_out()), (0, None));
    let (_empty, _none, nobody) = self::database(Records::default());
    assert_eq!(nobody.users().expect("answered"), Listing::default());
}

#[test]
fn a_record_that_does_not_read_is_left_out_of_a_listing_and_said() {
    let mut records = machine();
    records.users.insert(
        1,
        json!({"userName": "bad:name", "uid": 1001, "homeDirectory": "home"}),
    );
    let (_directory, _multiplexer, database) = database(records);
    let listing = database.users().expect("answered");
    let names: Vec<&str> = listing
        .users
        .iter()
        .map(|user| user.name.as_str())
        .collect();
    assert_eq!(names, ["root", "ada", "atomos-forecasts"]);
    assert_eq!(listing.refused.len(), 1);
    let said = listing.left_out().expect("said");
    assert!(
        said.starts_with("1 account(s) of the user database left out")
            && said.ends_with("the first: the record's field userName is refused: \"bad:name\""),
        "{said}"
    );
    // Asked for alone, it is the answer's failure.
    assert!(matches!(
        database.user_by_uid(1001),
        Err(Error::Record { .. })
    ));
}

#[test]
fn users_asked_together_by_name_are_asked_over_one_connection() {
    let (_directory, multiplexer, database) = database(machine());
    let named: Vec<(String, u32)> = database
        .users_by_name(["ada", "nobody-here", "root"])
        .expect("answered")
        .users
        .into_iter()
        .map(|user| (user.name, user.uid))
        .collect();
    assert_eq!(named, [("ada".to_owned(), 1000), ("root".to_owned(), 0)]);
    assert_eq!(multiplexer.calls(), 3);
    assert_eq!(
        database.users_by_name([]).expect("answered"),
        Listing::default()
    );
}

#[test]
fn users_asked_together_are_asked_over_one_connection() {
    let (_directory, multiplexer, database) = database(machine());
    let named: Vec<(u32, String)> = database
        .users_by_uid([0, 4242, 61_400])
        .expect("answered")
        .users
        .into_iter()
        .map(|user| (user.uid, user.name))
        .collect();
    assert_eq!(
        named,
        [
            (0, "root".to_owned()),
            (61_400, "atomos-forecasts".to_owned())
        ]
    );
    assert_eq!(multiplexer.calls(), 3);
    assert_eq!(
        database.users_by_uid([]).expect("answered"),
        Listing::default()
    );
}

#[test]
fn a_record_that_does_not_read_among_several_asked_is_left_out_and_kept() {
    let mut records = machine();
    records
        .users
        .push(json!({"userName": "bad:name", "uid": 1001}));
    let (_directory, multiplexer, database) = database(records);
    let by_uid = database
        .users_by_uid([0, 1001, 1000])
        .expect("answered all the same");
    let by_name = database
        .users_by_name(["root", "bad:name", "ada"])
        .expect("answered all the same");
    assert_eq!(multiplexer.calls(), 6);
    for listing in [by_uid, by_name] {
        let names: Vec<&str> = listing
            .users
            .iter()
            .map(|user| user.name.as_str())
            .collect();
        assert_eq!(names, ["root", "ada"], "every other record stays");
        assert!(
            matches!(
                &listing.refused[..],
                [Malformed::Refused { field: "userName", value }] if value == "bad:name"
            ),
            "{:?}",
            listing.refused
        );
        let said = listing.left_out().expect("said");
        assert!(
            said.starts_with("1 account(s) of the user database left out"),
            "{said}"
        );
    }
}

#[test]
fn a_group_is_found_by_its_number_and_by_its_name() {
    let (_directory, _multiplexer, database) = database(machine());
    let sudo = database.group_by_gid(27).expect("answered").expect("sudo");
    assert_eq!(
        (sudo.name.as_str(), sudo.disposition),
        ("sudo", Disposition::System)
    );
    assert_eq!(
        database.group_by_name("sudo").expect("answered"),
        Some(sudo)
    );
    assert_eq!(database.group_by_gid(4242).expect("answered"), None);
    assert_eq!(database.group_by_name("wheel").expect("answered"), None);
}

#[test]
fn the_machine_s_database_is_the_multiplexer_s_socket() {
    assert_eq!(
        Database::machine(),
        Database::at(
            PathBuf::from("/run/systemd/userdb/io.systemd.Multiplexer"),
            WITHIN
        )
    );
    assert_eq!(
        Database::machine().socket(),
        Path::new(atomos_user_database::MULTIPLEXER)
    );
}

#[test]
fn a_database_that_is_not_there_is_unreachable() {
    let directory = tempfile::tempdir().expect("a directory");
    let database = Database::at(socket(directory.path()), WITHIN);
    let error = database.user_by_uid(0).expect_err("nothing to ask");
    assert!(
        matches!(&error, Error::Unreachable { socket, .. } if socket == database.socket()),
        "{}",
        said(&error)
    );
    assert!(
        said(&error).contains("cannot be reached"),
        "{}",
        said(&error)
    );
}

#[test]
fn a_refusal_is_said_with_its_error() {
    let (_directory, _multiplexer, database) = database(Records {
        failing: Some("io.systemd.UserDatabase.ServiceNotAvailable".to_owned()),
        ..machine()
    });
    for asked in [
        database.users().map(|_| ()),
        database.user_by_uid(0).map(|_| ()),
        database.users_by_uid([0]).map(|_| ()),
        database.users_by_name(["root"]).map(|_| ()),
    ] {
        let error = asked.expect_err("refused");
        assert!(
            matches!(&error, Error::Refused { error, .. }
                if error == "io.systemd.UserDatabase.ServiceNotAvailable"),
            "{}",
            said(&error)
        );
    }
}

#[test]
fn a_record_that_does_not_read_fails_the_lookup() {
    let (_directory, _multiplexer, database) = database(Records {
        users: vec![json!({"userName": "a:b", "uid": 1})],
        groups: vec![json!({"groupName": "g"})],
        ..Records::default()
    });
    assert!(matches!(
        database.user_by_uid(1),
        Err(Error::Record {
            source: Malformed::Refused {
                field: "userName",
                ..
            },
            ..
        })
    ));
    assert!(matches!(
        database.group_by_name("g"),
        Err(Error::Record {
            source: Malformed::Missing("gid"),
            ..
        })
    ));
}

/// What the database answers when every reply is `reply`.
fn answered_with(reply: Reply) -> Error {
    let (_directory, _multiplexer, database) = database(Records {
        replying: Some(reply),
        ..Records::default()
    });
    database.user_by_uid(1000).expect_err("not an answer")
}

#[test]
fn a_reply_that_is_not_the_record_asked_for_fails_the_lookup() {
    let record = |record: Value| {
        Map::from_iter([
            ("record".to_owned(), record),
            ("incomplete".to_owned(), json!(false)),
        ])
    };
    let unexpected = |error: Error, answered: &str| {
        assert!(
            matches!(&error, Error::Unexpected { what, .. } if what == answered),
            "{}",
            said(&error)
        );
    };
    unexpected(
        answered_with(Reply::new(Map::new())),
        "a reply without a record",
    );
    unexpected(
        answered_with(Reply::new(record(json!("ada")))),
        "a reply without a record",
    );
    unexpected(
        answered_with(Reply::new(record(json!({"userName": "bob", "uid": 1001})))),
        "a record other than the one asked for",
    );
    let mut continuing = Reply::new(record(json!({"userName": "ada", "uid": 1000})));
    continuing.continues = true;
    unexpected(
        answered_with(continuing),
        "more than one record where one was asked for",
    );
}

#[test]
fn a_name_asked_is_matched_by_the_record_s_name() {
    let (_directory, _multiplexer, database) = database(Records {
        replying: Some(Reply::new(Map::from_iter([(
            "record".to_owned(),
            json!({"userName": "bob", "uid": 1000, "groupName": "bob", "gid": 2}),
        )]))),
        ..Records::default()
    });
    assert!(matches!(
        database.user_by_name("ada"),
        Err(Error::Unexpected { .. })
    ));
    assert!(matches!(
        database.group_by_gid(1),
        Err(Error::Unexpected { .. })
    ));
}

#[test]
fn an_enumeration_past_its_bound_fails_rather_than_growing() {
    let users = (0..=u32::try_from(MOST_RECORDS).expect("a count"))
        .map(|at| json!({"userName": format!("u{at}"), "uid": 100_000 + at}))
        .collect();
    let (_directory, _multiplexer, database) = database(Records {
        users,
        ..Records::default()
    });
    assert!(matches!(database.users(), Err(Error::TooMany { .. })));
}

#[test]
fn a_database_that_does_not_answer_fails_by_its_deadline() {
    let directory = tempfile::tempdir().expect("a directory");
    let path = socket(directory.path());
    std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
    // Bound and never accepted: the kernel takes the connection and the
    // call, and nothing answers.
    let _listener = UnixListener::bind(&path).expect("bound");
    let within = Duration::from_millis(200);
    let database = Database::at(path, within);
    let asked = Instant::now();
    let error = database.user_by_name("ada").expect_err("no answer");
    assert!(asked.elapsed() >= within, "{:?}", asked.elapsed());
    assert!(
        matches!(
            &error,
            Error::Unanswered {
                source: atomos_varlink::connection::Error::TimedOut(_),
                ..
            }
        ),
        "{}",
        said(&error)
    );
    assert!(said(&error).contains("did not answer"), "{}", said(&error));
}

#[test]
fn a_multiplexer_answers_what_it_is_given_from_then_on() {
    let (_directory, multiplexer, database) = database(Records::default());
    assert_eq!(database.user_by_uid(0).expect("answered"), None);
    multiplexer.answer(machine());
    assert_eq!(
        database
            .user_by_uid(0)
            .expect("answered")
            .map(|root| root.name),
        Some("root".to_owned())
    );
}
