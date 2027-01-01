// SPDX-License-Identifier: Apache-2.0

//! The one rule of atomos's services of what an account is
//! (`atomos_user_database::accounts`, decision 0317): each number's name,
//! the first account's; a record of a disposition that is no account's, or
//! a name Debian's rule refuses, names nobody; and a caller named by the
//! database, or its silence said.

use atomos_accounts::name::Rule;
use atomos_user_database::accounts::{self, Accounts};
use atomos_user_database::multiplexer::{Multiplexer, Records};
use atomos_user_database::user;
use atomos_user_database::{Database, WITHIN};
use proptest::prelude::*;

/// The users of `records`, each a JSON user record.
fn users(records: &[atomos_json::Value]) -> Vec<user::Record> {
    records
        .iter()
        .map(|record| user::read(record.to_string().as_bytes()).expect("a record"))
        .collect()
}

/// Verifies: decision 0317 (each number's name, the first record's;
/// an account by its disposition and Debian's rule of a system
/// account's name).
/// Technique: equivalence partitioning of records. Oracle: the
/// records' names.
#[test]
fn a_user_is_named_by_the_first_account_of_its_number() {
    let accounts = Accounts::of(&users(&[
        atomos_json::json!({"userName": "root", "uid": 0}),
        atomos_json::json!({"userName": "Alice", "uid": 1000}),
        atomos_json::json!({"userName": "-bob", "uid": 1000}),
        atomos_json::json!({"userName": "1carol", "uid": 1000}),
        atomos_json::json!({"userName": "alice", "uid": 1000}),
        atomos_json::json!({"userName": "later", "uid": 1000}),
        atomos_json::json!({"userName": "a".repeat(33), "uid": 1001}),
        atomos_json::json!({"userName": "_svc-1", "uid": 1002}),
        atomos_json::json!({"userName": "printer", "uid": 61400, "disposition": "dynamic"}),
        atomos_json::json!({"userName": "guest", "uid": 524_289}),
        atomos_json::json!({"userName": "far", "uid": 2_147_483_648_u32}),
    ]));
    assert_eq!(accounts.name(1000), Some("alice"));
    assert_eq!(
        accounts.iter().collect::<Vec<_>>(),
        [(0, "root"), (1000, "alice"), (1002, "_svc-1")]
    );
    assert_eq!(Accounts::of(&[]).name(0), None);
    // Debian's rule of a system account's name, asked of the one rule:
    // `_apt`, `nobody` and 32 bytes are names.
    let longest = "a".repeat(32);
    for name in ["_apt", "nobody", longest.as_str()] {
        assert_eq!(
            Accounts::of(&users(&[
                atomos_json::json!({"userName": name, "uid": 1000})
            ]))
            .name(1000),
            Some(name),
            "{name}"
        );
    }
}

/// Verifies: decision 0317 (one user asked by its number, the same
/// rule; a database that does not answer names nobody and says so).
/// Technique: state transition of the database. Oracle: the records
/// it was given.
#[test]
fn a_caller_is_named_by_the_database_or_the_silence_is_said() {
    let directory =
        atomos_testkit::shallow::directory("user-database-accounts").expect("a directory");
    let socket = directory.path().join("io.systemd.Multiplexer");
    let multiplexer = Multiplexer::serving(
        &socket,
        Records {
            users: vec![
                atomos_json::json!({"userName": "ada", "uid": 1000}),
                atomos_json::json!({"userName": "Upper", "uid": 1001}),
                atomos_json::json!({"userName": "moment", "uid": 61400, "disposition": "dynamic"}),
            ],
            ..Records::default()
        },
    )
    .expect("the multiplexer serving");
    let database = Database::at(socket, WITHIN);
    assert_eq!(
        accounts::named(&database, 1000).ok(),
        Some(Some("ada".to_owned()))
    );
    assert_eq!(accounts::named(&database, 1001).ok(), Some(None));
    assert_eq!(accounts::named(&database, 61400).ok(), Some(None));
    assert_eq!(accounts::named(&database, 1002).ok(), Some(None));
    drop(multiplexer);
    assert!(accounts::named(&database, 1000).is_err());
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: §7 (what is named is an account's name, whatever the
    /// database answers). Technique: property, any names. Oracle: the
    /// name's rule.
    #[test]
    fn any_records_name_users_only_by_names_atomos_makes(
        named in proptest::collection::vec(("\\PC{1,40}", any::<u32>()), 0..20),
    ) {
        let users: Vec<user::Record> = named
            .iter()
            .filter_map(|(name, uid)| {
                user::read(atomos_json::json!({"userName": name, "uid": uid}).to_string().as_bytes()).ok()
            })
            .collect();
        let accounts = Accounts::of(&users);
        for (uid, name) in accounts.iter() {
            prop_assert!(Rule::System.admits(name));
            prop_assert_eq!(accounts.name(uid), Some(name));
        }
    }
}
