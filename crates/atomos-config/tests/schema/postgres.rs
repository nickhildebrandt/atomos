// SPDX-License-Identifier: Apache-2.0

//! PostgreSQL (Q-141, Q-257): databases, settings, queries and clients.

use atomos_config::read;
use indoc::indoc;

use super::{expect_invalid_body, with_preamble};

#[test]
fn a_postgresql_client_names_the_internal_ca_s_root_where_nothing_else_does() {
    // Q-264: the keyring issues the server's certificate and its clients'
    // authority from the root -- read for the first client, on a machine
    // that runs no network whose clock it would serve.
    let config = read(
        "t.yaml",
        &with_preamble(indoc! {"
            domain: office.example.com
            vault:
              unlock: passphrase
            networks:
              - name: office
                role: consumer
                address: 192.168.40.5/24
            postgres:
              databases:
                - name: notes
              clients:
                - name: reporting
                  reachable_from: [office]
                  databases:
                    - database: notes
        "}),
    )
    .expect("it parses");
    let references = config.references();
    let named: Vec<(&str, &str)> = references
        .iter()
        .map(|reference| (reference.field, &*reference.entry))
        .collect();
    assert_eq!(named, [("postgres.clients.name", "ca_root")]);
}

#[test]
fn a_database_is_named_as_postgresql_takes_a_name_and_once() {
    let block = |databases: &str| format!("postgres:\n  databases:\n{databases}");
    read(
        "test.yaml",
        &with_preamble(&block("    - name: wiki\n    - name: shop-2\n")),
    )
    .expect("two databases, as the page writes them");
    // Fifty-eight letters: and `_owner` makes sixty-four, past the
    // sixty-three bytes PostgreSQL takes.
    let long = format!("    - name: {}\n", "w".repeat(58));
    for (databases, field, said) in [
        ("    []\n", "postgres.databases", "no database"),
        (
            "    - name: Wiki\n",
            "postgres.databases.name",
            "not a name",
        ),
        (
            "    - name: 2shop\n",
            "postgres.databases.name",
            "not a name",
        ),
        (long.as_str(), "postgres.databases.name", "not a name"),
        (
            "    - name: template1\n",
            "postgres.databases.name",
            "makes itself",
        ),
        (
            "    - name: wiki\n    - name: wiki\n",
            "postgres.databases.name",
            "twice",
        ),
    ] {
        let refused = expect_invalid_body(&block(databases));
        assert_eq!(refused.field, field, "{databases}");
        assert!(refused.problem.contains(said), "{databases}: {refused:?}");
    }
}

#[test]
fn postgresql_s_settings_are_what_a_database_can_work_with() {
    // Q-258: a size or a share of the machine's memory, a count of
    // connections at once, as a firewall group says it (Q-331), a duration
    // or no limit.
    let block = |settings: &str| format!("postgres:\n  databases:\n    - name: wiki\n{settings}");
    for settings in [
        "  memory: 512MiB\n  connections:\n    concurrent: 40\n  timeout: 30s\n  slow: 500ms\n",
        "  memory: 25%\n  timeout: unlimited\n  slow: unlimited\n",
        "  memory: 16MiB\n  connections: {concurrent: 10000}\n",
        "  memory: 80%\n  connections:\n    concurrent: 1\n",
    ] {
        read("test.yaml", &with_preamble(&block(settings)))
            .unwrap_or_else(|error| panic!("{settings}: {}", atomos_journal::said(&error)));
    }
    for (settings, field, said) in [
        ("  memory: 15MiB\n", "postgres.memory", "too little"),
        (
            "  memory: 81%\n",
            "postgres.memory",
            "room for anything else",
        ),
        (
            "  connections:\n    concurrent: 0\n",
            "postgres.connections.concurrent",
            "no connection",
        ),
        (
            "  connections:\n    concurrent: 10001\n",
            "postgres.connections.concurrent",
            "more than",
        ),
        // The former bare count is held to the same bounds, read as it is.
        (
            "  connections: 0\n",
            "postgres.connections.concurrent",
            "no connection",
        ),
    ] {
        let refused = expect_invalid_body(&block(settings));
        assert_eq!(refused.field, field, "{settings}");
        assert!(refused.problem.contains(said), "{settings}: {refused:?}");
    }
    // Not a size, not a share, not a count of connections, not a duration:
    // as each is written, said.
    for settings in [
        "  memory: 512MB\n",
        "  memory: half\n",
        "  connections: {}\n",
        "  connections:\n    concurrent: 40\n    new: 10/s\n",
        "  connections:\n    concurrent: many\n",
        "  connections: many\n",
        "  connections: -1\n",
        "  connections: 4294967296\n",
        "  timeout: 30\n",
        "  slow: 1h30min\n",
    ] {
        assert!(
            read("test.yaml", &with_preamble(&block(settings))).is_err(),
            "{settings}"
        );
    }
}

#[test]
fn a_query_of_the_machine_s_postgresql_says_its_database() {
    let tests = |block: &str| format!("tests:\n{block}");
    for (block, field, said) in [
        (
            "  - name: x\n    postgres: select true\n",
            "tests.database",
            "no database",
        ),
        (
            "  - name: x\n    file: /a\n    database: notes\n",
            "tests.database",
            "another kind",
        ),
        (
            "  - name: x\n    postgres: \"select\\u0000true\"\n    database: notes\n",
            "tests.postgres",
            "not a query",
        ),
    ] {
        let refused = expect_invalid_body(&tests(block));
        assert_eq!(refused.field, field, "{block}");
        assert!(refused.problem.contains(said), "{block}: {refused:?}");
    }
}
