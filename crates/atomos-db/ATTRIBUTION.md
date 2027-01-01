# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| diesel | crates.io | 2.4.1 | - | MIT OR Apache-2.0 |

This crate is what every atomos service shares of its PostgreSQL database
(roadmap M5.29), among it Diesel's connection over atomos's own binding of
libpq (`src/connection/`, decision 0422). Diesel 2.4.1 (repository
<https://github.com/diesel-rs/diesel>) is the library the connection is
written for, and its own connection to PostgreSQL, `PgConnection`, was read
for how a connection keeps Diesel's interface:

- `followed`, which `Connection::follow` asks, keeps Diesel's transaction
  manager to the transaction status libpq last heard, case for case as
  `update_transaction_manager_status()` of Diesel's
  `src/pg/connection/mod.rs` does, but for one arm, which its comment
  names: where the server stands in a failed transaction the manager
  counts none of, after an error, the manager is broken, where Diesel only
  marks a rollback needed.
- `KINDS` names Diesel's kind of each SQLSTATE Diesel names, the table of
  `PgResult::new()` in Diesel's `src/pg/connection/result.rs`, code for
  code.
- The oracle tests of `tests/connection.rs` that name a test of Diesel's
  are that test's scenario rewritten for this connection (below).

The code is atomos's own: written for this connection, in its own words, no
line of Diesel's translated.

## Licence

Diesel is offered under MIT OR Apache-2.0; atomos takes it under
Apache-2.0, as this crate is licensed. Its notice, as its `LICENSE-MIT`
states it:

    2015-2021 Sean Griffin, 2018-2021 Diesel Core Team

## What atomos changed

The connection stands on atomos-libpq, not on Diesel's own binding of
libpq: every command is bounded, and one past its bound closes the
connection; a `COPY` closes it too, where Diesel's connection reads the
copy. A column is found by its name as libpq's `PQfnumber()` finds it,
folding a name outside double quotes to lower case, where Diesel's
connection compares the name as written.

## Upstream tests

- `diesel:src/connection/statement_cache/strategy.rs` `tests_pg` -> `tests/connection.rs` `statements_are_cached_as_diesel_s_own_connection_caches_them` -- each of its eleven tests a scenario of the one test, on a connection of its own, counted by the same events
- `diesel:src/pg/connection/mod.rs` `malformed_sql_query` -> `tests/connection.rs` `a_malformed_query_says_where_and_no_transaction_ends_outside_one`
- `diesel:src/pg/connection/mod.rs` `transaction_manager_returns_an_error_when_attempting_to_commit_outside_of_a_transaction` -> `tests/connection.rs` `a_malformed_query_says_where_and_no_transaction_ends_outside_one`
- `diesel:src/pg/connection/mod.rs` `transaction_manager_returns_an_error_when_attempting_to_rollback_outside_of_a_transaction` -> `tests/connection.rs` `a_malformed_query_says_where_and_no_transaction_ends_outside_one`
- `diesel:src/pg/connection/mod.rs` `postgres_transaction_is_rolled_back_upon_syntax_error` -> `tests/connection.rs` `a_syntax_error_rolls_back_its_transaction_or_its_savepoint` -- libpq's transaction status, which this connection keeps to itself, read as a command after it running
- `diesel:src/pg/connection/mod.rs` `nested_postgres_transaction_is_rolled_back_upon_syntax_error` -> `tests/connection.rs` `a_syntax_error_rolls_back_its_transaction_or_its_savepoint` -- its inner transaction a savepoint of `transaction`: Diesel's nested `build_transaction` is refused as already in a transaction before a savepoint is made, so the error never reached the server
- `diesel:src/pg/connection/mod.rs` `postgres_transaction_depth_is_tracked_properly_on_serialization_failure` -> `tests/connection.rs` `a_serialization_failure_ends_its_transaction_in_diesel_s_count` -- the two transactions interleaved on one thread rather than on two held by barriers, which wait without a bound; `SERIALIZABLE` set by `SET TRANSACTION`, as `build_transaction` is `PgConnection`'s alone
- `diesel:src/pg/connection/mod.rs` `postgres_transaction_depth_is_tracked_properly_on_nested_serialization_failure` -- not ported: the same failure inside a savepoint, whose rollback the syntax error's test holds
- `diesel:src/pg/connection/mod.rs` `postgres_transaction_is_rolled_back_upon_deferred_constraint_failure` -> `tests/connection.rs` `a_commit_the_server_refuses_ends_the_transaction`
- `diesel:src/pg/connection/mod.rs` `postgres_transaction_is_rolled_back_upon_deferred_trigger_failure` -> `tests/connection.rs` `a_commit_the_server_refuses_ends_the_transaction` -- its trigger raises on the column the table has, where Diesel's names one it lacks, which fails the commit as well
- `diesel:src/pg/connection/mod.rs` `nested_postgres_transaction_is_rolled_back_upon_deferred_trigger_failure` -- not ported: its nested `build_transaction` is refused by Diesel's manager before the connection is asked, so it holds Diesel and not the connection
- `diesel:src/pg/connection/mod.rs` `nested_postgres_transaction_is_rolled_back_upon_deferred_constraint_failure` -- not ported: as the trigger's nested test
- `diesel:src/pg/connection/mod.rs` `notifications_arrive` -- not ported: `LISTEN`'s notifications are not bound (M5.29)
- `diesel:src/pg/connection/mod.rs` `decode_server_version_reads_both_numbering_schemes` -- not ported: the server's version is not bound (M5.29)
- `diesel:src/pg/connection/mod.rs` `version_matches_the_server_reported_version` -- not ported: as above
- `diesel:src/pg/connection/mod.rs` `version_fails_once_the_connection_is_closed` -- not ported: as above
- `diesel:src/connection/transaction_manager.rs` `some_libpq_failures_are_recoverable_by_rolling_back_the_savepoint_only` -> `tests/connection.rs` `a_failure_inside_a_savepoint_is_mended_by_its_rollback_alone`
- `diesel:src/connection/transaction_manager.rs` `other_libpq_failures_are_not_recoverable_by_rolling_back_the_savepoint_only` -- not ported: a serialization failure inside a savepoint, held by barriers that wait without a bound; the failure's own test holds the connection's part
- `diesel:src/connection/transaction_manager.rs` `transaction_manager_returns_an_error_when_attempting_to_commit_outside_of_a_transaction` -> `tests/connection.rs` `a_malformed_query_says_where_and_no_transaction_ends_outside_one`
- `diesel:src/connection/transaction_manager.rs` `transaction_manager_returns_an_error_when_attempting_to_rollback_outside_of_a_transaction` -> `tests/connection.rs` `a_malformed_query_says_where_and_no_transaction_ends_outside_one`
- `diesel:src/connection/transaction_manager.rs` `transaction_manager_enters_broken_state_when_connection_is_broken` -- not ported: a mock connection's; the connection's unit tests and `a_notice_is_said_in_the_journal_and_a_connection_the_server_ends_is_closed` break the manager by a connection lost
- `diesel:src/connection/transaction_manager.rs` `failed_top_level_commit_is_rolled_back` -- not ported: a mock connection's; `a_commit_the_server_refuses_ends_the_transaction` holds a refused `COMMIT` against PostgreSQL
- `diesel:src/connection/transaction_manager.rs` `failed_savepoint_release_is_not_rolled_back` -- not ported: a mock connection's, of Diesel's manager alone
- `diesel` documentation examples: 0 -- none is of a connection written outside Diesel
