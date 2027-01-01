// SPDX-License-Identifier: Apache-2.0

//! What every atomos service shares of its PostgreSQL database (roadmap
//! M5.29; the database access standard, `docs/database/access.md`, and the
//! design standard, `docs/database/design.md`), each part data and pure
//! functions, written once so that no service writes its own:
//!
//! - [`name`]: the names written into SQL -- an application's, its schema's
//!   and its three roles' (DAS-100), a database's, a `CHECK`'s word;
//! - [`migration`]: a service's migrations as data, each name marking its
//!   phase, expand or contract, the order the phases keep around a roll
//!   (DAS-900), the one statement that runs outside a transaction
//!   (DAS-902), and the input of the step that applies a phase (M16.2);
//! - [`preparation`]: the statements that prepare a database and its login
//!   roles -- the migrator acting as the owner, each login's search path,
//!   `PUBLIC`'s privileges revoked -- and the pooler's event trigger,
//!   which every database is made with (DAS-101, DAS-104, DAS-105, DAS-012,
//!   DAS-014; decision 0158);
//! - [`failure`]: every SQLSTATE's answer and retry as one table: the API
//!   problem a client is told, what is recorded, and whether the whole
//!   transaction is tried again, after which pause and on which connection
//!   (DAS-500 to DAS-507, DAS-802, DAS-1010);
//! - [`document`]: a `jsonb` column's value as a checked document of its
//!   own type, bound within its bound and read in its type's form alone
//!   (DAS-700 to DAS-702);
//! - [`ledger`]: the ledger's tables in a service's database, its replica
//!   append-only by privilege (DDS-101, DDS-801);
//! - [`connection`]: Diesel's connection over atomos's own binding of libpq
//!   (`atomos-libpq`; decision 0422, D-20261227-1953-5): a start under a
//!   deadline, statements prepared once by Diesel's cache, errors by their
//!   SQLSTATE, Diesel's transactions kept to the server's, and every notice
//!   said in the journal.
//!
//! What runs these -- the pool, the migration runner and the service's
//! wiring -- is the next part (roadmap M5.29).
//!
//! A service's migrations are made a set once, refused where one breaks a
//! rule, and taken by phase for the planner's step:
//!
//! ```
//! use atomos_database_terms::Phase;
//! use atomos_db::migration::{Embedded, Migrations, Refusal};
//!
//! let set = Migrations::new(&[Embedded {
//!     name: "2026-12-28-000000_expand_person_email",
//!     up: "ALTER TABLE person ADD email text;",
//!     down: "ALTER TABLE person DROP email;",
//!     metadata: None,
//! }])?;
//! let expand = set.apply(&Phase::<&str>::Expand);
//! assert_eq!(expand.to_string(), "sql.apply(expand)");
//! assert_eq!(expand.migrations.len(), 1);
//! let contract = set.apply(&Phase::<&str>::Contract { completes: None });
//! assert!(contract.migrations.is_empty());
//! # Ok::<(), Refusal>(())
//! ```

#![forbid(unsafe_code)]

pub mod connection;
pub mod document;
pub mod failure;
pub mod ledger;
pub mod migration;
pub mod name;
pub mod preparation;
