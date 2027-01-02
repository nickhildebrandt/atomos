// SPDX-License-Identifier: Apache-2.0

//! A service's migrations as data (DAS-900 to DAS-907): Diesel's
//! migrations, one directory each with its `up.sql` and `down.sql`, held
//! to the rules the update's planner runs them by, so that a set that
//! breaks one is never made.
//!
//! - **The name marks the phase** (DAS-900): a migration's directory is
//!   `<version>_<phase>_<subject>`, its version the moment `diesel
//!   migration generate` writes (`YYYY-MM-DD-HHMMSS`), its phase `expand`
//!   or `contract` -- the one vocabulary of phases, the module kit's too
//!   ([`atomos_database_terms::Phase`]) -- and its subject what it changes,
//!   in `snake_case`. Diesel applies migrations in the order of their
//!   versions, and a set is given in that order.
//! - **A migration runs in its own transaction** (DAS-902), but for one of
//!   exactly one statement PostgreSQL refuses in a transaction -- `CREATE
//!   INDEX CONCURRENTLY`, `DROP INDEX CONCURRENTLY`, `REINDEX ...
//!   CONCURRENTLY`, `ALTER TABLE ... DETACH PARTITION ... CONCURRENTLY` --
//!   whose `metadata.toml` says `run_in_transaction = false`, and nothing
//!   else. Both ways are held: a statement PostgreSQL refuses in a
//!   transaction in a migration that runs in one is refused here, before a
//!   run fails on it.
//! - **A contract never comes before the expand it completes** (DAS-900):
//!   a contract that completes an expand names it, by its directory's
//!   name, in the first line of its `up.sql` -- `-- completes:
//!   <name>` ([`COMPLETES`]), a comment PostgreSQL reads past and Diesel
//!   embeds with the file -- and that expand runs before it, by the one
//!   rule the module kit's declarations are held to too
//!   ([`atomos_database_terms::incomplete`]). A contract that names none
//!   completes none -- a column no longer written -- and a subject may be
//!   used again years after its contract.
//! - **The planner's step takes them by phase** (DAS-901, M16.2): the
//!   expanding migrations before the roll, the contracting ones after
//!   finalisation, each in the set's order ([`Migrations::apply`]).
//!
//! The statements are read by `atomos-pgwire`'s lexer, which cuts SQL as
//! the server's own does: a semicolon in a string, a quoted name, a dollar
//! quote or a comment ends no statement.

use std::fmt;

use atomos_database_terms::{Incomplete, Ordered, Phase, incomplete};
use atomos_pgwire::lexer::{self, Token};

/// Diesel's own table of the migrations applied (DAS-907), in the
/// service's schema: the table `sql.apply` marks each applied in.
pub const APPLIED: &str = "__diesel_schema_migrations";

/// The one line a `metadata.toml` holds where it holds one (DAS-902).
pub const OUTSIDE_TRANSACTION: &str = "run_in_transaction = false\n";

/// The first words of the first line of a contract's `up.sql` that names
/// the expand it completes, the expand's directory's name after them.
pub const COMPLETES: &str = "-- completes: ";

/// A migration as a service embeds it: its directory's name and its files,
/// each `include_str!`-ed, `metadata` its `metadata.toml` where it has one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Embedded {
    /// The directory's name: `<version>_<phase>_<subject>`.
    pub name: &'static str,
    /// `up.sql`.
    pub up: &'static str,
    /// `down.sql`.
    pub down: &'static str,
    /// `metadata.toml`, where the directory has one.
    pub metadata: Option<&'static str>,
}

/// One migration of a set, held to every rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Migration {
    /// As it was embedded.
    embedded: Embedded,
    /// Its version: the name's first part.
    version: &'static str,
    /// Its phase, a contract with the expand it completes.
    phase: Phase<&'static str>,
    /// What it changes: the name's last part.
    subject: &'static str,
}

impl Migration {
    /// Its directory's name.
    #[must_use]
    pub fn name(&self) -> &'static str {
        self.embedded.name
    }

    /// Its version, as Diesel records it applied.
    #[must_use]
    pub fn version(&self) -> &'static str {
        self.version
    }

    /// Its phase, a contract with the expand it completes.
    #[must_use]
    pub fn phase(&self) -> Phase<&'static str> {
        self.phase
    }

    /// What it changes.
    #[must_use]
    pub fn subject(&self) -> &'static str {
        self.subject
    }

    /// Its `up.sql`.
    #[must_use]
    pub fn up(&self) -> &'static str {
        self.embedded.up
    }

    /// Its `down.sql`.
    #[must_use]
    pub fn down(&self) -> &'static str {
        self.embedded.down
    }

    /// Whether it runs in a transaction of its own; false for the one
    /// statement PostgreSQL refuses in one.
    #[must_use]
    pub fn in_transaction(&self) -> bool {
        self.embedded.metadata.is_none()
    }
}

/// A migration as the one order of contracts and their expands reads it
/// ([`atomos_database_terms::incomplete`]): its directory's name and its
/// phase.
impl Ordered for Migration {
    type Name = &'static str;

    fn name(&self) -> &&'static str {
        &self.embedded.name
    }

    fn phase(&self) -> &Phase<&'static str> {
        &self.phase
    }
}

/// A service's migrations, in the order Diesel applies them, every rule of
/// this module held.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Migrations(Vec<Migration>);

impl Migrations {
    /// The migrations `embedded`, given in the order of their versions.
    ///
    /// # Errors
    ///
    /// The first [`Refusal`] a migration meets, in the set's order: a name
    /// that marks no phase, an expand that says it completes one, a version
    /// not after the one before it, a statement outside its transaction's
    /// rule; then the first contract that completes an expand the set does
    /// not run before it.
    pub fn new(embedded: &[Embedded]) -> Result<Migrations, Refusal> {
        let mut migrations: Vec<Migration> = Vec::with_capacity(embedded.len());
        for given in embedded {
            let migration = marked(*given)?;
            if let Some(before) = migrations.last()
                && before.version >= migration.version
            {
                return Err(Refusal::Unordered {
                    name: given.name,
                    before: before.embedded.name,
                });
            }
            transaction(given)?;
            migrations.push(migration);
        }
        let members: Vec<&Migration> = migrations.iter().collect();
        // The set's order is its versions', each later than the one
        // before it: an expand runs before a contract where its version is
        // the earlier.
        let before = |contract: &Migration, expand: &Migration| expand.version < contract.version;
        if let Some(found) = incomplete(&members, before).into_iter().next() {
            return Err(match found {
                Incomplete::AfterIt { contract, first } => Refusal::ContractBeforeExpand {
                    contract: contract.embedded.name,
                    expand: first.embedded.name,
                },
                Incomplete::Without { contract, expand } => Refusal::ContractWithoutExpand {
                    contract: contract.embedded.name,
                    expand,
                },
            });
        }
        Ok(Migrations(migrations))
    }

    /// Every migration, in the order Diesel applies them.
    #[must_use]
    pub fn all(&self) -> &[Migration] {
        &self.0
    }

    /// The planner's step `sql.apply(<phase>)`: the migrations of
    /// `phase`'s kind -- every contract, whichever expand each completes --
    /// in the set's order.
    #[must_use]
    pub fn apply<N>(&self, phase: &Phase<N>) -> Apply<'_> {
        let word = phase.word();
        Apply {
            phase: word,
            migrations: self
                .0
                .iter()
                .filter(|migration| migration.phase.word() == word)
                .collect(),
        }
    }
}

/// What the update's planner hands the step `sql.apply` of a service
/// (DAS-901, roadmap M16.2): its phase, and the migrations it applies, in
/// order, each marked applied in [`APPLIED`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Apply<'a> {
    /// Which phase it applies: its word.
    pub phase: &'static str,
    /// The migrations, in the order they run.
    pub migrations: Vec<&'a Migration>,
}

/// The step as the planner writes it: `sql.apply(expand)`.
impl fmt::Display for Apply<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "sql.apply({})", self.phase)
    }
}

/// A file of a migration, as a refusal names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum File {
    /// `up.sql`.
    Up,
    /// `down.sql`.
    Down,
}

/// The file's name.
impl fmt::Display for File {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            File::Up => "up.sql",
            File::Down => "down.sql",
        })
    }
}

atomos_error::error! {
    /// A migration set refused, by the rule it breaks.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// A name that marks no phase.
        #[error(
            "DAS-900: the migration {name} is not named <version>_<expand|contract>_<subject>, \
             its version YYYY-MM-DD-HHMMSS and its subject in snake_case"
        )]
        Unmarked {
            /// The name.
            name: &'static str,
        },
        /// A version not after the one before it.
        #[error(
            "DAS-900: the migration {name} comes after {before} and is not later: a set is given \
             in the order Diesel applies it, each version once"
        )]
        Unordered {
            /// The name.
            name: &'static str,
            /// The migration before it.
            before: &'static str,
        },
        /// An expand whose `up.sql` says it completes one: a contract alone
        /// completes an expand.
        #[error(
            "DAS-900: the expanding migration {name} says it completes another; a contracting one \
             alone completes an expand"
        )]
        Completing {
            /// The name.
            name: &'static str,
        },
        /// A contract that comes before the expand it completes.
        #[error(
            "DAS-900: the contracting migration {contract} comes before {expand}, the expanding one \
             it completes"
        )]
        ContractBeforeExpand {
            /// The contract.
            contract: &'static str,
            /// The first expand of that name, after it.
            expand: &'static str,
        },
        /// A contract that completes an expand the set has none of.
        #[error(
            "DAS-900: the contracting migration {contract} completes {expand}, which the set has no \
             expanding migration of"
        )]
        ContractWithoutExpand {
            /// The contract.
            contract: &'static str,
            /// The expand it names.
            expand: &'static str,
        },
        /// A `metadata.toml` that says anything but the one line.
        #[error(
            "DAS-902: the metadata.toml of {name} says something else than \
             `run_in_transaction = false`, the one thing it may say"
        )]
        Metadata {
            /// The name.
            name: &'static str,
        },
        /// A migration outside a transaction of more or fewer statements than
        /// one.
        #[error(
            "DAS-902: the {file} of {name}, which runs outside a transaction, holds {count} \
             statements; its up.sql holds the one PostgreSQL refuses in a transaction, its \
             down.sql at most one"
        )]
        NotOneStatement {
            /// The name.
            name: &'static str,
            /// The file.
            file: File,
            /// How many statements it holds.
            count: usize,
        },
        /// A migration outside a transaction whose statement runs in one.
        #[error(
            "DAS-902: the {file} of {name} runs outside a transaction, and its statement runs in \
             one: only a statement PostgreSQL refuses in a transaction runs outside"
        )]
        OutsideNeedlessly {
            /// The name.
            name: &'static str,
            /// The file.
            file: File,
        },
        /// A migration in a transaction holding a statement PostgreSQL refuses
        /// in one.
        #[error(
            "DAS-902: the {file} of {name} runs in a transaction and holds a statement PostgreSQL \
             refuses in one: alone in its migration, with `run_in_transaction = false`"
        )]
        RefusedInTransaction {
            /// The name.
            name: &'static str,
            /// The file.
            file: File,
        },
        /// SQL the server's lexer refuses too, named by its file and the place
        /// in it.
        #[error(
            "DAS-902: the {file} of {name}, at {}, is no SQL the server reads: {}",
            why.location(),
            why.fault()
        )]
        Unlexed {
            /// The name.
            name: &'static str,
            /// The file.
            file: File,
            /// Why it cannot be read, and where.
            why: lexer::Error,
        },
    }
}

impl Refusal {
    /// The rule of the Database Access Standard it breaks.
    #[must_use]
    pub fn rule(&self) -> &'static str {
        match self {
            Refusal::Unmarked { .. }
            | Refusal::Unordered { .. }
            | Refusal::Completing { .. }
            | Refusal::ContractBeforeExpand { .. }
            | Refusal::ContractWithoutExpand { .. } => "DAS-900",
            Refusal::Metadata { .. }
            | Refusal::NotOneStatement { .. }
            | Refusal::OutsideNeedlessly { .. }
            | Refusal::RefusedInTransaction { .. }
            | Refusal::Unlexed { .. } => "DAS-902",
        }
    }
}

/// `embedded` read by its name -- its version, phase and subject -- and a
/// contract's expand by the first line of its `up.sql`.
fn marked(embedded: Embedded) -> Result<Migration, Refusal> {
    let unmarked = Refusal::Unmarked {
        name: embedded.name,
    };
    let (version, rest) = embedded.name.split_once('_').ok_or(unmarked.clone())?;
    let (word, subject) = rest.split_once('_').ok_or(unmarked.clone())?;
    if !is_version(version) || !is_subject(subject) {
        return Err(unmarked);
    }
    let completes = embedded
        .up
        .lines()
        .next()
        .and_then(|first| first.strip_prefix(COMPLETES))
        .map(str::trim_end);
    let phase = match (word, completes) {
        ("expand", None) => Phase::Expand,
        ("expand", Some(_)) => {
            return Err(Refusal::Completing {
                name: embedded.name,
            });
        }
        ("contract", completes) => Phase::Contract { completes },
        _ => return Err(unmarked),
    };
    Ok(Migration {
        embedded,
        version,
        phase,
        subject,
    })
}

/// Whether `version` is `YYYY-MM-DD-HHMMSS`, as `diesel migration
/// generate` writes it: digits, with a hyphen after the year, the month
/// and the day.
fn is_version(version: &str) -> bool {
    version.len() == 17
        && version.bytes().enumerate().all(|(at, byte)| {
            if matches!(at, 4 | 7 | 10) {
                byte == b'-'
            } else {
                byte.is_ascii_digit()
            }
        })
}

/// Whether `subject` is `snake_case`: words of lower-case ASCII letters and
/// digits, one underscore between two.
fn is_subject(subject: &str) -> bool {
    subject.split('_').all(|word| {
        !word.is_empty()
            && word
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    })
}

/// `embedded` held to DAS-902: its `metadata.toml`, and each file's
/// statements against whether it runs in a transaction.
fn transaction(embedded: &Embedded) -> Result<(), Refusal> {
    let name = embedded.name;
    if embedded
        .metadata
        .is_some_and(|metadata| metadata != OUTSIDE_TRANSACTION)
    {
        return Err(Refusal::Metadata { name });
    }
    for (file, sql) in [(File::Up, embedded.up), (File::Down, embedded.down)] {
        let statements =
            statements(sql.as_bytes()).map_err(|why| Refusal::Unlexed { name, file, why })?;
        let refused = statements
            .iter()
            .filter(|statement| refused_in_transaction(sql.as_bytes(), statement))
            .count();
        // Outside a transaction, the up.sql is the one statement refused in
        // one, and the down.sql at most one statement of any kind: the
        // undoing of a detached partition is its attaching, which runs in
        // a transaction or out of one alike.
        match (embedded.metadata, file, statements.len(), refused) {
            (None, _, _, 0) | (Some(_), File::Up, 1, 1) | (Some(_), File::Down, 0 | 1, _) => {}
            (None, ..) => return Err(Refusal::RefusedInTransaction { name, file }),
            (Some(_), File::Up, 1, _) => return Err(Refusal::OutsideNeedlessly { name, file }),
            (Some(_), _, count, _) => return Err(Refusal::NotOneStatement { name, file, count }),
        }
    }
    Ok(())
}

/// The statements of `sql`, each its tokens; a semicolon with nothing
/// before it ends no statement.
fn statements(sql: &[u8]) -> Result<Vec<Vec<Token>>, lexer::Error> {
    let tokens = lexer::lex(sql, true)?;
    Ok(tokens
        .split(|token| token.is_operator(sql, ";"))
        .filter(|statement| !statement.is_empty())
        .map(<[Token]>::to_vec)
        .collect())
}

/// Whether `statement` is one PostgreSQL refuses in a transaction block,
/// of the four DAS-902 names.
fn refused_in_transaction(sql: &[u8], statement: &[Token]) -> bool {
    let is = |at: usize, word: &str| statement.get(at).is_some_and(|token| token.is(sql, word));
    let concurrently = |from: usize| {
        statement
            .iter()
            .skip(from)
            .any(|token| token.is(sql, "concurrently"))
    };
    let unique = usize::from(is(1, "unique"));
    let index = is(0, "create") && is(1 + unique, "index") && is(2 + unique, "concurrently");
    let dropped = is(0, "drop") && is(1, "index") && is(2, "concurrently");
    let reindexed = is(0, "reindex") && concurrently(1);
    let detached = is(0, "alter")
        && is(1, "table")
        && statement
            .windows(2)
            .position(|pair| pair[0].is(sql, "detach") && pair[1].is(sql, "partition"))
            .is_some_and(|at| concurrently(at + 2));
    index || dropped || reindexed || detached
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{Strategy, prop, proptest};

    use super::{
        APPLIED, Apply, COMPLETES, Embedded, File, Migrations, OUTSIDE_TRANSACTION, Phase, Refusal,
    };

    /// A migration named `name`, its files `up` and `down`, in a
    /// transaction.
    fn migration(name: &'static str, up: &'static str, down: &'static str) -> Embedded {
        Embedded {
            name,
            up,
            down,
            metadata: None,
        }
    }

    /// The same, outside a transaction.
    fn outside(name: &'static str, up: &'static str, down: &'static str) -> Embedded {
        Embedded {
            metadata: Some(OUTSIDE_TRANSACTION),
            ..migration(name, up, down)
        }
    }

    const EXPAND: &str = "2026-12-01-000000_expand_people_email";
    const INDEX: &str = "2026-12-02-000000_expand_people_email_index";
    const CONTRACT: &str = "2026-12-10-000000_contract_people_email";

    /// Verifies: REQ-DATABASE-189, REQ-DATABASE-191. Technique: partition:
    /// a set that holds every rule, each phase applied apart. Oracle:
    /// DAS-900, DAS-901, DAS-907.
    #[test]
    fn a_set_that_holds_every_rule_is_applied_by_phase_in_its_order() {
        let set = Migrations::new(&[
            migration(
                EXPAND,
                "ALTER TABLE people ADD email text;",
                "ALTER TABLE people DROP email;",
            ),
            outside(
                INDEX,
                "CREATE UNIQUE INDEX CONCURRENTLY people_email_key ON people (email);",
                "DROP INDEX CONCURRENTLY people_email_key;",
            ),
            migration(
                CONTRACT,
                "ALTER TABLE people DROP mail;",
                "ALTER TABLE people ADD mail text;",
            ),
        ])
        .expect("every rule held");
        let all = set.all();
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].version(), "2026-12-01-000000");
        assert_eq!(all[0].subject(), "people_email");
        assert_eq!(all[0].phase(), Phase::Expand);
        assert_eq!(all[2].phase(), Phase::Contract { completes: None });
        assert_eq!(all[0].up(), "ALTER TABLE people ADD email text;");
        assert_eq!(all[0].down(), "ALTER TABLE people DROP email;");
        assert!(all[0].in_transaction());
        assert!(!all[1].in_transaction());
        let expand = set.apply(&Phase::<&str>::Expand);
        assert_eq!(
            expand,
            Apply {
                phase: "expand",
                migrations: vec![&all[0], &all[1]]
            }
        );
        assert_eq!(expand.to_string(), "sql.apply(expand)");
        let contract = set.apply(&Phase::<&str>::Contract { completes: None });
        assert_eq!(
            contract
                .migrations
                .iter()
                .map(|one| one.name())
                .collect::<Vec<_>>(),
            [CONTRACT]
        );
        assert_eq!(contract.to_string(), "sql.apply(contract)");
        assert_eq!(APPLIED, "__diesel_schema_migrations");
        assert_eq!(Migrations::new(&[]), Ok(Migrations::default()));
    }

    /// Verifies: REQ-DATABASE-189. Technique: partition over the name's
    /// three parts, each broken alone, and the order of versions. Oracle:
    /// DAS-900; `diesel_cli`'s `migration generate` (`%Y-%m-%d-%H%M%S`).
    #[test]
    fn a_name_that_marks_no_phase_or_a_version_out_of_order_is_refused() {
        for name in [
            "2026-12-01-000000",
            "2026-12-01-000000_expand",
            "2026-12-01-000000_convert_people",
            "2026-12-01-000000_Expand_people",
            "2026-12-01_expand_people",
            "2026-12-01-00000a_expand_people",
            "2026-12-01x000000_expand_people",
            "2026-12-01-000000_expand_People",
            "2026-12-01-000000_expand_people__email",
            "2026-12-01-000000_expand_people_",
        ] {
            let refused = Migrations::new(&[migration(name, "SELECT 1;", "SELECT 1;")]);
            assert_eq!(refused, Err(Refusal::Unmarked { name }), "{name}");
        }
        let refusal = Refusal::Unmarked { name: "x" };
        assert_eq!(refusal.rule(), "DAS-900");
        assert_eq!(
            refusal.to_string(),
            "DAS-900: the migration x is not named <version>_<expand|contract>_<subject>, its \
             version YYYY-MM-DD-HHMMSS and its subject in snake_case"
        );
        for second in [EXPAND, "2026-11-30-235959_expand_people"] {
            let refused = Migrations::new(&[
                migration(EXPAND, "SELECT 1;", "SELECT 1;"),
                migration(second, "SELECT 1;", "SELECT 1;"),
            ])
            .expect_err("not later");
            assert_eq!(
                refused,
                Refusal::Unordered {
                    name: second,
                    before: EXPAND
                }
            );
            assert_eq!(refused.rule(), "DAS-900");
        }
    }

    /// `name`, a contract of nothing to change, that completes `expand`.
    fn completing(name: &'static str, expand: &str) -> Embedded {
        let up: &'static str = format!("{COMPLETES}{expand}\nSELECT 1;").leak();
        migration(name, up, "SELECT 1;")
    }

    /// `name`, which changes nothing.
    fn nothing(name: &'static str) -> Embedded {
        migration(name, "SELECT 1;", "SELECT 1;")
    }

    /// Verifies: REQ-DATABASE-191. Technique: partition over where the
    /// expand a contract names stands: before it, after it, nowhere; a
    /// contract that names none; an expand that names one. Oracle: DAS-900
    /// ("a contracting migration that precedes an expanding one it depends
    /// on is refused"), held by `atomos_database_terms::incomplete`.
    #[test]
    fn a_contract_completes_the_expand_it_names_only_after_it() {
        let set = Migrations::new(&[nothing(EXPAND), completing(CONTRACT, EXPAND)])
            .expect("the expand first");
        assert_eq!(
            set.all()[1].phase(),
            Phase::Contract {
                completes: Some(EXPAND)
            }
        );
        let early = "2026-11-30-000000_contract_people_email";
        let refused = Migrations::new(&[completing(early, EXPAND), nothing(EXPAND)])
            .expect_err("contract first");
        assert_eq!(
            refused,
            Refusal::ContractBeforeExpand {
                contract: early,
                expand: EXPAND
            }
        );
        assert_eq!(refused.rule(), "DAS-900");
        assert_eq!(
            refused.to_string(),
            "DAS-900: the contracting migration 2026-11-30-000000_contract_people_email comes \
             before 2026-12-01-000000_expand_people_email, the expanding one it completes"
        );
        let without = Migrations::new(&[completing(CONTRACT, "2026-12-01-000000_expand_gone")])
            .expect_err("no such expand");
        assert_eq!(
            without,
            Refusal::ContractWithoutExpand {
                contract: CONTRACT,
                expand: "2026-12-01-000000_expand_gone"
            }
        );
        assert_eq!(without.rule(), "DAS-900");
        assert_eq!(
            without.to_string(),
            "DAS-900: the contracting migration 2026-12-10-000000_contract_people_email \
             completes 2026-12-01-000000_expand_gone, which the set has no expanding migration of"
        );
        let completing_expand =
            Migrations::new(&[completing(EXPAND, INDEX)]).expect_err("an expand completes none");
        assert_eq!(completing_expand, Refusal::Completing { name: EXPAND });
        assert_eq!(completing_expand.rule(), "DAS-900");
        assert_eq!(
            completing_expand.to_string(),
            "DAS-900: the expanding migration 2026-12-01-000000_expand_people_email says it \
             completes another; a contracting one alone completes an expand"
        );
    }

    /// Verifies: REQ-DATABASE-191. Technique: state transition: a subject
    /// contracted, expanded again a year later and contracted once more,
    /// as `my-shop`'s `people_email`. Oracle: the coordinator's ruling of
    /// 2026-12-28 (a subject may be used again after years: the explicit
    /// `completes`, the module kit's rule), DAS-900.
    #[test]
    fn a_subject_contracted_may_be_expanded_again_years_later() {
        let again = Migrations::new(&[
            nothing("2027-01-05-000000_contract_people_email"),
            nothing("2028-01-05-000000_expand_people_email"),
            completing(
                "2029-01-05-000000_contract_people_email",
                "2028-01-05-000000_expand_people_email",
            ),
        ]);
        assert!(again.is_ok(), "{again:?}");
    }

    /// Verifies: REQ-DATABASE-190. Technique: decision table over whether
    /// a migration runs in a transaction, how many statements a file
    /// holds and whether PostgreSQL refuses each in one, for both files.
    /// Oracle: DAS-902; PG `CREATE INDEX`, `DROP INDEX`, `REINDEX`, `ALTER
    /// TABLE` ("cannot be executed inside a transaction block").
    #[test]
    fn a_statement_runs_outside_a_transaction_only_alone_and_only_where_it_must() {
        let name = INDEX;
        let refused_in_one = [
            "CREATE INDEX CONCURRENTLY a ON t (c)",
            "create unique index concurrently a on t (c);",
            "DROP INDEX CONCURRENTLY a;",
            "REINDEX INDEX CONCURRENTLY a;",
            "REINDEX (CONCURRENTLY) TABLE t;",
            "ALTER TABLE t DETACH PARTITION p CONCURRENTLY;",
        ];
        for statement in refused_in_one {
            assert!(
                Migrations::new(&[outside(name, statement, statement)]).is_ok(),
                "{statement}"
            );
            assert_eq!(
                Migrations::new(&[migration(name, "SELECT 1;", statement)]),
                Err(Refusal::RefusedInTransaction {
                    name,
                    file: File::Down
                }),
                "{statement}"
            );
        }
        for runs_in_one in [
            "CREATE INDEX a ON t (c);",
            "CREATE UNIQUE INDEX a ON t (c);",
            "DROP INDEX a;",
            "REINDEX INDEX a;",
            "ALTER TABLE t DETACH PARTITION p;",
            "ALTER TABLE t ADD c text; -- concurrently",
            "ALTER TABLE t DETACH c;",
            "SELECT 'CREATE INDEX CONCURRENTLY a ON t (c)';",
        ] {
            assert_eq!(
                Migrations::new(&[outside(name, runs_in_one, "DROP INDEX CONCURRENTLY a;")]),
                Err(Refusal::OutsideNeedlessly {
                    name,
                    file: File::Up
                }),
                "{runs_in_one}"
            );
            assert!(Migrations::new(&[migration(name, runs_in_one, runs_in_one)]).is_ok());
        }
        for (sql, count) in [
            ("", 0),
            (";;", 0),
            ("DROP INDEX CONCURRENTLY a; DROP INDEX CONCURRENTLY b;", 2),
            (
                "SET lock_timeout = '1s'; CREATE INDEX CONCURRENTLY a ON t (c);",
                2,
            ),
        ] {
            let refusal = Migrations::new(&[outside(name, sql, "SELECT 1;")]).expect_err("not one");
            assert_eq!(
                refusal,
                Refusal::NotOneStatement {
                    name,
                    file: File::Up,
                    count
                }
            );
            assert_eq!(refusal.rule(), "DAS-902");
        }
        // The down.sql: at most one statement, of any kind.
        for down in [
            "",
            "ALTER TABLE t ATTACH PARTITION p FOR VALUES FROM (0) TO (10);",
        ] {
            let detached = "ALTER TABLE t DETACH PARTITION p CONCURRENTLY;";
            assert!(
                Migrations::new(&[outside(name, detached, down)]).is_ok(),
                "{down}"
            );
        }
        assert_eq!(
            Migrations::new(&[outside(
                name,
                "DROP INDEX CONCURRENTLY a;",
                "SELECT 1; SELECT 2;"
            )]),
            Err(Refusal::NotOneStatement {
                name,
                file: File::Down,
                count: 2
            })
        );
    }

    /// Verifies: REQ-DATABASE-190. Technique: partition: a `metadata.toml`
    /// that says another thing, SQL that does not lex, and the words of
    /// each refusal of the rule. Oracle: DAS-902 (the one line a
    /// `metadata.toml` may hold).
    #[test]
    fn a_metadata_but_the_one_line_or_sql_that_does_not_lex_is_refused() {
        let name = INDEX;
        let metadata = Embedded {
            metadata: Some("run_in_transaction = true\n"),
            ..migration(name, "SELECT 1;", "SELECT 1;")
        };
        let refusal = Migrations::new(&[metadata]).expect_err("another metadata");
        assert_eq!(refusal, Refusal::Metadata { name });
        assert_eq!(refusal.rule(), "DAS-902");
        let unlexed = Migrations::new(&[migration(
            name,
            "-- Gr\u{f6}\u{df}e\nSELECT '\u{e9}t\u{e9}', 'never closed;",
            "SELECT 1;",
        )])
        .expect_err("unlexed");
        assert!(
            matches!(unlexed, Refusal::Unlexed { file: File::Up, .. }),
            "{unlexed:?}"
        );
        assert_eq!(unlexed.rule(), "DAS-902");
        assert_eq!(
            unlexed.to_string(),
            "DAS-902: the up.sql of 2026-12-02-000000_expand_people_email_index, at line 2, \
             column 15, is no SQL the server reads: a quoted string begins there and is never \
             closed"
        );
        for refusal in [
            Refusal::NotOneStatement {
                name,
                file: File::Up,
                count: 2,
            },
            Refusal::OutsideNeedlessly {
                name,
                file: File::Up,
            },
            Refusal::RefusedInTransaction {
                name,
                file: File::Down,
            },
            Refusal::Metadata { name },
        ] {
            let said = atomos_error::said(&refusal);
            assert!(said.starts_with("DAS-902: the "), "{said}");
        }
    }

    /// A statement's SQL a body of `$$` holds, with a semicolon inside.
    fn with_body(word: &str) -> String {
        format!("CREATE FUNCTION f() RETURNS void LANGUAGE plpgsql AS $$BEGIN {word}; END$$")
    }

    /// Words joined by semicolons.
    fn joined() -> impl Strategy<Value = String> {
        prop::collection::vec("[a-z]{1,8}", 1..6).prop_map(|words| words.join(";"))
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-DATABASE-190. Technique: property: a statement
        /// whose semicolons stand in a dollar quote, a string or a comment
        /// counts once. Oracle: PG §4.1 (lexical structure: a semicolon
        /// ends a statement only outside them).
        #[test]
        fn a_semicolon_in_a_quote_or_a_comment_ends_no_statement(inner in joined()) {
            for sql in [
                with_body(&inner),
                format!("SELECT '{inner}'"),
                format!("SELECT 1 /* {inner} */"),
            ] {
                let statements = super::statements(sql.as_bytes()).expect("lexed");
                assert_eq!(statements.len(), 1, "{sql}");
            }
        }
    }
}
