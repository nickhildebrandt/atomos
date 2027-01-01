// SPDX-License-Identifier: Apache-2.0

//! The names atomos writes into SQL: an application's -- a workload's,
//! from whose name its schema and its three roles are named by the one
//! derivation the configuration names them by too (DAS-100,
//! [`atomos_database_terms::role`]) -- a database's, and a word of a
//! `CHECK`'s list of values (DDS-320). Each is checked when it is made, so
//! that every statement this crate writes holds identifiers and literals
//! that need no quoting and cannot end the statement they stand in.

use std::fmt;

use atomos_database_terms::{NAME_WITH_A_DATABASE, identifier as derived, role};

/// The longest identifier PostgreSQL keeps whole: `NAMEDATALEN` less its
/// terminating byte; a longer one is cut, silently, to this many bytes.
pub const LONGEST: usize = atomos_database_terms::LONGEST;

/// PostgreSQL 17's key words that no schema, role or database may be named
/// without quotes: the reserved ones and those reserved but as a function's
/// or a type's name (PG Appendix C, "SQL Key Words"; `kwlist.h`), and
/// `public`, the schema every database has.
pub const RESERVED: [&str; 102] = [
    "all",
    "analyse",
    "analyze",
    "and",
    "any",
    "array",
    "as",
    "asc",
    "asymmetric",
    "authorization",
    "binary",
    "both",
    "case",
    "cast",
    "check",
    "collate",
    "collation",
    "column",
    "concurrently",
    "constraint",
    "create",
    "cross",
    "current_catalog",
    "current_date",
    "current_role",
    "current_schema",
    "current_time",
    "current_timestamp",
    "current_user",
    "default",
    "deferrable",
    "desc",
    "distinct",
    "do",
    "else",
    "end",
    "except",
    "false",
    "fetch",
    "for",
    "foreign",
    "freeze",
    "from",
    "full",
    "grant",
    "group",
    "having",
    "ilike",
    "in",
    "initially",
    "inner",
    "intersect",
    "into",
    "is",
    "isnull",
    "join",
    "lateral",
    "leading",
    "left",
    "like",
    "limit",
    "localtime",
    "localtimestamp",
    "natural",
    "not",
    "notnull",
    "null",
    "offset",
    "on",
    "only",
    "or",
    "order",
    "outer",
    "overlaps",
    "placing",
    "primary",
    "public",
    "references",
    "returning",
    "right",
    "select",
    "session_user",
    "similar",
    "some",
    "symmetric",
    "system_user",
    "table",
    "tablesample",
    "then",
    "to",
    "trailing",
    "true",
    "union",
    "unique",
    "user",
    "using",
    "variadic",
    "verbose",
    "when",
    "where",
    "window",
    "with",
];

/// The prefix PostgreSQL keeps for its own schemas and roles.
const SYSTEM: &str = "pg_";

/// An application of a database: a workload, its schema named for it and
/// its roles too (DAS-100) -- `<application>_owner`, which owns the schema
/// and never logs in, `<application>_migrator`, which changes it, and
/// `<application>_runtime`, which uses it -- each hyphen of its name an
/// underscore, as the configuration derives them.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Application {
    /// The workload's name.
    workload: String,
    /// Its identifier in SQL.
    identifier: String,
}

impl Application {
    /// The application of the workload named `workload`: lower-case ASCII
    /// letters, digits and hyphens, a letter first and no hyphen last --
    /// the configuration's names, of which an underscore is none, so that
    /// two workloads' roles never meet -- short enough that every name
    /// derived of it is kept whole ([`NAME_WITH_A_DATABASE`]), its
    /// identifier none PostgreSQL keeps for itself.
    ///
    /// # Errors
    ///
    /// [`Unnamed`] for a name that is not such a workload's.
    pub fn new(workload: &str) -> Result<Application, Unnamed> {
        let named = workload.len() <= NAME_WITH_A_DATABASE
            && workload.starts_with(|first: char| first.is_ascii_lowercase())
            && !workload.ends_with('-')
            && workload
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        if !named {
            return Err(Unnamed::NotWorkload {
                name: workload.to_owned(),
                longest: NAME_WITH_A_DATABASE,
            });
        }
        let identifier = derived(workload);
        unreserved(&identifier)?;
        Ok(Application {
            workload: workload.to_owned(),
            identifier,
        })
    }

    /// Its schema, which bears its identifier.
    #[must_use]
    pub fn schema(&self) -> &str {
        &self.identifier
    }

    /// The role that owns its schema and every object in it, and never
    /// logs in.
    #[must_use]
    pub fn owner(&self) -> String {
        role(&self.workload, "owner")
    }

    /// The role that changes its schema, acting as the owner (DAS-101).
    #[must_use]
    pub fn migrator(&self) -> String {
        role(&self.workload, "migrator")
    }

    /// The role it runs as.
    #[must_use]
    pub fn runtime(&self) -> String {
        role(&self.workload, "runtime")
    }
}

/// The application's identifier, as its schema bears it.
impl fmt::Display for Application {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.identifier)
    }
}

/// A database: its name, an identifier as an application's is.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Database(String);

impl Database {
    /// The database named `name`.
    ///
    /// # Errors
    ///
    /// [`Unnamed`] for a name that is not an identifier PostgreSQL keeps
    /// whole.
    pub fn new(name: &str) -> Result<Database, Unnamed> {
        identifier(name, LONGEST)?;
        unreserved(name)?;
        Ok(Database(name.to_owned()))
    }
}

/// The database's name.
impl fmt::Display for Database {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A word of a list of values a `CHECK` holds a column to (DDS-320): the
/// API's `snake_case`, written as an SQL string literal that needs no
/// escape.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Word(String);

impl Word {
    /// The word `word`.
    ///
    /// # Errors
    ///
    /// [`Unnamed`] for a word that is not lower-case ASCII letters, digits
    /// and underscores beginning with a letter.
    pub fn new(word: &str) -> Result<Word, Unnamed> {
        identifier(word, LONGEST)?;
        Ok(Word(word.to_owned()))
    }
}

/// The word, as a `CHECK`'s list writes it between quotes.
impl fmt::Display for Word {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

atomos_error::error! {
    /// A name refused.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unnamed {
        /// Not a workload's name short enough for a database.
        #[error(
            "{name:?} is no workload's name an application's is: lower-case ASCII letters, digits \
             and hyphens, beginning with a letter and not ending with a hyphen, at most {longest} \
             bytes"
        )]
        NotWorkload {
            /// The name refused.
            name: String,
            /// The most bytes it may have.
            longest: usize,
        },
        /// Not an identifier PostgreSQL keeps whole.
        #[error(
            "{name:?} is no name atomos writes into SQL: lower-case ASCII letters, digits and \
             underscores, beginning with a letter, at most {longest} bytes"
        )]
        NotIdentifier {
            /// The name refused.
            name: String,
            /// The most bytes it may have.
            longest: usize,
        },
        /// A key word PostgreSQL reserves, or a name of its own.
        #[error(
            "{name:?} is no name atomos writes into SQL: PostgreSQL reserves it, as a key word, as \
             the schema every database has or by the prefix pg_"
        )]
        Reserved {
            /// The name refused.
            name: String,
        },
    }
}

/// `name`, held to be none of PostgreSQL's own.
fn unreserved(name: &str) -> Result<(), Unnamed> {
    if RESERVED.contains(&name) || name.starts_with(SYSTEM) {
        Err(Unnamed::Reserved {
            name: name.to_owned(),
        })
    } else {
        Ok(())
    }
}

/// `name`, held to the identifier's grammar and to `longest` bytes.
fn identifier(name: &str, longest: usize) -> Result<(), Unnamed> {
    let mut bytes = name.bytes();
    let first = bytes.next().is_some_and(|byte| byte.is_ascii_lowercase());
    let rest = bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
    if first && rest && name.len() <= longest {
        Ok(())
    } else {
        Err(Unnamed::NotIdentifier {
            name: name.to_owned(),
            longest,
        })
    }
}

#[cfg(test)]
mod tests {
    use atomos_database_terms::NAME_WITH_A_DATABASE;

    use super::{Application, Database, LONGEST, Unnamed, Word};

    /// Verifies: REQ-DATABASE-188. Technique: partition and boundary over
    /// the identifier's grammar and its length. Oracle: PostgreSQL's
    /// identifiers (PG §4.1.1: `NAMEDATALEN` 64 cuts at 63 bytes) and
    /// DAS-100's names.
    #[test]
    fn a_name_is_an_identifier_that_is_kept_whole_with_its_longest_suffix() {
        let application = Application::new("identity").expect("a name");
        assert_eq!(application.schema(), "identity");
        assert_eq!(application.owner(), "identity_owner");
        assert_eq!(application.migrator(), "identity_migrator");
        assert_eq!(application.runtime(), "identity_runtime");
        assert_eq!(application.to_string(), "identity");
        let longest = "a".repeat(NAME_WITH_A_DATABASE);
        assert!(
            Application::new(&longest)
                .expect("the longest")
                .migrator()
                .len()
                <= LONGEST
        );
        for refused in [
            "", "Identity", "1st", "_a", "a_b", "a-", "a b", "a;", "\u{e4}",
        ] {
            assert_eq!(
                Application::new(refused),
                Err(Unnamed::NotWorkload {
                    name: refused.to_owned(),
                    longest: NAME_WITH_A_DATABASE
                }),
                "{refused:?}"
            );
        }
        let over = format!("{longest}a");
        let refused = Application::new(&over).expect_err("one byte over");
        assert_eq!(
            refused.to_string(),
            format!(
                "{over:?} is no workload's name an application's is: lower-case ASCII letters, \
                 digits and hyphens, beginning with a letter and not ending with a hyphen, at \
                 most 51 bytes"
            )
        );
        let database = "d".repeat(LONGEST);
        assert_eq!(
            Database::new(&database).expect("63 bytes").to_string(),
            database
        );
        assert!(Database::new(&format!("{database}d")).is_err());
        assert_eq!(Word::new("created").expect("a word").to_string(), "created");
        assert!(Word::new("it's").is_err());
        for reserved in ["user", "select", "public", "verbose", "pg_x"] {
            let refusal = kept_by_postgresql(reserved);
            assert_eq!(
                Application::new(&reserved.replace('_', "-")),
                Err(refusal.clone()),
                "{reserved}"
            );
            assert_eq!(Database::new(reserved), Err(refusal), "{reserved}");
        }
        assert_eq!(
            Application::new("user").expect_err("reserved").to_string(),
            "\"user\" is no name atomos writes into SQL: PostgreSQL reserves it, as a key word, \
             as the schema every database has or by the prefix pg_"
        );
        assert!(Application::new("users").is_ok());
        assert!(
            Word::new("user").is_ok(),
            "a word is a literal, which a key word may be"
        );
    }

    /// Verifies: REQ-DATABASE-188. Technique: partition: a workload's name
    /// with a hyphen. Oracle: the configuration's derivation of the same
    /// workload's roles (`atomos_database_terms::role`, which
    /// `atomos_config` names `my-shop`'s roles by): the preparation grants
    /// the roles cnpg's manifests make.
    #[test]
    fn my_shop_s_roles_are_the_configuration_s() {
        let application = Application::new("my-shop").expect("a workload's name");
        assert_eq!(application.schema(), "my_shop");
        assert_eq!(application.to_string(), "my_shop");
        for (of, made) in [
            ("owner", application.owner()),
            ("migrator", application.migrator()),
            ("runtime", application.runtime()),
        ] {
            assert_eq!(made, atomos_database_terms::role("my-shop", of));
        }
        assert_eq!(application.migrator(), "my_shop_migrator");
    }

    /// The refusal of `name` as PostgreSQL's own.
    fn kept_by_postgresql(name: &str) -> Unnamed {
        Unnamed::Reserved {
            name: name.to_owned(),
        }
    }
}
