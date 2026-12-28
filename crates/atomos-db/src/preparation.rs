// SPDX-License-Identifier: Apache-2.0

//! A database's preparation (DAS-1403): the statements that make an
//! application's database what the Database Access Standard says, each with
//! who runs it.
//!
//! The roles, the database and its schema are declared to CloudNativePG by
//! the manifests atomos derives (DAS-107), and made by its instance manager,
//! the one user of the cluster's superuser (DAS-011); what this module
//! writes is the rest, in three parts by who may run it:
//!
//! - [`template`]: the pooler's event trigger (decision 0158,
//!   `atomos_pooler::catalogue::EVENT_TRIGGER`), which needs the superuser
//!   -- `CREATE EVENT TRIGGER` is the superuser's alone (PG `CREATE EVENT
//!   TRIGGER`: "only superusers can create event triggers"), and so no
//!   owner of a database makes it -- made once in `template1` by the
//!   instance manager when the cluster is made (CloudNativePG's
//!   `bootstrap.initdb.postInitTemplateSQL`), so that every database made
//!   afterwards, a copy of `template1`, carries it from its first moment;
//! - [`Preparation::database`]: `CONNECT` and `TEMPORARY` revoked from
//!   `PUBLIC` and `CONNECT` granted to the application's two login roles
//!   alone (DAS-104, DAS-012), on a database the superuser owns
//!   (CloudNativePG's `Database` resource, `spec.permissions`);
//! - [`Preparation::roles`]: what each login role sets for itself in its
//!   database -- the migrator acting as the owner from its session's start
//!   (DAS-101), every login's `search_path` (DAS-105) and, for a user's
//!   application, its idle transactions' bound -- and what the owner grants
//!   through the migrator: `USAGE` on the schema to the runtime, and for a
//!   user's application the default privileges of DAS-103. An ordinary role
//!   may set only its own defaults (PG `ALTER ROLE`), and a migrator whose
//!   session acts as the owner is not itself: PostgreSQL 17 refuses its
//!   `ALTER ROLE` with `42501`, "permission denied to alter role". So the
//!   migrator's statements begin with [`AS_ITSELF`], which sets its session
//!   back to its own role. It is the update's step before every migration,
//!   run through the pooler as each role (DAS-205, DAS-1403), and changes
//!   nothing the second time; the statements of one actor run in order in
//!   one session of it, a new one for each actor.
//! - [`EVENT_TRIGGER_HELD`]: whether a database holds the pooler's event
//!   trigger, which one made from another template than `template1`, or
//!   before the cluster's template had it, lacks: the owner's step asks it
//!   and warns where it is not, never making it (it cannot).

use std::fmt;

use crate::name::{Application, Database};

/// The template every database the cluster makes later is a copy of.
pub const TEMPLATE: &str = "template1";

/// The statement that sets a migrator's session, which acts as the owner
/// from its start, back to the migrator's own role.
pub const AS_ITSELF: &str = "SET ROLE NONE";

/// What tells whether the database holds the pooler's event trigger, enabled:
/// one row, `1` where it does and `0` where it does not.
pub const EVENT_TRIGGER_HELD: &str = "SELECT count(*) FROM pg_catalog.pg_event_trigger \
     WHERE evtname = 'atomos_catalogue_changed' AND evtenabled <> 'D'";

/// Who runs a statement, and so through which login it goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Actor {
    /// `CloudNativePG`'s instance manager, as the cluster's superuser, over
    /// the instance's local socket (DAS-011): from the manifests alone.
    InstanceManager,
    /// The application's migrator, as itself once [`AS_ITSELF`] ran: what
    /// it sets for its own role.
    Migrator,
    /// The application's migrator acting as the owner, as every session
    /// of it does once its default is set (DAS-101).
    Owner,
    /// The application's runtime, as itself.
    Runtime,
}

/// A statement of the preparation, and who runs it in which database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    /// Who runs it.
    pub actor: Actor,
    /// The database it runs in.
    pub database: String,
    /// The statement.
    pub sql: String,
}

/// The statement as its SQL.
impl fmt::Display for Statement {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.sql)
    }
}

/// Whose application a database is: what the preparation sets differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A service of atomos's own: every grant written in the migration
    /// that makes its object (DAS-103).
    Service,
    /// A user's application, whose tool grants nothing: default privileges
    /// set once by the owner (DAS-103), and its logins' idle transactions
    /// bounded (DAS-1403).
    Workload,
}

/// How long a user's application's login may idle in a transaction before
/// the server ends its session: a default it may lift for itself
/// (DAS-1403).
pub const IDLE_IN_TRANSACTION: &str = "60s";

/// The statements that put the pooler's event trigger in [`TEMPLATE`],
/// run once by the instance manager when the cluster is made.
#[must_use]
pub fn template() -> Vec<Statement> {
    vec![Statement {
        actor: Actor::InstanceManager,
        database: TEMPLATE.to_owned(),
        sql: atomos_pooler::catalogue::EVENT_TRIGGER.to_owned(),
    }]
}

/// The preparation of one application's database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preparation {
    /// The application.
    pub application: Application,
    /// Its database.
    pub database: Database,
    /// Whose it is.
    pub kind: Kind,
}

impl Preparation {
    /// What the instance manager sets on the database: `PUBLIC` holds
    /// neither `CONNECT` nor `TEMPORARY` on it, and the application's two
    /// login roles hold `CONNECT`, a user's application's `TEMPORARY` too
    /// (DAS-104).
    #[must_use]
    pub fn database(&self) -> Vec<Statement> {
        let Preparation {
            application,
            database,
            kind,
        } = self;
        let logins = format!("{}, {}", application.migrator(), application.runtime());
        let mut sql = vec![
            format!("REVOKE CONNECT, TEMPORARY ON DATABASE {database} FROM PUBLIC"),
            format!("GRANT CONNECT ON DATABASE {database} TO {logins}"),
        ];
        if *kind == Kind::Workload {
            sql.push(format!(
                "GRANT TEMPORARY ON DATABASE {database} TO {logins}"
            ));
        }
        self.by(Actor::InstanceManager, sql)
    }

    /// What each login role sets for itself, then what the owner grants,
    /// in the order they run.
    #[must_use]
    pub fn roles(&self) -> Vec<Statement> {
        let Preparation {
            application,
            database,
            kind,
        } = self;
        let schema = application.schema();
        let owner = application.owner();
        let runtime = application.runtime();
        let path = format!("{schema}, public");
        let mut statements = Vec::new();
        for (actor, role) in [
            (Actor::Migrator, application.migrator()),
            (Actor::Runtime, runtime.clone()),
        ] {
            let mut sql = Vec::new();
            if actor == Actor::Migrator {
                sql.push(AS_ITSELF.to_owned());
                sql.push(format!(
                    "ALTER ROLE {role} IN DATABASE {database} SET role = '{owner}'"
                ));
            }
            sql.push(format!(
                "ALTER ROLE {role} IN DATABASE {database} SET search_path = {path}"
            ));
            if *kind == Kind::Workload {
                sql.push(format!(
                    "ALTER ROLE {role} IN DATABASE {database} SET \
                     idle_in_transaction_session_timeout = '{IDLE_IN_TRANSACTION}'"
                ));
            }
            statements.extend(self.by(actor, sql));
        }
        let mut sql = vec![format!("GRANT USAGE ON SCHEMA {schema} TO {runtime}")];
        if *kind == Kind::Workload {
            sql.extend([
                format!(
                    "ALTER DEFAULT PRIVILEGES IN SCHEMA {schema} GRANT SELECT, INSERT, UPDATE, \
                     DELETE ON TABLES TO {runtime}"
                ),
                format!(
                    "ALTER DEFAULT PRIVILEGES IN SCHEMA {schema} GRANT USAGE, SELECT ON \
                     SEQUENCES TO {runtime}"
                ),
                format!(
                    "ALTER DEFAULT PRIVILEGES IN SCHEMA {schema} GRANT EXECUTE ON FUNCTIONS TO \
                     {runtime}"
                ),
                "ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC".to_owned(),
            ]);
        }
        statements.extend(self.by(Actor::Owner, sql));
        statements
    }

    /// `sql`, each a statement `actor` runs in the database.
    fn by(&self, actor: Actor, sql: Vec<String>) -> Vec<Statement> {
        sql.into_iter()
            .map(|sql| Statement {
                actor,
                database: self.database.to_string(),
                sql,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::{Actor, Kind, Preparation, Statement, TEMPLATE, template};
    use crate::name::{Application, Database};

    /// The preparation of `kind` for the application `app` and its
    /// database `app`.
    fn preparation(kind: Kind) -> Preparation {
        Preparation {
            application: Application::new("app").expect("a name"),
            database: Database::new("app").expect("a name"),
            kind,
        }
    }

    /// Each statement's actor and SQL.
    fn said(statements: &[Statement]) -> Vec<(Actor, String)> {
        statements
            .iter()
            .map(|statement| {
                assert_eq!(statement.database, "app");
                (statement.actor, statement.to_string())
            })
            .collect()
    }

    /// Verifies: REQ-DATABASE-192, REQ-DATABASE-193. Technique: partition
    /// over the two kinds of application. Oracle: DAS-101, DAS-103,
    /// DAS-104, DAS-105, DAS-1403 as their rows word each statement.
    #[test]
    fn each_kind_of_application_is_prepared_by_each_role_as_the_standard_words_it() {
        let service = preparation(Kind::Service);
        assert_eq!(
            said(&service.database()),
            [
                (
                    Actor::InstanceManager,
                    "REVOKE CONNECT, TEMPORARY ON DATABASE app FROM PUBLIC".to_owned()
                ),
                (
                    Actor::InstanceManager,
                    "GRANT CONNECT ON DATABASE app TO app_migrator, app_runtime".to_owned()
                ),
            ]
        );
        assert_eq!(
            said(&service.roles()),
            [
                (Actor::Migrator, "SET ROLE NONE".to_owned()),
                (
                    Actor::Migrator,
                    "ALTER ROLE app_migrator IN DATABASE app SET role = 'app_owner'".to_owned()
                ),
                (
                    Actor::Migrator,
                    "ALTER ROLE app_migrator IN DATABASE app SET search_path = app, public"
                        .to_owned()
                ),
                (
                    Actor::Runtime,
                    "ALTER ROLE app_runtime IN DATABASE app SET search_path = app, public"
                        .to_owned()
                ),
                (
                    Actor::Owner,
                    "GRANT USAGE ON SCHEMA app TO app_runtime".to_owned()
                ),
            ]
        );
        let workload = preparation(Kind::Workload);
        let database = said(&workload.database());
        assert_eq!(
            database[2],
            (
                Actor::InstanceManager,
                "GRANT TEMPORARY ON DATABASE app TO app_migrator, app_runtime".to_owned()
            )
        );
        let roles = said(&workload.roles());
        assert_eq!(roles.len(), 11);
        assert_eq!(
            roles[3],
            (
                Actor::Migrator,
                "ALTER ROLE app_migrator IN DATABASE app SET idle_in_transaction_session_timeout \
                 = '60s'"
                    .to_owned()
            )
        );
        assert_eq!(
            roles[10],
            (
                Actor::Owner,
                "ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC".to_owned()
            )
        );
        assert!(
            roles[7..10]
                .iter()
                .all(|(actor, sql)| *actor == Actor::Owner
                    && sql.starts_with("ALTER DEFAULT PRIVILEGES IN SCHEMA app GRANT ")
                    && sql.ends_with(" TO app_runtime"))
        );
    }

    /// Verifies: REQ-DATABASE-194. Technique: partition: the one statement
    /// of the template. Oracle: decision 0158 (the pooler's event trigger,
    /// its one text).
    #[test]
    fn the_template_holds_the_pooler_s_event_trigger_made_by_the_instance_manager() {
        assert_eq!(
            template(),
            [Statement {
                actor: Actor::InstanceManager,
                database: TEMPLATE.to_owned(),
                sql: atomos_pooler::catalogue::EVENT_TRIGGER.to_owned(),
            }]
        );
    }
}
