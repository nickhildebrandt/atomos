// SPDX-License-Identifier: Apache-2.0

//! A ledger's tables in a service's database (DDS-101, DDS-801, DDS-802,
//! DDS-806; M5.29 "the ledger's table append-only"): the migration every
//! service that keeps a ledger takes, written once here.
//!
//! - `ledger_pending`, the transactional outbox: each change's entry,
//!   written in the change's own transaction with that transaction's id,
//!   which the sequencer moves into the ledger once the transaction has
//!   ended and deletes here in the same transaction.
//! - `ledger_entries`, the ledger's replica, partitioned by month of its
//!   `created`: each entry with the position and the chain value
//!   `atomos-ledger`'s authoritative log gave it, append-only by
//!   construction -- the runtime role holds `SELECT` and `INSERT` on it and
//!   nothing else, so that no process of the service can change or remove
//!   an entry, and a trigger refuses `UPDATE`, `DELETE` and `TRUNCATE` to
//!   the owner too, by accident (DDS-101). Retention drops whole
//!   partitions, which fires no trigger; the partitions themselves, each
//!   with its own `TRUNCATE` trigger, are the maintenance library's
//!   (DDS-603, DDS-612, DDS-614).
//!
//! No trigger keeps a history (DDS-803): the entries are the service's own
//! record of what it changed, written by the service. The chain value is
//! the SHA-256 the log engine chains entries with (decision 0307), carried
//! here as the 32 bytes it is; the position is the log's, given by the
//! sequencer alone.

use crate::name::{Application, Word};

/// The ledger's tables of one service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ledger {
    /// The service, whose schema holds the tables.
    application: Application,
    /// The kinds of thing an entry may be about.
    kinds: Vec<Word>,
    /// The actions an entry may record.
    actions: Vec<Word>,
}

atomos_error::error! {
    /// A ledger without a kind or an action an entry could name.
    #[error("a ledger names at least one {list}: a CHECK of no value admits no entry")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Unlisted {
        /// The list that is empty: `kind` or `action`.
        pub list: &'static str,
    }
}

impl Ledger {
    /// The ledger of `application`, its entries about the `kinds` and
    /// recording the `actions`.
    ///
    /// # Errors
    ///
    /// [`Unlisted`] where either list is empty.
    pub fn new(
        application: Application,
        kinds: Vec<Word>,
        actions: Vec<Word>,
    ) -> Result<Ledger, Unlisted> {
        for (list, words) in [("kind", &kinds), ("action", &actions)] {
            if words.is_empty() {
                return Err(Unlisted { list });
            }
        }
        Ok(Ledger {
            application,
            kinds,
            actions,
        })
    }

    /// The migration's `up.sql`: its timeouts first (DAS-903), the two
    /// tables, the trigger's function and triggers, and the privileges
    /// beside the objects they are on (DAS-103), each in this one
    /// transaction.
    #[must_use]
    pub fn up(&self) -> String {
        let schema = self.application.schema();
        let runtime = self.application.runtime();
        let kinds = listed(&self.kinds);
        let actions = listed(&self.actions);
        format!(
            "SET LOCAL lock_timeout = '1s';
SET LOCAL statement_timeout = '5s';

-- Ephemeral: a change's entry as its transaction writes it (API-604), with
-- that transaction's id, which the sequencer moves into the ledger once the
-- transaction has ended (DDS-806). Never updated: fillfactor 100.
CREATE TABLE {schema}.ledger_pending (
    created         timestamptz NOT NULL DEFAULT now(),
    transaction_id  xid8        NOT NULL DEFAULT pg_current_xact_id(),
    uuid            uuid        NOT NULL DEFAULT uuidv7(),
    subject_uuid    uuid        NOT NULL,
    actor_uuid      uuid        NOT NULL,
    idempotency_key uuid,
    kind            text        NOT NULL,
    action          text        NOT NULL,
    trace           bytea       NOT NULL,
    sealed          bytea       NOT NULL,
    CONSTRAINT ledger_pending_pkey PRIMARY KEY (uuid),
    CONSTRAINT ledger_pending_kind_check CHECK (kind IN ({kinds})),
    CONSTRAINT ledger_pending_action_check CHECK (action IN ({actions})),
    CONSTRAINT ledger_pending_trace_check CHECK (octet_length(trace) = 16),
    CONSTRAINT ledger_pending_sealed_check CHECK (octet_length(sealed) <= 65536)
) WITH (fillfactor = 100, autovacuum_vacuum_scale_factor = 0.01,
        autovacuum_vacuum_threshold = 1000, autovacuum_analyze_scale_factor = 0.02);
CREATE INDEX ledger_pending_transaction_id_uuid_idx
    ON {schema}.ledger_pending (transaction_id, uuid);
ALTER TABLE {schema}.ledger_pending ALTER COLUMN sealed SET STORAGE EXTERNAL;

-- Record: the ledger's replica; the authoritative log is atomos-ledger's,
-- outside the database (DDS-801). A position is the sequencer's alone,
-- with the chain value the log gave the entry (DDS-806).
CREATE TABLE {schema}.ledger_entries (
    created         timestamptz NOT NULL,
    ledger_position bigint      NOT NULL,
    subject_uuid    uuid        NOT NULL,
    actor_uuid      uuid        NOT NULL,
    idempotency_key uuid,
    kind            text        NOT NULL,
    action          text        NOT NULL,
    trace           bytea       NOT NULL,
    chain           bytea       NOT NULL,
    sealed          bytea       NOT NULL,
    CONSTRAINT ledger_entries_pkey PRIMARY KEY (ledger_position, created),
    CONSTRAINT ledger_entries_ledger_position_check CHECK (ledger_position > 0),
    CONSTRAINT ledger_entries_kind_check CHECK (kind IN ({kinds})),
    CONSTRAINT ledger_entries_action_check CHECK (action IN ({actions})),
    CONSTRAINT ledger_entries_trace_check CHECK (octet_length(trace) = 16),
    CONSTRAINT ledger_entries_chain_check CHECK (octet_length(chain) = 32),
    CONSTRAINT ledger_entries_sealed_check CHECK (octet_length(sealed) <= 65536)
) PARTITION BY RANGE (created);
ALTER TABLE {schema}.ledger_entries ALTER COLUMN sealed SET STORAGE EXTERNAL;

-- Append-only (DDS-101): the runtime has no privilege to change or remove
-- an entry; these triggers refuse it to the owner too, by accident. The row
-- trigger is cloned to every partition; the TRUNCATE trigger is not, and
-- each partition is made with its own.
CREATE FUNCTION {schema}.ledger_entries_refuse_change()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
    AS $$
BEGIN
    RAISE EXCEPTION 'ledger entries are append-only'
        USING ERRCODE = 'insufficient_privilege';
END
$$;
CREATE TRIGGER ledger_entries_refuse_change
    BEFORE UPDATE OR DELETE ON {schema}.ledger_entries
    FOR EACH ROW EXECUTE FUNCTION {schema}.ledger_entries_refuse_change();
CREATE TRIGGER ledger_entries_refuse_truncate
    BEFORE TRUNCATE ON {schema}.ledger_entries
    FOR EACH STATEMENT EXECUTE FUNCTION {schema}.ledger_entries_refuse_change();

-- Privileges (DAS-102, DAS-104): an outbox's rows are inserted and deleted,
-- the replica's inserted alone.
REVOKE ALL ON FUNCTION {schema}.ledger_entries_refuse_change() FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON {schema}.ledger_pending TO {runtime};
GRANT SELECT, INSERT ON {schema}.ledger_entries TO {runtime};
"
        )
    }

    /// The migration's `down.sql`: what `up` made, taken away in the
    /// reverse order.
    #[must_use]
    pub fn down(&self) -> String {
        let schema = self.application.schema();
        format!(
            "SET LOCAL lock_timeout = '1s';
SET LOCAL statement_timeout = '5s';
DROP TABLE {schema}.ledger_entries;
DROP FUNCTION {schema}.ledger_entries_refuse_change();
DROP TABLE {schema}.ledger_pending;
"
        )
    }
}

/// `words` as a `CHECK`'s list of string literals.
fn listed(words: &[Word]) -> String {
    words
        .iter()
        .map(|word| format!("'{word}'"))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::{Ledger, Unlisted};
    use crate::migration::{Embedded, Migrations};
    use crate::name::{Application, Word};

    /// The words `words`.
    fn words(words: &[&str]) -> Vec<Word> {
        words
            .iter()
            .map(|word| Word::new(word).expect("a word"))
            .collect()
    }

    /// Verifies: REQ-DATABASE-199. Technique: partition: a ledger, and
    /// each list empty. Oracle: DDS-101 (the runtime's `SELECT, INSERT` on
    /// the replica and nothing else; the triggers), DDS-802 (the entry's
    /// columns), DAS-903 (the timeouts first), and the design standard's
    /// worked example of Identity's ledger.
    #[test]
    fn a_ledger_s_migration_grants_the_runtime_no_change_of_an_entry() {
        let application = Application::new("identity").expect("a name");
        let ledger = Ledger::new(
            application.clone(),
            words(&["person", "group"]),
            words(&["created", "deleted"]),
        )
        .expect("a ledger");
        let up = ledger.up();
        assert!(up.starts_with("SET LOCAL lock_timeout = '1s';\nSET LOCAL statement_timeout"));
        for line in [
            "CONSTRAINT ledger_entries_kind_check CHECK (kind IN ('person', 'group')),",
            "CONSTRAINT ledger_pending_action_check CHECK (action IN ('created', 'deleted')),",
            "GRANT SELECT, INSERT, DELETE ON identity.ledger_pending TO identity_runtime;",
            "GRANT SELECT, INSERT ON identity.ledger_entries TO identity_runtime;",
            "    BEFORE UPDATE OR DELETE ON identity.ledger_entries",
            "    BEFORE TRUNCATE ON identity.ledger_entries",
            ") PARTITION BY RANGE (created);",
        ] {
            assert!(up.lines().any(|held| held.trim() == line.trim()), "{line}");
        }
        assert_eq!(
            up.lines().filter(|line| line.starts_with("GRANT ")).count(),
            2,
            "the runtime's grants are the two alone"
        );
        let down = ledger.down();
        assert!(down.ends_with("DROP TABLE identity.ledger_pending;\n"));
        let set = Migrations::new(&[Embedded {
            name: "2026-12-28-000000_expand_ledger",
            up: up.leak(),
            down: down.leak(),
            metadata: None,
        }]);
        assert!(
            set.is_ok(),
            "the template is a migration of its own: {set:?}"
        );
        let none: &[&str] = &[];
        for (kinds, actions, list) in [
            (none, &["created"][..], "kind"),
            (&["person"][..], none, "action"),
        ] {
            let refused = Ledger::new(application.clone(), words(kinds), words(actions));
            assert_eq!(refused, Err(Unlisted { list }));
        }
        assert_eq!(
            Unlisted { list: "kind" }.to_string(),
            "a ledger names at least one kind: a CHECK of no value admits no entry"
        );
    }
}
