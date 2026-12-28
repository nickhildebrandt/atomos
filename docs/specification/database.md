# Specification: the database

This area covers PostgreSQL as atomos runs it: the database standards
(docs/database/design.md and access.md, decision 0230), `atomos-db`, what
every service of atomos's own shares of its database, and the node's
pooler (`atomos-pooler`, decision 0158) with its protocol
(`atomos-pgwire`). This page holds the requirements of `atomos-db`'s first
part (roadmap M5.29): its names, its migrations as data, the preparation of
a database, its table of SQLSTATEs and retries, its checked `jsonb`
document and the ledger's tables. The pooler's requirements, the other
rows of this area below REQ-DATABASE-188, are written on the page as it is
folded from the build's other trains; no identifier is given twice.

Each requirement is written once, with an identifier never given twice
(decision 0259 section 1; CONTRIBUTING §7a rule 1), its source and that
source's newest amendment, its status, its quality key, its integrity level
and the techniques that verify it. A test names the requirement it verifies
in the first line of its doc comment, `Verifies: REQ-DATABASE-<n>`. The page is
read by the repository's rules §7a.1 and §7a.2 (`atomos-conformance`); the
levels of the modules that implement it are the README's.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-DATABASE-188 | `atomos-db` shall write into SQL only names that are identifiers of lower-case ASCII letters, digits and underscores beginning with a letter, kept whole by PostgreSQL, and none PostgreSQL reserves -- a reserved key word, `public`, a name beginning `pg_`; an application's schema and roles shall be named of its workload's name by the one derivation the configuration names them by, each hyphen an underscore. | [0230](../decisions/0230-the-database-standards.md), amended 2026-12-23; M5.29 | in force | security.integrity | critical | test: partition, boundary, property |
| REQ-DATABASE-189 | A service's migration set shall be made only where each name marks its version and its phase, expand or contract, and the versions ascend; the planner's step shall take a phase's migrations in the set's order. | [0230](../decisions/0230-the-database-standards.md), amended 2026-12-23; M5.29; M16.2 | in force | functional.correctness | critical | test: partition, property |
| REQ-DATABASE-190 | A migration shall run outside a transaction only where its `metadata.toml` says so and it holds exactly one statement PostgreSQL refuses in a transaction, and a migration that runs in one shall hold no such statement. | [0230](../decisions/0230-the-database-standards.md), amended 2026-12-23; M5.29 | in force | reliability.faultlessness | major | test: decision-table, property, partition |
| REQ-DATABASE-191 | A migration set shall be made only where every contract that names the expand it completes comes after an expand of that name, by the one rule the module kit's declarations are held to; a contract that names none completes none, and a subject may be expanded again after its contract. | [0230](../decisions/0230-the-database-standards.md), amended 2026-12-23; M5.29 | in force | reliability.availability | critical | test: partition, decision-table, state-transition |
| REQ-DATABASE-192 | The preparation shall have each login role set its own defaults in its database -- the migrator acting as the owner, each login's `search_path`, a user's application's idle transactions bounded -- changing nothing when run again, and grant the runtime the owner's schema and, for a user's application, the owner's objects by default. | [0230](../decisions/0230-the-database-standards.md), amended 2026-12-23; M5.29 | in force | security.integrity | critical | test: partition, state-transition |
| REQ-DATABASE-193 | The preparation shall revoke `CONNECT` and `TEMPORARY` on an application's database from `PUBLIC` and grant `CONNECT` to the application's two login roles alone. | [0230](../decisions/0230-the-database-standards.md), amended 2026-12-23; M5.29 | in force | security.confidentiality | critical | test: partition, state-transition |
| REQ-DATABASE-194 | The instance manager shall make the pooler's event trigger once in `template1`, so that every database made afterwards notifies the pooler of every change of its catalogue, with its name, once the change commits; and the owner's step shall tell whether its database holds the trigger. | Q-606; [0158](../decisions/0158-the-postgresql-pooler.md); M5.29 | in force | security.confidentiality | critical | test: partition, state-transition |
| REQ-DATABASE-195 | `atomos-db` shall answer a database error by its SQLSTATE alone -- a foreign key's by the side its statement wrote -- with the API problem and the record the Access Standard's table gives it, never by its message. | [0230](../decisions/0230-the-database-standards.md), amended 2026-12-23; M5.29 | in force | functional.correctness | critical | test: decision-table, partition |
| REQ-DATABASE-196 | `atomos-db` shall try a transaction again only on 40001 or 40P01 on the same connection, or on a connection lost before its commit was sent on a new one, at most five attempts within the request's deadline, each after a pause drawn with full jitter from 10 ms doubled at each attempt; and shall resolve a commit whose outcome is unknown, never retry it. | [0230](../decisions/0230-the-database-standards.md), amended 2026-12-23; [0158](../decisions/0158-the-postgresql-pooler.md); M5.29 | in force | reliability.fault-tolerance | critical | test: property, partition, decision-table, boundary |
| REQ-DATABASE-197 | A `jsonb` document shall be made only within its column's bound, measured as PostgreSQL prints it, and without U+0000, and bound in `jsonb`'s binary form. | [0230](../decisions/0230-the-database-standards.md), amended 2026-12-23; M5.29 | in force | reliability.faultlessness | major | test: boundary, partition, property |
| REQ-DATABASE-198 | A `jsonb` document shall be read only where it is the very document its type writes, a refusal naming its table, column and row and never its content. | [0230](../decisions/0230-the-database-standards.md), amended 2026-12-23; M5.29 | in force | security.integrity | critical | test: partition, property; analysis: fuzz target `read_db_document` |
| REQ-DATABASE-199 | The ledger's replica shall grant the runtime `SELECT` and `INSERT` alone, and refuse every change and removal of an entry with `42501`, the owner's included. | [0230](../decisions/0230-the-database-standards.md), amended 2026-12-23; M5.29 | in force | security.integrity | critical | test: state-transition, partition |
