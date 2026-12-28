# Specification: the backup

The requirements of the backup ([Q-454](../QUESTIONS.md), [decision
0058](../decisions/0058-the-backup-role.md); the module's page,
[backup](../modules/backup.md)), each once, with a stable identifier that
is never reused (CONTRIBUTING §7a). A test names the requirement it
verifies in the first line of its doc comment, as `Verifies:
REQ-BACKUP-<n>`. The rows here are the grammar of the lines that cross the
network between a machine and its hub, and of the restore order, as
contracts of the readers in `atomos_config::schema::backup`: the endpoint,
the pull and the fetch are shell until their ports (roadmap M10.46) and
read by expressions of their own, so the system-level rows join with those
ports. A hub
that is compromised writes the lines a machine reads, and a key the
endpoint lets in writes the requests it reads, so a reader that takes a
line outside the grammar is a breach of integrity.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-BACKUP-1 | The backup's request reader (`atomos_config::schema::backup::Request`) shall read a request as `list` or `send <pool>/<dataset> atomos-<moment> [<guid>]`, one space between its words, a dataset a pool's name and a name right below its root, a GUID a whole number of 64 bits from 1 without a leading zero; if a request is anything else, then the reader shall refuse it, saying its first fault -- words not one space apart before any other -- in the words the endpoint's program refuses with and every character of the client's that is no printable ASCII escaped. | derived from Q-454, amended by Q-468 (a component's contract: the endpoint reads with it once ported, roadmap M10.46); archreview-r14 R14-7; docs/modules/backup.md | in force | security.integrity | critical | test: partition, boundary, syntax, property; analysis: fuzz target `read_backup_request` |
| REQ-BACKUP-6 | The backup's list reader (`atomos_config::schema::backup::List`) shall read an endpoint's answer to `list` as lines each ended by a line feed, each a snapshot -- `<pool>/<dataset>@atomos-<moment> <guid> <signature>` or `... -` -- or a bookmark, `<pool>/<dataset>#atomos-<moment> <guid>`, a signature standard base64 shorter than the 8192 bytes of a user property; if a line is anything else, if the last line has no end, or if the hub's answer holds a bookmark, then the reader shall refuse the list, saying the line. | derived from Q-454, amended by Q-468 (a component's contract: the pull and the fetch read with it once ported, roadmap M10.46); archreview-r14 R14-7; docs/modules/backup.md | in force | security.integrity | critical | test: partition, boundary, syntax, combinatorial, property; analysis: fuzz target `read_backup_list` |
| REQ-BACKUP-7 | The backup's grammar shall give its request, its list and its restore order one writing each: what a reader takes, its writer shall write again as the very text it was read from. | derived from REQ-BACKUP-1, REQ-BACKUP-6, REQ-BACKUP-8 (one spelling, CONTRIBUTING §5d) | in force | maintainability | major | test: syntax, property; analysis: fuzz targets `read_backup_request`, `read_backup_list`, `read_restore_order` |
| REQ-BACKUP-8 | The build and `atomos restore` shall read a restore order as `restore <pool> <order> <moment>`, `restore <pool> <order> newest` or `confirm <pool> <order>`, its pool and its moments by the rules the backup's other lines follow; if a line is anything else, then they shall refuse it. | Q-454; archreview-r14 R14-7 | in force | functional | major | test: partition, boundary, property; analysis: fuzz target `read_restore_order` |
| REQ-BACKUP-9 | A moment of the backup's shall be `YYYYMMDDTHHMMSSZ`, a second the Gregorian calendar has in UTC from 1970, read by one reader (`Moment`), and moments shall sort as the times they name. | Q-454 (`atomos-<UTC moment>`); docs/modules/backup.md | in force | functional | major | test: boundary, partition, metamorphic |
| REQ-BACKUP-192 | The machine shall carry out a restore order's fetch, check and restart after the version that runs is marked good, never inside its trial; if the fetch, the check or the restore fails, then the machine shall say so at the error's priority and leave the pool as it was. | Q-454; the coordinator's ruling of 2026-12-28 on the review of trialnetwork (a version is judged by what it is, not by whether a hub answers); M9.98; M10.7 | in force | reliability.availability | major | test: fault-injection, scenario |

REQ-BACKUP-2 to REQ-BACKUP-5 were never given to a requirement: their numbers
were passed over as this page was first written, and a number is given once
at most.
