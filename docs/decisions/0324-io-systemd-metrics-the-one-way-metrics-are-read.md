# 0324 -- io.systemd.Metrics over Varlink, the one way a program's metrics are read

**Date:** 2026-12-23 · **Status:** amended; accepted (coordinator,
2026-12-23 17:38, D-20261223-1738: Varlink, with four conditions, on the
lane `ownmetrics`'s comparison) · **Amended by:** the coordinator's
ruling of 2026-12-27 04:15 (coretech-r7 Q4 (a) to (c): a resident service
its own provider, the histogram and a measure per family, the text of a
program in a pod; below), and its rulings of 2026-12-28 03:12
(D-20261228-0312, D-20261228-0312-2: the measure from the one table of
names, the pod's families typed by it) · **Amends:** [0092](0092-ip-reputation-and-country-narrowing.md)
(the sets' metrics: no `sets.prom`),
[0097](0097-the-velocity-brake.md) (`brake metrics`: a provider, no
OpenMetrics; the acting administrator's label dropped),
[0122](0122-the-journal-shipped-by-atomos-node.md) (its client,
certificate and buffer carry the metrics too) · **Paragraphs:** §3, §5,
§12f · [the module](../modules/telemetry.md), roadmap M7.2, M7.1 ·
[Q-366](../QUESTIONS.md#settled)

## Context

Q-366 folded telemetry into `atomos-node`: the journal, pod logs and
metrics over OTLP, with a buffer on disk, one agent per device. The journal
ships since [decision 0122](0122-the-journal-shipped-by-atomos-node.md).
The metrics of atomos's own programs -- the velocity brake's ledger, the
firewall's reputation sets -- were written as OpenMetrics text: the sets in
`/run/atomos-feeds-sets/sets.prom`, the brake by `atomos-update brake
metrics` on a timer of its own. systemd 263, which atomos builds itself
(D-20261223-0720), brings `io.systemd.Metrics`: a Varlink interface every
provider answers at a socket of its own in `/run/systemd/report/`, PID1 and
systemd's report programs (per-unit pressure, disk health, hwmon, free
space, the power source) among them.

Two ways were built and measured side by side (lane `ownmetrics`,
2026-12-23, on atomos-build8, systemd 257, `/run` on `/dev/shm`; atomos's
own code in release mode; a brake-sized reading of 48 samples in 8
families, n = 1000):

| Way | Per reading |
|---|---|
| A file in `/run`: the producer writes, syncs and renames it | median 39 µs |
| The same: `atomos-node` reads, parses and maps it to OTLP | median 57 µs |
| Varlink, a provider that runs already: connect, `List`, read, map | median 278 µs |
| Varlink, a provider started for each connection (`Accept=yes`), no unit sandbox | median 2.34 ms |
| For scale: the provider's fork and exec alone | 1.5 ms |
| Varlink, a provider started for each connection, its unit and sandbox, on a booted machine (QEMU) | about 83 ms (below) |

The sandboxed figure was measured again on a booted machine, as the
coordinator asked (the QEMU test of shipping, atomos-build13, 2026-12-23,
KVM): twenty readings of the brake's provider through `varlinkctl call
--more ... List`, each a connection its socket accepts and an instance of
`atomos-brake-metrics@.service` in its sandbox, took 90 ms each on average,
against 6.5 ms for twenty `varlinkctl info` calls of journald, which runs
already -- `varlinkctl`'s own start in both: about 83 ms a reading for the
instance's start, its sandbox and the brake's reading of its ledger. At one
reading a minute that is a seventh of a per cent of a core, the file's way
and a resident provider less: the cost does not decide. What decides is that `atomos-node` reads
systemd's own providers through `io.systemd.Metrics` once systemd 263 is in
the images -- so a file of atomos's own beside it would be a second way for
one function -- and that a provider started for each reading answers at
`atomos-node`'s one clock, which doubles on the battery, where a producer's
file needs a timer of its own that the battery cannot double.

## Decision

1. **One way.** Every program of atomos hands its metrics to `atomos-node`
   as a provider of `io.systemd.Metrics` (`Describe` and `List`, both
   called with `more`), as systemd's own providers do. There is no
   metrics file, no text exposition, and no timer of a producer's own:
   `atomos-node ship-metrics` reads every provider at its one interval
   (a minute, twice that on the battery).
2. **One declaration.** A provider is declared once, in
   `atomos_config::schema::telemetry::PROVIDERS`: its interface, its unit,
   its command, its account and what of `/run` it reads. The telemetry
   module writes from it the socket
   (`/run/systemd/report/<interface>`, `Accept=yes`, the metrics
   shipper's account's alone, mode 0600) and the service an instance of
   which answers each connection; the settings `atomos-node` reads name
   the same interfaces. `atomos-node` connects by those names, never by a
   scan of `/run/systemd/report`.
3. **A unit identity and a sandbox each.** A provider's instance runs as
   the account its declaration names (the brake's as root, as
   `atomos-update` is; the sets' as the feeds' account), with no network
   (the connection is handed in), a `/run` of its own showing what it
   reads alone, read-only, and a minute at the most -- the brake's sees
   its clocks and the floor's mark of a synchronised clock, the sets' their
   record. Its exposure score under `systemd-analyze security` has a
   ceiling, 1.5 (`TELEMETRY_PROVIDER_EXPOSURE`; the brake's scores 1.1 as
   root, the sets' 0.8), held for each provider by the module's test. A provider says why
   a reading failed at debug only: it is asked every minute, and the
   reader says the failure once.
4. **Readings are untrusted input.** A reading is bounded in time (10 s a
   provider, the deadline asked before every reply, each provider read in
   a thread of its own that the reading waits for no longer than that and
   a second, so that one late -- or one whose socket's queue is full --
   holds up no other), in a reply's length (64 KiB), in all its bytes as
   they came on the wire (4 MiB, white space a provider pads with among
   them) and in its count (16384 metrics, systemd-report's own bound). Every name and
   label passes `MetricName` and `LabelName`: a family's name under its
   provider's interface, a field's name one systemd's grammar allows and
   none of the names the ingest sets itself (`machine`, `site`, `job`,
   `instance`) or the mapping uses (`object`, `value`). The reader of the
   replies has a fuzz target (`read_metrics_record`).
5. **Never a silent gap.** A provider that does not answer in its time is
   said once, at warning, and every reading carries the node's own family
   `de.ts13.atomos.Node.SourceAnswered{source=<interface>}` with 0 for it until
   it answers again, which is said too. One whose replies are no reading
   is said once, at error, and nothing of it is shipped.
6. **The mapping to OTLP is atomos's**, as no standard writes one: a
   counter is a cumulative monotonic sum, a gauge a gauge, a string a
   gauge of 1 with the attribute `value`; a metric's `object` and its
   fields become attributes -- a field whose value is empty is no field
   from its reading on, so that a subject listed with one and without it
   is one subject listed twice, refused; the systemd type is
   kept in the metric's metadata (`io.systemd.metrics.type`). Each
   provider is a resource named by its interface (`service.name`); the
   resource carries nothing the ingest sets itself -- neither the machine
   nor its site. A family of the type `object` is not shipped, said once.
7. **No personal data in a metric.** The brake's families count by class
   and project, never by administrator: who acted is the ledger's, the
   audit log's and the journal's to say, and an alarm counts by
   `Alerting`, which needs no name.
8. **An experimental interface, pinned.** `io.systemd.Metrics` is
   experimental in systemd 263 (`COMMAND_EXPERIMENTAL`), and changes
   between versions are expected. atomos is built against tag `v263`,
   commit `43cffb16c8aa4da3a4511c8636e3ec925fab15c3`: its interface
   description is kept as a fixture
   (`crates/atomos-metrics/data/io.systemd.Metrics.varlink`), served by
   atomos's providers as theirs, and the reader is tested against replies
   shaped from v263's PID1 source (`src/core/varlink-metrics.c`). **Until
   systemd 263 is in the images the reader has been held against replies
   shaped from the source, not against a running systemd.** The claim
   against PID1's own provider -- its interface description held to the
   fixture, which goes red when a new version changes it, and its
   readings read -- rides with systemd 263's landing: the brief of the
   systemd recipe's block carries it (D-20261223-1738) as the QEMU claim
   `metrics:systemd_provider`, together with `-Dreport=enabled`, which
   systemd's own report programs need (PID1's provider is built without
   it), each of them shipped only where `atomos-node` reads it, with the
   reason in the recipe.

## Consequences

- `atomos-openmetrics` is `atomos-metrics`: the family type and the checked
  names, the one writer and reader of the replies (`wire`), a provider's
  server (`serving`), the reader's client (`collecting`) and the record a
  program keeps between its runs (`record`). The text format and its
  reader, and the producer's file, are gone.
- `atomos-update brake metrics` and `atomos-feeds metrics` answer one
  connection on their standard input and output; `atomos-feeds load` keeps
  the sets' record in `/run/atomos-feeds-sets/metrics`, which its provider
  reads.
- `systemd-report metrics` lists atomos's providers beside systemd's once
  systemd 263 is in the images.
- Every systemd update may change the interface; the pinned fixture and
  the claim against PID1's provider say when.

## Rejected

- **A file per program in `/run`** (OpenMetrics text, written atomically,
  read by name): cheaper by a factor of three in CPU, and a format
  OpenTelemetry maps itself; but a second way beside systemd's for the
  same function, a timer per producer that the battery cannot double, and
  a file readable by every account.
- **A provider that keeps running**: 278 µs instead of 2-3 ms a reading,
  for a process standing between readings with every privilege the
  brake's ledger needs.
- **Scanning `/run/systemd/report`**, as `systemd-report` does: what is read
  is what the configuration installs, and a socket nobody declared is not a
  provider of the machine's.

## Amendment (2026-12-27, block metrichistogram): a resident provider, the histogram and the measure, the form in a pod

The coordinator ruled on 2026-12-27 at 04:15 (coretech-r7, question Q4,
"yes to all three"; register D-20261223-1738) on three gaps strand M of
that round found: queued blocks were about to write a text exposition,
a histogram and a unit of their own (coretech-r7 strand M, M-P1, M-U3 to
M-U5).

- **(a) A service that runs anyway answers its own provider's socket.**
  Its socket is `Accept=no`, taken by `atomos_syscall::io::take_inherited`
  and answered on the service's own loop through atomos-serving, from a
  snapshot of the service's atomic counts (atomos-reactor's `Counts`), so
  that a reading never blocks the loop. "A provider that keeps running"
  under "Rejected" was rejected for the brake's privilege, and stays
  rejected for it: the brake and the sets keep an instance per reading
  (item 3). First user: block 06-edge, which builds the form in
  atomos-metrics and the second form of the declaration
  (`atomos_config::schema::telemetry::Provider`); then atomos-reflect,
  whose counts are a journal line today, and RADIUS. Nothing of the form
  is built before 06-edge.
- **(b) The histogram and a measure per family** (item 6, extended;
  roadmap M7.101). `io.systemd.Metrics` has neither. A histogram
  (`atomos_metrics::histogram`: its bounds declared with its family and
  checked as the program is compiled, the counting the program's own
  atomic counts, atomos-metrics only their read-out) is written as three
  counter families, as Prometheus's text writes one: `<name>.Bucket`, a
  metric a bucket of each subject, its bound the field `le` -- at or
  below it, `+Inf` all, each finite bound in the shortest form Go's
  writers spell it -- `<name>.Count` and `<name>.Sum`. The reader reads
  the three back as one family where all three are described as counters,
  and refuses them where they are no histogram; `le` joins the field names
  no provider writes of itself (item 4). `atomos-node` ships a histogram
  as one OTLP histogram, cumulative, of explicit bounds, the type
  `histogram` in its metadata. What a family's numbers measure is the
  runtime catalogue's `Measure` -- the one base unit of a threshold, a
  reading and a family -- which `atomos-node` writes as the metric's unit
  in UCUM's spelling (`1`, `s`, `Cel`, `{count}`, `By`, and `s` for a
  moment). The interface carries no measure, and its reader refuses a
  field it does not define. The one table of atomos's metric names
  (roadmap M7.57, block 03-metricnames) is the one source of a family's
  measure: a declaration takes its measure from the table's row, so that
  the two cannot differ, and the shipper finds the measure of a family it
  reads there (the coordinator's ruling of 2026-12-28 03:12,
  D-20261228-0312). Until the table, only a family the shipper holds in
  its own process can say one, and none of the node's own does --
  `SourceAnswered` is a yes or a no. A string's family keeps none.
  A program declares its family with no name that ends in `Bucket`,
  `Count` or `Sum`, which the reader would read as a histogram's. First
  users: 06-edge (`http.server.request.duration`), 47-atomosdb (each named
  query's duration), 47-s3gateway (its latency), 67-bootreport (the
  check's duration), each declaring from the table's row.
- **(c) A program in a pod** has no `/run/systemd/report/` to answer at.
  It renders the same families through one writer, `atomos_metrics::text`,
  as Prometheus's text format 1.0.0 -- names quoted, as a name with dots
  must be -- at decision 0278's declared `metrics` endpoint, scraped by the
  plane; each family the series `atomos-node`'s mapping makes of it on a
  host, so that one family is one series whichever way it came -- where
  the store keeps an OTLP metric's name as it is sent, adding no suffix
  of its unit or type, which the ingest's setting must hold. The text
  carries no unit: the format has no line for one, and OpenMetrics' asks
  for a name that ends in its unit. The plane types and measures such a
  family by the table, not by its name (decision 0278 section 6 as
  amended on 2026-12-28, D-20261228-0312-2): its counters carry no
  `_total`. That vmagent at the pinned VictoriaMetrics reads the quoted
  names is a condition of the first user, 47-s3gateway (roadmap M23.7),
  shown before its text is scraped (REQ-OBSERVE-383). Item 1's "no text exposition" holds
  for every program on a host; this one writer is the pods' alone, and no
  program writes text of its own. First users: 47-s3gateway and
  47-atomosdb; then the S3 daemons' standby (47-s3standby1, 47-standbysite2)
  and 46-continuitymeasure.
