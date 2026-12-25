# 0324 -- io.systemd.Metrics over Varlink, the one way a program's metrics are read

**Date:** 2026-12-23 · **Status:** accepted (coordinator, 2026-12-23
17:38, D-20261223-1738: Varlink, with four conditions, on the lane
`ownmetrics`'s comparison) · **Amends:** [0092](0092-ip-reputation-and-country-narrowing.md)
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
   reader says the failure once. **Amended 2026-12-27** (block
   `clockjudge`, as the coordinator ruled on 2026-12-26 for the brake's
   metrics that never reached the time service): a provider that asks
   another service of the machine is shown that service's socket in its
   `/run` beside what it reads, and reaches it over local sockets alone
   (`Provider::asks`) -- a provider that asks nobody keeps no socket at
   all. The brake's asks the time service whether the clock is set, as
   every judgement of `atomos-update` does (D-20261224-1329-4,
   D-20261225-0926-5), in place of the floor's mark of a synchronised
   clock, which is gone ([decision 0207](0207-the-time-service.md),
   amended 2026-12-24).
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
