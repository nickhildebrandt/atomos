# 0278 -- Every workload observed by declaration: a folder, a dashboard and data sources of its own, people's dashboards as checked files of the project, and the platform's surface completed

**Date:** 2026-12-22 · **Status:** amended 2026-12-28 by
[0431](0431-an-application-s-copies-follow-its-load.md) (a section of the
workload's copies, the owner's D-20261227-1555-10) and by the coordinator's
ruling of 2026-12-28 03:12 (D-20261228-0312-2, on the review of block
metrichistogram: atomos's own families typed and measured by the one table
of metric names; section 6); accepted 2026-12-22
(research `platformservices`, the owner's request of 2026-12-22 ~07:40): F1
by the owner (voice, ~20:29), wider than option (b); F2 to F6 the
coordinator's as recommended (~20:29, "7.2 to 7.6 decided as recommended";
the evening list, cluster 7) (section 14); built of it: nothing on the line
yet · **Roadmap:** M5.167-M5.174; amends M5.97, M5.99 (the owner,
2026-12-22), M5.100, M7.6, M7.8, M7.23 · builds on Q-359, Q-388, Q-396,
Q-401, Q-411, Q-461, Q-475, Q-476, Q-487, Q-497, Q-511, Q-512, Q-514, 0096,
0100, 0122, 0154, 0160, 0230, the platform rows M5.87-M5.113 (research
`platform-services`, 2026-12-18) and the monitoring rows M7.18-M7.28
(research `grafana-dashboards`, 2026-12-16) · **Amended by:**
[0431](0431-an-application-s-copies-follow-its-load.md) (2026-12-28: a
section of the copies, section 4)

## Context

The owner, 2026-12-22 (~07:40, written): atomos offers all of its
infrastructure to the applications and services people run on an atomos
platform, "from backup and authentication to monitoring and log analysis.
Especially Grafana: people evaluate their own things there, automated as far
as possible when they put their application in. Like Azure, Google Cloud and
AWS, only much simpler: everything is already there, and you only use and
connect it. Or someone builds their own Grafana dashboards, for a smart home
for instance." The coordinator recorded it as decided: Grafana provisioned
automatically per application, and people's own dashboards.

### What is decided, and what is built

Almost every facility a hosted application needs is decided and has a row;
almost none of it is on `develop`. A hosted application is called a
**workload** in the configuration language (research `platform-services`
§3.1): a pod from an image in k3s (M5.87) or a native service on a machine
(`services:`, M3.22). This record uses the word for both.

| What a workload needs | Decided mechanism | Rows | Built on `develop` |
| --- | --- | --- | --- |
| Backup and restore of its data | per-service restore; databases at application level, volumes by ZFS raw sends pulled by a keyless hub (0058 as amended, Q-454) | M10.28-M10.38, M5.117 | pool-level backups and restores (M10.24, M10.7); per-service restore not |
| A login for its people | atomos Identity, OIDC or `forward_auth`; every workload people reach over `http` declares its login or does not build | M5.94, M5.95, M6.12, M6.15 | no |
| Its own identity and certificates | SPIFFE certificates from a per-node issuer; public names by cert-manager | M5.93, M5.92, M18.13 | no |
| Secrets for systems outside the project | the vault, files under `/run/secrets` | M5.37, M5.89 | the vault and the keyring; native services get credentials (0033) |
| A database | a CloudNativePG cluster per service or consistency group, three roles, through the node's pooler (0230, 0158) | M5.9, M5.91, M5.106 | the pooler's libraries (M5.135, M5.138) |
| A key-value store, object storage, mail | Valkey (M5.101), atomos's own S3 (M23), the plane's relay (M5.109-M5.113) | as named | no |
| Metrics, logs and traces | `atomos-node` per device; the receiver for workloads; VictoriaMetrics, VictoriaLogs, VictoriaTraces and vmauth in the plane | M7.1, M7.5, M5.97, M7.6, M5.107 | the journal shipped over OTLP with mutual TLS (0122, M7.5) |
| Dashboards and alerts | derived pages, nothing twice (Q-388, Q-461, Q-476); a workload "a row on the pages that exist, never a page of its own" | M5.99, M7.18-M7.28 | no |
| Teams | the `workloads` scope of the rights, enforced at vmauth for Grafana and the stores' query APIs | M5.100 | no |

### What the owner's request adds, and where it meets earlier decisions

1. **A dashboard and data sources per workload.** M5.99 said "never a page
   of its own", a sentence of the research of 2026-12-18 (§8.3), not an
   answer of the owner's; the owner's request of 2026-12-22 is the newer
   word. Q-388's "nothing shown twice" stands, and section 3 reconciles the
   two.
2. **Built from what the workload exposes.** No row derives anything from
   the metrics an image serves.
3. **People's own dashboards and data sources, declared.** Q-475 provisions
   every dashboard read-only and generated; nothing provides for a
   dashboard a person wrote.
4. **The smart home.** A household's sensors are mostly devices atomos does
   not run, or one application (Home Assistant) that reads them. Q-487 says
   what atomos does not manage is not described in atomos (question F6).
5. **"People evaluate their own things."** Q-475 makes Grafana the
   administrators' alone (question F1).

### The state of the art, and what it teaches

Read from primary documentation (sources at the end):

- **Every managed platform measures requests, errors and latency itself,
  at its own edge or by an agent it injects**, and asks nothing of the
  application: Fly.io and Heroku from their routers, AWS Application
  Signals and Azure Application Insights by injecting an OpenTelemetry SDK.
  None derives a dashboard from the metrics an application serves.
- **An application's own metrics are declared**, never discovered by
  annotation: GKE's `PodMonitoring`, Azure's isolated monitor group, Fly's
  `[metrics]` block, Cloud Foundry's `register-metrics-endpoint`. The
  Prometheus Operator refused annotation discovery on purpose.
- **Dashboards come from curated catalogues** (the Kubernetes mixins in
  Azure Managed Grafana, Google's exporter integrations) or from files a
  team provisions (the Grafana Operator, NixOS's
  `services.grafana.provision`).
- **Tenancy in open-source Grafana cannot rest on Grafana.** Data source
  permissions, team sync and SCIM are Enterprise features; any user of an
  organisation may query any of its data sources through the query API
  (`/api/ds/query`) that every panel uses. The one hard boundary is a data
  source whose backend enforces the filter.
- **A filter enforced by vmauth is only as strong as the store's semantics
  and the proxy's route:** until VictoriaMetrics v1.158.0 (2026-12-07,
  advisory GHSA-4rq4-m962-f6vc) several `extra_filters` arguments were
  joined by *or*, so a client's own filter widened what the proxy allowed;
  and the metadata endpoint, the series count and the query statistics
  ignore the filters altogether.

atomos takes the essence -- measure at its own edge, read declared
endpoints, provision from files, enforce behind Grafana -- and adds what
none of them does: the workload's dashboard is derived from the same
declaration its deployment is, its exposed metrics are laid out by type,
and a person's dashboard is a reviewed, checked and signed file of the
project.

## Decision

### 1. One declaration; everything else derived

A workload written with nothing about observation still gets its folder,
its dashboard, its data sources, its logs, its probes and its alerts. What
it writes adds to that floor and never repeats it:

| Written | What it adds |
| --- | --- |
| nothing | the floor of section 4 |
| `metrics` | the workload's own metrics scraped, and the section "Exposed metrics" derived from them (section 6) |
| `dashboards` | the people's dashboards of section 7, in the workload's folder |
| `scrape_targets` (the project's; F6) | a device or system the project does not run, observed like a workload (section 8) |

```yaml
workloads:
  - name: home
    image: ghcr.io/home-assistant/home-assistant@sha256:...
    http: 8123
    health: /manifest.json
    login: { method: forward_auth, roles: [household] }
    metrics:
      port: 8124                            # a port of its own, past the login (section 5)
      path: /api/prometheus
      bearer_token: vault:home-assistant-metrics
    dashboards:
      - dashboards/home/climate.json
      - dashboards/home/energy.json
```

`metrics` is M5.97's field, completed. Its members, by decision 0100's
classes:

- `port` -- a fact of the image: where it serves its metrics. On a
  workload whose `http` is guarded by `forward_auth`, the collector would
  reach the whole application past its login on that port; so a `port`
  that is that `http` port raises the held finding
  `metrics-bypasses-login`, acknowledged only with a reason (decision
  0154). Home Assistant serves its metrics on its one port, so in practice
  its acknowledgement names that.
- `path` -- a fact of the image, assumed conservatively as Prometheus's
  convention `/metrics` where it is not written (the rulebook's D5); a
  wrong assumption shows at once as `metrics-unreachable`.
- `bearer_token` -- a `vault:` reference, for an endpoint that asks for
  RFC 6750's bearer token. A bearer token is a credential the collector
  presents across the network, where the rulebook (Q-264) asks for a
  certificate; so it raises the held finding `metrics-bearer-token`, whose
  explanation recommends a token of a dedicated account with the least
  rights the application offers (for Home Assistant, a user that is no
  administrator).
- `series_limit` -- see section 5.

The research of 2026-12-18 spelt the path `metrics_path` and the token
`token` (§4.3). This record spells them `path`, since `metrics.metrics_path`
says one word twice, and `bearer_token`, RFC 6750's name, which says which
kind of token. The configuration language's audit (lane `yamllanguage`)
has the last word on spelling. The same members are written on a native
service (`services:`) and on a workload (`workloads:`): one type,
whichever block the language audit keeps (research `platform-services`
§3.4).

### 2. A folder per workload

Each workload has one Grafana folder, `Workloads / <name>`, made with the
workload. It holds the workload's generated dashboard (section 4) and its
people's dashboards (section 7), and nothing else: every item is a file the
plane provisions, and Grafana holds no state of its own here.

- **Dashboards** are provisioned with `allowUiUpdates: false` and
  `disableDeletion: false`: a provisioned dashboard cannot be deleted in
  Grafana's interface either way, and only `false` lets Grafana delete it
  when its file goes. With `true`, Grafana strips the dashboard's
  provisioning record and keeps it as an ordinary, editable dashboard,
  which is the Grafana-held state this record rules out.
- **Data sources** are provisioned in one file with `prune: true`, so a
  data source whose entry goes is deleted.
- **The folder.** Grafana's file provisioning makes folders and never
  removes them. The plane removes a workload's folder through Grafana's
  folder API once the workload is gone and the folder holds nothing
  provisioned; the act is recorded.
- **Identifiers.** Grafana's uids are at most 40 characters of
  `[A-Za-z0-9_-]`. Every uid atomos gives -- folder, dashboard, data
  source -- is the kind's letter, a hyphen and the first 32 hexadecimal
  digits of the SHA-256 of the kind, the workload's name and, for a
  person's dashboard, its path in the repository: stable, unique, and
  never taken from a file.

A workload of the plane (Identity, the relay, the telemetry stores) is a
workload of the same type (research `platform-services` §3.3) and has its
folder under `Plane / <name>`, by the same generator.

### 3. Nothing twice: the workload's dashboard is the home of its facts

Q-388 and the grafana-dashboards design give every fact one **home**; it
appears elsewhere only as the verdict of its area, with a link. This record
places the home of every fact that belongs to one workload -- its traffic,
its saturation, its exposed metrics, its probes, its log rates -- on that
workload's dashboard. The **Service** page keeps one row per workload: its
verdict, its open findings' count and a link to the dashboard, never a value
the dashboard shows. A fact of an entry the workload refers to (its
database cluster's room, its bucket's growth) keeps its home on the
Storage page, and the workload's dashboard shows that entry's verdict with
a link. So the owner's "a dashboard per application" and Q-388 hold
together, and M5.99's "never a page of its own" is what changes (section
13).

### 4. The workload's dashboard: the floor, in the page skeleton

The dashboard follows the page skeleton every atomos page has
(grafana-dashboards §4.1): the verdict, the open findings, the key figures
judged, the history, the detail, the links. Each section is present only
where its producer exists (Q-461) and never empty: a query without data
shows "not assessable since ..." with its producer named, and is never
hidden (grafana-dashboards §4.3). **Amended 2026-12-27** (block
verdictwords; the coordinator's ruling C9-b and his ruling of 21:05 the
same day): it says the verdict's word, "unknown", as `atomos status` does,
and the verdict section shows each verdict by its word in its colour --
one word for a state on every panel and row -- both from the verdicts' one table
([decision 0302](0302-what-a-machine-says-of-itself.md), amended the same
day).

| Section | Source, labelled `workload` by | Present when |
| --- | --- | --- |
| Verdict and findings | the plane, which writes each finding and verdict of the workload as a series labelled with it (M7.18) | always |
| Traffic: requests, errors, latency | the ingress: Traefik's `traefik_router_requests_total` and `traefik_router_request_duration_seconds`, which Traefik emits only with `metrics.prometheus.addRoutersLabels` set, as atomos sets it; the collector maps each router atomos named to its workload | the workload has `http` behind the ingress |
| Objectives | the SLO and its error budget (M7.21), written by the plane per workload | the workload's objectives derive one |
| Saturation | for a pod, cAdvisor and kube-state-metrics, mapped from the workload's namespace (one per workload, M5.88); for a native service, its unit's cgroup accounting read by `atomos-node`, mapped from the unit | always |
| Copies (decision 0431) | kube-state-metrics: the workload's autoscaler's copies running and asked for, its bounds, each use it measures against its target, and its pods the scheduler cannot place | the workload's autoscaler holds its copies: it mounts no volume |
| Restarts and crashes | the same, and systemd's restarts and coredumps (M7.4) | always |
| Exposed metrics | section 6 | `metrics`, or the workload pushes over OTLP (M5.97) |
| Probes | section 9, the prober's own label | the workload has public names or `http` reachable from a network |
| References | each referenced entry's verdict, which the plane writes once per referring workload, labelled with it, with a link to the entry's home | the workload refers to an entry |
| Logs | rates by level and the newest errors; the shipper sets `workload` from the unit or pod, never from the entry (0122, M5.97) | always |
| Traces | the trace view of the workload's tenant (M5.107) | the workload exports traces |
| Backups | the newest copy of each entry against its `recovery_point`, written by the plane per referring workload | the workload has data backed up |

So every section reads through the workload's own data sources (section 5),
and nothing on the dashboard needs a data source of the plane.

The generator is M7.23's, extended: one generator of Grafana's dashboard
schema v2 for every page, written as Grafana 13's Kubernetes-format
resource files (`dashboard.grafana.app`), which file provisioning requires
for v2.

### 5. Data sources of its own, enforced behind Grafana

Each workload has a data source per signal it has, made with its folder and
named for it: `<name> metrics` (Grafana's built-in Prometheus type, which
passes MetricsQL through), `<name> logs` (the VictoriaLogs plugin,
vendored, pinned and its signature checked, grafana-dashboards §4.3), and
`<name> traces` (Grafana's built-in Jaeger type) where the workload exports
traces. Their URLs are the plane's telemetry front,
`https://telemetry.<domain>/workloads/<name>/{metrics,logs,traces}/`.

**vmauth holds the boundary, by four rules:**

1. **Each route fixes its workload.** The metrics route's `url_prefix`
   carries `extra_label=workload=<name>`, `extra_filters={workload="<name>"}`
   and `extra_filters[]={workload="<name>"}`; the logs route both filter
   arguments; the traces route the workload's tenant (M5.107). A query
   argument in `url_prefix` replaces a client's argument of the same name,
   and both spellings of the filter are set so that neither passes from the
   client; `merge_query_args` is never set. Whether vmauth also replaces a
   tenant header a client sends is M5.107's first claim, not assumed here.
2. **Each route admits read-only query endpoints alone** (`src_paths`), each
   one whose handler applies the filters, proved by a breaker per endpoint:
   for metrics `/api/v1/query`, `/api/v1/query_range`, `/api/v1/series`,
   `/api/v1/labels` and `/api/v1/label/<name>/values`; for logs LogsQL's
   query, hits, field-names, field-values, streams and statistics
   endpoints. Refused: the metadata endpoint, the series count, the top and
   active queries (which show other people's queries), every write, import,
   delete and administrative endpoint, and anything not listed. The stores
   run with `-search.ignoreExtraFiltersAtLabelsAPI=false` written, not
   assumed.
3. **And the reader's scope as well.** Every data source forwards the
   person's token from Identity (`oauthPassThru`); vmauth verifies its
   issuer and audience (M5.100) and refuses a workload outside its
   `vm_access`.
4. **The stores are pinned where the filters are sound.** VictoriaMetrics
   and vmauth at one digest of v1.158.0 or later (GHSA-4rq4-m962-f6vc),
   components of atomos's plane, as Grafana is (the owner, 2026-12-22
   ~22:35; the coordinator's reading, 2026-12-23 00:04), built and
   delivered as the owner's rule of ~22:01 says for
   what atomos ships: built from upstream's release and prebuilt with
   atomos (D-20261223-0206: Debian's packages are no source any more); their
   security fixes are atomos updates (~22:37);
   VictoriaLogs, which is versioned on a line of its own, at a digest of a
   release whose filter handling a breaker proves. A breaker build against
   an earlier VictoriaMetrics shows the leak the pin closes.

A query through `home metrics` thus reads at most the workload `home` --
no series, metric name, log line, trace or query text of another -- and
only for a person whose scope holds it, whatever the dashboard or the
query asks.

**Attribution is the collector's.** `workload`, `machine`, `site`, `job`,
`instance`, `namespace`, `pod` and `container` are target labels the
collector sets and that override what the endpoint serves
(`honor_labels: false`); a series that brings one of them keeps it
renamed with the prefix `exported_` (research `platform-services` §8.1).

**Bounded.** Each workload's scrape carries vmagent's `series_limit`, which
drops series beyond it and keeps the rest (Prometheus's `sample_limit`
would fail the whole scrape and is not used): 20,000 series, the standard.
A workload that needs more writes `metrics.series_limit`, a deviation from
the standard that raises the held finding `metrics-series-limit-raised`,
acknowledged with a reason, since the room is the plane's. A workload that
reaches its limit at run time raises the operational finding
`metrics-series-limit` with its count and its largest families (0154:
operational findings are recorded and shown, never acknowledged).

The scope-wide data sources the plane's own pages use (M5.100) remain; a
team's view is the folders of the workloads in its scope (section 13).

### 6. What the workload exposes, laid out by type

The section "Exposed metrics" is derived by the plane from the metric
families the workload's series carry, read through the plane's own access
to the store with the workload's filter (label values of `__name__` and the
series counts under `{workload="<name>"}`):

- **The type of a family** of atomos's own -- a program of atomos's that
  runs in the workload's pods and writes its families through
  `atomos_metrics::text` (decision 0324 as amended on 2026-12-27) -- and
  its measure are those the one table of atomos's metric names gives it
  (roadmap M7.57), whose names carry neither `_total` nor a unit's suffix:
  one family is one series, named alike on a host and in a pod (amended
  2026-12-28, D-20261228-0312-2). The type of every other family, a
  foreign workload's, is taken from the `# TYPE` line of the
  exposition where the store keeps it for a name only this workload serves,
  and otherwise from the naming conventions of Prometheus and OpenMetrics:
  `_bucket`, `_count` and `_sum` of one name a histogram, shown as its 50th,
  95th and 99th percentiles and its rate; `_count` and `_sum` without
  buckets a summary; `_total` or `_created` a counter, shown as a rate; an
  `_info` family a table; every other a gauge, shown as its value. The
  store's metadata is global and kept in memory alone, so it is a hint and
  never the source.
- **Units**, of a foreign workload's family, **from the name's suffix**
  -- Prometheus's base units (`_seconds`,
  `_bytes`, `_ratio`, `_celsius`, `_volts`, `_watts`, `_joules`) and the
  lower-case unit symbols applications write in their place (`_w`, `_kwh`,
  `_percent`) -- mapped to Grafana's units; an unknown suffix is shown
  without a unit.
- **Grouped** by the name's first segment after a prefix that every family
  of the workload shares (`homeassistant_`), one row per group, panels in
  the order of their series counts; at most 48 families, the rest named in
  a table that links to Grafana's Metrics Drilldown on the workload's data
  source; at most 10 series per panel (`topk` by the last value), the label
  with the most distinct values up to 10 as the legend.
- **Re-derived when the set of families changes**, and at every publish. A
  family appears once it has been seen at three derivations in a row (half
  an hour) and leaves once it has been absent for a day, so a workload that
  churns its names does not rewrite its dashboard; every change is
  recorded with the set's difference. The structure of every other section
  changes with the configuration alone, as grafana-dashboards §4.3 has it;
  this one section follows what the workload is observed to serve, because
  that is what it shows.
- **The consumer rule (grafana-dashboards §1.4, rules 2 to 4) is amended
  for a workload's own families**: they are kept because the workload's
  dashboard consumes them, bounded by its series limit, not by an allow-list
  derived from other consumers (M7.26's allow-lists stay for the cluster's
  own exporters).

A Home Assistant workload serves `homeassistant_sensor_temperature_celsius`,
`homeassistant_sensor_humidity_percent` and `homeassistant_sensor_power_w`
(its integration's `sensor_<class>_<unit>` names under its default
namespace, the unit lower-cased) with the labels `entity`, `domain` and
`friendly_name`: its dashboard gains a row "sensor" with three panels, each
in its unit, the legend `friendly_name` -- and no line was written for it
but `metrics`.

### 7. People's dashboards: checked files of the project

A person who wants a page of their own writes it as Grafana's own dashboard
JSON, as Grafana exports it, in the project's repository, and names it in
the workload's `dashboards`. A module of atomos's, one a person adds in
their clone of atomos included ([decision
0311](0311-no-plugins-and-no-webassembly.md); M5.34 dropped), brings its
dashboards as files the same way; that is how
a feature "brings its key analytics" (Q-461).

**A dashboard file is input from a person and is treated as hostile.**
`validate` reads every file and refuses, at its YAML line and the JSON path
inside the file:

- a file that is not a dashboard of Grafana's classic model or of schema v2;
  one above 4 MiB; two files of one workload with the same title;
- a data source that is not one of the workload's own, or Grafana's
  built-in mixed, dashboard or expression sources; a variable of type
  `datasource`, and any `${...}` in a data source's place, since either
  chooses a data source when the page loads, past any check of the file;
- a panel type outside the allowed list: time series, stat, gauge, bar
  gauge, bar chart, table, heatmap, histogram, state timeline, status
  history, pie chart, logs, traces, and text in Markdown mode. Refused
  among Grafana's own: Canvas (its buttons call URLs), News (it fetches a
  feed), Geomap (custom tile servers; CVE-2026-9029), text in HTML mode,
  and every plugin the pinned Grafana does not carry;
- visualisation actions (`actions`), which make HTTP calls from a panel:
  Grafana displays and never acts (Q-359);
- an absolute URL in a link, a data link or a text panel whose host is not
  one of the project's own public names, and every `${__user...}` variable:
  together they would send a viewer's identity out with no click.

The checks are atomos's own reader of the files, fuzzed. What it accepts,
the build rewrites into the provisioned file: atomos's uid in place of the
file's, and the file's `__inputs` (`${DS_PROMETHEUS}`) bound by their
plugin type to the workload's data source of that type (Grafana's file
provisioning does not resolve them), so that a dashboard taken from
elsewhere works once its file is in the repository and passes the checks.

**Grafana's own settings close what the files cannot be trusted to:** HTML
sanitising on (grafana-dashboards §4.3) and a content security policy
without outside images or frames (`img-src 'self' data:`, `frame-src
'none'`, `connect-src 'self'`).

**Provisioned read-only, like everything in Grafana** (Q-475). The way to
change one is the browser's own: edit the dashboard in Grafana, which lets a
provisioned dashboard be changed on the page but not saved, take the JSON
its Save dialog offers into the file, and publish. The change is then
checked, reviewed, signed and part of the project's history.

**Not taken:** Grafana 13's Git Sync, which writes into the repository as a
second writer beside the administrators' signed commits; dashboards saved
in Grafana's database, which the Management Server's design makes
disposable (research `ms-refinement` §2.1); dashboards fetched from
grafana.com at run time.

### 8. Devices and systems the project does not run (F6)

The smart home's devices -- a sensor board, a smart plug, a heat pump, a
meter -- and systems elsewhere (a Home Assistant on another machine) serve
metrics atomos would read. Q-487 says what atomos does not manage is not
described in atomos: foreign devices are runtime data in the device
directory, named in the YAML only where another configuration refers to
them. Observation is such a reference (F6, decided as recommended).
As decided (F6), `scrape_targets` at the project's top level,
each entry `name`, `url` and `bearer_token` where the endpoint asks for one,
observed like a workload (folder, data sources, exposed metrics, people's
`dashboards`, alerts) under the label `scrape_target`, which the `workloads`
scope names beside `workload`; and:

- **the address is resolved and pinned at build**; a name that resolves at
  run time to a link-local address, a plane address or the internet is
  refused, so the collector is no forwarder of requests to wherever a
  name points;
- **the reach follows the rulebook**: the collector reaches the target
  directly where the plane is on its network; across networks only through
  a `firewall.routes` entry the project writes, which `validate` names
  where it is missing;
- **`bearer_token` over `http://` is refused**; over `https://` the
  device's certificate is checked against the project's root and the
  machine's trust store, and a device with a certificate of its own making
  is pinned by its SHA-256 fingerprint, written;
- M7.8 ("external targets") is this row's.

### 9. Probes: what the workload's users see

The plane probes every workload's public names (`hostnames`) and every
`http` reachable from a network the plane is in: the status, the time to
the first byte, the TLS version and group negotiated, as facts. The plane's
probes are one component with the Internet probe of grafana-dashboards §3.4,
named `atomos-reachability` (the word *prober* belongs to the test prober,
Q-144), on `atomos-https` (Q-237: the one HTTPS client over atomos's one
TLS client, decision 0066); the Prometheus blackbox exporter is not taken,
since a second TLS stack for one request a minute adds nothing. They run
from the plane, and from the project's second site where it has one
(Q-514). The results are the workload's section "Probes" and the finding
`probe-failing`. A certificate's remaining validity is shown there with a
link to its home, the Keys and certificates page, whose finding it is: one
finding per root cause.

### 10. Alerts on the standard signals

Every workload has these findings, entries of the runtime catalogue (M7.18)
with their explanations, judged by vmalert -- named here as the plane's one
evaluator, which no row named (grafana-dashboards §3.2) -- and routed to the
administrators whose scope holds the workload (M5.100):

| Finding | From | Severity by |
| --- | --- | --- |
| `workload-unavailable`: no instance ready, or the unit not active | the runtime | the availability need (0084) |
| the error budget burning, two windows (14.4 over 1 h and 5 min, 6 over 6 h and 30 min, 1 over 3 d and 6 h) | the ingress, the objectives | the budget (M7.21) |
| `workload-crash-loop`, `workload-out-of-memory` | the runtime | warning; critical with too few instances |
| `metrics-unreachable`: the declared endpoint unanswered for ten minutes | the collector's `up` | warning: the workload is not assessable |
| `metrics-series-limit` | the collector | warning |
| `probe-failing` | the probes | duration |
| a referenced entry's findings | its home | folded under the entry (fleet-management §6.3) |

People's own rules on their workload's data -- "the freezer warmer than
minus fifteen degrees for ten minutes" -- are taken (F3): scoped to the
workload, routed like the standard findings (M5.172).

### 11. Personal data in a workload's telemetry (F5)

A workload's logs and traces may carry people's addresses and names, and
its metrics may too: Home Assistant serves `homeassistant_person_state` and
`homeassistant_device_tracker_state` (home or away), and its
`friendly_name` labels often name people. Decision 0160 puts every kind of
data atomos keeps in exactly one retention class; the research proposed
(question F5): a workload's logs and traces are **personal detail**; its
metrics are **anonymous aggregates** unless the workload writes that they
hold personal detail, a choice of the project's; atomos guesses at no names
of families. So decided (F5 (b), the coordinator as recommended): it is a
retention class of 0160, not a privacy setting, which a project may never
set (the owner, 2026-12-22 ~22:31); the manual adds a note on presence and
location metrics; M5.168 builds it.

### 12. The rest of the platform, recommended

Beyond what is decided (the table of the context), a hosted application
expects more. Each is judged by whether atomos can offer it in its strongest
form with less than the application would build itself:

| Interface | Recommendation | Why |
| --- | --- | --- |
| Scheduled jobs | decided: `schedule` (M5.105) | -- |
| Health checks | decided: `health` (M5.92, M5.105); probes added (section 9) | -- |
| Tracing | decided (M5.107) | -- |
| Mail | decided: the relay (M5.109-M5.113) | -- |
| Object storage | decided: atomos's own S3 (M23) | -- |
| Error tracking | no separate service: exceptions are span events in traces and error lines in logs, both already collected and searchable; a pattern of the Logs page (M7.22) | a Sentry-like store would hold the same data a third time |
| Continuous profiling | not taken | OpenTelemetry's profiles signal is not stable |
| Feature configuration | not a service: `environment` and files, rolled out by publish | a feature-flag server is a second configuration beside the signed project |
| A message queue | none (F4) | a broker is a new stateful component; the recommendation is none |
| Inbound mail, SMS, push to an application's users | not taken | decided: the relay sends only (M5.109), no SMS (Q-514) |
| A public status page | not taken | Grafana is read by the project's roles alone (F1); a public page discloses the project's state |

### 13. What this amends

- **M5.99** (the owner, 2026-12-22): "never a page of its own" becomes a
  folder and a dashboard per workload, the home of its facts; the Service
  row shows its verdict and links (section 3).
- **M5.97**: `metrics` gains `path`, `bearer_token` and `series_limit` and
  is spelt as section 1 says; native services carry it too; its scraping is
  the one this record's sections build on.
- **M5.100**: the trace path `/traces/<workload>/` becomes
  `/workloads/<name>/traces/`, one prefix per workload; a scope's folders
  are the folders of its workloads.
- **M7.6**: VictoriaMetrics and vmauth pinned at v1.158.0 or later,
  components of atomos's plane as Grafana is (~22:35), built from upstream's release and
  prebuilt with atomos as the owner's rule of ~22:01 says for what atomos
  ships (D-20261223-0206: Debian's packages are no source any more), their
  security fixes atomos updates (~22:37) (section 5); VictoriaLogs at a release
  whose filters a breaker proves;
  vmauth's routes by `src_paths`; vmalert named as the evaluator.
- **M7.8**: its external targets are `scrape_targets` (F6) and the
  probes.
- **M7.23**: the generator's Grafana types and the workloads' part are
  built first, in M5.167.
- **grafana-dashboards §1.4 and §4.3**: a workload's own families kept by
  its dashboard and bounded by its limit; the section "Exposed metrics"
  re-derived when they change.
- **Q-475** amended by the owner at 20:29 (recorded by 00-tonightrecords):
  roles as section 14 says; dashboards stay provisioned read-only; a
  person's dashboard is a file of the project.

### 14. The answers

- **F1** (the owner, voice, 2026-12-22 ~20:29, wider than option (b)):
  people define their own roles in the project's YAML -- which dashboards,
  which workloads' data, and metrics or logs as each role names. Persons are
  assigned to roles at run time through Identity's groups, never in the
  YAML. What atomos generates for administration is permitted sensibly by
  default. "Observers of one workload" is one ready-made role of this
  mechanism. The boundary is enforced on the data (vmauth), not only in
  Grafana, and every query is logged (20:29 with the coordinator's reading;
  carried by 02-observers; M5.173).
- **F2 (a)** (the coordinator, as recommended): no database data source; an
  application shows its figures as metrics. M5.174 is not taken.
- **F3 (a)** (the coordinator, as recommended): people's own alert rules,
  scoped to the workload and routed like the standard findings (M5.172).
- **F4 (a)** (the coordinator, as recommended): no message queue.
- **F5 (b)** (the coordinator, as recommended): logs and traces are personal
  detail; metrics are anonymous aggregates unless the workload writes
  otherwise; the manual adds a note on presence and location metrics. It is
  written as a retention class (0160), not a privacy setting, which a
  project may never set (the owner, 2026-12-22 ~22:31); checked, no
  conflict (section 11).
- **F6 (a)** (the coordinator, as recommended): `scrape_targets`, by Q-487's
  own exception (M5.170, section 8).

## Threat model

The feature crosses three trust boundaries: between workloads (and their
readers), between a person's file and the viewers of Grafana, and between
the plane and the networks it reads from. STRIDE per boundary; each threat
not accepted is an unwanted-behaviour requirement below.

| Threat | Boundary | Answer |
| --- | --- | --- |
| Spoofing: a workload serves another's `workload` label, or an OTLP sender names another service | workloads | target labels set by the collector, `honor_labels: false`; OTLP attributes from the certificate (M5.97) |
| Spoofing: a token of another audience presented to vmauth | readers | issuer and audience verified (M5.100) |
| Tampering: a dashboard file takes another dashboard's place | files | uids derived by atomos, never taken from a file |
| Tampering: a target's name resolved to another address at run time | networks | the address pinned at build; link-local, plane and internet refused |
| Repudiation: who read what, who changed a dashboard | all | queries recorded (M5.100); dashboards changed only by signed publish; the exposed section's changes recorded |
| Information disclosure: a query reads another workload | workloads | filters fixed by route in both spellings, `src_paths`, metadata and statistics refused, the pinned versions; breakers per endpoint |
| Information disclosure: a dashboard sends a viewer's identity or data out | files | data source variables, actions, outside URLs and `${__user...}` refused; Canvas, News and Geomap refused; the content security policy |
| Information disclosure: a bearer token read on the network | networks | refused over `http://`; held finding over `https://` |
| Information disclosure: people's presence and names in metrics | workloads | the retention class (F5) |
| Denial of service: cardinality, churn, oversize files | plane | `series_limit`; the exposed section's hysteresis; 4 MiB |
| Elevation: the collector reaches an application past its login | workloads | `metrics-bypasses-login` held, the collector's edge its own |
| Elevation: a panel acts (Q-359) | files | actions and Canvas refused |

## Requirements

Proposed for the specification (decision 0259, research `teststrategy`),
area `APPOBS`, status proposed, source this record; each row's verification
is the slice that builds it.

| Id | Requirement | Characteristic | Integrity | Verified by |
| --- | --- | --- | --- | --- |
| REQ-APPOBS-1 | When a project declares a workload, atomos shall provision one folder, one generated dashboard and a data source per signal the workload has, and shall remove each when its source is removed. | functional suitability | major | M5.167 property; M5.168 claim |
| REQ-APPOBS-2 | The generated dashboard shall contain a section only where its producer exists, and every query of it shall name only the workload's own data sources. | functional suitability | major | M5.167 property |
| REQ-APPOBS-3 | If a query through a workload's data source asks for another workload's series, metric names, metadata, log lines, traces or query text, by any filter, endpoint or tenant header, then the plane shall return none of them. | security (confidentiality) | critical | M5.168 claims, a breaker per endpoint |
| REQ-APPOBS-4 | When a workload declares `metrics`, its endpoint shall be scraped with the attribution labels the collector sets, and a workload at its series limit shall raise `metrics-series-limit`. | functional suitability | major | M5.168 claim |
| REQ-APPOBS-5 | When a workload declares `dashboards`, atomos shall provision every file that passes the checks read-only in the workload's folder, its uid atomos's own. | functional suitability | major | M5.167 goldens; M5.168 claim |
| REQ-APPOBS-6 | If a dashboard file names a data source not the workload's, a data source variable, an action, a refused panel type, an outside URL, a `${__user...}` variable, a duplicate title or more than 4 MiB, then `validate` shall refuse it at its line and JSON path. | security | critical | M5.167 partitions and fuzzing |
| REQ-APPOBS-7 | The section "Exposed metrics" shall show every family the workload serves, up to 48, each by its type's rule and in its suffix's unit, and shall change only when a family has been present or absent past its hysteresis. | functional suitability | major | M5.169 property and metamorphic |
| REQ-APPOBS-8 | If a `metrics.port` is the `http` port of a `forward_auth` workload, or a `bearer_token` is written, then `validate` shall raise the held finding until it is acknowledged. | security | critical | M5.167 partitions |
| REQ-APPOBS-9 | If a scrape target's address is link-local, a plane address or on the internet, or its bearer token would cross plain HTTP, then `validate` shall refuse it. | security | critical | M5.170 partitions |
| REQ-APPOBS-10 | Every workload reachable over HTTP shall be probed from the plane, and a failing probe shall raise `probe-failing`. | reliability | major | M5.171 claim with breaker |
| REQ-APPOBS-11 | The Service page shall show of each workload only its verdict, its findings' count and a link. | functional suitability | minor | M5.167 golden; M7.28's nothing-twice test |

## Alternatives

- **A row on the existing pages, no page per workload** (M5.99 as written):
  superseded by the owner's request; it also left a workload's own metrics
  without a place.
- **Grafana folder permissions as the boundary:** open-source Grafana lets
  every user query every data source through its query API; the boundary
  must be vmauth's.
- **A Grafana organisation per workload:** isolates fully, but splits the
  administrators' overview, needs an organisation mapping per person, and
  duplicates every plane page per organisation.
- **Discovering endpoints by annotation** (`prometheus.io/scrape`): refused
  by the Prometheus Operator and GKE; it lets an image decide what the plane
  reads. The project declares it.
- **Injected instrumentation** (the OpenTelemetry Operator): rejected
  before (M5.98, research `platform-services` §8.2); its Go injection needs
  a privileged sidecar.
- **Curated dashboards per known image** (Google's catalogue): a module
  brings them (section 7); atomos keeps no catalogue of other makers'
  images.
- **Dashboards edited and saved in Grafana:** Grafana's state is disposable
  and unsigned; Git Sync makes Grafana a second writer of the repository.
- **The database as a data source** (F2): see section 14.

## Consequences

- A workload's observation needs no line, and the lines that add to it are
  few: `metrics`, `dashboards`, and `scrape_targets` (F6).
- The plane's telemetry front serves one prefix per workload; vmauth's
  route table is generated from the workloads, each route an allow-list.
- The generator of M7.23 is the one generator; the first slice builds the
  part of it the workloads need.
- The smart home is the acceptance case: a workload that serves Home
  Assistant's metric names behind a bearer token, a person's dashboard, and
  a breaker for each boundary (M5.168).
- Rows: M5.167 to M5.173, 21 builder days (M5.174 not taken, F2); M5.99
  and M7.23 each shrink by 1 day.

## Sources

Read on 2026-12-22.

- Azure Monitor: https://learn.microsoft.com/en-us/azure/azure-monitor/containers/prometheus-metrics-scrape-crd · https://learn.microsoft.com/en-us/azure/azure-monitor/containers/kubernetes-metric-alerts · https://learn.microsoft.com/en-us/azure/managed-grafana/how-to-sync-teams-with-entra-groups
- Google Cloud: https://docs.cloud.google.com/stackdriver/docs/managed-prometheus/setup-managed · https://docs.cloud.google.com/stackdriver/docs/managed-prometheus/rules-managed · https://docs.cloud.google.com/monitoring/docs/about-application-monitoring
- AWS: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-Application-Signals-Enable-EKS.html · https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-ServiceLevelObjectives.html
- Fly.io: https://docs.fly.io/monitoring/metrics · Heroku: https://devcenter.heroku.com/articles/metrics · Cloud Foundry: https://techdocs.broadcom.com/us/en/vmware-tanzu/platform/tanzu-platform-for-cloud-foundry/6-0/tpcf/metric-registrar-using.html · NixOS: https://wiki.nixos.org/wiki/Grafana
- Prometheus Operator, annotation discovery refused: https://github.com/prometheus-operator/prometheus-operator/issues/1547 · Prometheus naming: https://prometheus.io/docs/practices/naming/
- Grafana: https://grafana.com/docs/grafana/latest/administration/provisioning/ · https://grafana.com/docs/grafana/latest/administration/roles-and-permissions/ · https://grafana.com/docs/grafana/latest/setup-grafana/configure-access/configure-team-sync/ · https://grafana.com/docs/grafana/latest/whatsnew/whats-new-in-v13-0/ · https://grafana.com/docs/grafana/latest/dashboards/variables/add-template-variables/ · https://grafana.com/docs/grafana/latest/visualizations/panels-visualizations/visualizations/text/ · https://grafana.com/security/security-advisories/cve-2026-9029/ · the dashboard file reader `pkg/services/provisioning/dashboards/file_reader.go`
- VictoriaMetrics: https://docs.victoriametrics.com/victoriametrics/vmauth/ · https://docs.victoriametrics.com/victoriametrics/changelog/changelog_2026/ (v1.158.0) · https://github.com/VictoriaMetrics/VictoriaMetrics/security/advisories/GHSA-4rq4-m962-f6vc · https://docs.victoriametrics.com/victoriametrics/single-server-victoriametrics/ (metadata) · https://docs.victoriametrics.com/victorialogs/changelog/
- Traefik metrics: https://doc.traefik.io/traefik/observability/metrics/overview/
- Google SRE workbook, burn-rate alerts: https://sre.google/workbook/alerting-on-slos/
- Home Assistant's Prometheus integration: https://www.home-assistant.io/integrations/prometheus/ · `homeassistant/components/prometheus/__init__.py` (`DEFAULT_NAMESPACE`, `sensor_<class>_<unit>`, the unit lower-cased)
