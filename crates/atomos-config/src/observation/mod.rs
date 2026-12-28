// SPDX-License-Identifier: Apache-2.0

//! Every workload observed by its declaration (roadmap M5.167, decision
//! 0278): the observation plan derived from what a workload is, as one
//! typed value, before anything runs it.
//!
//! A workload is a native service of a machine (`services:`) or a workload
//! of the cluster (`workloads:`), and both are observed alike. Written with
//! nothing about observation, a workload still gets:
//!
//! - **its folder**, `Workloads / <name>`, uid derived (section 2);
//! - **a data source per signal it has**, `<name> metrics` and `<name>
//!   logs` -- and `<name> traces` where it exports traces -- each at the
//!   plane's telemetry front, `https://telemetry.<domain>/workloads/<name>/
//!   <signal>/`, forwarding the reader's token (section 5);
//! - **vmauth's route** for each, which fixes the workload by both
//!   spellings of the filter and admits the read-only query endpoints
//!   alone (section 5, rules 1 and 2);
//! - **its generated dashboard** in the page skeleton, each section present
//!   only where its producer exists ([`sections`]);
//! - **its row on the Service page**: its verdict, its findings' count and
//!   a link ([`ServiceRow`]; M5.99 as changed).
//!
//! `metrics` adds the scrape job ([`Scrape`]); `dashboards` adds the
//! people's dashboards, each read as hostile input by
//! `atomos_grafana::checked` and given atomos's uid ([`dashboards`]).
//!
//! What runs the plan -- the stores, the scrape, Grafana's provisioning --
//! is roadmap M5.168; until then a native service that writes `metrics` or
//! `dashboards` raises `unbuilt-observation`, and a workload of the
//! cluster `unbuilt-workloads` already.

pub mod dashboards;
pub mod sections;

use std::fmt;

use atomos_grafana::dashboard::{Dashboard, Query, Source};
use atomos_grafana::provisioning::{DataSource, DataSources, Plugin, Provider, Providers};
use atomos_grafana::uid::{Kind, Uid};
use atomos_yaml::Spanned;

use crate::error::Location;
use crate::schema::at;
use crate::schema::observation::Metrics;
use crate::warnings::{
    METRICS_BEARER_TOKEN, METRICS_BYPASSES_LOGIN, METRICS_SERIES_LIMIT_RAISED, Warning,
};
use sections::{Presence, Section};

/// The plane's telemetry front, under the project's domain: a name no
/// workload may take ([`crate::workload::names::RESERVED`]).
pub const FRONT: &str = "telemetry";

/// Where Grafana reads the provisioned dashboards, a directory per folder.
pub const DASHBOARDS: &str = "/var/lib/grafana/dashboards";

/// The read-only endpoints of `VictoriaMetrics`' query API a workload's
/// metrics route admits, each one whose handler applies the route's
/// filters (decision 0278 section 5, rule 2); every other is refused --
/// the metadata, the series count, the top and active queries, every
/// write, import, delete and administrative endpoint.
pub const METRICS_ENDPOINTS: &[&str] = &[
    "api/v1/query",
    "api/v1/query_range",
    "api/v1/series",
    "api/v1/labels",
    "api/v1/label/[^/]+/values",
];

/// The read-only endpoints of `VictoriaLogs`' `LogsQL` API a workload's
/// logs route admits: query, hits, field names and values, streams and
/// statistics (decision 0278 section 5, rule 2).
pub const LOGS_ENDPOINTS: &[&str] = &[
    "select/logsql/query",
    "select/logsql/hits",
    "select/logsql/field_names",
    "select/logsql/field_values",
    "select/logsql/streams",
    "select/logsql/stats_query",
    "select/logsql/stats_query_range",
];

/// A signal a workload has, and its data source's plugin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Signal {
    /// Its metrics, in `VictoriaMetrics`.
    Metrics,
    /// Its logs, in `VictoriaLogs`.
    Logs,
    /// Its traces, in `VictoriaTraces`.
    Traces,
}

impl Signal {
    /// As its data source's name and its route's path say it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Metrics => "metrics",
            Self::Logs => "logs",
            Self::Traces => "traces",
        }
    }

    /// The plugin its data source is read with.
    #[must_use]
    pub fn plugin(self) -> Plugin {
        match self {
            Self::Metrics => Plugin::Prometheus,
            Self::Logs => Plugin::VictoriaLogs,
            Self::Traces => Plugin::Jaeger,
        }
    }
}

/// How a workload runs, which decides who reads its saturation and its
/// restarts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Runs {
    /// A native service: a unit of systemd's on each machine that has it,
    /// read by `atomos-node` there.
    Service,
    /// Pods of the cluster, in a namespace of its own (roadmap M5.88).
    Pod,
}

/// A machine a native service runs on, with its site where the project
/// says one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Machine<'a> {
    /// Its name.
    pub name: &'a str,
    /// Its site: none outside a project, or in one that declares none.
    pub site: Option<&'a str>,
}

impl<'a> From<&'a str> for Machine<'a> {
    fn from(name: &'a str) -> Self {
        Self { name, site: None }
    }
}

/// One workload, as observation sees it: whoever declares it, by
/// whichever block.
#[derive(Debug, Clone)]
pub struct Observed<'a> {
    /// Its name.
    pub name: &'a str,
    /// How it runs.
    pub runs: Runs,
    /// The file that declares it, as a message names it.
    pub file: &'a str,
    /// Where its name is written.
    pub named: Location,
    /// The machines it runs on, a native service's; none for pods.
    pub machines: Vec<Machine<'a>>,
    /// Its `metrics`, where written.
    pub metrics: Option<&'a Spanned<Metrics>>,
    /// Its `dashboards`.
    pub dashboards: &'a [Spanned<String>],
    /// The port its login guards (`forward_auth`, roadmap M5.95): none,
    /// until a block says a workload's login.
    pub guarded: Option<u16>,
    /// How its copies are counted ([`Counted`]).
    pub counted: Counted,
}

/// How a workload's copies are counted, which decides whether its dashboard
/// shows them (decision 0431).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Counted {
    /// Once on each machine that has it: a native service.
    OnEachMachine,
    /// Once, where the volume it mounts is.
    Once,
    /// Between its fewest and its most copies, by the cluster's
    /// autoscaler: every workload that mounts no volume, a fixed count too.
    Bounded,
}

impl<'a> Observed<'a> {
    /// The native services of the machine `machine`, written in `file`.
    #[must_use]
    pub fn services(
        machine: impl Into<Machine<'a>>,
        file: &'a str,
        services: &'a [crate::schema::services::Service],
    ) -> Vec<Self> {
        let machine = machine.into();
        services
            .iter()
            .map(|service| Self {
                name: &service.name.value,
                runs: Runs::Service,
                file,
                named: at(&service.name),
                machines: vec![machine],
                metrics: service.metrics.as_ref(),
                dashboards: &service.dashboards,
                guarded: None,
                counted: Counted::OnEachMachine,
            })
            .collect()
    }

    /// The workloads of the cluster a project's file `file` declares.
    #[must_use]
    pub fn workloads(
        file: &'a str,
        workloads: &'a [crate::schema::workloads::Workload],
    ) -> Vec<Self> {
        workloads
            .iter()
            .map(|workload| Self::workload(file, workload))
            .collect()
    }

    /// One workload of the cluster, declared in `file`.
    #[must_use]
    pub fn workload(file: &'a str, workload: &'a crate::schema::workloads::Workload) -> Self {
        Self {
            name: &workload.name.value,
            runs: Runs::Pod,
            file,
            named: at(&workload.name),
            machines: Vec::new(),
            metrics: workload.metrics.as_ref(),
            dashboards: &workload.dashboards,
            guarded: None,
            counted: if workload.mounts.is_empty() {
                Counted::Bounded
            } else {
                Counted::Once
            },
        }
    }

    /// The signals it has: metrics and logs, always -- the floor reads both
    /// -- and traces where it exports them, which no block says yet
    /// (roadmap M5.107).
    #[must_use]
    pub fn signals(&self) -> Vec<Signal> {
        vec![Signal::Metrics, Signal::Logs]
    }

    /// Its data source of `signal`'s uid.
    #[must_use]
    pub fn source_uid(&self, signal: Signal) -> Uid {
        Uid::derived(Kind::DataSource, &[self.name, signal.word()])
    }

    /// Its data source of `signal`, as a query of a dashboard names it.
    #[must_use]
    pub fn source(&self, signal: Signal) -> Source {
        Source {
            uid: self.source_uid(signal),
            plugin: signal.plugin(),
        }
    }

    /// Its data sources, at the plane's front under `domain`.
    #[must_use]
    pub fn data_sources(&self, domain: &str) -> Vec<DataSource> {
        self.signals()
            .into_iter()
            .map(|signal| DataSource {
                name: format!("{} {}", self.name, signal.word()),
                plugin: signal.plugin(),
                uid: self.source_uid(signal),
                url: format!(
                    "https://{FRONT}.{domain}/workloads/{}/{}/",
                    self.name,
                    signal.word()
                ),
            })
            .collect()
    }

    /// Its folder's uid.
    #[must_use]
    pub fn folder_uid(&self) -> Uid {
        Uid::derived(Kind::Folder, &[self.name])
    }

    /// Its folder's title.
    #[must_use]
    pub fn folder(&self) -> String {
        format!("Workloads / {}", self.name)
    }

    /// Its generated dashboard's uid.
    #[must_use]
    pub fn dashboard_uid(&self) -> Uid {
        Uid::derived(Kind::Dashboard, &[self.name])
    }

    /// The uid of its person's dashboard at `path`.
    #[must_use]
    pub fn person_uid(&self, path: &str) -> Uid {
        Uid::derived(Kind::Dashboard, &[self.name, path])
    }

    /// The selector of its own series, `{workload="<name>"}`.
    #[must_use]
    pub fn selector(&self) -> String {
        format!("{{workload=\"{}\"}}", self.name)
    }
}

/// A route of vmauth's: one signal of one workload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    /// The signal it routes.
    pub signal: Signal,
    /// The path prefix it answers under, `/workloads/<name>/<signal>/`,
    /// dropped before the request reaches the store.
    pub prefix: String,
    /// The paths it admits, each a regular expression vmauth matches the
    /// whole path against: the prefix and one endpoint of the allow-list.
    pub src_paths: Vec<String>,
    /// The arguments `url_prefix` carries, each of which replaces a
    /// client's of the same name: the workload fixed by both spellings of
    /// the filter, so that neither passes from the client.
    pub arguments: Vec<(&'static str, String)>,
}

impl Route {
    /// `url_prefix`'s query, each name and value percent-encoded.
    #[must_use]
    pub fn query(&self) -> String {
        self.arguments
            .iter()
            .map(|(name, value)| format!("{}={}", encoded(name), encoded(value)))
            .collect::<Vec<_>>()
            .join("&")
    }
}

/// `text` percent-encoded but for RFC 3986's unreserved characters.
fn encoded(text: &str) -> String {
    text.bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                char::from(byte).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}

/// The routes of `observed`'s signals.
#[must_use]
pub fn routes(observed: &Observed<'_>) -> Vec<Route> {
    observed
        .signals()
        .into_iter()
        .filter_map(|signal| route(observed, signal))
        .collect()
}

/// `observed`'s route for `signal`: none for traces, which are its
/// tenant's (roadmap M5.107), whose header vmauth sets.
#[must_use]
pub fn route(observed: &Observed<'_>, signal: Signal) -> Option<Route> {
    let prefix = format!("/workloads/{}/{}/", observed.name, signal.word());
    let (endpoints, arguments): (&[&str], Vec<(&'static str, String)>) = match signal {
        Signal::Metrics => (
            METRICS_ENDPOINTS,
            vec![
                ("extra_label", format!("workload={}", observed.name)),
                ("extra_filters", observed.selector()),
                ("extra_filters[]", observed.selector()),
            ],
        ),
        // Both spellings of both filters, as the metrics route sets them:
        // an argument the store might read as `name[]` too is fixed here
        // under each, so that no client's passes either.
        Signal::Logs => {
            // Written by the one JSON writer, so that a name holding `"` or
            // `\` is escaped as JSON requires.
            let filter = atomos_json::json!({ "workload": observed.name }).to_string();
            (
                LOGS_ENDPOINTS,
                vec![
                    ("extra_filters", filter.clone()),
                    ("extra_filters[]", filter.clone()),
                    ("extra_stream_filters", filter.clone()),
                    ("extra_stream_filters[]", filter),
                ],
            )
        }
        Signal::Traces => return None,
    };
    Some(Route {
        signal,
        src_paths: endpoints
            .iter()
            .map(|endpoint| format!("{prefix}{endpoint}"))
            .collect(),
        prefix,
        arguments,
    })
}

/// A target of a scrape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// A native service's endpoint on its machine, read by `atomos-node`
    /// there on the loopback: no network reaches the port for it.
    Machine {
        /// The machine.
        machine: String,
        /// The address, `127.0.0.1:<port>`.
        address: String,
        /// The labels its series carry.
        labels: Vec<(&'static str, Label)>,
    },
    /// The pods of the workload's namespace, found by the cluster.
    Pods {
        /// The namespace, the workload's own (roadmap M5.88).
        namespace: String,
        /// The port.
        port: u16,
        /// The labels its series carry.
        labels: Vec<(&'static str, Label)>,
    },
}

impl Target {
    /// The labels its series carry, set by the collector over any the
    /// endpoint serves.
    #[must_use]
    pub fn labels(&self) -> &[(&'static str, Label)] {
        match self {
            Self::Machine { labels, .. } | Self::Pods { labels, .. } => labels,
        }
    }
}

/// The value of a label the collector sets on a target's series.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Label {
    /// The value the plan gives.
    Given(String),
    /// The value the cluster's discovery of pods gives, by its meta label:
    /// the pod's own, which the plan cannot know.
    Discovered(&'static str),
}

/// The scrape of a workload's own metrics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scrape {
    /// Its job: `workload/<name>`.
    pub job: String,
    /// The path.
    pub path: String,
    /// Whether the path is assumed, not written.
    pub assumed: bool,
    /// The vault entry of the bearer token, where the endpoint asks for
    /// one: given the collector as a file, never to anyone else.
    pub vault_entry: Option<String>,
    /// The most series one scrape keeps (vmagent's `series_limit`, which
    /// keeps the rest; never `sample_limit`, which fails the whole scrape).
    pub series_limit: u32,
    /// Its targets, each with the labels its series carry.
    pub targets: Vec<Target>,
    /// Whether a label the endpoint serves wins over the collector's: never
    /// (`honor_labels: false`); a served label of a name the collector sets
    /// is kept as `exported_<name>`.
    pub served_labels_win: bool,
    /// Where `metrics` is written.
    pub from: Location,
}

/// The scrape `observed`'s `metrics` asks for.
#[must_use]
pub fn scrape(observed: &Observed<'_>) -> Option<Scrape> {
    let written = observed.metrics?;
    let metrics = &written.value;
    let port = metrics.port.value;
    let job = format!("workload/{}", observed.name);
    let common = || {
        vec![
            ("workload", Label::Given(observed.name.to_owned())),
            ("job", Label::Given(job.clone())),
        ]
    };
    let targets = match observed.runs {
        Runs::Service => observed
            .machines
            .iter()
            .map(|machine| {
                let mut labels = common();
                labels.push(("machine", Label::Given(machine.name.to_owned())));
                if let Some(site) = machine.site {
                    labels.push(("site", Label::Given(site.to_owned())));
                }
                // The address is the loopback's on every machine: the
                // instance names the machine, so that two machines'
                // series stay two.
                labels.push(("instance", Label::Given(format!("{}:{port}", machine.name))));
                Target::Machine {
                    machine: machine.name.to_owned(),
                    address: format!("127.0.0.1:{port}"),
                    labels,
                }
            })
            .collect(),
        Runs::Pod => {
            let mut labels = common();
            labels.extend([
                ("namespace", Label::Given(observed.name.to_owned())),
                (
                    "machine",
                    Label::Discovered("__meta_kubernetes_pod_node_name"),
                ),
                ("instance", Label::Discovered("__address__")),
                ("pod", Label::Discovered("__meta_kubernetes_pod_name")),
                (
                    "container",
                    Label::Discovered("__meta_kubernetes_pod_container_name"),
                ),
            ]);
            vec![Target::Pods {
                namespace: observed.name.to_owned(),
                port,
                labels,
            }]
        }
    };
    Some(Scrape {
        job,
        path: metrics.path().to_owned(),
        assumed: metrics.path.is_none(),
        vault_entry: metrics
            .bearer_token
            .as_ref()
            .map(|token| token.value.entry().to_owned()),
        series_limit: metrics.series_limit(),
        targets,
        served_labels_win: false,
        from: at(written),
    })
}

/// A workload's row on the Service page (M5.99 as changed by decision
/// 0278 section 3): its verdict, its open findings' count and a link to
/// its dashboard -- never a value the dashboard shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceRow {
    /// The workload.
    pub workload: String,
    /// Its verdict, read from its metrics source.
    pub verdict: Query,
    /// Its open findings' count, read from the same.
    pub findings: Query,
    /// Its dashboard, a path of Grafana's own.
    pub link: String,
}

/// A workload's plan.
#[derive(Debug, Clone)]
pub struct Plan {
    /// Its name.
    pub name: String,
    /// The file that declares it, and where its name is written.
    pub declared: (String, Location),
    /// Its folder's title and uid.
    pub folder: (String, Uid),
    /// Its data sources.
    pub sources: Vec<DataSource>,
    /// vmauth's routes.
    pub routes: Vec<Route>,
    /// Its scrape, where it writes `metrics`.
    pub scrape: Option<Scrape>,
    /// Each section of its dashboard, and whether it is present.
    pub sections: Vec<(Section, Presence)>,
    /// Its generated dashboard.
    pub dashboard: Dashboard,
    /// Its people's dashboards: each path as written, and the uid atomos
    /// gives it.
    pub people: Vec<(Spanned<String>, Uid)>,
    /// Its row on the Service page.
    pub row: ServiceRow,
}

/// The plan of `observed`, its data sources at the front under `domain`.
#[must_use]
pub fn plan(observed: &Observed<'_>, domain: &str) -> Plan {
    let sections = sections::of(observed);
    let dashboard = sections::dashboard(observed, &sections);
    let metrics = observed.source(Signal::Metrics);
    Plan {
        name: observed.name.to_owned(),
        declared: (observed.file.to_owned(), observed.named),
        folder: (observed.folder(), observed.folder_uid()),
        sources: observed.data_sources(domain),
        routes: routes(observed),
        scrape: scrape(observed),
        people: observed
            .dashboards
            .iter()
            .map(|path| (path.clone(), observed.person_uid(&path.value)))
            .collect(),
        row: ServiceRow {
            workload: observed.name.to_owned(),
            verdict: Query {
                source: metrics.clone(),
                expression: format!("{}{}", sections::VERDICT, observed.selector()),
                legend: None,
                logs: None,
            },
            findings: Query {
                source: metrics,
                expression: format!("count({}{})", sections::FINDINGS, observed.selector()),
                legend: None,
                logs: None,
            },
            link: format!("/d/{}", dashboard.uid),
        },
        sections,
        dashboard,
    }
}

/// The files Grafana is given for `plans`: the one file of data sources,
/// the one file of providers -- a folder each -- and each workload's
/// generated dashboard, by their paths under Grafana's directories.
#[must_use]
pub fn files(plans: &[Plan]) -> Vec<(String, Vec<u8>)> {
    let sources = DataSources {
        sources: plans.iter().flat_map(|plan| plan.sources.clone()).collect(),
    };
    let providers = Providers {
        providers: plans
            .iter()
            .map(|plan| Provider {
                name: plan.folder.1.text().to_owned(),
                folder: plan.folder.0.clone(),
                folder_uid: plan.folder.1.clone(),
                path: format!("{DASHBOARDS}/{}", plan.folder.1),
            })
            .collect(),
    };
    let mut written = vec![
        (
            "provisioning/datasources/workloads.yaml".to_owned(),
            sources.written(),
        ),
        (
            "provisioning/dashboards/workloads.yaml".to_owned(),
            providers.written(),
        ),
    ];
    for plan in plans {
        written.push((
            format!("dashboards/{}/{}.json", plan.folder.1, plan.dashboard.uid),
            plan.dashboard.written(),
        ));
    }
    written
}

/// What `observed`'s `metrics` raises (decision 0278 sections 1 and 5),
/// each a held finding about the workload, at its line: the port its
/// login guards, a bearer token, a series limit above the standard.
#[must_use]
pub fn raised(observed: &Observed<'_>, block: &str) -> Vec<Warning> {
    let Some(written) = observed.metrics else {
        return Vec::new();
    };
    let metrics = &written.value;
    let name = observed.name;
    let mut raised = Vec::new();
    if observed.guarded == Some(metrics.port.value) {
        raised.push(
            Warning::held(
                &METRICS_BYPASSES_LOGIN,
                format!("metrics.port: {}", metrics.port.value),
                format!(
                    "{name}'s metrics are read on port {}, which its login guards: the \
                     collector reaches the whole application there, past the login",
                    metrics.port.value
                ),
            )
            .at(format!("{block}.metrics.port"), at(&metrics.port))
            .of(name),
        );
    }
    if let Some(token) = &metrics.bearer_token {
        raised.push(
            Warning::held(
                &METRICS_BEARER_TOKEN,
                format!("metrics.bearer_token: {}", token.value.entry()),
                format!(
                    "{name}'s metrics are read with the bearer token of the vault's entry {}: a \
                     credential presented across the network, where a certificate proves more \
                     and leaks less; give it to an account with the least rights the \
                     application offers",
                    token.value.entry()
                ),
            )
            .at(format!("{block}.metrics.bearer_token"), at(token))
            .of(name),
        );
    }
    if let Some(limit) = metrics
        .series_limit
        .as_ref()
        .filter(|limit| limit.value > crate::schema::observation::SERIES_LIMIT)
    {
        raised.push(
            Warning::held(
                &METRICS_SERIES_LIMIT_RAISED,
                format!("metrics.series_limit: {}", limit.value),
                format!(
                    "{name} may keep {} series a scrape, more than the standard {}: the room \
                     is the plane's",
                    limit.value,
                    crate::schema::observation::SERIES_LIMIT
                ),
            )
            .at(format!("{block}.metrics.series_limit"), at(limit))
            .of(name),
        );
    }
    raised
}

/// One line of what `validate` prints of a workload's observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    /// The workload.
    pub subject: String,
    /// Which part of its plan.
    pub aspect: String,
    /// What is derived.
    pub said: String,
    /// The file and line it follows from.
    pub from: (String, Location),
}

impl fmt::Display for Said {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (file, from) = &self.from;
        write!(
            formatter,
            "{}  {}  {} ({file}:{})",
            self.subject, self.aspect, self.said, from.line
        )
    }
}

/// What `validate` prints of `plan`: each derived part with the line it
/// follows from (decision 0100).
#[must_use]
pub fn said(plan: &Plan) -> Vec<Said> {
    let file = &plan.declared.0;
    let line = |aspect: &str, said: String, from: Location| Said {
        subject: plan.name.clone(),
        aspect: aspect.to_owned(),
        said,
        from: (file.clone(), from),
    };
    let named = plan.declared.1;
    let mut out = vec![line(
        "folder",
        format!("{} ({})", plan.folder.0, plan.folder.1),
        named,
    )];
    for source in &plan.sources {
        out.push(line(
            "data source",
            format!(
                "{} ({}, {}) at {}",
                source.name,
                source.plugin.word(),
                source.uid,
                source.url
            ),
            named,
        ));
    }
    for route in &plan.routes {
        out.push(line(
            "route",
            format!(
                "{}: {} read-only endpoints, filtered by {}",
                route.prefix,
                route.src_paths.len(),
                route
                    .arguments
                    .iter()
                    .map(|(name, _)| *name)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            named,
        ));
    }
    if let Some(scrape) = &plan.scrape {
        let path = if scrape.assumed {
            format!("{} (assumed)", scrape.path)
        } else {
            scrape.path.clone()
        };
        let token = scrape
            .vault_entry
            .as_ref()
            .map_or_else(String::new, |entry| format!(", bearer token vault:{entry}"));
        let port = scrape
            .targets
            .first()
            .map_or_else(String::new, |target| match target {
                Target::Machine { address, .. } => address.clone(),
                Target::Pods {
                    namespace, port, ..
                } => format!("the pods of {namespace}, port {port}"),
            });
        out.push(line(
            "scrape",
            format!(
                "{port} at {path}{token}, at most {} series, labels set by the collector",
                scrape.series_limit
            ),
            scrape.from,
        ));
    }
    for (section, presence) in &plan.sections {
        // The exposed metrics' place follows from `metrics`, every other
        // section from the workload itself.
        let from = match (section, &plan.scrape) {
            (Section::Exposed, Some(scrape)) => scrape.from,
            _ => named,
        };
        out.push(line(
            "section",
            format!("{}: {presence}", section.title()),
            from,
        ));
    }
    out.push(line(
        "dashboard",
        format!("{} ({})", plan.dashboard.title, plan.dashboard.uid),
        named,
    ));
    for (path, uid) in &plan.people {
        out.push(line(
            "person's dashboard",
            format!("{} ({uid})", path.value),
            at(path),
        ));
    }
    out.push(line(
        "service row",
        format!("verdict, open findings' count, link {}", plan.row.link),
        named,
    ));
    out
}

/// Every workload `observed` names, in the order given, refused where two
/// share a name: a native service of the same name on two machines is
/// one workload of both, with one declaration of its observation.
///
/// # Errors
///
/// A contradiction at the second of two workloads of one name whose
/// blocks or observation differ.
pub fn merged<'a>(observed: Vec<Observed<'a>>) -> Result<Vec<Observed<'a>>, crate::error::Error> {
    let mut out: Vec<Observed<'a>> = Vec::new();
    for one in observed {
        let Some(earlier) = out.iter_mut().find(|earlier| earlier.name == one.name) else {
            out.push(one);
            continue;
        };
        if earlier.runs == Runs::Service && one.runs == Runs::Service && same(earlier, &one) {
            earlier.machines.extend(one.machines);
            continue;
        }
        return Err(crate::error::Invalid {
            path: one.file.to_owned(),
            location: one.named,
            field: "observation".to_owned(),
            problem: "two workloads of one name, observed apart".to_owned(),
            expected: "a name of its own, or the same service with the same `metrics` and \
                       `dashboards` on each machine"
                .to_owned(),
            found: format!(
                "{:?}, written at {}:{} too",
                one.name, earlier.file, earlier.named.line
            ),
            remedy: "a workload's folder, data sources and series are named for it across the \
                     project (decision 0278 section 2): a native service of one name on several \
                     machines is one workload of them all, observed one way -- name the others \
                     for what they are"
                .to_owned(),
        }
        .at());
    }
    Ok(out)
}

/// Whether two native services of one name say their observation alike.
fn same(one: &Observed<'_>, other: &Observed<'_>) -> bool {
    let metrics = |observed: &Observed<'_>| {
        observed.metrics.map(|written| {
            let metrics = &written.value;
            (
                metrics.port.value,
                metrics.path().to_owned(),
                metrics
                    .bearer_token
                    .as_ref()
                    .map(|token| token.value.entry().to_owned()),
                metrics.series_limit(),
            )
        })
    };
    let dashboards = |observed: &Observed<'_>| {
        observed
            .dashboards
            .iter()
            .map(|path| path.value.clone())
            .collect::<Vec<_>>()
    };
    metrics(one) == metrics(other) && dashboards(one) == dashboards(other)
}

/// What the native services of the machine `config` raise of their
/// observation ([`raised`]), each at its line of the machine's file.
#[must_use]
pub fn of_services(config: &crate::schema::Config) -> Vec<Warning> {
    Observed::services(config.name.value.as_reference(), "", &config.services)
        .iter()
        .flat_map(|observed| raised(observed, "services"))
        .collect()
}

/// The files Grafana is given for `plan`'s people's dashboards, `read`:
/// each rewritten with atomos's uid, into the workload's folder.
#[must_use]
pub fn people_files(plan: &Plan, read: &[dashboards::Read]) -> Vec<(String, Vec<u8>)> {
    read.iter()
        .filter_map(|one| {
            let (_, uid) = plan
                .people
                .iter()
                .find(|(path, _)| path.value == one.path)?;
            Some((
                format!("dashboards/{}/{uid}.json", plan.folder.1),
                one.checked.rewritten(uid, &plan.folder.1),
            ))
        })
        .collect()
}

/// Every workload of `project`, read from `path`, and of its machines'
/// `files`, as observation sees them: each machine's native services, then
/// the project's workloads of the cluster.
///
/// # Errors
///
/// Two workloads of one name observed apart ([`merged`]), or a machine at
/// a site the project does not have.
pub fn observed<'a>(
    project: &'a crate::project::Project,
    path: &'a str,
    files: &[(
        &'a crate::project::Entry,
        &'a str,
        &'a crate::project::ImageFile,
    )],
) -> Result<Vec<Observed<'a>>, crate::error::Error> {
    let mut services = Vec::new();
    for (entry, file, machine) in files {
        let site = project
            .site_of(path, entry)?
            .map(|site| site.name.value.as_str());
        let at = Machine {
            name: entry.name.value.as_reference(),
            site,
        };
        services.extend(Observed::services(at, file, &machine.services));
    }
    services.extend(Observed::workloads(path, &project.workloads));
    merged(services)
}

/// The plan of every workload of `project`, read from `path`, and of its
/// machines' `files`; none where the project names no domain, under which
/// the plane's telemetry front answers.
///
/// # Errors
///
/// As [`observed`].
pub fn of_project(
    project: &crate::project::Project,
    path: &str,
    files: &[(&crate::project::Entry, &str, &crate::project::ImageFile)],
) -> Result<Option<Vec<Plan>>, crate::error::Error> {
    let observed = observed(project, path, files)?;
    let Some(domain) = &project.domain else {
        return Ok(None);
    };
    Ok(Some(
        observed
            .iter()
            .map(|one| plan(one, &domain.value))
            .collect(),
    ))
}
