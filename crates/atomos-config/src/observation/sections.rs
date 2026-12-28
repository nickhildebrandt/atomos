// SPDX-License-Identifier: Apache-2.0

//! A workload's generated dashboard (decision 0278 section 4): the page
//! skeleton every atomos page has -- the verdict, the open findings, the
//! key figures judged, the history, the detail, the links
//! (grafana-dashboards §4.1) -- with each section of decision 0278's table present
//! only where its producer exists (Q-461), and every query of it naming
//! the workload's own data sources alone.
//!
//! A section's producer exists where the workload's declaration gives it
//! one and atomos has a place for what it writes. What no block can say
//! yet -- a workload's `http` behind the edge, its objectives, its traces
//! -- and what the plane writes in a row that is not built -- its probes,
//! its references' and its backups' verdicts -- is absent, each with why,
//! which `validate` prints; it is never an empty panel. Every panel of a
//! present section whose producer sends nothing at run time says the
//! verdict unknown, by its word, with the producer named, through its companion
//! (grafana-dashboards §4.3): a metrics panel's asks whether its series is
//! absent, a logs panel's whether the workload wrote no line in 15
//! minutes.
//!
//! The series the present sections read are the plane's contract with
//! their producers: the verdict and findings of roadmap M7.18's
//! catalogue, per workload ([`VERDICT`], [`FINDINGS`]); a unit's or a
//! pod's processor and memory under cAdvisor's names, which `atomos-node`
//! writes for a native service's unit from its cgroup; restarts as
//! systemd's and kube-state-metrics' names; a workload's copies as
//! kube-state-metrics names its autoscaler's and its pods' state (decision
//! 0431); and the workload's log lines, each labelled `workload` by its
//! shipper (decision 0122).

use std::fmt;

use atomos_grafana::dashboard::{
    Companion, Dashboard, LogsQuery, Panel, Query, Row, Values, Visualisation,
};

use super::{Counted, Observed, Runs, Signal};

/// The series of a workload's verdict, 0 to 4 (grafana-dashboards §3.3),
/// which the plane writes per workload (roadmap M7.18).
pub const VERDICT: &str = "atomos:verdict:workload";

/// The series of a workload's open findings, one a finding, which the
/// plane writes per workload (roadmap M7.18).
pub const FINDINGS: &str = "atomos:finding:open";

/// A section of a workload's dashboard (decision 0278 section 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    /// Its verdict and its open findings.
    Verdict,
    /// Requests, errors and latency, measured at the edge.
    Traffic,
    /// Its objectives and their error budget.
    Objectives,
    /// Its processor and memory.
    Saturation,
    /// Its copies between its bounds, as its autoscaler holds them.
    Copies,
    /// Its restarts and crashes.
    Restarts,
    /// The metrics it serves, laid out by type (roadmap M5.169).
    Exposed,
    /// What its users see, probed from the plane.
    Probes,
    /// The verdicts of the entries it refers to.
    References,
    /// Its log lines.
    Logs,
    /// Its traces.
    Traces,
    /// The newest copy of each entry it keeps data in.
    Backups,
}

impl Section {
    /// Every section, in the page's order.
    pub const ALL: [Self; 12] = [
        Self::Verdict,
        Self::Traffic,
        Self::Objectives,
        Self::Saturation,
        Self::Copies,
        Self::Restarts,
        Self::Exposed,
        Self::Probes,
        Self::References,
        Self::Logs,
        Self::Traces,
        Self::Backups,
    ];

    /// Its title on the page.
    #[must_use]
    pub fn title(self) -> &'static str {
        match self {
            Self::Verdict => "Verdict and findings",
            Self::Traffic => "Traffic",
            Self::Objectives => "Objectives",
            Self::Saturation => "Saturation",
            Self::Copies => "Copies",
            Self::Restarts => "Restarts and crashes",
            Self::Exposed => "Exposed metrics",
            Self::Probes => "Probes",
            Self::References => "References",
            Self::Logs => "Logs",
            Self::Traces => "Traces",
            Self::Backups => "Backups",
        }
    }

    /// Whether it is present on `observed`'s dashboard, and why not where
    /// it is not.
    #[must_use]
    pub fn presence(self, observed: &Observed<'_>) -> Presence {
        match self {
            Self::Verdict | Self::Saturation | Self::Restarts | Self::Logs => Presence::Present,
            Self::Copies => match observed.counted {
                Counted::Bounded => Presence::Present,
                Counted::OnEachMachine => {
                    Presence::Absent("a native service runs once on each of its machines")
                }
                Counted::Once => Presence::Absent(
                    "the workload mounts a volume, and runs once, where the volume is",
                ),
            },
            Self::Exposed => match observed.metrics {
                Some(_) => Presence::Reserved(
                    "derived from the families the workload serves by roadmap M5.169",
                ),
                None => Presence::Absent("the workload writes no `metrics`"),
            },
            Self::Traffic => Presence::Absent(
                "no block says a workload's `http` behind the edge yet, which measures it: the \
                 reverse proxy of atomos's own HTTP library, which replaces Traefik (D-20261225-0902)",
            ),
            Self::Objectives => {
                Presence::Absent("no objectives are derived for a workload yet (roadmap M7.21)")
            }
            Self::Probes => Presence::Absent(
                "the plane's probes, atomos-reachability, are not built (roadmap M5.171)",
            ),
            Self::References => Presence::Absent(
                "the plane writes no referenced entry's verdict per workload yet (roadmap M5.99)",
            ),
            Self::Traces => {
                Presence::Absent("no block says a workload exports traces yet (roadmap M5.107)")
            }
            Self::Backups => Presence::Absent(
                "the plane writes no entry's newest copy per workload yet (roadmap M5.99)",
            ),
        }
    }
}

/// Whether a section is present.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    /// Present: its producer exists.
    Present,
    /// Its place is kept, and nothing is emitted in it yet: the row that
    /// fills it.
    Reserved(&'static str),
    /// Absent, and why.
    Absent(&'static str),
}

impl fmt::Display for Presence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Present => formatter.write_str("present"),
            Self::Reserved(why) => write!(formatter, "its place kept, empty: {why}"),
            Self::Absent(why) => write!(formatter, "absent: {why}"),
        }
    }
}

/// Each section of `observed`'s dashboard, and whether it is present.
#[must_use]
pub fn of(observed: &Observed<'_>) -> Vec<(Section, Presence)> {
    Section::ALL
        .into_iter()
        .map(|section| (section, section.presence(observed)))
        .collect()
}

/// A metrics panel of `observed`'s: `expression` over its own source, and
/// beside it the companion that says the verdict unknown while `series`,
/// written by `producer`, is absent.
fn metrics_panel(
    observed: &Observed<'_>,
    (title, description): (&str, &str),
    (visualisation, values): (Visualisation, Values),
    (expression, legend): (String, Option<&str>),
    (series, producer): (&str, &str),
) -> Panel {
    let source = observed.source(Signal::Metrics);
    Panel {
        title: title.to_owned(),
        description: description.to_owned(),
        visualisation,
        values,
        queries: vec![Query {
            source: source.clone(),
            expression,
            legend: legend.map(str::to_owned),
            logs: None,
        }],
        companion: Some(Companion {
            query: Query {
                source,
                expression: format!("absent_over_time({series}{}[15m])", observed.selector()),
                legend: None,
                logs: None,
            },
            producer: producer.to_owned(),
        }),
    }
}

/// The panels of a present `section` of `observed`'s.
fn panels(observed: &Observed<'_>, section: Section) -> Vec<Panel> {
    let selector = observed.selector();
    let (machine, restarts, restarted) = match observed.runs {
        Runs::Service => (
            "atomos-node, from the unit's control group",
            "node_systemd_service_restart_total",
            "atomos-node, from systemd",
        ),
        Runs::Pod => (
            "cAdvisor, from the pods' control groups",
            "kube_pod_container_status_restarts_total",
            "kube-state-metrics",
        ),
    };
    match section {
        Section::Verdict => vec![
            metrics_panel(
                observed,
                ("Verdict", "The workload's verdict, as the plane judges it."),
                (Visualisation::Stat, Values::Verdicts),
                (format!("max({VERDICT}{selector})"), None),
                (VERDICT, "the plane's judgement (roadmap M7.18)"),
            ),
            metrics_panel(
                observed,
                (
                    "Open findings",
                    "Each finding about the workload that is open now.",
                ),
                (Visualisation::Table, Values::Measured(None)),
                (format!("{FINDINGS}{selector}"), Some("{{finding}}")),
                (FINDINGS, "the plane's judgement (roadmap M7.18)"),
            ),
        ],
        Section::Saturation => vec![
            metrics_panel(
                observed,
                ("Processor", "Processor time used, in cores."),
                (Visualisation::TimeSeries, Values::Measured(Some("short"))),
                (
                    format!("sum(rate(container_cpu_usage_seconds_total{selector}[5m]))"),
                    Some("cores"),
                ),
                ("container_cpu_usage_seconds_total", machine),
            ),
            metrics_panel(
                observed,
                ("Memory", "Memory in use, its working set."),
                (Visualisation::TimeSeries, Values::Measured(Some("bytes"))),
                (
                    format!("sum(container_memory_working_set_bytes{selector})"),
                    Some("working set"),
                ),
                ("container_memory_working_set_bytes", machine),
            ),
        ],
        Section::Copies => copies(observed),
        Section::Restarts => vec![metrics_panel(
            observed,
            ("Restarts", "Restarts in the last hour."),
            (Visualisation::TimeSeries, Values::Measured(Some("short"))),
            (
                format!("sum(increase({restarts}{selector}[1h]))"),
                Some("restarts"),
            ),
            (restarts, restarted),
        )],
        Section::Logs => logs(observed),
        Section::Traffic
        | Section::Objectives
        | Section::Exposed
        | Section::Probes
        | Section::References
        | Section::Traces
        | Section::Backups => Vec::new(),
    }
}

/// The panels of the copies section of `observed`'s (decision 0431): how
/// many run and how many its load asks, between its bounds -- each change a
/// step of the line -- whether the load asks for more than its most, and
/// how many copies the machines have no room for. The cluster's
/// kube-state-metrics writes every series of them, labelled `workload` as
/// every pod's series is.
fn copies(observed: &Observed<'_>) -> Vec<Panel> {
    const PRODUCER: &str = "kube-state-metrics";
    const CURRENT: &str = "kube_horizontalpodautoscaler_status_current_replicas";
    const DESIRED: &str = "kube_horizontalpodautoscaler_status_desired_replicas";
    const MOST: &str = "kube_horizontalpodautoscaler_spec_max_replicas";
    const FEWEST: &str = "kube_horizontalpodautoscaler_spec_min_replicas";
    const MEASURED: &str = "kube_horizontalpodautoscaler_status_target_metric";
    const TARGET: &str = "kube_horizontalpodautoscaler_spec_target_metric";
    const PHASE: &str = "kube_pod_status_phase";
    const UNSCHEDULABLE: &str = "kube_pod_status_unschedulable";
    let selector = observed.selector();
    let source = observed.source(Signal::Metrics);
    let query = |expression: String, legend: &str| Query {
        source: source.clone(),
        expression,
        legend: Some(legend.to_owned()),
        logs: None,
    };
    let mut counts = metrics_panel(
        observed,
        (
            "Copies",
            "How many copies run and how many its load asks for, between the fewest and the \
             most the project writes: each change is a step.",
        ),
        (Visualisation::TimeSeries, Values::Measured(Some("short"))),
        (format!("max({CURRENT}{selector})"), Some("running")),
        (CURRENT, PRODUCER),
    );
    counts.queries.extend([
        query(format!("max({DESIRED}{selector})"), "asked for"),
        query(format!("max({FEWEST}{selector})"), "fewest"),
        query(format!("max({MOST}{selector})"), "most"),
    ]);
    vec![
        counts,
        metrics_panel(
            observed,
            (
                "At its most",
                "1 while its `maximum_replicas` copies run and their processor or memory \
                 use is above what a copy is kept at by more than Kubernetes' tolerance of \
                 a tenth, within which the autoscaler adds no copy: the bound the project \
                 sets is reached, and the copies running carry more than they are meant to. \
                 A fixed count idling at its fewest, which is its most, is 0.",
            ),
            (Visualisation::Stat, Values::Measured(None)),
            (
                format!(
                    "(max({CURRENT}{selector}) >= bool max({MOST}{selector})) * \
                     max(max by (metric_name, metric_target_type) ({MEASURED}{selector}) > bool \
                     on (metric_name, metric_target_type) (max by (metric_name, \
                     metric_target_type) ({TARGET}{selector}) * {beyond} / 100))",
                    beyond = 100 + crate::workload::objects::TOLERANCE,
                ),
                None,
            ),
            (MEASURED, PRODUCER),
        ),
        metrics_panel(
            observed,
            (
                "Copies without room",
                "Copies the scheduler cannot place: no machine has room for one beside \
                 what it keeps for itself, or none it may run on is there. They wait, and \
                 take nothing from what runs; above 0 while fewer than the \
                 `maximum_replicas` run, the machines' bound is reached before the \
                 project's.",
            ),
            (Visualisation::Stat, Values::Measured(None)),
            (format!("sum({UNSCHEDULABLE}{selector}) or vector(0)"), None),
            (PHASE, PRODUCER),
        ),
    ]
}

/// The panels of the logs section of `observed`'s, each with the
/// companion that says the verdict unknown while the workload's lines are
/// absent, as the metrics panels have theirs.
fn logs(observed: &Observed<'_>) -> Vec<Panel> {
    let source = observed.source(Signal::Logs);
    let filter = format!("workload:=\"{}\"", observed.name);
    let shipper = match observed.runs {
        Runs::Service => "atomos-node, from the unit's journal",
        Runs::Pod => "atomos-node, from the pods' output",
    };
    // A stats pipe without `by` writes one row over no lines at all, its
    // count 0: `absent` is 1 then, and the row is kept only while it is.
    let companion = || Companion {
        query: Query {
            source: source.clone(),
            expression: format!(
                "_time:15m {filter} | stats count() lines | math 1 - min(lines, 1) as absent \
                 | filter absent:=1 | fields absent"
            ),
            legend: None,
            logs: Some(LogsQuery::Stats),
        },
        producer: shipper.to_owned(),
    };
    vec![
        Panel {
            title: "Lines by level".to_owned(),
            description: "Log lines a minute, by their level.".to_owned(),
            visualisation: Visualisation::TimeSeries,
            values: Values::Measured(Some("short")),
            queries: vec![Query {
                source: source.clone(),
                expression: format!("{filter} | stats by (level) count() lines"),
                legend: Some("{{level}}".to_owned()),
                logs: Some(LogsQuery::StatsRange),
            }],
            companion: Some(companion()),
        },
        Panel {
            title: "Newest lines".to_owned(),
            description: "The newest log lines, errors first in their colour.".to_owned(),
            visualisation: Visualisation::Logs,
            values: Values::Measured(None),
            queries: vec![Query {
                source: source.clone(),
                expression: filter.clone(),
                legend: None,
                logs: Some(LogsQuery::Lines),
            }],
            companion: Some(companion()),
        },
    ]
}

/// `observed`'s dashboard: a row for each present section, in the page's
/// order.
#[must_use]
pub fn dashboard(observed: &Observed<'_>, sections: &[(Section, Presence)]) -> Dashboard {
    Dashboard {
        uid: observed.dashboard_uid(),
        folder: observed.folder_uid(),
        title: observed.name.to_owned(),
        description: format!("Does {} do its job for its users?", observed.name),
        tags: vec!["workload".to_owned()],
        rows: sections
            .iter()
            .filter(|(_, presence)| *presence == Presence::Present)
            .map(|(section, _)| Row {
                title: section.title().to_owned(),
                panels: panels(observed, *section),
            })
            .collect(),
        links: Vec::new(),
    }
}
